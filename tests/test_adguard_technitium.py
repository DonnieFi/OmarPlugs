"""Unit tests for collectors.adguard and collectors.technitium read-only DNS providers."""
from __future__ import annotations

import base64
import inspect
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from collectors.adguard import (
    AdGuardConfig,
    AdGuardHomeProvider,
    load_adguard_secret,
    parse_adguard_dhcp_status,
    parse_adguard_rewrite_settings,
    parse_adguard_rewrites,
    parse_adguard_status,
)
from collectors.dns_health import compute_dns_diffs
from collectors.pihole_v6 import TlsTrust
from collectors.providers import (
    DhcpLeaseObservation,
    DnsRecordObservation,
    ResolverStatusObservation,
)
from collectors.snapshot import build_snapshot_v3, validate_snapshot_v3
from collectors.technitium import (
    TechnitiumConfig,
    TechnitiumDnsProvider,
    load_technitium_token,
    parse_technitium_dhcp_leases,
    parse_technitium_zone_records,
    parse_technitium_zones,
)

FORBIDDEN_MUTATION_PREFIXES = (
    "write",
    "set_",
    "update",
    "delete",
    "create",
    "mutate",
    "apply",
    "push",
    "patch",
    "post",
    "put",
    "modify",
    "edit",
    "save",
)


class TestAdGuardHomeProvider(unittest.TestCase):
    def test_zero_write_methods(self) -> None:
        for name, _ in inspect.getmembers(AdGuardHomeProvider):
            if name.startswith("_"):
                continue
            for prefix in FORBIDDEN_MUTATION_PREFIXES:
                self.assertFalse(name.lower().startswith(prefix), f"AdGuardHomeProvider.{name}")

    def test_parsers_rewrites_status_and_dhcp(self) -> None:
        ts = "2026-12-21T15:00:00Z"
        rewrites = parse_adguard_rewrites(
            [
                {"domain": "nas.lan", "answer": "192.168.1.20", "enabled": True},
                {"domain": "nas6.lan", "answer": "fd2f:f244:af36:9a81::20", "enabled": False},
                {"domain": "alias.lan", "answer": "nas.lan"},  # omitted enabled -> defaults True
                {"domain": "*.lan", "answer": "192.168.1.10", "enabled": True},
                {"domain": "blocked.lan", "answer": "A", "enabled": True},  # special empty-answer marker skipped
            ],
            source_id="adguard:agh1",
            observed_at=ts,
        )
        by_owner = {(r.owner, r.record_type): r for r in rewrites}
        self.assertEqual(by_owner[("nas.lan", "A")].value, "192.168.1.20")
        self.assertTrue(by_owner[("nas.lan", "A")].enabled)
        self.assertEqual(by_owner[("nas6.lan", "AAAA")].value, "fd2f:f244:af36:9a81::20")
        self.assertFalse(by_owner[("nas6.lan", "AAAA")].enabled)
        self.assertEqual(by_owner[("alias.lan", "CNAME")].value, "nas.lan")
        self.assertTrue(by_owner[("alias.lan", "CNAME")].enabled)
        self.assertEqual(by_owner[("*.lan", "A")].value, "192.168.1.10")
        # Literal "A"/"AAAA" are upstream-resolution exceptions, retained as markers.
        self.assertEqual(by_owner[("blocked.lan", "A")].value, "A")

        st = parse_adguard_status(
            {
                "version": "v0.107.55",
                "running": True,
                "protection_enabled": True,
                "dns_port": 53,
                "dns_addresses": ["192.168.1.5", "127.0.0.1"],
            }
        )
        self.assertEqual(st["blocking"], "enabled")
        self.assertEqual(st["version"], "v0.107.55")
        self.assertEqual(st["dnsAddresses"], ["192.168.1.5"])

        leases, recs = parse_adguard_dhcp_status(
            {
                "enabled": True,
                "leases": [
                    {
                        "mac": "84:a9:3e:e9:9d:e7",
                        "ip": "192.168.1.57",
                        "hostname": "printer",
                        "expires": "2026-12-22T15:00:00Z",
                    }
                ],
                "static_leases": [
                    {
                        "mac": "18:c0:4d:69:2e:a6",
                        "ip": "192.168.1.176",
                        "hostname": "deba",
                    }
                ],
            },
            source_id="adguard:agh1",
            observed_at=ts,
            default_domain="lan",
        )
        self.assertEqual(len(leases), 2)
        self.assertTrue(any(l.is_static and l.ip == "192.168.1.176" for l in leases))
        self.assertTrue(any(not l.is_static and l.ip == "192.168.1.57" for l in leases))
        self.assertEqual({r.origin for r in recs}, {"static_lease", "active_lease"})
        self.assertTrue(any(r.owner == "deba.lan" and r.origin == "static_lease" for r in recs))

    def test_provider_collect_basic_auth_0600_secrets_and_error_modes(self) -> None:
        calls: list[tuple[str, str, dict[str, str]]] = []
        expected_basic = "Basic " + base64.b64encode(b"admin:agh-pass-99").decode("ascii")

        def transport(
            method: str,
            url: str,
            headers: dict[str, str],
            body: bytes | None,
            trust: TlsTrust | None,
            timeout_s: float,
            max_bytes: int,
        ) -> tuple[int, dict[str, str], bytes, TlsTrust | None]:
            self.assertEqual(method, "GET")
            path = urlparse(url).path
            calls.append((method, path, dict(headers)))
            if headers.get("Authorization") != expected_basic:
                return 401, {}, b"Unauthorized", trust
            if path == "/control/status":
                return 200, {}, json.dumps({"version": "v0.107.55", "running": True, "protection_enabled": True, "dns_port": 53}).encode(), trust
            if path == "/control/rewrite/list":
                return 200, {}, json.dumps([
                    {"domain": "nas.lan", "answer": "192.168.1.20", "enabled": True},
                    {"domain": "old.lan", "answer": "nas.lan", "enabled": False},
                ]).encode(), trust
            if path == "/control/dhcp/status":
                return 200, {}, json.dumps({"enabled": False, "leases": [], "static_leases": []}).encode(), trust
            return 404, {}, b"", trust

        with tempfile.TemporaryDirectory() as td:
            sec_path = Path(td) / "adguard-secrets.json"
            sec_path.write_text(json.dumps({"adguard:agh1": {"username": "admin", "password": "agh-pass-99"}}), encoding="utf-8")
            # Reject 0644
            sec_path.chmod(0o644)
            with self.assertRaises(PermissionError):
                load_adguard_secret(instance_id="agh1", url="https://192.168.1.5", secrets_path=sec_path)
            cfg = AdGuardConfig(instance_id="agh1", url="https://192.168.1.5", secrets_path=sec_path, default_domain="lan")
            bad_perm_batch = AdGuardHomeProvider(cfg, transport=transport).collect()
            self.assertEqual(bad_perm_batch.status, "auth_failed")

            # Valid 0600 collects cleanly
            sec_path.chmod(0o600)
            provider = AdGuardHomeProvider(cfg, transport=transport)
            probe = provider.probe()
            self.assertTrue(probe["available"])
            self.assertEqual(probe["version"], "v0.107.55")

            batch = provider.collect()
            self.assertEqual(batch.status, "ok")
            self.assertEqual(batch.source_id, "adguard:agh1")
            recs = [o for o in batch.observations if isinstance(o, DnsRecordObservation)]
            self.assertEqual(len(recs), 2)
            self.assertTrue(any(r.owner == "old.lan" and r.record_type == "CNAME" and not r.enabled for r in recs))

            # Wrong credentials -> auth_failed
            wrong_batch = AdGuardHomeProvider(cfg, username="admin", password="wrong", transport=transport).collect()
            self.assertEqual(wrong_batch.status, "auth_failed")

            # Snapshot v3 compatibility
            snap = build_snapshot_v3([batch])
            self.assertEqual(validate_snapshot_v3(snap), [])

    def test_adguard_rewrite_exceptions_global_disable_and_failed_endpoint_pause(self) -> None:
        # Literal "A" exact exception blocks wildcard fallback and yields no local answer.
        recs = parse_adguard_rewrites(
            [
                {"domain": "*.lan", "answer": "192.168.1.10", "enabled": True},
                {"domain": "special.lan", "answer": "A", "enabled": True},
            ],
            source_id="adguard:agh1",
            observed_at="2026-12-21T15:00:00Z",
        )
        report = compute_dns_diffs(
            [r.to_dict() for r in recs]
            + [
                {"owner": "*.lan", "type": "A", "value": "192.168.1.10", "sourceId": "other:s"},
            ],
            [
                {"id": "resolver:192.168.1.5", "name": "agh", "address": "192.168.1.5", "sourceId": "adguard:agh1", "status": "ok"},
                {"id": "resolver:192.168.1.6", "name": "other", "address": "192.168.1.6", "sourceId": "other:s", "status": "ok"},
            ],
            None,
            {"adguard:agh1": "ok", "other:s": "ok"},
        )
        by_owner = {d["owner"]: d for d in report.diffs}
        self.assertIn("special.lan", by_owner)
        self.assertEqual(by_owner["special.lan"]["kind"], "effective_drift")
        self.assertEqual(
            by_owner["special.lan"]["resolvers"]["resolver:192.168.1.5"]["answers"], []
        )
        self.assertEqual(parse_adguard_rewrite_settings({"enabled": False}), {"enabled": False})
        with self.assertRaises(ValueError):
            parse_adguard_rewrite_settings({})

        # Global rewrite disablement disables every rewrite record.
        def transport(method, url, headers, body, trust, timeout_s, max_bytes):
            path = urlparse(url).path
            if path == "/control/status":
                return 200, {}, json.dumps({"version": "v0", "running": True, "protection_enabled": True, "dns_port": 53}).encode(), trust
            if path == "/control/rewrite/list":
                return 200, {}, json.dumps([{"domain": "*.lan", "answer": "192.168.1.10", "enabled": True}]).encode(), trust
            if path == "/control/dhcp/status":
                return 200, {}, json.dumps({"enabled": False, "leases": [], "static_leases": []}).encode(), trust
            if path == "/control/rewrite/settings":
                return 200, {}, json.dumps({"enabled": False}).encode(), trust
            return 404, {}, b"", trust

        batch = AdGuardHomeProvider(
            AdGuardConfig(instance_id="agh1", url="https://192.168.1.5"),
            username="admin",
            password="pw",
            transport=transport,
        ).collect()
        self.assertEqual(batch.status, "ok")
        self.assertFalse(batch.metadata["rewriteSettings"]["enabled"])
        recs_out = [o for o in batch.observations if isinstance(o, DnsRecordObservation)]
        self.assertTrue(recs_out and all(not r.enabled for r in recs_out))

        # Failed rewrite endpoint marks coverage incomplete and pauses comparison.
        def failing_transport(method, url, headers, body, trust, timeout_s, max_bytes):
            path = urlparse(url).path
            if path == "/control/rewrite/list":
                return 500, {}, b"boom", trust
            if path == "/control/status":
                return 200, {}, json.dumps({"version": "v0", "running": True, "protection_enabled": True, "dns_port": 53}).encode(), trust
            if path == "/control/dhcp/status":
                return 200, {}, json.dumps({"enabled": False, "leases": [], "static_leases": []}).encode(), trust
            if path == "/control/rewrite/settings":
                return 200, {}, json.dumps({"enabled": True}).encode(), trust
            return 404, {}, b"", trust

        failed = AdGuardHomeProvider(
            AdGuardConfig(instance_id="agh1", url="https://192.168.1.5"),
            username="admin",
            password="pw",
            transport=failing_transport,
        ).collect()
        self.assertEqual(failed.status, "partial")
        self.assertFalse(failed.metadata["dnsRecordCoverage"]["complete"])
        adg_resolver = next(o for o in failed.observations if isinstance(o, ResolverStatusObservation))
        report2 = compute_dns_diffs(
            [{"owner": "nas.lan", "type": "A", "value": "192.168.1.20", "sourceId": "other:s"}],
            [
                adg_resolver,
                {"id": "resolver:192.168.1.6", "name": "other", "address": "192.168.1.6", "sourceId": "other:s", "status": "ok"},
            ],
            None,
            [failed, {"sourceId": "other:s", "status": "ok"}],
        )
        self.assertTrue(report2.paused)
        self.assertEqual(report2.diffs, [])

    def test_adguard_redacts_short_secret_and_malformed_success_is_not_ok(self) -> None:
        secret = "ag7"

        def leak(method, url, headers, body, trust, timeout_s, max_bytes):
            raise OSError(f"failed with {secret}")

        provider = AdGuardHomeProvider(
            AdGuardConfig(instance_id="agh1", url="https://192.168.1.5"),
            username="admin",
            password=secret,
            transport=leak,
        )
        probe = provider.probe()
        self.assertNotIn(secret, json.dumps(probe))
        batch = provider.collect()
        self.assertEqual(batch.status, "unreachable")
        self.assertNotIn(secret, json.dumps(batch.to_dict()))
        snap = build_snapshot_v3([batch])
        self.assertNotIn(secret, json.dumps(snap))

        def malformed(method, url, headers, body, trust, timeout_s, max_bytes):
            path = urlparse(url).path
            if path == "/control/status":
                return 302, {"location": "http://elsewhere"}, b"", trust
            return 200, {}, b"{}", trust

        bad = AdGuardHomeProvider(
            AdGuardConfig(instance_id="agh1", url="https://192.168.1.5"),
            username="admin",
            password="pw",
            transport=malformed,
        ).collect()
        self.assertNotEqual(bad.status, "ok")


class TestTechnitiumDnsProvider(unittest.TestCase):
    def test_zero_write_methods(self) -> None:
        for name, _ in inspect.getmembers(TechnitiumDnsProvider):
            if name.startswith("_"):
                continue
            for prefix in FORBIDDEN_MUTATION_PREFIXES:
                self.assertFalse(name.lower().startswith(prefix), f"TechnitiumDnsProvider.{name}")

    def test_parsers_zones_records_and_leases(self) -> None:
        ts = "2026-12-21T15:00:00Z"
        zones = parse_technitium_zones(
            {
                "status": "ok",
                "response": {
                    "zones": [
                        {"name": "lan", "type": "Primary", "internal": False, "disabled": False},
                        {"name": "home.arpa", "type": "Primary", "internal": False, "disabled": False},
                        {"name": "1.168.192.in-addr.arpa", "type": "Primary", "internal": False, "disabled": False},
                        {"name": "localhost", "type": "Primary", "internal": True, "disabled": False},
                    ]
                },
            }
        )
        self.assertEqual([z["name"] for z in zones], ["lan", "home.arpa"])

        recs = parse_technitium_zone_records(
            {
                "status": "ok",
                "response": {
                    "zone": {"name": "lan", "disabled": False},
                    "records": [
                        {"name": "lan", "type": "SOA", "ttl": 3600, "disabled": False, "rData": {"primaryNameServer": "ns1.lan"}},
                        {"name": "lan", "type": "NS", "ttl": 3600, "disabled": False, "rData": {"nameServer": "ns1.lan"}},
                        {"name": "nas.lan", "type": "A", "ttl": 300, "disabled": False, "rData": {"ipAddress": "192.168.1.20"}},
                        {"name": "nas.lan", "type": "AAAA", "ttl": 300, "disabled": False, "rData": {"ipAddress": "fd2f:f244:af36:9a81::20"}},
                        {"name": "files.lan", "type": "CNAME", "ttl": 120, "disabled": True, "rData": {"cname": "nas.lan"}},
                        {"name": "*.lan", "type": "A", "ttl": 60, "disabled": False, "rData": {"ipAddress": "192.168.1.10"}},
                    ],
                },
            },
            source_id="technitium:tdns1",
            observed_at=ts,
        )
        self.assertEqual(len(recs), 4)
        by_key = {(r.owner, r.record_type): r for r in recs}
        self.assertEqual(by_key[("nas.lan", "A")].ttl, 300)
        self.assertEqual(by_key[("nas.lan", "AAAA")].value, "fd2f:f244:af36:9a81::20")
        self.assertFalse(by_key[("files.lan", "CNAME")].enabled)
        self.assertEqual(by_key[("*.lan", "A")].value, "192.168.1.10")

        leases, lrecs = parse_technitium_dhcp_leases(
            {
                "status": "ok",
                "response": {
                    "leases": [
                        {
                            "scope": "Default",
                            "type": "Reserved",
                            "hardwareAddress": "18-C0-4D-69-2E-A6",
                            "address": "192.168.1.176",
                            "hostName": "deba",
                            "leaseExpires": "2026-12-22T15:00:00Z",
                        },
                        {
                            "scope": "Default",
                            "type": "Dynamic",
                            "hardwareAddress": "84-A9-3E-E9-9D-E7",
                            "address": "192.168.1.57",
                            "hostName": "printer",
                            "leaseExpires": "2026-12-22T18:00:00Z",
                        },
                    ]
                },
            },
            source_id="technitium:tdns1",
            observed_at=ts,
            default_domain="lan",
        )
        self.assertEqual(len(leases), 2)
        res_lease = next(l for l in leases if l.is_static)
        dyn_lease = next(l for l in leases if not l.is_static)
        self.assertEqual(res_lease.mac, "18:c0:4d:69:2e:a6")
        self.assertEqual(dyn_lease.mac, "84:a9:3e:e9:9d:e7")
        self.assertEqual({r.origin for r in lrecs}, {"static_lease", "active_lease"})

    def test_provider_collect_bearer_header_never_query_and_invalid_token(self) -> None:
        valid_token = "tech-bearer-secret-9988"

        def transport(
            method: str,
            url: str,
            headers: dict[str, str],
            body: bytes | None,
            trust: TlsTrust | None,
            timeout_s: float,
            max_bytes: int,
        ) -> tuple[int, dict[str, str], bytes, TlsTrust | None]:
            self.assertEqual(method, "GET")
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            # Token MUST be sent via Authorization: Bearer header, NEVER query string!
            self.assertNotIn("token", qs)
            if headers.get("Authorization") != f"Bearer {valid_token}":
                return 200, {}, json.dumps({"status": "invalid-token", "errorMessage": "Invalid token"}).encode(), trust

            if parsed.path == "/api/zones/list":
                return 200, {}, json.dumps({
                    "status": "ok",
                    "response": {"zones": [{"name": "lan", "type": "Primary", "internal": False, "disabled": False}]},
                }).encode(), trust

            if parsed.path == "/api/zones/records/get":
                self.assertEqual(qs, {"domain": ["lan"], "zone": ["lan"], "listZone": ["true"]})
                return 200, {}, json.dumps({
                    "status": "ok",
                    "response": {
                        "zone": {"name": "lan", "disabled": False},
                        "records": [
                            {"name": "deba.lan", "type": "A", "ttl": 300, "disabled": False, "rData": {"ipAddress": "192.168.1.176"}},
                        ],
                    },
                }).encode(), trust

            if parsed.path == "/api/dhcp/leases/list":
                return 200, {}, json.dumps({"status": "ok", "response": {"leases": []}}).encode(), trust

            return 404, {}, b"{}", trust

        with tempfile.TemporaryDirectory() as td:
            sec_path = Path(td) / "technitium-secrets.json"
            sec_path.write_text(json.dumps({"tdns1": {"token": valid_token}}), encoding="utf-8")
            sec_path.chmod(0o644)
            with self.assertRaises(PermissionError):
                load_technitium_token(instance_id="tdns1", url="https://192.168.1.9:53443", secrets_path=sec_path)

            sec_path.chmod(0o600)
            cfg = TechnitiumConfig(
                instance_id="tdns1",
                url="https://192.168.1.9:53443",
                secrets_path=sec_path,
                default_domain="lan",
            )
            provider = TechnitiumDnsProvider(cfg, transport=transport)
            probe = provider.probe()
            self.assertTrue(probe["available"])
            self.assertEqual(probe["zoneCount"], 1)

            batch = provider.collect()
            self.assertEqual(batch.status, "ok")
            recs = [o for o in batch.observations if isinstance(o, DnsRecordObservation)]
            res = [o for o in batch.observations if isinstance(o, ResolverStatusObservation)]
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0].owner, "deba.lan")
            self.assertEqual(len(res), 1)
            self.assertEqual(res[0].record_count, 1)

            # Invalid token envelope -> auth_failed
            bad = TechnitiumDnsProvider(cfg, token="expired-token", transport=transport).collect()
            self.assertEqual(bad.status, "auth_failed")

            snap = build_snapshot_v3([batch])
            self.assertEqual(validate_snapshot_v3(snap), [])


    def test_technitium_token_redaction_and_header_validation(self) -> None:
        sentinel = "tok-s3cr3t-9988"

        def echo_transport(method, url, headers, body, trust, timeout_s, max_bytes):
            return 200, {}, json.dumps({
                "status": "error",
                "errorMessage": f"bad token {sentinel} echoed",
            }).encode(), trust

        cfg = TechnitiumConfig(instance_id="tdns1", url="https://192.168.1.9:53443")
        provider = TechnitiumDnsProvider(cfg, token=sentinel, transport=echo_transport)
        probe = provider.probe()
        self.assertFalse(probe["available"])
        self.assertNotIn(sentinel, json.dumps(probe))
        batch = provider.collect()
        self.assertEqual(batch.status, "unreachable")
        self.assertNotIn(sentinel, json.dumps(batch.to_dict()))
        snap = build_snapshot_v3([batch])
        self.assertNotIn(sentinel, json.dumps(snap))
        self.assertEqual(validate_snapshot_v3(snap), [])

        short = "t1k"

        def leak_transport(method, url, headers, body, trust, timeout_s, max_bytes):
            raise OSError(f"transport failure echoing {short}")

        leak_batch = TechnitiumDnsProvider(cfg, token=short, transport=leak_transport).collect()
        self.assertEqual(leak_batch.status, "unreachable")
        self.assertNotIn(short, json.dumps(leak_batch.to_dict()))

        bad = TechnitiumDnsProvider(cfg, token="bad\nheader", transport=echo_transport).collect()
        self.assertEqual(bad.status, "auth_failed")
        self.assertNotIn("bad", bad.error or "")

    def test_technitium_failed_zone_malformed_schema_and_pause(self) -> None:
        def transport(method, url, headers, body, trust, timeout_s, max_bytes):
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            if parsed.path == "/api/zones/list":
                return 200, {}, json.dumps({
                    "status": "ok",
                    "response": {"zones": [
                        {"name": "lan", "type": "Primary", "internal": False, "disabled": False},
                        {"name": "lab", "type": "Primary", "internal": False, "disabled": False},
                    ]},
                }).encode(), trust
            if parsed.path == "/api/zones/records/get":
                zone = (qs.get("zone") or [""])[0]
                if zone == "lan":
                    return 500, {}, b"zone failed", trust
                return 200, {}, json.dumps({
                    "status": "ok",
                    "response": {
                        "zone": {"name": "lab", "disabled": False},
                        "records": [
                            {"name": "nas.lab", "type": "A", "ttl": 300, "disabled": False, "rData": {"ipAddress": "192.168.1.20"}},
                        ],
                    },
                }).encode(), trust
            if parsed.path == "/api/dhcp/leases/list":
                return 200, {}, json.dumps({"status": "ok", "response": {"leases": []}}).encode(), trust
            return 404, {}, b"", trust

        cfg = TechnitiumConfig(instance_id="tdns1", url="https://192.168.1.9:53443")
        batch = TechnitiumDnsProvider(cfg, token="tok-ok", transport=transport).collect()
        self.assertEqual(batch.status, "partial")
        self.assertFalse(batch.metadata["dnsRecordCoverage"]["complete"])
        self.assertEqual(batch.metadata["dnsRecordCoverage"]["failedZones"], ["lan"])
        self.assertFalse(batch.metadata["zoneCoverage"]["lan"]["ok"])
        self.assertTrue(batch.metadata["zoneCoverage"]["lab"]["ok"])
        recs = [o for o in batch.observations if isinstance(o, DnsRecordObservation)]
        self.assertTrue(any(r.owner == "nas.lab" for r in recs))

        tech_resolver = next(o for o in batch.observations if isinstance(o, ResolverStatusObservation))
        report = compute_dns_diffs(
            [{"owner": "media.lan", "type": "A", "value": "192.168.1.176", "sourceId": "other:s"}],
            [
                tech_resolver,
                {"id": "resolver:192.168.1.6", "name": "other", "address": "192.168.1.6", "sourceId": "other:s", "status": "ok"},
            ],
            None,
            [batch, {"sourceId": "other:s", "status": "ok"}],
        )
        self.assertTrue(report.paused)
        self.assertEqual(report.diffs, [])

        def malformed(method, url, headers, body, trust, timeout_s, max_bytes):
            return 200, {}, b"{}", trust

        bad_probe = TechnitiumDnsProvider(cfg, token="tok-ok", transport=malformed).probe()
        self.assertFalse(bad_probe["available"])
        bad_batch = TechnitiumDnsProvider(cfg, token="tok-ok", transport=malformed).collect()
        self.assertEqual(bad_batch.status, "unreachable")


if __name__ == "__main__":
    unittest.main()
