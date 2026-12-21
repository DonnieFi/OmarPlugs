"""Unit tests for collectors.unifi_v1 (UniFi OS Integration API v1)."""
from __future__ import annotations

import ast
import hashlib
import http.server
import inspect
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from collectors.providers import DnsProvider, NetworkProvider, ProviderRegistry
from collectors.snapshot import build_snapshot_v3, validate_snapshot_v3
from collectors.unifi_v1 import (
    CLIENT_LOCAL_DNS_LIMITATION,
    UniFiDnsProvider,
    UniFiHttpError,
    UniFiNetworkProvider,
    UniFiV1Client,
    create_unifi_v1_providers,
    load_unifi_secrets,
    normalize_unifi_config,
    parse_unifi_v1_clients,
    parse_unifi_v1_devices,
    parse_unifi_v1_dns_policies,
    pick_site_id,
    resolve_unifi_tls_trust,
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


def _generate_self_signed_cert(directory: Path) -> tuple[Path, Path, str]:
    key = directory / "key.pem"
    cert = directory / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    der = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-outform", "DER"])
    return key, cert, hashlib.sha256(der).hexdigest()


class TestUniFiV1ParsersAndPagination(unittest.TestCase):
    def test_pick_site_id_and_config_never_allows_verify_false(self) -> None:
        cfg = normalize_unifi_config({"url": "https://192.168.1.1/", "verify": False, "site": "default"})
        self.assertTrue(cfg["verify"])
        self.assertEqual(cfg["url"], "https://192.168.1.1")

        sites = {
            "offset": 0,
            "limit": 200,
            "count": 2,
            "totalCount": 2,
            "data": [
                {"id": "site-uuid-1", "internalReference": "branch", "name": "Branch"},
                {"id": "site-uuid-2", "internalReference": "default", "name": "Default"},
            ],
        }
        self.assertEqual(pick_site_id(sites, "default"), "site-uuid-2")
        self.assertEqual(pick_site_id(sites, "Branch"), "site-uuid-1")
        self.assertEqual(pick_site_id(sites, "missing"), "site-uuid-1")

    def test_paginated_clients_and_devices(self) -> None:
        requested_urls: list[str] = []

        def fake_get(url: str, headers: dict[str, str], _timeout: float):
            self.assertEqual(headers["X-API-KEY"], "secret-key-123")
            requested_urls.append(url)
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            offset = int(qs.get("offset", ["0"])[0])

            if parsed.path.endswith("/v1/sites"):
                return {"offset": 0, "limit": 200, "count": 1, "totalCount": 1, "data": [{"id": "s-uuid-42", "internalReference": "default"}]}
            if parsed.path.endswith("/sites/s-uuid-42/clients"):
                if offset == 0:
                    data = [
                        {
                            "id": f"cli-{i}",
                            "type": "WIRED" if i % 2 == 0 else "WIRELESS",
                            "name": f"box-{i} ab:cd",
                            "ipAddress": f"192.168.1.{10 + i}",
                            "macAddress": f"18:c0:4d:00:01:{i:02x}",
                            "uplinkDeviceId": "dev-sw-1",
                            "connectedAt": "2026-12-21T08:00:00Z",
                        }
                        for i in range(200)
                    ]
                    return {"offset": 0, "limit": 200, "count": 200, "totalCount": 205, "data": data}
                data = [
                    {
                        "id": f"cli-{200 + i}",
                        "type": "WIRELESS",
                        "name": f"phone-{i}",
                        "ipAddress": f"192.168.2.{10 + i}",
                        "macAddress": f"22:00:00:00:02:{i:02x}",
                        "uplinkDeviceId": "dev-ap-1",
                        "connectedAt": "2026-12-21T08:05:00Z",
                    }
                    for i in range(5)
                ]
                return {"offset": 200, "limit": 200, "count": 5, "totalCount": 205, "data": data}
            if parsed.path.endswith("/sites/s-uuid-42/devices"):
                return {
                    "offset": 0,
                    "limit": 200,
                    "count": 2,
                    "totalCount": 2,
                    "data": [
                        {
                            "id": "dev-gw-1",
                            "name": "redUltra",
                            "model": "UDRULT",
                            "features": ["gateway", "switching"],
                            "ipAddress": "192.168.1.1",
                            "macAddress": "1c:6a:1b:18:b4:d9",
                            "state": "ONLINE",
                        },
                        {
                            "id": "dev-ap-1",
                            "name": "office-ap",
                            "model": "U6-Pro",
                            "features": ["accessPoint"],
                            "ipAddress": "192.168.1.8",
                            "macAddress": "74:ac:b9:11:22:33",
                            "state": "OFFLINE",  # bogus firmware OFFLINE must become None, not False
                        },
                    ],
                }
            raise AssertionError(f"unexpected url: {url}")

        net_prov = UniFiNetworkProvider(
            config={"url": "https://192.168.1.1", "site": "default"},
            api_key="secret-key-123",
            json_getter=fake_get,
        )
        batch = net_prov.collect()
        self.assertEqual(batch.status, "ok")
        self.assertEqual(batch.metadata["connectedClientCount"], 205)
        self.assertEqual(batch.metadata["deviceCount"], 2)
        self.assertEqual(len(batch.observations), 207)

        # Verify pagination actually issued offset=0 and offset=200
        client_calls = [u for u in requested_urls if "/clients" in u]
        self.assertEqual(len(client_calls), 2)
        self.assertIn("offset=0", client_calls[0])
        self.assertIn("offset=200", client_calls[1])

        # Verify gateway + AP bogus OFFLINE + client fields (MAC tail stripped, uplink, wired/wireless)
        gw = next(o for o in batch.observations if o.is_gateway)
        self.assertEqual(gw.name, "redUltra")
        self.assertTrue(gw.connected)
        ap = next(o for o in batch.observations if o.name == "office-ap")
        self.assertIsNone(ap.connected)
        first_cli = next(o for o in batch.observations if o.client_id == "cli-0")
        self.assertEqual(first_cli.name, "box-0")
        self.assertEqual(first_cli.uplink_id, "dev-sw-1")
        self.assertEqual(first_cli.device_kind, "wired")
        second_cli = next(o for o in batch.observations if o.client_id == "cli-1")
        self.assertEqual(second_cli.device_kind, "wireless")

    def test_dns_policies_polymorphic_duplicate_fqdn_disabled_and_forward_domain(self) -> None:
        page1 = {
            "offset": 0,
            "limit": 200,
            "count": 5,
            "totalCount": 7,
            "data": [
                {
                    "id": "pol-a1",
                    "type": "A_RECORD",
                    "domain": "cluster.lan",
                    "ipv4Address": "192.168.1.50",
                    "ttlSeconds": 300,
                    "enabled": True,
                },
                {
                    # Duplicate FQDN with a DIFFERENT value — must be keyed by policy id!
                    "id": "pol-a2",
                    "type": "A_RECORD",
                    "domain": "cluster.lan",
                    "ipv4Address": "192.168.1.51",
                    "ttlSeconds": 300,
                    "enabled": True,
                },
                {
                    "id": "pol-aaaa",
                    "type": "AAAA_RECORD",
                    "domain": "nas.lan",
                    "ipv6Address": "fd00:0000::0020",
                    "ttlSeconds": 600,
                    "enabled": True,
                },
                {
                    "id": "pol-cname",
                    "type": "CNAME_RECORD",
                    "domain": "photos.lan",
                    "targetDomain": "nas.lan.",
                    "ttlSeconds": 120,
                    "enabled": False,
                },
                {
                    # Conditional forwarder — MUST be excluded from host-reconciliation records
                    "id": "pol-fwd",
                    "type": "FORWARD_DOMAIN",
                    "domain": "corp.internal",
                    "ipAddress": "10.0.0.53",
                    "enabled": True,
                },
            ],
        }
        page2 = {
            "offset": 5,
            "limit": 200,
            "count": 2,
            "totalCount": 7,
            "data": [
                {
                    "id": "pol-mx",
                    "type": "MX_RECORD",
                    "domain": "mail.lan",
                    "mailServerDomain": "mx1.lan",
                    "priority": 10,
                    "enabled": True,
                },
                {
                    "id": "pol-txt",
                    "type": "TXT_RECORD",
                    "domain": "_verify.lan",
                    "text": "lanarchy-check",
                    "enabled": True,
                },
            ],
        }

        def fake_get(url: str, _headers: dict[str, str], _timeout: float):
            parsed = urlparse(url)
            if parsed.path.endswith("/v1/sites"):
                return {"data": [{"id": "site-1", "internalReference": "default"}]}
            if parsed.path.endswith("/dns/policies"):
                offset = int(parse_qs(parsed.query).get("offset", ["0"])[0])
                return page1 if offset == 0 else page2
            raise AssertionError(f"unexpected url: {url}")

        dns_prov = UniFiDnsProvider(
            config={"url": "https://192.168.1.1"},
            api_key="test-key",
            json_getter=fake_get,
        )
        batch = dns_prov.collect()
        self.assertEqual(batch.status, "ok")
        self.assertIn("client_local_dns_not_inspected", batch.capabilities)
        self.assertIn(CLIENT_LOCAL_DNS_LIMITATION, batch.metadata["limitations"])
        self.assertFalse(batch.metadata["clientLocalDnsInspected"])

        # 6 DNS records (FORWARD_DOMAIN excluded from records, kept in forwardDomains)
        self.assertEqual(len(batch.observations), 6)
        self.assertEqual(len(batch.metadata["forwardDomains"]), 1)
        self.assertEqual(batch.metadata["forwardDomains"][0]["domain"], "corp.internal")
        self.assertFalse(any(r.owner == "corp.internal" for r in batch.observations))

        # Both duplicate cluster.lan A records preserved with distinct record_id
        cluster_recs = [r for r in batch.observations if r.owner == "cluster.lan"]
        self.assertEqual(len(cluster_recs), 2)
        self.assertEqual({r.value for r in cluster_recs}, {"192.168.1.50", "192.168.1.51"})
        self.assertEqual({r.record_id for r in cluster_recs}, {"unifi:dns:pol-a1", "unifi:dns:pol-a2"})

        # IPv6 compressed canonically
        aaaa = next(r for r in batch.observations if r.record_type == "AAAA")
        self.assertEqual(aaaa.value, "fd00::20")

        # Disabled CNAME preserved cleanly
        cname = next(r for r in batch.observations if r.record_type == "CNAME")
        self.assertEqual(cname.value, "nas.lan")
        self.assertFalse(cname.enabled)

        # End-to-end Snapshot v3 preserves duplicate FQDNs & validates cleanly
        snap = build_snapshot_v3([batch])
        self.assertEqual(validate_snapshot_v3(snap), [])
        snap_cluster = [r for r in snap["records"] if r["owner"] == "cluster.lan"]
        self.assertEqual(len(snap_cluster), 2)

    def test_strict_bool_and_safe_int_parsing(self) -> None:
        records, _forward = parse_unifi_v1_dns_policies(
            [
                {
                    "id": "p-disabled-str",
                    "type": "A_RECORD",
                    "domain": "off.lan",
                    "ipv4Address": "192.168.1.10",
                    "enabled": "false",
                    "ttlSeconds": "not-a-number",
                },
                {
                    "id": "p-enabled-str",
                    "type": "A_RECORD",
                    "domain": "on.lan",
                    "ipv4Address": "192.168.1.11",
                    "enabled": "true",
                    "ttlSeconds": "300",
                },
                {
                    "id": "p-srv",
                    "type": "SRV_RECORD",
                    "domain": "_svc._tcp.lan",
                    "serverDomain": "host.lan",
                    "priority": "bad",
                    "weight": "bad",
                    "port": "bad",
                    "enabled": "1",
                },
                {
                    "id": "p-mx",
                    "type": "MX_RECORD",
                    "domain": "mail.lan",
                    "mailServerDomain": "mx.lan",
                    "priority": "bad",
                    "enabled": "0",
                },
            ]
        )
        by_id = {r.record_id: r for r in records}
        self.assertFalse(by_id["unifi:dns:p-disabled-str"].enabled)
        self.assertIsNone(by_id["unifi:dns:p-disabled-str"].ttl)
        self.assertTrue(by_id["unifi:dns:p-enabled-str"].enabled)
        self.assertEqual(by_id["unifi:dns:p-enabled-str"].ttl, 300)
        self.assertEqual(by_id["unifi:dns:p-srv"].value, "0 0 0 host.lan")
        self.assertTrue(by_id["unifi:dns:p-srv"].enabled)
        self.assertEqual(by_id["unifi:dns:p-mx"].value, "mx.lan")
        self.assertFalse(by_id["unifi:dns:p-mx"].enabled)

    def test_pagination_truncation_tracking_and_overlap_dedup(self) -> None:
        def fake_get_overlap(url: str, _headers: dict[str, str], _timeout: float):
            parsed = urlparse(url)
            offset = int(parse_qs(parsed.query).get("offset", ["0"])[0])
            if parsed.path.endswith("/v1/sites"):
                return {"data": [{"id": "site-1", "internalReference": "default"}]}
            if parsed.path.endswith("/dns/policies"):
                if offset == 0:
                    return {
                        "offset": 0,
                        "limit": 200,
                        "count": 2,
                        "totalCount": 4,
                        "data": [
                            {"id": "p1", "type": "A_RECORD", "domain": "a.lan", "ipv4Address": "192.168.1.1", "enabled": True},
                            {"id": "p2", "type": "A_RECORD", "domain": "b.lan", "ipv4Address": "192.168.1.2", "enabled": True},
                        ],
                    }
                return {
                    "offset": 2,
                    "limit": 200,
                    "count": 2,
                    "totalCount": 4,
                    "data": [
                        {"id": "p2", "type": "A_RECORD", "domain": "b.lan", "ipv4Address": "192.168.1.2", "enabled": True},
                        {"id": "p3", "type": "A_RECORD", "domain": "c.lan", "ipv4Address": "192.168.1.3", "enabled": True},
                    ],
                }
            raise AssertionError(url)

        prov_ok = UniFiDnsProvider(
            config={"url": "https://192.168.1.1"},
            api_key="key",
            json_getter=fake_get_overlap,
        )
        batch_ok = prov_ok.collect()
        self.assertEqual(batch_ok.status, "ok")
        self.assertFalse(batch_ok.metadata["paginationTruncated"])
        self.assertEqual([r.record_id for r in batch_ok.observations], ["unifi:dns:p1", "unifi:dns:p2", "unifi:dns:p3"])

        def fake_get_truncated(url: str, _headers: dict[str, str], _timeout: float):
            parsed = urlparse(url)
            if parsed.path.endswith("/v1/sites"):
                return {"data": [{"id": "site-1", "internalReference": "default"}]}
            if parsed.path.endswith("/dns/policies"):
                return {
                    "offset": 0,
                    "limit": 200,
                    "count": 1,
                    "totalCount": 100,
                    "data": [
                        {"id": "same", "type": "A_RECORD", "domain": "a.lan", "ipv4Address": "192.168.1.1", "enabled": True}
                    ],
                }
            raise AssertionError(url)

        prov_trunc = UniFiDnsProvider(
            config={"url": "https://192.168.1.1"},
            api_key="key",
            json_getter=fake_get_truncated,
        )
        with mock.patch("collectors.unifi_v1.MAX_PAGES", 2):
            batch_trunc = prov_trunc.collect()
        self.assertEqual(batch_trunc.status, "partial")
        self.assertTrue(batch_trunc.metadata["paginationTruncated"])
        self.assertIn("pagination_truncated", batch_trunc.metadata["warnings"])
        self.assertEqual(len(batch_trunc.observations), 1)

    def test_graceful_fallback_when_older_controller_lacks_dns_policies(self) -> None:
        legacy_data = {
            "ok": True,
            "url": "https://192.168.1.1",
            "name": "redUltra",
            "model": "UCG Ultra",
            "shortname": "UDRULT",
            "mac": "1c:6a:1b:18:b4:d9",
            "devices": [{"id": "d1", "name": "office", "kind": "ap", "mac": "74:ac:b9:00:00:08", "ip": "192.168.1.8", "state": "up"}],
            "clients": [{"name": "deba 2e:a6", "ip": "192.168.1.176", "mac": "18:c0:4d:69:2e:a6", "wireless": False}],
        }

        def fake_get_404_dns(url: str, _headers: dict[str, str], _timeout: float):
            if "/v1/sites" in url and "/dns/policies" not in url and "/clients" not in url:
                return {"data": [{"id": "site-1", "internalReference": "default"}]}
            raise UniFiHttpError(404, "not found")

        net_prov, dns_prov = create_unifi_v1_providers(
            config={"url": "https://192.168.1.1"},
            api_key="key",
            json_getter=fake_get_404_dns,
            fallback_collector=lambda _cfg: legacy_data,
        )

        dns_batch = dns_prov.collect()
        self.assertEqual(dns_batch.status, "partial")
        self.assertIn("dns_policies_unsupported", dns_batch.capabilities)
        self.assertTrue(dns_batch.metadata["fallbackUsed"])
        self.assertEqual(dns_batch.metadata["gatewayFallback"]["model"], "UCG Ultra")

        net_batch = net_prov.collect()
        self.assertEqual(net_batch.status, "partial")
        self.assertIn("legacy_fallback", net_batch.capabilities)
        self.assertTrue(any(o.is_gateway and o.name == "redUltra" for o in net_batch.observations))
        self.assertTrue(any(o.name == "deba" and o.ip == "192.168.1.176" for o in net_batch.observations))


class TestUniFiV1SecurityAndTls(unittest.TestCase):
    def test_refuses_http_with_api_key_and_handles_missing_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing_sec = Path(td) / "missing.json"
            old_k1 = os.environ.pop("UNIFI_KEY", None)
            old_k2 = os.environ.pop("UNIFI_API_KEY", None)
            try:
                prov_disabled = UniFiDnsProvider(secrets_path=missing_sec)
                self.assertEqual(prov_disabled.collect().status, "disabled")
            finally:
                if old_k1 is not None:
                    os.environ["UNIFI_KEY"] = old_k1
                if old_k2 is not None:
                    os.environ["UNIFI_API_KEY"] = old_k2

            # Plain HTTP refused even with explicit API key
            prov_http = UniFiDnsProvider(
                config={"url": "http://192.168.1.1"},
                api_key="never-send-over-http",
                json_getter=lambda _u, _h, _t: {"data": []},
            )
            batch = prov_http.collect()
            self.assertEqual(batch.status, "auth_failed")
            self.assertIn("HTTPS", batch.error or "")

    def test_secrets_file_requires_mode_0600_no_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            old_k1 = os.environ.pop("UNIFI_KEY", None)
            old_k2 = os.environ.pop("UNIFI_API_KEY", None)
            try:
                good = base / "good.json"
                good.write_text('{"apiKey":"good-secret"}', encoding="utf-8")
                good.chmod(0o600)
                self.assertEqual(load_unifi_secrets(good)["apiKey"], "good-secret")

                dotenv = base / "good.env"
                dotenv.write_text("UNIFI_API_KEY=dotenv-secret\n", encoding="utf-8")
                dotenv.chmod(0o600)
                self.assertEqual(load_unifi_secrets(dotenv)["apiKey"], "dotenv-secret")

                world = base / "world.json"
                world.write_text('{"apiKey":"leaked"}', encoding="utf-8")
                world.chmod(0o644)
                self.assertEqual(load_unifi_secrets(world), {})

                link = base / "link.json"
                link.symlink_to(good)
                self.assertEqual(load_unifi_secrets(link), {})
            finally:
                if old_k1 is not None:
                    os.environ["UNIFI_KEY"] = old_k1
                if old_k2 is not None:
                    os.environ["UNIFI_API_KEY"] = old_k2

    def test_live_pinned_https_enforces_pin_before_sending_api_key(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl not installed")

        received_keys: list[str] = []

        class _UniFiHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                received_keys.append(self.headers.get("X-API-KEY", ""))
                if "/v1/sites" in self.path and "/dns/policies" not in self.path:
                    body = json.dumps({"data": [{"id": "site-live", "internalReference": "default"}]}).encode("utf-8")
                elif "/dns/policies" in self.path:
                    body = json.dumps(
                        {
                            "offset": 0,
                            "limit": 200,
                            "count": 1,
                            "totalCount": 1,
                            "data": [
                                {
                                    "id": "p-live-1",
                                    "type": "A_RECORD",
                                    "domain": "pinned.lan",
                                    "ipv4Address": "192.168.1.90",
                                    "enabled": True,
                                }
                            ],
                        }
                    ).encode("utf-8")
                else:
                    body = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: object) -> None:
                return

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            key_path, cert_path, fingerprint = _generate_self_signed_cert(base)
            httpd = http.server.HTTPServer(("127.0.0.1", 0), _UniFiHandler)
            httpd.handle_error = lambda *args, **kwargs: None
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(cert_path), str(key_path))
            httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"https://127.0.0.1:{port}"
                # Wrong pin MUST fail BEFORE transmitting X-API-KEY
                bad_prov = UniFiDnsProvider(
                    config={"url": url, "fingerprint": "ab" * 32},
                    api_key="do-not-leak-me",
                )
                bad_batch = bad_prov.collect()
                self.assertEqual(bad_batch.status, "auth_failed")
                self.assertEqual(received_keys, [])

                # Matching pin succeeds cleanly
                good_prov = UniFiDnsProvider(
                    config={"url": url, "fingerprint": fingerprint},
                    api_key="valid-pinned-key",
                )
                good_batch = good_prov.collect()
                self.assertEqual(good_batch.status, "ok")
                self.assertEqual(len(good_batch.observations), 1)
                self.assertEqual(good_batch.observations[0].owner, "pinned.lan")
                self.assertIn("valid-pinned-key", received_keys)

                # TOFU mode captures pin on first self-signed cert and persists 0600 pin file
                old_xdg = os.environ.get("XDG_STATE_HOME")
                os.environ["XDG_STATE_HOME"] = str(base / "state")
                try:
                    tofu_prov = UniFiDnsProvider(config={"url": url}, api_key="tofu-key")
                    tofu_batch = tofu_prov.collect()
                    self.assertEqual(tofu_batch.status, "ok")
                    pin_file = base / "state" / "lanarchy" / "unifi-tls.json"
                    self.assertTrue(pin_file.is_file())
                    self.assertEqual(pin_file.stat().st_mode & 0o777, 0o600)
                    trust_after = resolve_unifi_tls_trust({"url": url})
                    self.assertEqual(trust_after.mode, "pin")
                    self.assertEqual(trust_after.fingerprint, fingerprint)
                finally:
                    if old_xdg is None:
                        os.environ.pop("XDG_STATE_HOME", None)
                    else:
                        os.environ["XDG_STATE_HOME"] = old_xdg
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_legacy_fallback_is_get_only_and_ignores_global_secrets(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl not installed")

        methods: list[str] = []
        paths: list[str] = []
        keys: list[str] = []
        legacy_called = {"called": False}

        class _Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self) -> None:
                methods.append(self.command)
                paths.append(self.path)
                keys.append(self.headers.get("X-API-KEY", ""))
                if "/proxy/network/integration/v1/sites" in self.path and "/clients" not in self.path and "/devices" not in self.path and "/dns/policies" not in self.path:
                    body = json.dumps({"data": [{"id": "site-1", "internalReference": "default"}]}).encode()
                    status = 200
                elif "/integration/v1/" in self.path:
                    body = b"{}"
                    status = 404 if "/clients" in self.path or "/dns/policies" in self.path else 501
                elif self.path == "/api/system":
                    body = json.dumps(
                        {"name": "redUltra", "model": "UCG Ultra", "hardware": {"shortname": "UDRULT"}, "mac": "1c:6a:1b:18:b4:d9"}
                    ).encode()
                    status = 200
                elif self.path.endswith("/stat/device"):
                    body = json.dumps(
                        {"data": [{"id": "d1", "name": "redUltra", "type": "UDM", "mac": "1c:6a:1b:18:b4:d9", "ip": "192.168.1.1", "state": 1}]}
                    ).encode()
                    status = 200
                elif self.path.endswith("/stat/sta"):
                    body = json.dumps(
                        {"data": [{"name": "laptop", "hostname": "laptop.lan", "ip": "192.168.1.55", "mac": "18:c0:4d:00:00:55", "is_wired": True}]}
                    ).encode()
                    status = 200
                else:
                    body = b"{}"
                    status = 404
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                self._handle()

            def do_POST(self) -> None:  # noqa: N802
                self._handle()

            def log_message(self, fmt: str, *args: object) -> None:
                return

        fake_mod = types.ModuleType("unifi_lib")

        def _forbidden(*_a, **_k):
            legacy_called["called"] = True
            raise AssertionError("legacy unifi_lib login/POST path must never be called")

        fake_mod.collect_unifi = _forbidden  # type: ignore[attr-defined]
        fake_mod._via_login = _forbidden  # type: ignore[attr-defined]
        old_mod = sys.modules.get("unifi_lib")
        sys.modules["unifi_lib"] = fake_mod
        old_xdg = os.environ.get("XDG_STATE_HOME")
        old_k1 = os.environ.pop("UNIFI_KEY", None)
        old_k2 = os.environ.pop("UNIFI_API_KEY", None)
        try:
            with tempfile.TemporaryDirectory() as td:
                base = Path(td)
                os.environ["XDG_STATE_HOME"] = str(base / "state")
                global_dir = base / "state" / "lanarchy"
                global_dir.mkdir(parents=True)
                global_secrets = global_dir / "unifi-secrets.json"
                global_secrets.write_text(
                    json.dumps({"apiKey": "GLOBAL-API-KEY", "username": "admin", "password": "GLOBAL-PASSWORD"}),
                    encoding="utf-8",
                )
                global_secrets.chmod(0o600)

                key_path, cert_path, fingerprint = _generate_self_signed_cert(base)
                httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
                httpd.handle_error = lambda *args, **kwargs: None
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(str(cert_path), str(key_path))
                httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
                port = httpd.server_address[1]
                thread = threading.Thread(target=httpd.serve_forever, daemon=True)
                thread.start()
                try:
                    url = f"https://127.0.0.1:{port}"
                    net_prov = UniFiNetworkProvider(
                        config={"url": url, "fingerprint": fingerprint},
                        api_key="EXPLICIT-KEY",
                    )
                    net_batch = net_prov.collect()
                    self.assertEqual(net_batch.status, "partial")
                    self.assertTrue(net_batch.metadata["fallbackUsed"])
                    self.assertTrue(any(o.is_gateway and o.name == "redUltra" for o in net_batch.observations))
                    self.assertTrue(any(o.name == "laptop" and o.ip == "192.168.1.55" for o in net_batch.observations))

                    dns_prov = UniFiDnsProvider(
                        config={"url": url, "fingerprint": fingerprint},
                        api_key="EXPLICIT-KEY",
                    )
                    dns_batch = dns_prov.collect()
                    self.assertEqual(dns_batch.status, "partial")
                    self.assertTrue(dns_batch.metadata["fallbackUsed"])

                    self.assertFalse(legacy_called["called"])
                    self.assertTrue(methods)
                    self.assertTrue(all(m == "GET" for m in methods), methods)
                    self.assertNotIn("/api/auth/login", paths)
                    self.assertTrue(all(k == "EXPLICIT-KEY" for k in keys), keys)
                    for payload in (json.dumps(net_batch.to_dict()), json.dumps(dns_batch.to_dict())):
                        self.assertNotIn("GLOBAL-API-KEY", payload)
                        self.assertNotIn("GLOBAL-PASSWORD", payload)
                finally:
                    httpd.shutdown()
                    httpd.server_close()
        finally:
            if old_mod is None:
                sys.modules.pop("unifi_lib", None)
            else:
                sys.modules["unifi_lib"] = old_mod
            if old_xdg is None:
                os.environ.pop("XDG_STATE_HOME", None)
            else:
                os.environ["XDG_STATE_HOME"] = old_xdg
            if old_k1 is not None:
                os.environ["UNIFI_KEY"] = old_k1
            if old_k2 is not None:
                os.environ["UNIFI_API_KEY"] = old_k2

    def test_http_401_and_429_map_to_auth_failed_and_rate_limited(self) -> None:
        prov_401 = UniFiDnsProvider(
            config={"url": "https://192.168.1.1"},
            api_key="bad-key",
            json_getter=lambda _u, _h, _t: (_ for _ in ()).throw(UniFiHttpError(401, "unauthorized")),
        )
        self.assertEqual(prov_401.collect().status, "auth_failed")

        prov_429 = UniFiNetworkProvider(
            config={"url": "https://192.168.1.1"},
            api_key="rate-key",
            json_getter=lambda _u, _h, _t: (_ for _ in ()).throw(UniFiHttpError(429, "rate limited")),
        )
        self.assertEqual(prov_429.collect().status, "rate_limited")

    def test_unifi_v1_zero_write_methods_and_get_only_ast(self) -> None:
        self.assertTrue(issubclass(UniFiNetworkProvider, NetworkProvider))
        self.assertTrue(issubclass(UniFiDnsProvider, DnsProvider))
        for cls in (UniFiNetworkProvider, UniFiDnsProvider, UniFiV1Client):
            for name, _member in inspect.getmembers(cls):
                if name.startswith("_"):
                    continue
                low = name.lower()
                for prefix in FORBIDDEN_MUTATION_PREFIXES:
                    self.assertFalse(
                        low.startswith(prefix),
                        f"{cls.__name__}.{name} violates read-only contract",
                    )

        unifi_path = Path(__file__).resolve().parent.parent / "collectors" / "unifi_v1.py"
        tree = ast.parse(unifi_path.read_text(encoding="utf-8"), filename="unifi_v1.py")
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "method":
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    self.assertEqual(node.value.value.upper(), "GET")


if __name__ == "__main__":
    unittest.main()
