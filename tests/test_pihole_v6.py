"""Unit tests for collectors.pihole_v6 (multi-instance read-only Pi-hole v6 provider)."""
from __future__ import annotations

import hashlib
import http.server
import inspect
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from collectors.pihole_v6 import (
    PiholeInstanceConfig,
    PiholeSessionManager,
    PiholeV6Provider,
    TlsTrust,
    build_pihole_providers,
    capture_peer_fingerprint,
    http_exchange,
    load_pihole_secret,
    load_stored_tls_pin,
    parse_pihole_blocking,
    parse_pihole_cname_records,
    parse_pihole_dhcp_hosts,
    parse_pihole_dhcp_leases,
    parse_pihole_dns_hosts,
    parse_pihole_host_record,
    parse_pihole_network_devices,
    parse_pihole_stats_summary,
    persist_tofu_tls_pin,
    parse_retry_after,
    read_limited,
    redact_secrets,
    resolve_tls_trust,
    tls_origin,
    validate_provider_url,
)
from collectors.providers import (
    ClientObservation,
    DhcpLeaseObservation,
    DnsRecordObservation,
    ResolverStatusObservation,
)
from collectors.snapshot import build_snapshot_v3, validate_snapshot_v3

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


def _sample_pihole_endpoints(*, empty_dhcp: bool = False, blocking: str = "enabled") -> dict[str, Any]:
    return {
        "/api/config/dns/hosts": {
            "config": {
                "dns": {
                    "hosts": [
                        "192.168.1.20 nas.lan nas-alias.lan",
                        "192.168.1.10 caddy.lan",
                        "fd2f:f244:af36:9a81::20 nas.lan",
                    ]
                }
            },
            "took": 0.0004,
        },
        "/api/config/dns/cnameRecords": {
            "config": {
                "dns": {
                    "cnameRecords": [
                        "photos.lan,nas.lan",
                        "*.apps.lan,caddy.lan,300",
                    ]
                }
            },
            "took": 0.0003,
        },
        "/api/config/dns/hostRecord": {
            "config": {
                "dns": {
                    "hostRecord": "router.lan,gw.lan,192.168.1.1,fd2f:f244:af36:9a81::1,600"
                }
            },
            "took": 0.0002,
        },
        "/api/config/dhcp/hosts": {
            "config": {
                "dhcp": {
                    "hosts": [
                        "aa:bb:cc:dd:ee:01,192.168.1.20,nas,infinite",
                        "18:c0:4d:69:2e:a6,deba,192.168.1.176,24h",
                    ]
                }
            },
            "took": 0.0003,
        },
        "/api/dhcp/leases": {
            "leases": []
            if empty_dhcp
            else [
                {
                    "expires": 1797869100,
                    "name": "printer",
                    "hwaddr": "84:a9:3e:e9:9d:e7",
                    "ip": "192.168.1.57",
                    "clientid": "01:84:a9:3e:e9:9d:e7",
                }
            ],
            "took": 0.0005,
        },
        "/api/network/devices": {
            "devices": [
                {
                    "id": 1,
                    "hwaddr": "dc:a6:32:27:be:b6",
                    "interface": "eth0",
                    "firstSeen": 1700000000,
                    "lastQuery": 1797868000,
                    "numQueries": 512,
                    "macVendor": "Raspberry Pi",
                    "ips": [
                        {
                            "ip": "192.168.1.178",
                            "name": "homeassistant.lan",
                            "lastSeen": 1797868100,
                            "nameUpdated": 1797867000,
                        }
                    ],
                },
                {
                    "id": 2,
                    "hwaddr": "0e:9e:a5:44:12:88",  # locally-administered randomized MAC
                    "interface": "eth0",
                    "lastQuery": 1797868200,
                    "macVendor": "GuessedVendorMustBeDropped",
                    "ips": [
                        {
                            "ip": "192.168.1.239",
                            "name": "ipad.lan",
                            "lastSeen": 1797868250,
                        }
                    ],
                },
            ],
            "took": 0.0008,
        },
        "/api/stats/summary": {
            "queries": {
                "total": 7497,
                "blocked": 3465,
                "percent_blocked": 34.5,
                "unique_domains": 445,
                "forwarded": 4574,
                "cached": 9765,
                "frequency": 1.1,
            },
            "clients": {"active": 10, "total": 22},
            "gravity": {"domains_being_blocked": 104756, "last_update": 1725194639},
            "took": 0.0006,
        },
        "/api/dns/blocking": {
            "blocking": blocking,
            "timer": 120 if blocking == "disabled" else None,
            "took": 0.0002,
        },
    }


class _FakePiholeServer:
    """In-memory Pi-hole v6 transport double enforcing X-FTL-SID, 401 re-auth, 429, logout."""

    def __init__(
        self,
        *,
        valid_password: str = "app-secret-1234",
        endpoints: dict[str, Any] | None = None,
        expire_first_get_on: str | None = None,
        rate_limit_path: str | None = None,
        retry_after: str | None = "45",
    ) -> None:
        self.valid_password = valid_password
        self.endpoints = endpoints if endpoints is not None else _sample_pihole_endpoints()
        self.expire_first_get_on = expire_first_get_on
        self.rate_limit_path = rate_limit_path
        self.retry_after = retry_after
        self.active_sids: set[str] = set()
        self.sid_counter = 0
        self.calls: list[dict[str, Any]] = []
        self._expired_once = False

    def __call__(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        trust: TlsTrust | None,
        timeout_s: float,
        max_bytes: int,
    ) -> tuple[int, dict[str, str], bytes, TlsTrust | None]:
        parsed = urlparse(url)
        path = parsed.path
        qs = parse_qs(parsed.query)
        self.calls.append({"method": method, "path": path, "query": qs, "headers": dict(headers)})

        # Security assertion: SID must NEVER appear in query string or Cookie header!
        if "sid" in qs:
            raise AssertionError("X-FTL-SID leaked into query string!")
        for hk in headers:
            if hk.lower() == "cookie":
                raise AssertionError("Cookie auth must never be used!")

        if self.rate_limit_path and path == self.rate_limit_path:
            hdrs = {"retry-after": self.retry_after} if self.retry_after else {}
            return 429, hdrs, b'{"error":{"message":"rate limit"}}', trust

        sid = headers.get("X-FTL-SID")

        if path == "/api/auth" and method == "GET":
            if sid and sid in self.active_sids:
                return 200, {}, json.dumps({"session": {"valid": True, "totp": False, "validity": 300}}).encode(), trust
            return 401, {}, json.dumps({"session": {"valid": False, "totp": False, "validity": -1}}).encode(), trust

        if path == "/api/auth" and method == "POST":
            req = json.loads((body or b"{}").decode("utf-8"))
            if req.get("password") == self.valid_password:
                self.sid_counter += 1
                new_sid = f"sid-token-{self.sid_counter:04d}"
                self.active_sids.add(new_sid)
                resp = {"session": {"valid": True, "totp": False, "sid": new_sid, "csrf": "csrf-unused", "validity": 300}}
                return 200, {}, json.dumps(resp).encode(), trust
            return 401, {}, json.dumps({"session": {"valid": False, "message": "Invalid password"}}).encode(), trust

        if path == "/api/auth" and method == "DELETE":
            if sid in self.active_sids:
                self.active_sids.discard(sid)
                return 204, {}, b"", trust
            return 401, {}, b"", trust

        if method != "GET":
            raise AssertionError(f"Unexpected write HTTP method {method} on {path}")

        if not sid or sid not in self.active_sids:
            return 401, {}, json.dumps({"error": {"key": "unauthorized"}}).encode(), trust

        if self.expire_first_get_on == path and not self._expired_once:
            self._expired_once = True
            self.active_sids.discard(sid)
            return 401, {}, json.dumps({"error": {"key": "session_expired"}}).encode(), trust

        if path in self.endpoints:
            return 200, {}, json.dumps(self.endpoints[path]).encode(), trust

        return 404, {}, b'{"error":"not found"}', trust


class TestPiholeV6Provider(unittest.TestCase):
    def test_zero_write_methods_on_provider_and_session(self) -> None:
        for cls in (PiholeV6Provider, PiholeSessionManager):
            for name, _ in inspect.getmembers(cls):
                if name.startswith("_"):
                    continue
                low = name.lower()
                for prefix in FORBIDDEN_MUTATION_PREFIXES:
                    self.assertFalse(
                        low.startswith(prefix),
                        f"{cls.__name__}.{name} violates read-only contract ({prefix!r})",
                    )

    def test_probe_uses_get_api_auth_only_never_submits_password(self) -> None:
        srv = _FakePiholeServer()
        cfg = PiholeInstanceConfig(instance_id="suji", url="https://pihole1.lan", resolver_ip="192.168.1.7")
        provider = PiholeV6Provider(cfg, password="app-secret-1234", transport=srv)

        probe = provider.probe()
        self.assertTrue(probe["available"])
        self.assertFalse(probe["authenticated"])
        self.assertEqual(probe["httpStatus"], 401)
        self.assertEqual(len(srv.calls), 1)
        self.assertEqual(srv.calls[0]["method"], "GET")
        self.assertEqual(srv.calls[0]["path"], "/api/auth")

    def test_full_session_lifecycle_sid_reuse_and_logout(self) -> None:
        srv = _FakePiholeServer()
        cfg = PiholeInstanceConfig(
            instance_id="suji",
            url="https://192.168.1.7",
            default_domain="lan",
        )
        with PiholeV6Provider(cfg, password="app-secret-1234", transport=srv) as provider:
            batch1 = provider.collect()
            batch2 = provider.collect()

        self.assertEqual(batch1.status, "ok")
        self.assertEqual(batch2.status, "ok")
        self.assertEqual(batch1.source_id, "pihole:suji")

        # Exactly 1 login (POST /api/auth) reused across both collect() passes, plus 1 logout (DELETE /api/auth)
        post_auths = [c for c in srv.calls if c["method"] == "POST" and c["path"] == "/api/auth"]
        del_auths = [c for c in srv.calls if c["method"] == "DELETE" and c["path"] == "/api/auth"]
        self.assertEqual(len(post_auths), 1)
        self.assertEqual(len(del_auths), 1)
        self.assertEqual(srv.active_sids, set())

        # Verify network/devices query parameters raised to max_devices=200 & max_addresses=8
        dev_calls = [c for c in srv.calls if c["path"] == "/api/network/devices"]
        self.assertGreaterEqual(len(dev_calls), 1)
        self.assertEqual(dev_calls[0]["query"], {"max_devices": ["200"], "max_addresses": ["8"]})

        # Verify every observation kind extracted
        resolvers = [o for o in batch1.observations if isinstance(o, ResolverStatusObservation)]
        records = [o for o in batch1.observations if isinstance(o, DnsRecordObservation)]
        leases = [o for o in batch1.observations if isinstance(o, DhcpLeaseObservation)]
        clients = [o for o in batch1.observations if isinstance(o, ClientObservation)]

        self.assertEqual(len(resolvers), 1)
        self.assertEqual(resolvers[0].blocking, "enabled")
        self.assertEqual(resolvers[0].record_count, len(records))
        self.assertEqual(resolvers[0].address, "192.168.1.7")

        origins = {r.origin for r in records}
        self.assertEqual(origins, {"configured", "static_lease", "active_lease", "learned"})

        # Verify dns.hosts, cnameRecords, hostRecord
        self.assertTrue(any(r.owner == "nas.lan" and r.record_type == "A" and r.value == "192.168.1.20" for r in records))
        self.assertTrue(any(r.owner == "nas.lan" and r.record_type == "AAAA" and r.value == "fd2f:f244:af36:9a81::20" for r in records))
        self.assertTrue(any(r.owner == "*.apps.lan" and r.record_type == "CNAME" and r.value == "caddy.lan" and r.ttl == 300 for r in records))
        self.assertTrue(any(r.owner == "router.lan" and r.record_type == "A" and r.value == "192.168.1.1" and r.ttl == 600 for r in records))
        self.assertTrue(any(r.owner == "gw.lan" and r.record_type == "AAAA" and r.value == "fd2f:f244:af36:9a81::1" for r in records))

        # Verify static vs active leases
        self.assertEqual(sum(1 for l in leases if l.is_static), 2)
        self.assertEqual(sum(1 for l in leases if not l.is_static), 1)

        # Verify network devices: non-randomized MAC keeps vendor; randomized MAC has vendor=None
        ha_cli = next(c for c in clients if c.ip == "192.168.1.178")
        self.assertEqual(ha_cli.vendor, "Raspberry Pi")
        self.assertIsNotNone(ha_cli.last_query)
        self.assertIsNotNone(ha_cli.last_seen)
        ipad_cli = next(c for c in clients if c.ip == "192.168.1.239")
        self.assertIsNone(ipad_cli.vendor)

        # Verify stats summary in metadata
        self.assertEqual(batch1.metadata["stats"]["queries"]["total"], 7497)
        self.assertEqual(batch1.metadata["stats"]["clients"]["active"], 10)

    def test_401_invalidates_sid_and_reauthenticates_once(self) -> None:
        srv = _FakePiholeServer(expire_first_get_on="/api/config/dns/cnameRecords")
        cfg = PiholeInstanceConfig(instance_id="aka", url="https://192.168.1.11")
        provider = PiholeV6Provider(cfg, password="app-secret-1234", transport=srv)

        batch = provider.collect()
        self.assertEqual(batch.status, "ok")
        post_auths = [c for c in srv.calls if c["method"] == "POST" and c["path"] == "/api/auth"]
        self.assertEqual(len(post_auths), 2)  # initial login + single 401 re-auth

        # Wrong password fails cleanly with auth_failed and never leaks password
        bad_provider = PiholeV6Provider(cfg, password="wrong-password-xyz", transport=srv)
        bad_batch = bad_provider.collect()
        self.assertEqual(bad_batch.status, "auth_failed")
        self.assertNotIn("wrong-password-xyz", bad_batch.error or "")

    def test_429_rate_limit_honors_retry_after_and_exponential_backoff(self) -> None:
        now = [1000.0]
        srv = _FakePiholeServer(rate_limit_path="/api/auth", retry_after="75")
        cfg = PiholeInstanceConfig(instance_id="suji", url="https://192.168.1.7")
        provider = PiholeV6Provider(cfg, password="app-secret-1234", transport=srv, clock=lambda: now[0])

        b1 = provider.collect()
        self.assertEqual(b1.status, "rate_limited")
        self.assertEqual(b1.metadata["retryAfterSec"], 75.0)
        calls_after_first = len(srv.calls)

        # Calling again during backoff window must NOT send another HTTP request!
        now[0] += 10.0
        b2 = provider.collect()
        self.assertEqual(b2.status, "rate_limited")
        self.assertEqual(len(srv.calls), calls_after_first)

        # Once backoff expires, second 429 doubles exponential backoff if larger than Retry-After
        srv.retry_after = "5"
        now[0] += 80.0
        b3 = provider.collect()
        self.assertEqual(b3.status, "rate_limited")
        self.assertGreaterEqual(b3.metadata["retryAfterSec"], 60.0)

    def test_empty_dhcp_and_blocking_enum_variants(self) -> None:
        for state in ("enabled", "disabled", "failed", "unknown"):
            parsed_state, timer = parse_pihole_blocking({"blocking": state, "timer": 30 if state == "disabled" else None})
            self.assertEqual(parsed_state, state)
            if state == "disabled":
                self.assertEqual(timer, 30)
        # Legacy bool normalization
        self.assertEqual(parse_pihole_blocking({"blocking": True})[0], "enabled")
        self.assertEqual(parse_pihole_blocking({"blocking": False})[0], "disabled")

        # Empty DHCP leases is normal and returns status="ok"
        srv = _FakePiholeServer(endpoints=_sample_pihole_endpoints(empty_dhcp=True, blocking="disabled"))
        cfg = PiholeInstanceConfig(instance_id="aka", url="http://192.168.1.11")
        provider = PiholeV6Provider(cfg, password="app-secret-1234", transport=srv)
        batch = provider.collect()
        self.assertEqual(batch.status, "ok")
        self.assertIn("plaintext_http_warning", batch.capabilities)
        self.assertTrue(batch.metadata["warnings"])
        resolver = next(o for o in batch.observations if isinstance(o, ResolverStatusObservation))
        self.assertEqual(resolver.blocking, "disabled")
        active_leases = [o for o in batch.observations if isinstance(o, DhcpLeaseObservation) and not o.is_static]
        self.assertEqual(active_leases, [])

    def test_0600_secrets_file_enforcement_and_multi_instance_lookup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            secrets_file = base / "pihole-secrets.json"
            secrets_file.write_text(
                json.dumps(
                    {
                        "pihole:suji": {"password": "suji-app-password"},
                        "aka": {"password": "aka-app-password"},
                    }
                ),
                encoding="utf-8",
            )
            # World-readable 0644 MUST be rejected!
            secrets_file.chmod(0o644)
            with self.assertRaises(PermissionError):
                load_pihole_secret(instance_id="suji", url="https://192.168.1.7", secrets_path=secrets_file)

            # Provider collect() converts PermissionError into auth_failed without leaking
            cfg = PiholeInstanceConfig(instance_id="suji", url="https://192.168.1.7", secrets_path=secrets_file)
            batch = PiholeV6Provider(cfg, transport=_FakePiholeServer()).collect()
            self.assertEqual(batch.status, "auth_failed")
            self.assertNotIn("suji-app-password", batch.error or "")

            # Symlink MUST be rejected!
            secrets_file.chmod(0o600)
            link = base / "link-secrets.json"
            link.symlink_to(secrets_file)
            with self.assertRaises(PermissionError):
                load_pihole_secret(instance_id="suji", url="https://192.168.1.7", secrets_path=link)

            # Valid 0600 regular file loads distinct passwords per instance
            pw_suji, _ = load_pihole_secret(instance_id="suji", url="https://192.168.1.7", secrets_path=secrets_file)
            pw_aka, _ = load_pihole_secret(instance_id="aka", url="http://192.168.1.11", secrets_path=secrets_file)
            self.assertEqual(pw_suji, "suji-app-password")
            self.assertEqual(pw_aka, "aka-app-password")

    def test_url_guardrails_and_response_byte_ceiling(self) -> None:
        # Local/LAN explicit HTTP allowed with warning
        url, is_http, warn = validate_provider_url("http://192.168.1.7:8053/")
        self.assertEqual(url, "http://192.168.1.7:8053")
        self.assertTrue(is_http)
        self.assertIsNotNone(warn)

        # Public plaintext HTTP refused
        with self.assertRaises(ValueError):
            validate_provider_url("http://pihole.example.com")
        with self.assertRaises(ValueError):
            validate_provider_url("http://8.8.8.8")

        # Embedded credentials in URL refused
        with self.assertRaises(ValueError):
            validate_provider_url("https://admin:pass@192.168.1.7")

        # Response ceiling rejects oversized payloads
        class _FakeResp:
            def __init__(self, data: bytes) -> None:
                self._data = data

            def read(self, n: int = -1) -> bytes:
                return self._data if n < 0 else self._data[:n]

        self.assertEqual(read_limited(_FakeResp(b"hello"), max_bytes=5), b"hello")
        with self.assertRaises(RuntimeError):
            read_limited(_FakeResp(b"hello!"), max_bytes=5)

        # System TLS context ALWAYS enforces CERT_REQUIRED and check_hostname=True (even for IP origins)
        from collectors.pihole_v6 import _ssl_context_for

        ctx = _ssl_context_for(TlsTrust(mode="system", origin="https://192.168.1.7:443"))
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_tls_pinning_and_tofu_roundtrip_against_local_https_server(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl not installed")

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            key = base / "key.pem"
            cert = base / "cert.pem"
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
            expected_fp = hashlib.sha256(der).hexdigest()

            class _Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:  # noqa: N802
                    body = b'{"session":{"valid":true,"totp":false,"validity":300}}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, fmt: str, *args: object) -> None:
                    return

            httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
            httpd.handle_error = lambda *args, **kwargs: None
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(cert), str(key))
            httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
            port = httpd.server_address[1]
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"https://127.0.0.1:{port}/api/auth"
                pin_store = base / "pihole-tls.json"
                self.assertEqual(capture_peer_fingerprint(url), expected_fp)

                # TOFU upgrade captures pin to 0600 store and succeeds
                trust = TlsTrust(mode="system", tofu=True, origin=tls_origin(url), pin_store_path=pin_store)
                code, _hdrs, body, next_trust = http_exchange("GET", url, trust=trust)
                self.assertEqual(code, 200)
                self.assertEqual(next_trust.mode if next_trust else None, "pin")
                self.assertEqual(load_stored_tls_pin(pin_store, tls_origin(url)), expected_fp)
                self.assertEqual(os.stat(pin_store).st_mode & 0o777, 0o600)

                # Wrong pin is strictly rejected before HTTP bytes are sent
                bad_trust = TlsTrust(mode="pin", fingerprint="ab" * 32, origin=tls_origin(url))
                with self.assertRaises(Exception):
                    http_exchange("GET", url, trust=bad_trust)

                # Persisting a different pin for same origin raises SSLCertVerificationError
                with self.assertRaises(ssl.SSLCertVerificationError):
                    persist_tofu_tls_pin(pin_store, tls_origin(url), "cd" * 32)

                # Existing stored pin mismatch must fail closed without TOFU re-enrollment.
                wrong_store = base / "wrong-pins.json"
                wrong_store.write_text(
                    json.dumps({tls_origin(url): {"sha256": "ab" * 32}}),
                    encoding="utf-8",
                )
                wrong_store.chmod(0o600)
                stored_trust = resolve_tls_trust(url, pin_store_path=wrong_store, tofu=True)
                self.assertEqual(stored_trust.mode, "pin")
                with self.assertRaises(Exception):
                    http_exchange("GET", url, trust=stored_trust)
                self.assertEqual(load_stored_tls_pin(wrong_store, tls_origin(url)), "ab" * 32)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_multi_instance_builder_and_snapshot_v3_integration(self) -> None:
        providers = build_pihole_providers(
            [
                {"id": "suji", "url": "https://pihole1.lan", "resolverIp": "192.168.1.7", "domain": "lan"},
                {"id": "aka", "url": "http://192.168.1.11", "domain": "lan"},
            ]
        )
        self.assertEqual([p.source_id for p in providers], ["pihole:suji", "pihole:aka"])

        # End-to-end integration with build_snapshot_v3 + validate_snapshot_v3
        srv_suji = _FakePiholeServer()
        srv_aka = _FakePiholeServer(endpoints=_sample_pihole_endpoints(empty_dhcp=True))
        b_suji = PiholeV6Provider(
            PiholeInstanceConfig(instance_id="suji", url="https://192.168.1.7", default_domain="lan"),
            password="app-secret-1234",
            transport=srv_suji,
        ).collect()
        b_aka = PiholeV6Provider(
            PiholeInstanceConfig(instance_id="aka", url="http://192.168.1.11", default_domain="lan"),
            password="app-secret-1234",
            transport=srv_aka,
        ).collect()
        snap = build_snapshot_v3([b_suji, b_aka])
        self.assertEqual(validate_snapshot_v3(snap), [])
        self.assertEqual(len(snap["resolvers"]), 2)
        self.assertGreaterEqual(len(snap["records"]), 10)

    def test_individual_parsers_edge_cases(self) -> None:
        ts = "2026-12-21T15:00:00Z"
        self.assertEqual(parse_pihole_dns_hosts({}, source_id="pihole:x", observed_at=ts), [])
        self.assertEqual(parse_pihole_cname_records({}, source_id="pihole:x", observed_at=ts), [])
        self.assertEqual(parse_pihole_host_record({"config": {"dns": {"hostRecord": ""}}}, source_id="pihole:x", observed_at=ts), [])
        self.assertEqual(parse_pihole_dhcp_hosts({}, source_id="pihole:x", observed_at=ts), ([], []))
        self.assertEqual(parse_pihole_dhcp_leases({"leases": None}, source_id="pihole:x", observed_at=ts), ([], []))
        self.assertEqual(parse_pihole_network_devices({}, source_id="pihole:x", observed_at=ts), ([], []))
        # Idle LAN stats with queries.total == 0 is cleanly parsed
        stats = parse_pihole_stats_summary({"queries": {"total": 0, "blocked": 0}, "clients": {"active": 0, "total": 0}})
        self.assertEqual(stats["queries"]["total"], 0)

    def test_invalid_pins_corrupted_pin_store_and_exact_0600_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            with self.assertRaises(ValueError):
                resolve_tls_trust("https://pihole.lan", fingerprint="ab" * 31)
            with self.assertRaises(ValueError):
                PiholeV6Provider(
                    PiholeInstanceConfig(instance_id="x", url="https://pihole.lan", fingerprint="ab" * 31),
                    password="pw",
                    transport=_FakePiholeServer(),
                )
            with self.assertRaises(ValueError):
                build_pihole_providers([{"id": "x", "url": "https://pihole.lan", "fingerprint": "zz" * 32}])

            pin = base / "pins.json"
            pin.write_text("{broken", encoding="utf-8")
            pin.chmod(0o600)
            with self.assertRaises(ValueError):
                load_stored_tls_pin(pin, "https://pihole.lan:443")
            with self.assertRaises(ValueError):
                resolve_tls_trust("https://pihole.lan", pin_store_path=pin, tofu=True)

            pin.write_text(json.dumps({"https://pihole.lan:443": {"sha256": "not-a-fingerprint"}}), encoding="utf-8")
            pin.chmod(0o600)
            with self.assertRaises(ValueError):
                load_stored_tls_pin(pin, "https://pihole.lan:443")

            pin.write_text(json.dumps({}), encoding="utf-8")
            pin.chmod(0o640)
            with self.assertRaises(PermissionError):
                load_stored_tls_pin(pin, "https://pihole.lan:443")

            sec = base / "secrets.json"
            sec.write_text("{}", encoding="utf-8")
            for mode in (0o400, 0o640):
                sec.chmod(mode)
                with self.assertRaises(PermissionError):
                    load_pihole_secret(instance_id="x", url="https://pihole.lan", secrets_path=sec)

            fifo = base / "fifo.json"
            os.mkfifo(fifo)
            with self.assertRaises(PermissionError):
                load_pihole_secret(instance_id="x", url="https://pihole.lan", secrets_path=fifo)

    def test_probe_honors_backoff_and_bounds_retry_after(self) -> None:
        now = [1000.0]
        srv = _FakePiholeServer(rate_limit_path="/api/auth", retry_after="999999999")
        cfg = PiholeInstanceConfig(instance_id="suji", url="https://192.168.1.7")
        provider = PiholeV6Provider(cfg, password="app-secret-1234", transport=srv, clock=lambda: now[0])
        b1 = provider.collect()
        self.assertEqual(b1.status, "rate_limited")
        self.assertLessEqual(b1.metadata["retryAfterSec"], 900.0)
        calls_before = len(srv.calls)
        probe = provider.probe()
        self.assertFalse(probe["available"])
        self.assertTrue(probe.get("rateLimited"))
        self.assertEqual(len(srv.calls), calls_before)
        self.assertIsNone(parse_retry_after("inf"))
        self.assertIsNone(parse_retry_after("nan"))

    def test_session_refresh_and_superseded_sid_release(self) -> None:
        now = [1000.0]
        srv = _FakePiholeServer()
        cfg = PiholeInstanceConfig(instance_id="suji", url="https://192.168.1.7")
        provider = PiholeV6Provider(cfg, password="app-secret-1234", transport=srv, clock=lambda: now[0])
        try:
            provider.collect()
            now[0] = 1200.0
            provider.collect()
            now[0] = 1400.0
            provider.collect()
            post_auths = [c for c in srv.calls if c["method"] == "POST" and c["path"] == "/api/auth"]
            self.assertEqual(len(post_auths), 1)
            self.assertEqual(len(srv.active_sids), 1)

            # Client-side expiry while server still holds seat triggers re-auth and releases old seat.
            now[0] = 1700.0
            provider.collect()
            post_auths = [c for c in srv.calls if c["method"] == "POST" and c["path"] == "/api/auth"]
            deletes = [c for c in srv.calls if c["method"] == "DELETE" and c["path"] == "/api/auth"]
            self.assertEqual(len(post_auths), 2)
            self.assertGreaterEqual(len(deletes), 1)
            self.assertEqual(len(srv.active_sids), 1)
        finally:
            provider.close()
        self.assertEqual(srv.active_sids, set())

    def test_auth_http_500_is_unreachable_not_auth_failed(self) -> None:
        def transport(method, url, headers, body, trust, timeout_s, max_bytes):
            return 500, {}, b'{"session":{"valid":false,"message":"internal error"}}', trust

        cfg = PiholeInstanceConfig(instance_id="suji", url="https://192.168.1.7")
        batch = PiholeV6Provider(cfg, password="app-secret-1234", transport=transport).collect()
        self.assertEqual(batch.status, "unreachable")

    def test_short_credentials_redacted_from_probe_batch_and_snapshot(self) -> None:
        secret = "pw1"

        class _LeakyTransport:
            def __call__(self, method, url, headers, body, trust, timeout_s, max_bytes):
                raise OSError(f"transport failure echoing {secret}")

        cfg = PiholeInstanceConfig(instance_id="suji", url="https://192.168.1.7")
        provider = PiholeV6Provider(cfg, password=secret, transport=_LeakyTransport())
        probe = provider.probe()
        self.assertNotIn(secret, json.dumps(probe))
        batch = provider.collect()
        self.assertNotIn(secret, json.dumps(batch.to_dict()))
        snap = build_snapshot_v3([batch])
        self.assertNotIn(secret, json.dumps(snap))
        self.assertEqual(validate_snapshot_v3(snap), [])
        self.assertNotIn(secret, redact_secrets(f"x {secret} y", [secret]))

    def test_url_guardrails_and_verified_plaintext_http_destination(self) -> None:
        for bad in (
            "https://pihole.lan/admin",
            "https://pihole.lan?x=1",
            "https://pihole.lan#frag",
            "http://pihole",
            "http://pihole.arpa",
        ):
            with self.assertRaises(ValueError):
                validate_provider_url(bad)

        seen_host: list[str] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                seen_host.append(str(self.headers.get("Host") or ""))
                body = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: object) -> None:
                return

        httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with mock.patch.dict(
                os.environ,
                {"http_proxy": "http://127.0.0.1:1", "HTTP_PROXY": "http://127.0.0.1:1"},
            ):
                code, _hdrs, body, _trust = http_exchange(
                    "GET", f"http://localhost:{port}/api/auth", timeout_s=2.0
                )
            self.assertEqual(code, 200)
            self.assertEqual(body, b"{}")
            self.assertEqual(seen_host, [f"localhost:{port}"])
        finally:
            httpd.shutdown()
            httpd.server_close()

        # A local-looking hostname resolving to a public IP is refused before connect.
        fake_info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 80))]
        with mock.patch("collectors.pihole_v6.socket.getaddrinfo", return_value=fake_info):
            with self.assertRaises(ValueError):
                http_exchange("GET", "http://pihole.lan/", timeout_s=1.0)




if __name__ == "__main__":
    unittest.main()
