"""Security hardening regression tests for Phase 3 providers."""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from collectors.caddy import CaddyProxyProvider, build_verified_opener
from collectors.external import (
    CloudflareExternalProvider,
    ModalExternalProvider,
    TailscaleOverlayProvider,
    _redact_metadata,
)
from collectors.npm import NpmProxyProvider, StaticProxyProvider
from collectors.traefik import TraefikProxyProvider
from collectors.unifi_v1 import UniFiDnsProvider


def _make_cert(directory: Path) -> tuple[Path, Path, str]:
    key = directory / "key.pem"
    cert = directory / "cert.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes",
            "-subj", "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    der = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-outform", "DER"])
    return key, cert, hashlib.sha256(der).hexdigest()


class _RecordingHandler(http.server.BaseHTTPRequestHandler):
    seen: list[dict[str, str]] = []

    def do_GET(self) -> None:  # noqa: N802
        self.__class__.seen.append({k.lower(): v for k, v in self.headers.items()})
        body = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        return


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    location = ""

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(302)
        self.send_header("Location", self.__class__.location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        return


def _serve(handler_cls, *, ssl_ctx: ssl.SSLContext | None = None):
    httpd = http.server.HTTPServer(("127.0.0.1", 0), handler_cls)
    httpd.handle_error = lambda *a, **k: None
    if ssl_ctx is not None:
        httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


class TestRedirectRefusal(unittest.TestCase):
    def test_http_302_to_other_host_never_forwards_credentials(self) -> None:
        target_seen: list[dict[str, str]] = []

        class Target(_RecordingHandler):
            seen = target_seen

        target = _serve(Target)
        try:
            target_url = f"http://127.0.0.1:{target.server_address[1]}/steal"

            class Redirect(_RedirectHandler):
                location = target_url

            origin = _serve(Redirect)
            try:
                origin_url = f"http://127.0.0.1:{origin.server_address[1]}"
                with tempfile.TemporaryDirectory() as td:
                    sec = Path(td) / "secrets.json"
                    sec.write_text(
                        json.dumps(
                            {
                                "token": "TRAEFIK-SECRET-TOKEN",
                                "bearerToken": "TRAEFIK-SECRET-TOKEN",
                                "cookie": "SESSION=COOKIE-SECRET",
                            }
                        ),
                        encoding="utf-8",
                    )
                    sec.chmod(0o600)

                    tr = TraefikProxyProvider(url=origin_url, secrets_path=sec)
                    self.assertEqual(tr.collect().status, "unreachable")

                    npm = NpmProxyProvider(url=origin_url, secrets_path=sec)
                    self.assertEqual(npm.collect().status, "unreachable")

                    caddy = CaddyProxyProvider(endpoint=origin_url, fetch_upstreams_health=False)
                    self.assertEqual(caddy.collect().status, "unreachable")
            finally:
                origin.shutdown()
                origin.server_close()
        finally:
            target.shutdown()
            target.server_close()
        self.assertEqual(target_seen, [])

    def test_https_302_to_http_downgrade_never_sends_headers(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl not installed")
        target_seen: list[dict[str, str]] = []

        class Target(_RecordingHandler):
            seen = target_seen

        target = _serve(Target)
        try:
            target_url = f"http://127.0.0.1:{target.server_address[1]}/steal"

            class Redirect(_RedirectHandler):
                location = target_url

            with tempfile.TemporaryDirectory() as td:
                key, cert, fingerprint = _make_cert(Path(td))
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(str(cert), str(key))
                origin = _serve(Redirect, ssl_ctx=ctx)
                try:
                    origin_url = f"https://127.0.0.1:{origin.server_address[1]}"
                    req = urllib.request.Request(
                        origin_url + "/config/",
                        headers={
                            "Authorization": "Bearer SECRET-AUTH",
                            "Cookie": "SESSION=SECRET-COOKIE",
                            "X-API-KEY": "SECRET-API-KEY",
                        },
                        method="GET",
                    )
                    opener = build_verified_opener(origin_url, fingerprint=fingerprint)
                    with self.assertRaises(urllib.error.HTTPError) as cm:
                        opener.open(req, timeout=3)
                    self.assertEqual(cm.exception.code, 302)

                    uni = UniFiDnsProvider(
                        config={"url": origin_url, "fingerprint": fingerprint},
                        api_key="UNIFI-SECRET-KEY",
                    )
                    self.assertEqual(uni.collect().status, "unreachable")
                finally:
                    origin.shutdown()
                    origin.server_close()
        finally:
            target.shutdown()
            target.server_close()
        self.assertEqual(target_seen, [])


class TestSecretRedactionAndSafeErrors(unittest.TestCase):
    def test_proxy_providers_never_leak_secrets_in_errors_or_dicts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sec = Path(td) / "secrets.json"
            sec.write_text(
                json.dumps({"token": "TOP-SECRET-TOKEN", "cookie": "SESSION=TOP-SECRET-COOKIE"}),
                encoding="utf-8",
            )
            sec.chmod(0o600)

            tr = TraefikProxyProvider(
                url="http://127.0.0.1:8080",
                secrets_path=sec,
                json_getter=lambda _u, _h, _t: (_ for _ in ()).throw(
                    RuntimeError("Authorization: Bearer TOP-SECRET-TOKEN failed")
                ),
            )
            tb = tr.collect()
            self.assertEqual(tb.status, "unreachable")
            self.assertNotIn("TOP-SECRET", tb.error or "")
            self.assertNotIn("TOP-SECRET", json.dumps(tb.to_dict()))
            self.assertNotIn("TOP-SECRET", json.dumps(tr.probe()))

            npm = NpmProxyProvider(
                url="https://npm.lan",
                secrets_path=sec,
                json_getter=lambda _u, _h, _t: (_ for _ in ()).throw(
                    RuntimeError("Cookie: TOP-SECRET-COOKIE rejected")
                ),
            )
            nb = npm.collect()
            self.assertEqual(nb.status, "unreachable")
            self.assertNotIn("TOP-SECRET", nb.error or "")
            self.assertNotIn("TOP-SECRET", json.dumps(nb.to_dict()))
            self.assertNotIn("TOP-SECRET", json.dumps(npm.probe()))

            bad_static = Path(td) / "bad.json"
            bad_static.write_text('{"token":"TOP-SECRET-STATIC"', encoding="utf-8")
            sb = StaticProxyProvider(config_path=bad_static).collect()
            self.assertEqual(sb.error, "invalid_static_json")
            self.assertNotIn("TOP-SECRET", json.dumps(sb.to_dict()))

            caddy = CaddyProxyProvider(
                endpoint="http://127.0.0.1:2019",
                fetch_upstreams_health=False,
                http_getter=lambda _u, _t: (_ for _ in ()).throw(
                    RuntimeError("SECRET-CADDY-TOKEN rejected")
                ),
            )
            cb = caddy.collect()
            self.assertNotIn("SECRET-CADDY", cb.error or "")
            self.assertNotIn("SECRET-CADDY", json.dumps(cb.to_dict()))
            self.assertNotIn("SECRET-CADDY", json.dumps(caddy.probe()))

            ssh = CaddyProxyProvider(
                endpoint="ssh://red@caddy.lan",
                ssh_export_path="/etc/caddy/config.json",
                runner=lambda _a, _t: (1, "", "ssh password SECRET-SSH-PASSWORD failed"),
            )
            ssh_b = ssh.collect()
            self.assertEqual(ssh_b.error, "ssh_read_failed")
            self.assertNotIn("SECRET-SSH", json.dumps(ssh_b.to_dict()))

            uni = UniFiDnsProvider(
                config={"url": "https://192.168.1.1"},
                api_key="UNIFI-SECRET-KEY",
                json_getter=lambda _u, _h, _t: (_ for _ in ()).throw(
                    RuntimeError("X-API-KEY UNIFI-SECRET-KEY invalid")
                ),
            )
            ub = uni.collect()
            self.assertNotIn("UNIFI-SECRET", ub.error or "")
            self.assertNotIn("UNIFI-SECRET", json.dumps(ub.to_dict()))
            self.assertNotIn("UNIFI-SECRET", json.dumps(uni.probe()))

    def test_external_providers_never_leak_cli_stderr_or_tokens(self) -> None:
        old_tok = os.environ.pop("CLOUDFLARE_API_TOKEN", None)
        old_acc = os.environ.pop("CLOUDFLARE_ACCOUNT_ID", None)
        try:
            with tempfile.TemporaryDirectory() as td:
                home = Path(td)
                fake_cf = home / "cf"
                fake_cf.write_text("#!/bin/sh\n", encoding="utf-8")
                fake_cf.chmod(0o755)
                cf = CloudflareExternalProvider(
                    cf_binary=fake_cf,
                    secrets_path=home / "missing.json",
                    runner=lambda _a, _t: (1, "", "cf error Bearer CF-SECRET-TOKEN"),
                )
                cb = cf.collect()
                self.assertNotIn("CF-SECRET", cb.error or "")
                self.assertNotIn("CF-SECRET", json.dumps(cb.to_dict()))
                self.assertNotIn("CF-SECRET", json.dumps(dict(cb.metadata)))

                fake_modal = home / "modal"
                fake_modal.write_text("#!/bin/sh\n", encoding="utf-8")
                fake_modal.chmod(0o755)
                modal = ModalExternalProvider(
                    modal_binary=fake_modal,
                    runner=lambda _a, _t: (1, "", "token MODAL-SECRET-TOKEN invalid"),
                )
                mb = modal.collect()
                self.assertEqual(mb.status, "auth_failed")
                self.assertNotIn("MODAL-SECRET", mb.error or "")
                self.assertNotIn("MODAL-SECRET", json.dumps(mb.to_dict()))

                fake_ts = home / "tailscale"
                fake_ts.write_text("#!/bin/sh\n", encoding="utf-8")
                fake_ts.chmod(0o755)
                ts = TailscaleOverlayProvider(
                    tailscale_binary=fake_ts,
                    runner=lambda _a, _t: (1, "", "tailscale auth TS-SECRET-TOKEN"),
                )
                tb = ts.collect()
                self.assertEqual(tb.error, "tailscale_status_failed")
                self.assertNotIn("TS-SECRET", json.dumps(tb.to_dict()))
        finally:
            if old_tok is not None:
                os.environ["CLOUDFLARE_API_TOKEN"] = old_tok
            if old_acc is not None:
                os.environ["CLOUDFLARE_ACCOUNT_ID"] = old_acc

    def test_external_metadata_redaction_is_recursive_and_key_precise(self) -> None:
        meta = {
            "usageModel": "standard",
            "author": "red",
            "auth": {"token": "SECRET-1", "mode": "bearer"},
            "nested": {
                "apiKey": "SECRET-2",
                "items": [{"password": "SECRET-3", "name": "ok"}, {"secretKey": "SECRET-4"}],
            },
            "token_id": "SECRET-5",
        }
        clean = _redact_metadata(meta)
        dumped = json.dumps(clean)
        for secret in ("SECRET-1", "SECRET-2", "SECRET-3", "SECRET-4", "SECRET-5"):
            self.assertNotIn(secret, dumped)
        self.assertEqual(clean["usageModel"], "standard")
        self.assertEqual(clean["author"], "red")
        self.assertEqual(clean["nested"]["items"][0]["name"], "ok")


if __name__ == "__main__":
    unittest.main()
