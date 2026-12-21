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
from collectors.npm import NpmProxyProvider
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


if __name__ == "__main__":
    unittest.main()
