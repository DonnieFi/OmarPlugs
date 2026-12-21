"""Multi-instance, strictly read-only Pi-hole v6 DnsProvider for Lanarchy 1.0.

Pure Python 3 standard library only — zero third-party packages, zero write or
configuration-mutation methods (compatible with Pi-hole ``app_sudo = false``).

Authentication & session discipline:
  - Authenticates via ``POST /api/auth`` with an application password loaded
    from a private ``0600`` regular file (``$XDG_STATE_HOME/lanarchy/pihole-secrets.json``).
  - Transmits the cached session ID exclusively via the ``X-FTL-SID`` header
    (never in query strings or cookies).
  - ``probe()`` calls ``GET /api/auth`` only — NEVER submits a deliberately
    wrong password (avoids Pi-hole FTL's ~1s per-IP failed-login cooldown).
  - On ``401``, invalidates the cached SID and re-authenticates once cleanly.
  - On ``429 Too Many Requests``, honors ``Retry-After`` with exponential
    backoff and reports ``status="rate_limited"``.
  - Releases the session seat via ``DELETE /api/auth`` on ``close()``.

Also provides shared hardened TLS (CA / explicit SHA-256 leaf pin / TOFU pin),
``0600`` secrets loading, local-HTTP guardrail, and bounded HTTP reading helpers
reused by other optional DNS providers in ``collectors/``.
"""
from __future__ import annotations

import email.utils
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

import plugin_paths
from collectors.identity import (
    OVERLAY_V4_NET,
    TAILSCALE_V6_NET,
    is_junk_or_placeholder_name,
    is_randomized_mac,
    normalize_fqdn,
    normalize_ip,
    normalize_mac,
    sanitize_plain_text,
)
from collectors.providers import (
    ClientObservation,
    DhcpLeaseObservation,
    DnsProvider,
    DnsRecordObservation,
    Observation,
    ObservationBatch,
    ResolverStatusObservation,
    utc_now_iso,
)

DEFAULT_TIMEOUT_S = 6.0
DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB ceiling per HTTP response
DEFAULT_MAX_DEVICES = 200
DEFAULT_MAX_ADDRESSES = 8
DEFAULT_BACKOFF_BASE_S = 30.0
DEFAULT_BACKOFF_MAX_S = 900.0

VALID_BLOCKING_STATES: frozenset[str] = frozenset({"enabled", "disabled", "failed", "unknown"})
_LOCAL_HTTP_SUFFIXES: tuple[str, ...] = (
    ".lan",
    ".local",
    ".localdomain",
    ".home.arpa",
    ".internal",
    ".home",
    ".arpa",
)
_LEASE_TIME_RE = re.compile(r"^(?:\d+[smhdw]?|infinite|ignore)$", re.I)


# ---------------------------------------------------------------------------
# Hardened TLS, 0600 secrets, local-HTTP guardrail, and bounded HTTP helpers
# ---------------------------------------------------------------------------


def normalize_fingerprint(raw: str) -> str:
    """Accept ``sha256:aa:bb:...`` or bare hex; return 64 lowercase hex chars or ''."""
    text = str(raw or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[7:]
    hexes = "".join(ch for ch in text if ch in "0123456789abcdef")
    return hexes if len(hexes) == 64 else ""


def cert_sha256(der: bytes) -> str:
    """Return lowercase SHA-256 hex digest of a DER-encoded X.509 certificate."""
    return hashlib.sha256(der).hexdigest()


def tls_origin(url: str) -> str:
    """Canonical ``scheme://host:port`` origin key for TLS pin storage."""
    parsed = urllib.parse.urlparse(url)
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{scheme}://{host}:{port}"


def _host_is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def is_local_or_lan_host(host: str) -> bool:
    """True when host is loopback, RFC1918/ULA/overlay IP, or local LAN hostname."""
    cleaned = str(host or "").strip().strip("[]").rstrip(".").lower()
    if not cleaned:
        return False
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        if cleaned == "localhost" or "." not in cleaned:
            return True
        return cleaned.endswith(_LOCAL_HTTP_SUFFIXES)

    if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local:
        return True
    if ip_obj.version == 4 and ip_obj in OVERLAY_V4_NET:
        return True
    if ip_obj.version == 6 and ip_obj in TAILSCALE_V6_NET:
        return True
    return False


def validate_provider_url(url: str, *, allow_local_http: bool = True) -> tuple[str, bool, str | None]:
    """Validate provider base URL and enforce HTTPS for non-local targets.

    Returns ``(normalized_base_url, is_plaintext_http, warning_or_none)``.
    Raises ``ValueError`` for invalid schemes, missing hosts, or plaintext HTTP
    pointing outside loopback/LAN.
    """
    raw = str(url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    host = parsed.hostname or ""
    if scheme not in ("https", "http"):
        raise ValueError(f"unsupported URL scheme {scheme!r}; expected 'https' or explicit local 'http'")
    if not host:
        raise ValueError("provider URL is missing host")
    if parsed.username or parsed.password:
        raise ValueError("credentials must not be embedded in provider URLs; use 0600 secrets file")

    if scheme == "http":
        if not allow_local_http or not is_local_or_lan_host(host):
            raise ValueError(
                f"plaintext HTTP is only permitted for explicitly configured loopback/LAN hosts, refused {host!r}"
            )
        return (
            raw,
            True,
            f"Plaintext HTTP configured for {tls_origin(raw)}; prefer HTTPS to protect credentials on the LAN.",
        )
    return raw, False, None


@dataclass(frozen=True)
class TlsTrust:
    """Explicit TLS trust policy: system CA, user CA PEM, or leaf SHA-256 pin."""

    mode: str  # "system" | "ca" | "pin"
    ca_file: str | None = None
    fingerprint: str | None = None
    tofu: bool = False
    origin: str = ""
    pin_store_path: Path | None = None


def load_stored_tls_pin(pin_store_path: Path, origin: str) -> str:
    """Read a stored leaf SHA-256 pin from a private 0600 JSON file."""
    try:
        os.lstat(pin_store_path)
    except FileNotFoundError:
        return ""
    plugin_paths.assert_private_secrets_file(pin_store_path)
    data = plugin_paths.load_json_or(pin_store_path, {})
    if not isinstance(data, dict):
        return ""
    row = data.get(origin)
    if isinstance(row, dict):
        return normalize_fingerprint(str(row.get("sha256") or ""))
    return normalize_fingerprint(str(row or ""))


def persist_tofu_tls_pin(pin_store_path: Path, origin: str, fingerprint: str) -> None:
    """Persist a TOFU leaf SHA-256 pin to a private 0600 store; reject mismatches."""
    fp = normalize_fingerprint(fingerprint)
    if not fp:
        raise ValueError("invalid SHA-256 certificate fingerprint")
    existing: dict[str, Any] = {}
    try:
        os.lstat(pin_store_path)
        exists = True
    except FileNotFoundError:
        exists = False
    if exists:
        plugin_paths.assert_private_secrets_file(pin_store_path)
        loaded = plugin_paths.load_json_or(pin_store_path, {})
        if isinstance(loaded, dict):
            existing = loaded

    prior = ""
    row = existing.get(origin)
    if isinstance(row, dict):
        prior = normalize_fingerprint(str(row.get("sha256") or ""))
    elif row:
        prior = normalize_fingerprint(str(row))
    if prior and prior != fp:
        raise ssl.SSLCertVerificationError(f"TLS pin mismatch for {origin}")

    existing[origin] = {
        "sha256": fp,
        "capturedAt": utc_now_iso(),
    }
    plugin_paths.atomic_write_json(pin_store_path, existing)
    os.chmod(pin_store_path, plugin_paths.SECRETS_FILE_MODE)


def resolve_tls_trust(
    url: str,
    *,
    ca_file: str | None = None,
    fingerprint: str | None = None,
    pin_store_path: Path | None = None,
    tofu: bool = True,
) -> TlsTrust:
    """Build TLS trust policy. Never returns an unverified/disabled mode."""
    origin = tls_origin(url)
    explicit_ca = str(ca_file or "").strip()
    explicit_fp = normalize_fingerprint(str(fingerprint or ""))
    if explicit_ca:
        return TlsTrust(mode="ca", ca_file=explicit_ca, origin=origin, pin_store_path=pin_store_path)
    if explicit_fp:
        return TlsTrust(mode="pin", fingerprint=explicit_fp, origin=origin, pin_store_path=pin_store_path)
    if pin_store_path is not None:
        stored = load_stored_tls_pin(pin_store_path, origin)
        if stored:
            return TlsTrust(mode="pin", fingerprint=stored, origin=origin, pin_store_path=pin_store_path)
    return TlsTrust(mode="system", tofu=bool(tofu), origin=origin, pin_store_path=pin_store_path)


def capture_peer_fingerprint(url: str, *, timeout_s: float = DEFAULT_TIMEOUT_S) -> str:
    """Perform a TLS handshake only (no HTTP bytes, no credentials) and return leaf SHA-256."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    if not host:
        raise RuntimeError("TLS handshake failed: missing host")
    port = parsed.port or 443
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True) or b""
    if not der:
        raise RuntimeError("TLS handshake failed: peer sent no certificate")
    return cert_sha256(der)


def _is_tls_verify_error(exc: BaseException) -> bool:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, ssl.SSLError):
        return True
    return isinstance(exc, ssl.SSLError) and "CERTIFICATE" in str(exc).upper()


def _ssl_context_for(trust: TlsTrust) -> ssl.SSLContext:
    if trust.mode == "ca":
        ctx = ssl.create_default_context(cafile=trust.ca_file)
    else:
        ctx = ssl.create_default_context()
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """Handshake and verify leaf SHA-256 pin before any HTTP bytes are sent."""

    def __init__(self, fingerprint: str) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        super().__init__(context=ctx)
        self._fingerprint = fingerprint

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(self._pinned_connection, req)

    def _pinned_connection(self, host: str, **kwargs: Any) -> http.client.HTTPSConnection:
        kwargs["context"] = self._context
        conn = http.client.HTTPSConnection(host, **kwargs)
        orig_connect = conn.connect

        def connect_and_pin() -> None:
            orig_connect()
            der = (conn.sock.getpeercert(binary_form=True) if conn.sock else b"") or b""
            got = cert_sha256(der)
            if got != self._fingerprint:
                conn.close()
                raise ssl.SSLCertVerificationError(f"TLS pin mismatch (got {got[:16]}...)")

        conn.connect = connect_and_pin  # type: ignore[method-assign]
        return conn


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent credential leakage across unexpected cross-origin redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def build_https_opener(trust: TlsTrust | None) -> urllib.request.OpenerDirector:
    """Build a urllib opener enforcing TLS verification/pinning and no-redirect."""
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if trust is not None:
        if trust.mode == "pin":
            if not trust.fingerprint:
                raise RuntimeError("TLS pin mode requires a non-empty SHA-256 fingerprint")
            handlers.append(_PinnedHTTPSHandler(trust.fingerprint))
        else:
            handlers.append(urllib.request.HTTPSHandler(context=_ssl_context_for(trust)))
    return urllib.request.build_opener(*handlers)


def read_limited(resp: Any, *, max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES) -> bytes:
    """Read at most ``max_bytes`` from a response stream; reject oversized payloads."""
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise RuntimeError(f"HTTP response exceeds {max_bytes} byte ceiling")
    return data


def load_private_secrets_json(path: Path) -> dict[str, Any]:
    """Load a private ``0600`` user-owned regular JSON secrets file.

    Returns ``{}`` only when ``path`` does not exist at all.
    Raises ``PermissionError`` if ``path`` is a symlink, non-regular file,
    wrong owner, or has any group/other permission bits set.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        return {}
    plugin_paths.assert_private_secrets_file(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077):
            os.close(fd)
            raise PermissionError(f"private secrets file must be user-owned mode 0600 regular file: {path}")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw = fh.read().strip()
    except PermissionError:
        raise
    except OSError as exc:
        raise PermissionError(f"unable to read private secrets file: {path}") from exc
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f"secrets file must contain a JSON object: {path}")
    return parsed


def redact_secrets(text: str, secrets: Iterable[str | None]) -> str:
    """Strip any secret token/password/SID from error or diagnostic strings."""
    out = str(text or "")
    for secret in secrets:
        s = str(secret or "")
        if len(s) >= 4:
            out = out.replace(s, "[REDACTED]")
    return out


def parse_retry_after(header_value: str | None, *, now_epoch: float | None = None) -> float | None:
    """Parse HTTP ``Retry-After`` header (delta-seconds or HTTP-date) into seconds."""
    raw = str(header_value or "").strip()
    if not raw:
        return None
    try:
        secs = float(raw)
        return max(0.0, secs)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        now = time.time() if now_epoch is None else now_epoch
        return max(0.0, dt.timestamp() - now)
    except (TypeError, ValueError, OverflowError):
        return None


def epoch_to_iso(value: Any) -> str | None:
    """Convert positive Unix epoch seconds (or ISO string) into UTC ISO-8601."""
    if value is None or value == "" or value is False:
        return None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            num = float(s)
        except ValueError:
            return sanitize_plain_text(s) or None
    elif isinstance(value, (int, float)):
        num = float(value)
    else:
        return None
    if num <= 0:
        return None
    try:
        return datetime.fromtimestamp(num, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def http_exchange(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    trust: TlsTrust | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> tuple[int, dict[str, str], bytes, TlsTrust | None]:
    """Execute one bounded HTTP(S) call with TLS verification / TOFU leaf pinning.

    Returns ``(status_code, lowercased_headers, body_bytes, effective_trust)``.
    HTTPError responses (e.g. 401, 429) are returned with their status code and
    bounded body rather than raised, so callers can inspect headers/JSON cleanly.
    """
    req = urllib.request.Request(url, data=body, headers=dict(headers or {}), method=method)
    live_trust = trust
    is_https = urllib.parse.urlparse(url).scheme.lower() == "https"

    def _attempt(active_trust: TlsTrust | None) -> tuple[int, dict[str, str], bytes]:
        opener = build_https_opener(active_trust if is_https else None)
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return int(resp.status), resp_headers, read_limited(resp, max_bytes=max_bytes)
        except urllib.error.HTTPError as err:
            resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            try:
                err_body = read_limited(err, max_bytes=max_bytes)
            except Exception:
                err_body = b""
            return int(err.code), resp_headers, err_body

    try:
        code, hdrs, data = _attempt(live_trust)
        return code, hdrs, data, live_trust
    except Exception as exc:
        if is_https and live_trust is not None and live_trust.tofu and _is_tls_verify_error(exc):
            fingerprint = capture_peer_fingerprint(url, timeout_s=timeout_s)
            if live_trust.pin_store_path is not None:
                persist_tofu_tls_pin(
                    live_trust.pin_store_path,
                    live_trust.origin or tls_origin(url),
                    fingerprint,
                )
            live_trust = replace(live_trust, mode="pin", fingerprint=fingerprint, tofu=False)
            code, hdrs, data = _attempt(live_trust)
            return code, hdrs, data, live_trust
        raise


# ---------------------------------------------------------------------------
# Pi-hole v6 secrets, config, and exceptions
# ---------------------------------------------------------------------------


def pihole_secrets_path() -> Path:
    """Default private 0600 secrets file for Pi-hole v6 instances."""
    return plugin_paths.state_dir() / "pihole-secrets.json"


def pihole_tls_pin_path() -> Path:
    """Default private 0600 TLS TOFU pin store for Pi-hole v6 instances."""
    return plugin_paths.state_dir() / "pihole-tls.json"


def _extract_password_entry(entry: Any) -> tuple[str | None, str | None]:
    if isinstance(entry, str):
        val = entry.strip()
        return (val or None), None
    if isinstance(entry, dict):
        pw = entry.get("password") or entry.get("appPassword") or entry.get("app_password")
        totp = entry.get("totp")
        pw_s = str(pw).strip() if pw is not None and str(pw).strip() else None
        totp_s = str(totp).strip() if totp is not None and str(totp).strip() else None
        return pw_s, totp_s
    return None, None


def load_pihole_secret(
    *,
    instance_id: str,
    url: str,
    source_id: str | None = None,
    secrets_path: Path | None = None,
) -> tuple[str | None, str | None]:
    """Load ``(app_password, optional_totp)`` for one Pi-hole instance from a 0600 file.

    Raises ``PermissionError`` if the secrets file violates ``0600`` regular-file rules.
    """
    path = Path(secrets_path) if secrets_path is not None else pihole_secrets_path()
    data = load_private_secrets_json(path)
    if not data:
        return None, None

    parsed = urllib.parse.urlparse(url)
    sid = source_id or f"pihole:{instance_id}"
    candidate_keys = [
        sid,
        instance_id,
        url.rstrip("/"),
        tls_origin(url),
        (parsed.hostname or "").lower(),
    ]
    containers = [data]
    if isinstance(data.get("instances"), dict):
        containers.insert(0, data["instances"])

    for container in containers:
        for key in candidate_keys:
            if key and key in container:
                pw, totp = _extract_password_entry(container[key])
                if pw is not None:
                    return pw, totp

    # Flat single-instance fallback: {"password": "..."}
    return _extract_password_entry(data)


class PiholeError(RuntimeError):
    """Base error for Pi-hole v6 read-only operations."""


class PiholeAuthError(PiholeError):
    """Authentication failed or private credentials unavailable."""


class PiholeRateLimitError(PiholeError):
    """Pi-hole FTL returned 429 Too Many Requests."""

    def __init__(self, message: str, *, retry_after_s: float) -> None:
        super().__init__(message)
        self.retry_after_s = retry_after_s


class PiholeUnreachableError(PiholeError):
    """Transport, DNS, timeout, or TLS verification failure."""


@dataclass(frozen=True)
class PiholeInstanceConfig:
    """Configuration for a single read-only Pi-hole v6 instance."""

    instance_id: str
    url: str
    name: str | None = None
    resolver_ip: str | None = None
    dns_port: int = 53
    source_id: str | None = None
    ca_file: str | None = None
    fingerprint: str | None = None
    tofu: bool = True
    secrets_path: Path | None = None
    tls_pin_path: Path | None = None
    timeout_s: float = DEFAULT_TIMEOUT_S
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    max_devices: int = DEFAULT_MAX_DEVICES
    max_addresses: int = DEFAULT_MAX_ADDRESSES
    default_domain: str | None = None


# ---------------------------------------------------------------------------
# Pure Pi-hole v6 payload parsers (deterministic and unit-testable)
# ---------------------------------------------------------------------------


def _expand_local_name(name: str, default_domain: str | None) -> str | None:
    fqdn = normalize_fqdn(name)
    if not fqdn:
        return None
    if "." not in fqdn and default_domain:
        dom = normalize_fqdn(default_domain)
        if dom:
            return f"{fqdn}.{dom}"
    return fqdn


def parse_pihole_dns_hosts(
    payload: Any,
    *,
    source_id: str,
    observed_at: str,
    default_domain: str | None = None,
) -> list[DnsRecordObservation]:
    """Parse ``GET /api/config/dns/hosts`` (``config.dns.hosts``)."""
    hosts_list: list[Any] = []
    if isinstance(payload, dict):
        cfg = payload.get("config")
        if isinstance(cfg, dict) and isinstance(cfg.get("dns"), dict):
            raw = cfg["dns"].get("hosts")
            if isinstance(raw, list):
                hosts_list = raw
        elif isinstance(payload.get("dns"), dict) and isinstance(payload["dns"].get("hosts"), list):
            hosts_list = payload["dns"]["hosts"]

    out: list[DnsRecordObservation] = []
    seen: set[tuple[str, str, str]] = set()
    for entry in hosts_list:
        line = str(entry or "").split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        nip = normalize_ip(parts[0])
        if nip is None or nip.is_unspecified or nip.is_multicast:
            continue
        rtype = "A" if nip.family == "ipv4" else "AAAA"
        scope = "overlay" if nip.scope == "overlay" else "lan"
        for tok in parts[1:]:
            fqdn = _expand_local_name(tok, default_domain)
            if not fqdn:
                continue
            key = (fqdn, rtype, nip.ip)
            if key in seen:
                continue
            seen.add(key)
            out.append(
                DnsRecordObservation(
                    owner=fqdn,
                    record_type=rtype,
                    value=nip.ip,
                    source_id=source_id,
                    observed_at=observed_at,
                    origin="configured",
                    ttl=None,
                    enabled=True,
                    scope=scope,
                    provenance="configured",
                )
            )
    return out


def parse_pihole_cname_records(
    payload: Any,
    *,
    source_id: str,
    observed_at: str,
    default_domain: str | None = None,
) -> list[DnsRecordObservation]:
    """Parse ``GET /api/config/dns/cnameRecords`` (``config.dns.cnameRecords``)."""
    entries: list[Any] = []
    if isinstance(payload, dict):
        cfg = payload.get("config")
        if isinstance(cfg, dict) and isinstance(cfg.get("dns"), dict):
            raw = cfg["dns"].get("cnameRecords")
            if isinstance(raw, list):
                entries = raw
        elif isinstance(payload.get("dns"), dict) and isinstance(payload["dns"].get("cnameRecords"), list):
            entries = payload["dns"]["cnameRecords"]

    out: list[DnsRecordObservation] = []
    seen: set[tuple[str, str]] = set()
    for item in entries:
        line = str(item or "").strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2:
            continue
        cname = _expand_local_name(parts[0], default_domain)
        target = _expand_local_name(parts[1], default_domain)
        if not cname or not target:
            continue
        ttl: int | None = None
        if len(parts) >= 3 and parts[2]:
            try:
                val = int(parts[2])
                if val >= 0:
                    ttl = val
            except ValueError:
                ttl = None
        key = (cname, target)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            DnsRecordObservation(
                owner=cname,
                record_type="CNAME",
                value=target,
                source_id=source_id,
                observed_at=observed_at,
                origin="configured",
                ttl=ttl,
                enabled=True,
                scope="lan",
                provenance="configured",
            )
        )
    return out


def parse_pihole_host_record(
    payload: Any,
    *,
    source_id: str,
    observed_at: str,
    default_domain: str | None = None,
) -> list[DnsRecordObservation]:
    """Parse ``GET /api/config/dns/hostRecord`` (``[<name>...],[<IPv4>],[<IPv6>][,<TTL>]``)."""
    raw_val: Any = None
    if isinstance(payload, dict):
        cfg = payload.get("config")
        if isinstance(cfg, dict) and isinstance(cfg.get("dns"), dict):
            raw_val = cfg["dns"].get("hostRecord")
        elif isinstance(payload.get("dns"), dict):
            raw_val = payload["dns"].get("hostRecord")

    lines: list[str] = []
    if isinstance(raw_val, str):
        if raw_val.strip():
            lines.append(raw_val.strip())
    elif isinstance(raw_val, list):
        lines.extend(str(x).strip() for x in raw_val if str(x or "").strip())

    out: list[DnsRecordObservation] = []
    seen: set[tuple[str, str, str]] = set()
    for line in lines:
        tokens = [t.strip() for t in line.split(",")]
        if not tokens:
            continue
        ttl: int | None = None
        if tokens and tokens[-1].isdigit():
            ttl = int(tokens.pop())
        names: list[str] = []
        ips: list[tuple[str, str, str]] = []  # (rtype, canonical_ip, scope)
        for tok in tokens:
            if not tok:
                continue
            nip = normalize_ip(tok)
            if nip is not None:
                if not nip.is_unspecified and not nip.is_multicast:
                    rtype = "A" if nip.family == "ipv4" else "AAAA"
                    scope = "overlay" if nip.scope == "overlay" else "lan"
                    ips.append((rtype, nip.ip, scope))
                continue
            fqdn = _expand_local_name(tok, default_domain)
            if fqdn:
                names.append(fqdn)

        for owner in names:
            for rtype, ip_str, scope in ips:
                key = (owner, rtype, ip_str)
                if key in seen:
                    continue
                seen.add(key)
                out.append(
                    DnsRecordObservation(
                        owner=owner,
                        record_type=rtype,
                        value=ip_str,
                        source_id=source_id,
                        observed_at=observed_at,
                        origin="configured",
                        ttl=ttl,
                        enabled=True,
                        scope=scope,
                        provenance="configured",
                    )
                )
    return out


def parse_pihole_dhcp_hosts(
    payload: Any,
    *,
    source_id: str,
    observed_at: str,
    default_domain: str | None = None,
) -> tuple[list[DhcpLeaseObservation], list[DnsRecordObservation]]:
    """Parse ``GET /api/config/dhcp/hosts`` into static leases + ``static_lease`` DNS records."""
    entries: list[Any] = []
    if isinstance(payload, dict):
        cfg = payload.get("config")
        if isinstance(cfg, dict) and isinstance(cfg.get("dhcp"), dict):
            raw = cfg["dhcp"].get("hosts")
            if isinstance(raw, list):
                entries = raw
        elif isinstance(payload.get("dhcp"), dict) and isinstance(payload["dhcp"].get("hosts"), list):
            entries = payload["dhcp"]["hosts"]

    leases: list[DhcpLeaseObservation] = []
    records: list[DnsRecordObservation] = []
    seen_records: set[tuple[str, str, str]] = set()

    for entry in entries:
        line = str(entry or "").strip()
        if not line:
            continue
        mac: str | None = None
        ip_norm = None
        hostname: str | None = None
        client_id: str | None = None

        for raw_tok in line.split(","):
            tok = raw_tok.strip()
            if not tok:
                continue
            low = tok.lower()
            if low.startswith("id:"):
                client_id = tok[3:].strip() or None
                continue
            if low.startswith("set:") or low.startswith("tag:"):
                continue
            if mac is None:
                m = normalize_mac(tok)
                if m is not None:
                    mac = m
                    continue
            if ip_norm is None:
                nip = normalize_ip(tok)
                if nip is not None:
                    ip_norm = nip
                    continue
            if _LEASE_TIME_RE.match(tok):
                continue
            if hostname is None:
                cleaned = sanitize_plain_text(tok)
                if cleaned and cleaned != "*":
                    hostname = cleaned

        if ip_norm is None or not ip_norm.is_lan_eligible:
            continue
        leases.append(
            DhcpLeaseObservation(
                ip=ip_norm.ip,
                source_id=source_id,
                observed_at=observed_at,
                mac=mac,
                hostname=hostname,
                is_static=True,
                expires_at=None,
                client_id=client_id,
                domain=default_domain,
                provenance="configured",
            )
        )
        if hostname and not is_junk_or_placeholder_name(hostname):
            fqdn = _expand_local_name(hostname, default_domain)
            if fqdn:
                rtype = "A" if ip_norm.family == "ipv4" else "AAAA"
                key = (fqdn, rtype, ip_norm.ip)
                if key not in seen_records:
                    seen_records.add(key)
                    records.append(
                        DnsRecordObservation(
                            owner=fqdn,
                            record_type=rtype,
                            value=ip_norm.ip,
                            source_id=source_id,
                            observed_at=observed_at,
                            origin="static_lease",
                            ttl=None,
                            enabled=True,
                            scope="overlay" if ip_norm.scope == "overlay" else "lan",
                            provenance="configured",
                        )
                    )
    return leases, records


def parse_pihole_dhcp_leases(
    payload: Any,
    *,
    source_id: str,
    observed_at: str,
    default_domain: str | None = None,
) -> tuple[list[DhcpLeaseObservation], list[DnsRecordObservation]]:
    """Parse ``GET /api/dhcp/leases`` into active leases + ``active_lease`` DNS records.

    An empty ``leases`` array (common when DHCP is disabled on Pi-hole) is normal
    and returns empty lists without error.
    """
    raw_leases: list[Any] = []
    if isinstance(payload, dict) and isinstance(payload.get("leases"), list):
        raw_leases = payload["leases"]
    elif isinstance(payload, list):
        raw_leases = payload

    leases: list[DhcpLeaseObservation] = []
    records: list[DnsRecordObservation] = []
    seen_records: set[tuple[str, str, str]] = set()

    for row in raw_leases:
        if not isinstance(row, dict):
            continue
        nip = normalize_ip(row.get("ip"))
        if nip is None or not nip.is_lan_eligible:
            continue
        mac = normalize_mac(row.get("hwaddr") or row.get("mac"))
        raw_name = sanitize_plain_text(row.get("name") or row.get("hostname"))
        hostname = None if (not raw_name or raw_name == "*") else raw_name
        expires_at = epoch_to_iso(row.get("expires"))
        client_id = sanitize_plain_text(row.get("clientid")) or None
        leases.append(
            DhcpLeaseObservation(
                ip=nip.ip,
                source_id=source_id,
                observed_at=observed_at,
                mac=mac,
                hostname=hostname,
                is_static=False,
                expires_at=expires_at,
                client_id=client_id,
                domain=default_domain,
                provenance="observed",
            )
        )
        if hostname and not is_junk_or_placeholder_name(hostname):
            fqdn = _expand_local_name(hostname, default_domain)
            if fqdn:
                rtype = "A" if nip.family == "ipv4" else "AAAA"
                key = (fqdn, rtype, nip.ip)
                if key not in seen_records:
                    seen_records.add(key)
                    records.append(
                        DnsRecordObservation(
                            owner=fqdn,
                            record_type=rtype,
                            value=nip.ip,
                            source_id=source_id,
                            observed_at=observed_at,
                            origin="active_lease",
                            ttl=None,
                            enabled=True,
                            scope="overlay" if nip.scope == "overlay" else "lan",
                            provenance="observed",
                        )
                    )
    return leases, records


def parse_pihole_network_devices(
    payload: Any,
    *,
    source_id: str,
    observed_at: str,
    default_domain: str | None = None,
) -> tuple[list[ClientObservation], list[DnsRecordObservation]]:
    """Parse ``GET /api/network/devices`` into ClientObservations + ``learned`` records."""
    devices: list[Any] = []
    if isinstance(payload, dict) and isinstance(payload.get("devices"), list):
        devices = payload["devices"]
    elif isinstance(payload, list):
        devices = payload

    clients: list[ClientObservation] = []
    records: list[DnsRecordObservation] = []
    seen_records: set[tuple[str, str, str]] = set()

    for dev in devices:
        if not isinstance(dev, dict):
            continue
        mac = normalize_mac(dev.get("hwaddr") or dev.get("mac"))
        raw_vendor = sanitize_plain_text(dev.get("macVendor") or dev.get("vendor")) or None
        # Never attribute vendor for locally-administered / randomized MACs.
        vendor = None if (mac and is_randomized_mac(mac)) else raw_vendor
        last_query_iso = epoch_to_iso(dev.get("lastQuery"))
        dev_id = str(dev.get("id")) if dev.get("id") is not None else None
        ips_raw = dev.get("ips") if isinstance(dev.get("ips"), list) else []

        emitted_for_dev = False
        for ip_entry in ips_raw:
            if not isinstance(ip_entry, dict):
                continue
            nip = normalize_ip(ip_entry.get("ip"))
            if nip is None or not nip.is_lan_eligible:
                continue
            raw_name = sanitize_plain_text(ip_entry.get("name")) or None
            last_seen_iso = epoch_to_iso(ip_entry.get("lastSeen")) or last_query_iso
            scope = "overlay" if nip.scope == "overlay" else "lan"
            clients.append(
                ClientObservation(
                    source_id=source_id,
                    observed_at=observed_at,
                    client_id=dev_id,
                    name=raw_name,
                    hostname=raw_name,
                    ip=nip.ip,
                    mac=mac,
                    connected=None,
                    vendor=vendor,
                    last_seen=last_seen_iso,
                    last_query=last_query_iso,
                    scope=scope,
                    provenance="observed",
                )
            )
            emitted_for_dev = True

            if raw_name and not is_junk_or_placeholder_name(raw_name):
                fqdn = _expand_local_name(raw_name, default_domain)
                if fqdn:
                    rtype = "A" if nip.family == "ipv4" else "AAAA"
                    key = (fqdn, rtype, nip.ip)
                    if key not in seen_records:
                        seen_records.add(key)
                        records.append(
                            DnsRecordObservation(
                                owner=fqdn,
                                record_type=rtype,
                                value=nip.ip,
                                source_id=source_id,
                                observed_at=observed_at,
                                origin="learned",
                                ttl=None,
                                enabled=True,
                                scope=scope,
                                provenance="observed",
                            )
                        )

        if not emitted_for_dev and mac:
            clients.append(
                ClientObservation(
                    source_id=source_id,
                    observed_at=observed_at,
                    client_id=dev_id,
                    mac=mac,
                    connected=None,
                    vendor=vendor,
                    last_seen=last_query_iso,
                    last_query=last_query_iso,
                    scope="lan",
                    provenance="observed",
                )
            )

    return clients, records


def parse_pihole_blocking(payload: Any) -> tuple[str, int | None]:
    """Parse ``GET /api/dns/blocking`` into ``(state, timer_sec_or_none)``.

    Current Pi-hole FTL returns string enum ``enabled`` | ``disabled`` |
    ``failed`` | ``unknown``. Legacy boolean responses are also normalized.
    """
    if not isinstance(payload, dict):
        return "unknown", None
    raw = payload.get("blocking")
    if isinstance(raw, bool):
        state = "enabled" if raw else "disabled"
    else:
        cand = sanitize_plain_text(raw).lower()
        state = cand if cand in VALID_BLOCKING_STATES else "unknown"
    timer_raw = payload.get("timer")
    timer: int | None = None
    if isinstance(timer_raw, (int, float)) and not isinstance(timer_raw, bool) and timer_raw >= 0:
        timer = int(timer_raw)
    return state, timer


def parse_pihole_stats_summary(payload: Any) -> dict[str, Any]:
    """Normalize ``GET /api/stats/summary`` into clean resolver metadata."""
    if not isinstance(payload, dict):
        return {}
    queries = payload.get("queries") if isinstance(payload.get("queries"), dict) else {}
    clients = payload.get("clients") if isinstance(payload.get("clients"), dict) else {}
    gravity = payload.get("gravity") if isinstance(payload.get("gravity"), dict) else {}
    return {
        "queries": {
            "total": int(queries["total"]) if isinstance(queries.get("total"), (int, float)) else None,
            "blocked": int(queries["blocked"]) if isinstance(queries.get("blocked"), (int, float)) else None,
            "percentBlocked": (
                round(float(queries["percent_blocked"]), 2)
                if isinstance(queries.get("percent_blocked"), (int, float))
                else None
            ),
            "uniqueDomains": (
                int(queries["unique_domains"])
                if isinstance(queries.get("unique_domains"), (int, float))
                else None
            ),
            "forwarded": int(queries["forwarded"]) if isinstance(queries.get("forwarded"), (int, float)) else None,
            "cached": int(queries["cached"]) if isinstance(queries.get("cached"), (int, float)) else None,
            "frequency": (
                round(float(queries["frequency"]), 3)
                if isinstance(queries.get("frequency"), (int, float))
                else None
            ),
        },
        "clients": {
            "active": int(clients["active"]) if isinstance(clients.get("active"), (int, float)) else None,
            "total": int(clients["total"]) if isinstance(clients.get("total"), (int, float)) else None,
        },
        "gravity": {
            "domainsBeingBlocked": (
                int(gravity["domains_being_blocked"])
                if isinstance(gravity.get("domains_being_blocked"), (int, float))
                else None
            ),
            "lastUpdate": epoch_to_iso(gravity.get("last_update")),
        },
    }


# ---------------------------------------------------------------------------
# Per-instance Pi-hole v6 read-only session manager
# ---------------------------------------------------------------------------


TransportFn = Callable[
    [str, str, dict[str, str], bytes | None, TlsTrust | None, float, int],
    tuple[int, dict[str, str], bytes, TlsTrust | None],
]


def _default_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    trust: TlsTrust | None,
    timeout_s: float,
    max_bytes: int,
) -> tuple[int, dict[str, str], bytes, TlsTrust | None]:
    return http_exchange(
        method,
        url,
        headers=headers,
        body=body,
        trust=trust,
        timeout_s=timeout_s,
        max_bytes=max_bytes,
    )


class PiholeSessionManager:
    """Thread-safe, per-instance read-only session manager for Pi-hole v6.

    Only issues ``GET`` requests plus ``POST /api/auth`` and ``DELETE /api/auth``.
    """

    def __init__(
        self,
        base_url: str,
        *,
        password_loader: Callable[[], tuple[str | None, str | None]],
        trust: TlsTrust | None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        transport: TransportFn | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._password_loader = password_loader
        self._trust = trust
        self._timeout_s = float(timeout_s)
        self._max_response_bytes = int(max_response_bytes)
        self._transport = transport or _default_transport
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._sid: str | None = None
        self._valid_until: float = 0.0
        self._auth_not_required: bool = False
        self._backoff_until: float = 0.0
        self._rate_limit_streak: int = 0
        self._known_secrets: set[str] = set()

    @property
    def has_active_session(self) -> bool:
        with self._lock:
            return bool(self._sid) and self._clock() < self._valid_until

    @property
    def rate_limit_remaining_s(self) -> float:
        with self._lock:
            return max(0.0, self._backoff_until - self._clock())

    def _sanitize_err(self, msg: str) -> str:
        return redact_secrets(msg, self._known_secrets)

    def _record_rate_limit(self, headers: dict[str, str]) -> float:
        self._rate_limit_streak += 1
        retry_after = parse_retry_after(headers.get("retry-after"))
        exp_delay = min(DEFAULT_BACKOFF_MAX_S, DEFAULT_BACKOFF_BASE_S * (2 ** (self._rate_limit_streak - 1)))
        delay = max(retry_after or 0.0, exp_delay) if retry_after is not None else exp_delay
        self._backoff_until = self._clock() + delay
        return delay

    def _raw_call(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        if method not in ("GET", "POST", "DELETE"):
            raise ValueError(f"forbidden HTTP method {method!r}")
        if method in ("POST", "DELETE") and path != "/api/auth":
            raise ValueError(f"read-only contract forbids {method} {path}")
        url = f"{self._base_url}{path}"
        req_headers = {"Accept": "application/json"}
        if headers:
            req_headers.update(headers)
        try:
            code, resp_headers, resp_body, new_trust = self._transport(
                method,
                url,
                req_headers,
                body,
                self._trust,
                self._timeout_s,
                self._max_response_bytes,
            )
            self._trust = new_trust
            return code, resp_headers, resp_body
        except (ssl.SSLError, urllib.error.URLError, OSError, TimeoutError, RuntimeError) as exc:
            raise PiholeUnreachableError(self._sanitize_err(f"{type(exc).__name__}: {exc}")) from exc

    @staticmethod
    def _decode_json(body: bytes) -> Any:
        if not body:
            return {}
        try:
            return json.loads(body.decode("utf-8", errors="replace"))
        except ValueError as exc:
            raise PiholeUnreachableError(f"invalid JSON from Pi-hole API: {exc}") from exc

    def probe_auth(self) -> dict[str, Any]:
        """Cheap read-only check using ``GET /api/auth`` (never submits a password)."""
        with self._lock:
            headers: dict[str, str] = {}
            if self._sid:
                headers["X-FTL-SID"] = self._sid
            code, resp_headers, body = self._raw_call("GET", "/api/auth", headers=headers)
            if code == 429:
                delay = self._record_rate_limit(resp_headers)
                raise PiholeRateLimitError(
                    f"Pi-hole rate limited (429); retry after {delay:.0f}s",
                    retry_after_s=delay,
                )
            payload = self._decode_json(body) if body else {}
            session = payload.get("session") if isinstance(payload, dict) else {}
            if not isinstance(session, dict):
                session = {}
            valid = bool(session.get("valid"))
            if code == 200 and valid and not self._sid:
                self._auth_not_required = True
            return {
                "httpStatus": code,
                "reachable": code in (200, 401),
                "authenticated": valid,
                "totpRequired": bool(session.get("totp")),
                "validitySec": session.get("validity"),
            }

    def _authenticate_locked(self) -> str | None:
        """Obtain a fresh session ID via ``POST /api/auth`` (caller holds lock)."""
        now = self._clock()
        if now < self._backoff_until:
            remaining = self._backoff_until - now
            raise PiholeRateLimitError(
                f"Pi-hole rate limit backoff active ({remaining:.0f}s remaining)",
                retry_after_s=remaining,
            )

        try:
            password, totp = self._password_loader()
        except PermissionError as exc:
            raise PiholeAuthError(f"secrets file rejected: {exc}") from exc
        except (ValueError, OSError) as exc:
            raise PiholeAuthError(f"unable to load Pi-hole secrets: {exc}") from exc

        if not password:
            # Check via GET /api/auth whether the instance permits passwordless reads.
            code, resp_headers, body = self._raw_call("GET", "/api/auth")
            if code == 429:
                delay = self._record_rate_limit(resp_headers)
                raise PiholeRateLimitError(
                    f"Pi-hole rate limited (429); retry after {delay:.0f}s",
                    retry_after_s=delay,
                )
            payload = self._decode_json(body) if body else {}
            session = payload.get("session") if isinstance(payload, dict) else {}
            if code == 200 and isinstance(session, dict) and session.get("valid"):
                self._auth_not_required = True
                self._rate_limit_streak = 0
                return None
            raise PiholeAuthError("Pi-hole app password not configured in private 0600 secrets file")

        self._known_secrets.add(password)
        if totp:
            self._known_secrets.add(totp)

        req_payload: dict[str, Any] = {"password": password}
        if totp:
            req_payload["totp"] = int(totp) if totp.isdigit() else totp

        code, resp_headers, body = self._raw_call(
            "POST",
            "/api/auth",
            headers={"Content-Type": "application/json"},
            body=json.dumps(req_payload).encode("utf-8"),
        )
        if code == 429:
            delay = self._record_rate_limit(resp_headers)
            raise PiholeRateLimitError(
                f"Pi-hole login rate limited (429); retry after {delay:.0f}s",
                retry_after_s=delay,
            )

        payload = self._decode_json(body) if body else {}
        session = payload.get("session") if isinstance(payload, dict) else {}
        if not isinstance(session, dict):
            session = {}

        if code == 401 or not session.get("valid"):
            msg = sanitize_plain_text(session.get("message") or "authentication failed")
            raise PiholeAuthError(self._sanitize_err(f"Pi-hole auth failed (HTTP {code}): {msg}"))
        if code >= 400:
            raise PiholeUnreachableError(f"Pi-hole auth endpoint returned HTTP {code}")

        sid = str(session.get("sid") or "").strip()
        if not sid:
            # Passwordless server answered valid=true without issuing a SID.
            self._auth_not_required = True
            self._rate_limit_streak = 0
            return None

        self._known_secrets.add(sid)
        validity = int(session.get("validity") or 300)
        self._sid = sid
        self._valid_until = self._clock() + max(10, validity - 15)
        self._auth_not_required = False
        self._rate_limit_streak = 0
        return sid

    def get_json(self, path: str, *, query: dict[str, Any] | None = None) -> Any:
        """Issue one authenticated read-only ``GET`` with SID header and single 401 re-auth."""
        full_path = path
        if query:
            qs = urllib.parse.urlencode(query)
            full_path = f"{path}?{qs}"

        with self._lock:
            now = self._clock()
            if now < self._backoff_until:
                remaining = self._backoff_until - now
                raise PiholeRateLimitError(
                    f"Pi-hole rate limit backoff active ({remaining:.0f}s remaining)",
                    retry_after_s=remaining,
                )

            if not self._auth_not_required and (not self._sid or now >= self._valid_until):
                self._authenticate_locked()

            for attempt in range(2):
                headers: dict[str, str] = {}
                if self._sid:
                    headers["X-FTL-SID"] = self._sid
                code, resp_headers, body = self._raw_call("GET", full_path, headers=headers)

                if code == 429:
                    delay = self._record_rate_limit(resp_headers)
                    raise PiholeRateLimitError(
                        f"Pi-hole rate limited (429) on {path}; retry after {delay:.0f}s",
                        retry_after_s=delay,
                    )

                if code == 401 and attempt == 0:
                    # Session expired or client IP changed — invalidate and re-authenticate once.
                    self._sid = None
                    self._valid_until = 0.0
                    self._auth_not_required = False
                    self._authenticate_locked()
                    continue

                if code == 401:
                    self._sid = None
                    self._valid_until = 0.0
                    raise PiholeAuthError(f"Pi-hole rejected session on {path} (HTTP 401)")
                if code == 403:
                    raise PiholeAuthError(f"Pi-hole denied read access to {path} (HTTP 403)")
                if code >= 400:
                    raise PiholeUnreachableError(f"Pi-hole {path} returned HTTP {code}")

                self._rate_limit_streak = 0
                if self._sid:
                    # Pi-hole FTL refreshes session timeout on each successful request.
                    self._valid_until = max(self._valid_until, self._clock() + 120.0)
                return self._decode_json(body)

            raise PiholeAuthError(f"Pi-hole authentication retry exhausted for {path}")

    def close(self) -> None:
        """Release the Pi-hole session seat via ``DELETE /api/auth``."""
        with self._lock:
            sid = self._sid
            self._sid = None
            self._valid_until = 0.0
            if not sid:
                return
            try:
                self._raw_call("DELETE", "/api/auth", headers={"X-FTL-SID": sid})
            except Exception:
                # Best-effort logout during cleanup; never raise on close.
                pass


# ---------------------------------------------------------------------------
# Multi-instance Pi-hole v6 DnsProvider
# ---------------------------------------------------------------------------


class PiholeV6Provider(DnsProvider):
    """Strictly read-only multi-instance Pi-hole v6 DNS provider."""

    BASE_CAPABILITIES: tuple[str, ...] = (
        "dns_hosts",
        "dns_cname",
        "dns_host_record",
        "dhcp_static_leases",
        "dhcp_leases",
        "network_devices",
        "stats",
        "blocking",
    )

    def __init__(
        self,
        config: PiholeInstanceConfig,
        *,
        password: str | None = None,
        totp: str | None = None,
        transport: TransportFn | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._config = config
        self._instance_id = sanitize_plain_text(config.instance_id) or "pihole"
        self._source_id = sanitize_plain_text(config.source_id) or f"pihole:{self._instance_id}"
        self._name = sanitize_plain_text(config.name) or self._instance_id
        self._explicit_password = password
        self._explicit_totp = totp

        base_url, is_http, http_warning = validate_provider_url(config.url, allow_local_http=True)
        self._base_url = base_url
        self._is_plaintext_http = is_http
        self._warnings: list[str] = [http_warning] if http_warning else []

        parsed_host = urllib.parse.urlparse(base_url).hostname or ""
        nip = normalize_ip(config.resolver_ip) if config.resolver_ip else normalize_ip(parsed_host)
        self._resolver_address = nip.ip if nip else (parsed_host or self._instance_id)
        self._resolver_id = f"resolver:{self._resolver_address}"

        pin_path = config.tls_pin_path if config.tls_pin_path is not None else pihole_tls_pin_path()
        self._trust: TlsTrust | None = (
            None
            if is_http
            else resolve_tls_trust(
                base_url,
                ca_file=config.ca_file,
                fingerprint=config.fingerprint,
                pin_store_path=pin_path,
                tofu=config.tofu,
            )
        )
        self._session = PiholeSessionManager(
            base_url,
            password_loader=self._load_credentials,
            trust=self._trust,
            timeout_s=config.timeout_s,
            max_response_bytes=config.max_response_bytes,
            transport=transport,
            clock=clock,
        )

    def _load_credentials(self) -> tuple[str | None, str | None]:
        if self._explicit_password is not None:
            return self._explicit_password, self._explicit_totp
        return load_pihole_secret(
            instance_id=self._instance_id,
            url=self._base_url,
            source_id=self._source_id,
            secrets_path=self._config.secrets_path,
        )

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def instance_id(self) -> str:
        return self._instance_id

    @property
    def base_url(self) -> str:
        return self._base_url

    @property
    def warnings(self) -> tuple[str, ...]:
        return tuple(self._warnings)

    @property
    def capabilities(self) -> tuple[str, ...]:
        if self._is_plaintext_http:
            return (*self.BASE_CAPABILITIES, "plaintext_http_warning")
        return self.BASE_CAPABILITIES

    def close(self) -> None:
        """Cleanly terminate the Pi-hole v6 session via ``DELETE /api/auth``."""
        self._session.close()

    def __enter__(self) -> "PiholeV6Provider":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def probe(self) -> dict[str, Any]:
        """Read-only reachability probe via ``GET /api/auth`` (zero failed logins)."""
        try:
            info = self._session.probe_auth()
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": bool(info.get("reachable")),
                "authenticated": bool(info.get("authenticated")),
                "httpStatus": info.get("httpStatus"),
                "capabilities": list(self.capabilities),
                "warnings": list(self._warnings),
            }
        except PiholeRateLimitError as exc:
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "rateLimited": True,
                "retryAfterSec": round(exc.retry_after_s, 1),
                "capabilities": list(self.capabilities),
                "warnings": list(self._warnings),
                "error": str(exc)[:240],
            }
        except Exception as exc:
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "capabilities": list(self.capabilities),
                "warnings": list(self._warnings),
                "error": f"{type(exc).__name__}: {exc}"[:240],
            }

    def collect(self) -> ObservationBatch:
        """Read all Pi-hole v6 DNS, DHCP, network device, stats, and blocking endpoints."""
        started = utc_now_iso()
        warnings = list(self._warnings)
        endpoint_errors: dict[str, str] = {}
        observations: list[Observation] = []
        dns_record_count = 0
        blocking_state: str | None = None
        blocking_timer: int | None = None
        stats_meta: dict[str, Any] = {}
        domain = self._config.default_domain

        endpoints: list[tuple[str, str, dict[str, Any] | None]] = [
            ("dns_hosts", "/api/config/dns/hosts", None),
            ("dns_cname", "/api/config/dns/cnameRecords", None),
            ("dns_host_record", "/api/config/dns/hostRecord", None),
            ("dhcp_hosts", "/api/config/dhcp/hosts", None),
            ("dhcp_leases", "/api/dhcp/leases", None),
            (
                "network_devices",
                "/api/network/devices",
                {
                    "max_devices": int(self._config.max_devices),
                    "max_addresses": int(self._config.max_addresses),
                },
            ),
            ("stats_summary", "/api/stats/summary", None),
            ("dns_blocking", "/api/dns/blocking", None),
        ]

        payloads: dict[str, Any] = {}
        fatal_status: str | None = None
        fatal_error: str | None = None
        retry_after_s: float | None = None

        for key, path, query in endpoints:
            try:
                payloads[key] = self._session.get_json(path, query=query)
            except PiholeAuthError as exc:
                fatal_status = "auth_failed"
                fatal_error = str(exc)[:240]
                break
            except PiholeRateLimitError as exc:
                fatal_status = "rate_limited"
                fatal_error = str(exc)[:240]
                retry_after_s = round(exc.retry_after_s, 1)
                break
            except PiholeUnreachableError as exc:
                # If the very first endpoint cannot connect, abort early as unreachable;
                # otherwise record per-endpoint partial error and continue.
                if not payloads:
                    fatal_status = "unreachable"
                    fatal_error = str(exc)[:240]
                    break
                endpoint_errors[key] = str(exc)[:200]

        finished = utc_now_iso()
        if fatal_status is not None:
            resolver_obs = ResolverStatusObservation(
                resolver_id=self._resolver_id,
                address=self._resolver_address,
                source_id=self.source_id,
                observed_at=finished,
                name=self._name,
                port=int(self._config.dns_port),
                accessible=False,
                status=fatal_status,
                blocking=None,
                record_count=None,
                provenance="observed",
            )
            meta: dict[str, Any] = {
                "instanceId": self._instance_id,
                "url": self._base_url,
                "warnings": warnings,
            }
            if retry_after_s is not None:
                meta["retryAfterSec"] = retry_after_s
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=finished,
                status=fatal_status,
                capabilities=self.capabilities,
                error=fatal_error,
                observations=(resolver_obs,),
                metadata=meta,
            )

        if "dns_hosts" in payloads:
            recs = parse_pihole_dns_hosts(
                payloads["dns_hosts"],
                source_id=self.source_id,
                observed_at=finished,
                default_domain=domain,
            )
            observations.extend(recs)
            dns_record_count += len(recs)

        if "dns_cname" in payloads:
            recs = parse_pihole_cname_records(
                payloads["dns_cname"],
                source_id=self.source_id,
                observed_at=finished,
                default_domain=domain,
            )
            observations.extend(recs)
            dns_record_count += len(recs)

        if "dns_host_record" in payloads:
            recs = parse_pihole_host_record(
                payloads["dns_host_record"],
                source_id=self.source_id,
                observed_at=finished,
                default_domain=domain,
            )
            observations.extend(recs)
            dns_record_count += len(recs)

        if "dhcp_hosts" in payloads:
            leases, recs = parse_pihole_dhcp_hosts(
                payloads["dhcp_hosts"],
                source_id=self.source_id,
                observed_at=finished,
                default_domain=domain,
            )
            observations.extend(leases)
            observations.extend(recs)
            dns_record_count += len(recs)

        if "dhcp_leases" in payloads:
            leases, recs = parse_pihole_dhcp_leases(
                payloads["dhcp_leases"],
                source_id=self.source_id,
                observed_at=finished,
                default_domain=domain,
            )
            observations.extend(leases)
            observations.extend(recs)
            dns_record_count += len(recs)

        if "network_devices" in payloads:
            clients, recs = parse_pihole_network_devices(
                payloads["network_devices"],
                source_id=self.source_id,
                observed_at=finished,
                default_domain=domain,
            )
            observations.extend(clients)
            observations.extend(recs)
            dns_record_count += len(recs)

        if "stats_summary" in payloads:
            stats_meta = parse_pihole_stats_summary(payloads["stats_summary"])

        if "dns_blocking" in payloads:
            blocking_state, blocking_timer = parse_pihole_blocking(payloads["dns_blocking"])

        batch_status = "partial" if endpoint_errors else "ok"
        resolver_status = "ok"
        if blocking_state == "failed":
            resolver_status = "partial"
            warnings.append("Pi-hole reports blocking state 'failed'")
        elif endpoint_errors:
            resolver_status = "partial"

        resolver_obs = ResolverStatusObservation(
            resolver_id=self._resolver_id,
            address=self._resolver_address,
            source_id=self.source_id,
            observed_at=finished,
            name=self._name,
            port=int(self._config.dns_port),
            accessible=True,
            status=resolver_status,
            blocking=blocking_state,
            record_count=dns_record_count,
            search_domains=(domain,) if domain else (),
            provenance="observed",
        )
        observations.insert(0, resolver_obs)

        error_summary = (
            "; ".join(f"{k}: {v}" for k, v in sorted(endpoint_errors.items()))[:240]
            if endpoint_errors
            else None
        )
        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=started,
            finished_at=finished,
            status=batch_status,
            capabilities=self.capabilities,
            error=error_summary,
            observations=tuple(observations),
            metadata={
                "instanceId": self._instance_id,
                "url": self._base_url,
                "blocking": blocking_state,
                "blockingTimerSec": blocking_timer,
                "stats": stats_meta,
                "warnings": warnings,
                "endpointErrors": endpoint_errors,
            },
        )


def build_pihole_providers(
    instances: Iterable[dict[str, Any] | PiholeInstanceConfig],
    *,
    secrets_path: Path | None = None,
    tls_pin_path: Path | None = None,
) -> list[PiholeV6Provider]:
    """Instantiate an arbitrary list of Pi-hole v6 providers from user config."""
    providers: list[PiholeV6Provider] = []
    for idx, item in enumerate(instances):
        if isinstance(item, PiholeInstanceConfig):
            cfg = item
        elif isinstance(item, dict):
            raw_url = str(item.get("url") or "").strip()
            if not raw_url:
                continue
            parsed_host = urllib.parse.urlparse(raw_url).hostname or f"instance{idx + 1}"
            inst_id = sanitize_plain_text(item.get("id") or item.get("instanceId") or item.get("name") or parsed_host)
            cfg = PiholeInstanceConfig(
                instance_id=inst_id,
                url=raw_url,
                name=sanitize_plain_text(item.get("name") or inst_id) or inst_id,
                resolver_ip=sanitize_plain_text(item.get("resolverIp") or item.get("address")) or None,
                dns_port=int(item.get("dnsPort") or item.get("port") or 53),
                source_id=sanitize_plain_text(item.get("sourceId")) or None,
                ca_file=sanitize_plain_text(item.get("ca") or item.get("caFile")) or None,
                fingerprint=normalize_fingerprint(str(item.get("fingerprint") or item.get("sha256") or "")) or None,
                tofu=bool(item.get("tofu", True)),
                secrets_path=secrets_path,
                tls_pin_path=tls_pin_path,
                timeout_s=float(item.get("timeoutSec") or DEFAULT_TIMEOUT_S),
                default_domain=normalize_fqdn(item.get("domain") or item.get("defaultDomain")) or None,
            )
        else:
            continue
        providers.append(PiholeV6Provider(cfg))
    return providers
