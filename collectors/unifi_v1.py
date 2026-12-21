"""Upgraded UniFi OS Integration API v1 read-only collectors for Lanarchy 1.0.

Implements official API-key-authenticated Integration API v1 endpoints:
  - ``GET /proxy/network/integration/v1/sites`` -> resolves site UUID
  - ``GET /proxy/network/integration/v1/sites/{siteId}/clients`` (paginated)
  - ``GET /proxy/network/integration/v1/sites/{siteId}/devices`` (paginated)
  - ``GET /proxy/network/integration/v1/sites/{siteId}/dns/policies`` (paginated)

Security & honesty guarantees:
  - Strictly read-only (GET only, zero write/mutation methods, zero login POSTs).
  - Enforces HTTPS before transmitting ``X-API-KEY``.
  - Reuses ``plugin_paths`` mode-0600 secrets (``unifi-secrets.json``) and
    CA / leaf SHA-256 pin / TOFU pin verification (``unifi-ca.pem``,
    ``unifi-tls.json``). NEVER accepts ``verify=False``.
  - Keying DNS policies by policy ``id`` preserves duplicate FQDNs cleanly.
  - Preserves ``enabled: false`` DNS records; excludes ``FORWARD_DOMAIN``
    conditional forwarders from host reconciliation.
  - Explicitly discloses ``client_local_dns_not_inspected`` in capabilities
    because UniFi client-local DNS entries (``rest/user``) are outside
    Integration API v1 scope.
  - Gracefully falls back to a strictly GET-only legacy metadata helper on
    older controllers lacking ``/dns/policies`` or Integration v1. It never
    calls login/POST endpoints and only uses explicit config + api_key/secrets.

Pure Python 3 standard library + ``plugin_paths`` only.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlencode, urlparse

from collectors.caddy import RefuseRedirectHandler
from collectors.identity import (
    normalize_fqdn,
    normalize_ip,
    normalize_mac,
    sanitize_plain_text,
)
from collectors.providers import (
    ClientObservation,
    DnsProvider,
    DnsRecordObservation,
    NetworkProvider,
    ObservationBatch,
    sanitize_provider_error,
    utc_now_iso,
)
from plugin_paths import (
    SECRETS_FILE_MODE,
    assert_private_secrets_file,
    atomic_write_json,
    load_json_or,
    unifi_ca_path,
    unifi_secrets_path,
    unifi_tls_pin_path,
)

DEFAULT_UNIFI_URL = "https://192.168.1.1"
DEFAULT_TIMEOUT_S = 8.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
PAGE_LIMIT = 200
MAX_PAGES = 50

INTEGRATION_V1_PREFIX = "/proxy/network/integration/v1"
CLIENT_LOCAL_DNS_LIMITATION = (
    "UniFi client-local DNS entries (client Local DNS Record toggle / rest/user) "
    "are outside Integration API v1 scope and were not inspected."
)

_MAC_TAIL_RE = re.compile(r"\s+[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){1,5}\s*$")
_ONLINE_DEVICE_STATES = frozenset({"1", "CONNECTED", "ONLINE", "UP"})


# ---------------------------------------------------------------------------
# Hardened config, mode-0600 secrets, and TLS CA / SHA-256 pin / TOFU trust
# ---------------------------------------------------------------------------


def normalize_fingerprint(raw: str | None) -> str:
    """Normalize ``sha256:aa:bb:...`` or bare hex to 64 lowercase hex chars, or ''."""
    text = str(raw or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[7:]
    hexes = "".join(ch for ch in text if ch in "0123456789abcdef")
    return hexes if len(hexes) == 64 else ""


def tls_origin(url: str) -> str:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    scheme = parsed.scheme or "https"
    port = parsed.port or (443 if scheme == "https" else 80)
    return f"{scheme}://{host}:{port}"


def normalize_unifi_config(raw: dict[str, Any] | None = None) -> dict[str, Any]:
    """Normalize UniFi controller config. ALWAYS enforces TLS verification (ignores verify=False)."""
    cfg = raw if isinstance(raw, dict) else {}
    url = str(cfg.get("url") or os.environ.get("UNIFI_URL") or DEFAULT_UNIFI_URL).strip().rstrip("/")
    ca = str(cfg.get("ca") or cfg.get("caFile") or os.environ.get("UNIFI_CA") or "").strip()
    fp = normalize_fingerprint(
        str(cfg.get("fingerprint") or cfg.get("sha256") or os.environ.get("UNIFI_FINGERPRINT") or "")
    )
    site = str(cfg.get("site") or "default").strip() or "default"
    return {
        "url": url,
        "site": site,
        # TLS verification is NEVER optional for credentialed controller calls.
        "verify": True,
        "ca": ca,
        "fingerprint": fp,
    }


def _read_private_secrets_file(path: Path) -> dict[str, str]:
    try:
        assert_private_secrets_file(path)
    except PermissionError:
        return {}
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except OSError:
        return {}
    if not raw:
        return {}
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
        except ValueError:
            return {}
        if isinstance(parsed, dict):
            return {str(k): "" if v is None else str(v) for k, v in parsed.items()}
        return {}
    out: dict[str, str] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip("\"'")
    return out


def load_unifi_secrets(secrets_path: Path | str | None = None) -> dict[str, str]:
    """Load UniFi API key from mode-0600 secrets file or environment variables."""
    path = Path(secrets_path) if secrets_path else unifi_secrets_path()
    data = _read_private_secrets_file(path)
    key = str(
        data.get("apiKey")
        or data.get("api_key")
        or data.get("UNIFI_KEY")
        or data.get("UNIFI_API_KEY")
        or os.environ.get("UNIFI_KEY")
        or os.environ.get("UNIFI_API_KEY")
        or ""
    ).strip()
    out: dict[str, str] = {}
    if key:
        out["apiKey"] = key
    return out


@dataclass(frozen=True)
class UniFiTlsTrust:
    """Verified TLS trust configuration (never 'off')."""

    mode: str  # "system" | "ca" | "pin"
    ca_file: str | None = None
    fingerprint: str | None = None
    tofu: bool = False
    origin: str = ""


def _load_stored_pin(origin: str) -> str:
    path = unifi_tls_pin_path()
    if not path.exists():
        return ""
    assert_private_secrets_file(path)
    data = load_json_or(path, {})
    if not isinstance(data, dict):
        return ""
    row = data.get(origin)
    if isinstance(row, dict):
        return normalize_fingerprint(str(row.get("sha256") or ""))
    return normalize_fingerprint(str(row or ""))


def _record_tofu_pin(origin: str, fingerprint: str) -> None:
    path = unifi_tls_pin_path()
    existing: dict[str, Any] = {}
    if path.exists():
        assert_private_secrets_file(path)
        loaded = load_json_or(path, {})
        if isinstance(loaded, dict):
            existing = loaded
    prior = ""
    row = existing.get(origin)
    if isinstance(row, dict):
        prior = normalize_fingerprint(str(row.get("sha256") or ""))
    elif row:
        prior = normalize_fingerprint(str(row))
    if prior and prior != fingerprint:
        raise ssl.SSLCertVerificationError("unifi TLS pin mismatch")
    existing[origin] = {
        "sha256": fingerprint,
        "capturedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    atomic_write_json(path, existing)
    os.chmod(path, SECRETS_FILE_MODE)


def resolve_unifi_tls_trust(cfg: dict[str, Any]) -> UniFiTlsTrust:
    """Resolve explicit CA / explicit pin / shipped CA / stored TOFU pin / system+TOFU."""
    origin = tls_origin(str(cfg.get("url") or ""))
    explicit_ca = str(cfg.get("ca") or "").strip()
    explicit_fp = normalize_fingerprint(str(cfg.get("fingerprint") or ""))
    if explicit_ca:
        return UniFiTlsTrust(mode="ca", ca_file=explicit_ca, origin=origin)
    if explicit_fp:
        return UniFiTlsTrust(mode="pin", fingerprint=explicit_fp, origin=origin)
    shipped_ca = unifi_ca_path()
    if shipped_ca.is_file():
        return UniFiTlsTrust(mode="ca", ca_file=str(shipped_ca), origin=origin)
    stored_pin = _load_stored_pin(origin)
    if stored_pin:
        return UniFiTlsTrust(mode="pin", fingerprint=stored_pin, origin=origin)
    return UniFiTlsTrust(mode="system", tofu=True, origin=origin)


def _capture_peer_fingerprint(url: str, timeout: float = DEFAULT_TIMEOUT_S) -> str:
    """TLS handshake only — zero HTTP bytes, zero credentials sent."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if not host:
        raise RuntimeError("unifi TLS: missing host")
    port = parsed.port or 443
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True) or b""
    if not der:
        raise RuntimeError("unifi TLS: peer sent no certificate")
    return hashlib.sha256(der).hexdigest()


def _is_tls_verify_error(exc: BaseException) -> bool:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, ssl.SSLError):
        return True
    return isinstance(exc, ssl.SSLError) and "CERTIFICATE" in str(exc).upper()


def _ssl_context_for(trust: UniFiTlsTrust) -> ssl.SSLContext:
    if trust.mode == "ca" and trust.ca_file:
        ctx = ssl.create_default_context(cafile=trust.ca_file)
    else:
        ctx = ssl.create_default_context()
    ctx.verify_mode = ssl.CERT_REQUIRED
    host = urlparse(trust.origin).hostname or ""
    try:
        ipaddress.ip_address(host)
        ctx.check_hostname = False
    except ValueError:
        ctx.check_hostname = bool(host)
    return ctx


class _UniFiPinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """Verify leaf SHA-256 pin before sending X-API-KEY or any HTTP bytes."""

    def __init__(self, fingerprint: str) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        super().__init__(context=ctx)
        self._fingerprint = fingerprint

    def https_open(self, req: urllib.request.Request):
        return self.do_open(self._pinned_connection, req)

    def _pinned_connection(self, host: str, **kwargs: Any):
        kwargs["context"] = self._context
        conn = http.client.HTTPSConnection(host, **kwargs)
        orig_connect = conn.connect

        def connect_and_pin() -> None:
            orig_connect()
            der = (conn.sock.getpeercert(binary_form=True) if conn.sock else b"") or b""
            got = hashlib.sha256(der).hexdigest()
            if got != self._fingerprint:
                raise ssl.SSLCertVerificationError(
                    f"unifi TLS pin mismatch (got {got[:16]}...)"
                )

        conn.connect = connect_and_pin  # type: ignore[method-assign]
        return conn


def _opener_for_trust(trust: UniFiTlsTrust) -> urllib.request.OpenerDirector:
    if trust.mode == "pin":
        if not trust.fingerprint:
            raise RuntimeError("unifi TLS pin is empty")
        return urllib.request.build_opener(_UniFiPinnedHTTPSHandler(trust.fingerprint), RefuseRedirectHandler())
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=_ssl_context_for(trust)),
        RefuseRedirectHandler(),
    )


def _read_limited(resp: Any, *, max_bytes: int = MAX_RESPONSE_BYTES) -> bytes:
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise RuntimeError(f"unifi response exceeds {max_bytes} bytes")
    return data


# ---------------------------------------------------------------------------
# Custom HTTP error for structured status handling
# ---------------------------------------------------------------------------


class UniFiHttpError(RuntimeError):
    def __init__(self, status_code: int, message: str = "") -> None:
        self.status_code = int(status_code)
        super().__init__(message or f"unifi HTTP {status_code}")


# ---------------------------------------------------------------------------
# Pure Integration API v1 parsers (100% deterministic & unit-testable)
# ---------------------------------------------------------------------------


def _page_items(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [row for row in payload if isinstance(row, dict)]
    if isinstance(payload, dict):
        for key in ("data", "items"):
            val = payload.get(key)
            if isinstance(val, list):
                return [row for row in val if isinstance(row, dict)]
    return []


def pick_site_id(payload: Any, wanted: str = "default") -> str | None:
    """Resolve requested UniFi site name/reference/id to its site UUID."""
    items = _page_items(payload)
    if not items:
        return None
    target = sanitize_plain_text(wanted)
    for site in items:
        candidates = {
            sanitize_plain_text(site.get("id")),
            sanitize_plain_text(site.get("internalReference")),
            sanitize_plain_text(site.get("name")),
        }
        if target and target in candidates:
            return sanitize_plain_text(site.get("id")) or None
    return sanitize_plain_text(items[0].get("id")) or None


def _parse_bool(value: Any, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = sanitize_plain_text(value).lower()
    if text in ("true", "1", "yes", "on", "enabled"):
        return True
    if text in ("false", "0", "no", "off", "disabled", ""):
        return False
    return default


def _safe_optional_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    text = sanitize_plain_text(value)
    if not text:
        return None
    try:
        return int(text, 10)
    except ValueError:
        return None


def _safe_int(value: Any, default: int = 0) -> int:
    parsed = _safe_optional_int(value)
    return default if parsed is None else parsed


def _clean_unifi_client_name(raw_name: Any) -> str | None:
    clean = sanitize_plain_text(raw_name)
    if not clean:
        return None
    stripped = _MAC_TAIL_RE.sub("", clean).strip()
    return stripped or clean


def parse_unifi_v1_clients(
    rows: list[dict[str, Any]],
    *,
    source_id: str = "unifi:network",
    observed_at: str | None = None,
) -> tuple[list[ClientObservation], list[dict[str, Any]]]:
    """Parse Integration API v1 ``/clients`` items into canonical ``ClientObservation``s.

    Returns ``(observations, client_details)``.
    Note: Integration v1 ``/clients`` returns ONLY currently connected clients;
    absence from this list must never be treated as proof of offline status.
    """
    ts = observed_at or utc_now_iso()
    observations: list[ClientObservation] = []
    details: list[dict[str, Any]] = []

    for row in rows:
        if not isinstance(row, dict):
            continue
        mac = normalize_mac(row.get("macAddress") or row.get("mac"))
        nip = normalize_ip(row.get("ipAddress") or row.get("ip"))
        ip = nip.ip if (nip and nip.is_lan_eligible) else None
        if not mac and not ip:
            continue

        cid = sanitize_plain_text(row.get("id")) or None
        raw_name = _clean_unifi_client_name(row.get("name"))
        hostname = sanitize_plain_text(row.get("hostname")) or None
        uplink_id = sanitize_plain_text(row.get("uplinkDeviceId")) or None
        connected_at = sanitize_plain_text(row.get("connectedAt")) or None

        link_type = sanitize_plain_text(row.get("type")).upper()
        if link_type == "WIRED" or row.get("is_wired") is True:
            is_wireless = False
            device_kind = "wired"
        elif link_type == "WIRELESS" or row.get("is_wired") is False or row.get("wireless"):
            is_wireless = True
            device_kind = "wireless"
        else:
            is_wireless = None
            device_kind = link_type.lower() if link_type else None

        observations.append(
            ClientObservation(
                source_id=source_id,
                observed_at=ts,
                client_id=cid,
                name=raw_name,
                hostname=hostname,
                ip=ip,
                mac=mac,
                connected=True,
                is_gateway=False,
                device_kind=device_kind,
                uplink_id=uplink_id,
                last_seen=connected_at,
                scope="lan",
                provenance="observed",
            )
        )
        details.append(
            {
                "clientId": cid,
                "name": raw_name,
                "mac": mac,
                "ip": ip,
                "wireless": is_wireless,
                "connectionType": link_type or None,
                "uplinkDeviceId": uplink_id,
                "connectedAt": connected_at,
            }
        )

    return observations, details


def parse_unifi_v1_devices(
    rows: list[dict[str, Any]],
    *,
    source_id: str = "unifi:network",
    observed_at: str | None = None,
) -> list[ClientObservation]:
    """Parse Integration API v1 ``/devices`` items (gateway, switches, APs) into ``ClientObservation``s."""
    ts = observed_at or utc_now_iso()
    observations: list[ClientObservation] = []

    for row in rows:
        if not isinstance(row, dict):
            continue
        mac = normalize_mac(row.get("macAddress") or row.get("mac"))
        nip = normalize_ip(row.get("ipAddress") or row.get("ip"))
        ip = nip.ip if (nip and nip.is_lan_eligible) else None
        if not mac and not ip:
            continue

        features = row.get("features")
        kind = "device"
        if isinstance(features, list) and features:
            feats = {str(f).lower() for f in features}
            if "gateway" in feats:
                kind = "gateway"
            elif "accesspoint" in feats:
                kind = "ap"
            elif "switching" in feats:
                kind = "switch"
        else:
            raw_kind = sanitize_plain_text(row.get("type") or row.get("model")).lower()
            if any(tok in raw_kind for tok in ("ugw", "udm", "ucg", "uxg", "gateway", "udr")):
                kind = "gateway"
            elif "uap" in raw_kind or "ap" in raw_kind:
                kind = "ap"
            elif "usw" in raw_kind or "switch" in raw_kind:
                kind = "switch"

        state_raw = sanitize_plain_text(row.get("state") if "state" in row else row.get("status")).upper()
        # Only trust positive online states; UniFi firmware can misreport OFFLINE on working APs.
        connected: bool | None = True if state_raw in _ONLINE_DEVICE_STATES else None

        name = sanitize_plain_text(row.get("name") or row.get("model")) or None
        observations.append(
            ClientObservation(
                source_id=source_id,
                observed_at=ts,
                client_id=sanitize_plain_text(row.get("id")) or None,
                name=name,
                ip=ip,
                mac=mac,
                connected=connected,
                is_gateway=(kind == "gateway"),
                device_kind=kind,
                vendor="Ubiquiti",
                scope="lan",
                provenance="observed",
            )
        )

    return observations


def parse_unifi_v1_dns_policies(
    rows: list[dict[str, Any]],
    *,
    source_id: str = "unifi:dns",
    observed_at: str | None = None,
) -> tuple[list[DnsRecordObservation], list[dict[str, Any]]]:
    """Parse Integration API v1 ``/dns/policies`` into ``(records, forward_domains)``.

    Rules enforced:
      - Keyed by policy ``id`` (``record_id = f'unifi:dns:{id}'``) so duplicate
        FQDNs with different values (e.g. multi-A) are preserved intact.
      - Polymorphic ``type`` mapping:
          - ``A_RECORD`` -> ``ipv4Address``
          - ``AAAA_RECORD`` -> ``ipv6Address``
          - ``CNAME_RECORD`` -> ``targetDomain``
          - ``MX_RECORD`` -> ``mailServerDomain`` (prefixed with priority when set)
          - ``TXT_RECORD`` -> ``text``
          - ``SRV_RECORD`` -> ``priority weight port target``
      - Preserves ``enabled: false`` (configured-but-disabled records).
      - Excludes ``FORWARD_DOMAIN`` conditional forwarders from host reconciliation
        and returns them separately in ``forward_domains``.
    """
    ts = observed_at or utc_now_iso()
    records: list[DnsRecordObservation] = []
    forward_domains: list[dict[str, Any]] = []

    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        policy_id = sanitize_plain_text(row.get("id")) or f"idx-{idx}"
        ptype = sanitize_plain_text(row.get("type")).upper()
        owner = normalize_fqdn(row.get("domain"))
        enabled = _parse_bool(row.get("enabled"), default=True)
        raw_ttl = row.get("ttlSeconds")
        parsed_ttl = _safe_optional_int(raw_ttl)
        ttl: int | None = parsed_ttl if parsed_ttl is not None and parsed_ttl >= 0 else None

        if ptype == "FORWARD_DOMAIN":
            nip = normalize_ip(row.get("ipAddress") or row.get("ipv4Address") or row.get("target"))
            forward_domains.append(
                {
                    "id": policy_id,
                    "domain": owner or sanitize_plain_text(row.get("domain")),
                    "ipAddress": nip.ip if nip else sanitize_plain_text(row.get("ipAddress")),
                    "enabled": enabled,
                }
            )
            continue

        if not owner:
            continue

        record_type: str | None = None
        value: str | None = None

        if ptype == "A_RECORD":
            nip = normalize_ip(row.get("ipv4Address") or row.get("value"))
            if nip and nip.family == "ipv4":
                record_type = "A"
                value = nip.ip
        elif ptype == "AAAA_RECORD":
            nip = normalize_ip(row.get("ipv6Address") or row.get("value"))
            if nip and nip.family == "ipv6":
                record_type = "AAAA"
                value = nip.ip
        elif ptype == "CNAME_RECORD":
            target = normalize_fqdn(row.get("targetDomain") or row.get("value"))
            if target:
                record_type = "CNAME"
                value = target
        elif ptype == "MX_RECORD":
            mail_srv = normalize_fqdn(row.get("mailServerDomain") or row.get("value"))
            if mail_srv:
                prio = _safe_optional_int(row.get("priority"))
                record_type = "MX"
                value = f"{prio} {mail_srv}" if prio is not None else mail_srv
        elif ptype == "TXT_RECORD":
            txt = sanitize_plain_text(row.get("text") or row.get("value"))
            if txt:
                record_type = "TXT"
                value = txt
        elif ptype == "SRV_RECORD":
            srv_target = normalize_fqdn(row.get("serverDomain") or row.get("targetDomain") or row.get("target"))
            if srv_target:
                prio = _safe_int(row.get("priority"), 0)
                weight = _safe_int(row.get("weight"), 0)
                port = _safe_int(row.get("port"), 0)
                record_type = "SRV"
                value = f"{prio} {weight} {port} {srv_target}"

        if not record_type or not value:
            continue

        records.append(
            DnsRecordObservation(
                owner=owner,
                record_type=record_type,
                value=value,
                source_id=source_id,
                observed_at=ts,
                origin="configured",
                ttl=ttl,
                enabled=enabled,
                scope="lan",
                provenance="configured",
                record_id=f"unifi:dns:{policy_id}",
            )
        )

    return records, forward_domains


# ---------------------------------------------------------------------------
# Read-only UniFi Integration API v1 client (paginated + TLS-hardened)
# ---------------------------------------------------------------------------


def _explicit_secrets_api_key(secrets_path: Path | str | None) -> str:
    """Read an API key ONLY from an explicitly supplied secrets path (no env/global)."""
    if not secrets_path:
        return ""
    data = _read_private_secrets_file(Path(secrets_path))
    return str(
        data.get("apiKey")
        or data.get("api_key")
        or data.get("UNIFI_KEY")
        or data.get("UNIFI_API_KEY")
        or ""
    ).strip()


def _legacy_online(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().upper() in _ONLINE_DEVICE_STATES


def _default_legacy_fallback(
    cfg: dict[str, Any],
    *,
    api_key: str = "",
    secrets_path: Path | str | None = None,
    json_getter: Callable[[str, dict[str, str], float], Any] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> dict[str, Any]:
    """Strictly GET-only legacy controller metadata fallback.

    NEVER imports or invokes ``unifi_lib`` login/POST code, and NEVER reads
    unrelated global secrets: only explicit config + api_key/secrets_path.
    """
    normalized = normalize_unifi_config(cfg)
    base = str(normalized["url"]).rstrip("/")
    if urlparse(base).scheme.lower() != "https":
        return {}
    key = str(api_key or "").strip() or _explicit_secrets_api_key(secrets_path)
    headers: dict[str, str] = {"Accept": "application/json"}
    if key:
        headers["X-API-KEY"] = key
    trust = resolve_unifi_tls_trust(normalized)

    def _get(path: str) -> Any:
        url = f"{base}{path}"
        if json_getter is not None:
            return json_getter(url, headers, timeout_s)
        req = urllib.request.Request(url, headers=headers, method="GET")
        opener = _opener_for_trust(trust)
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                raw = _read_limited(resp).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raise UniFiHttpError(exc.code, f"unifi HTTP {exc.code}") from exc
        except Exception as exc:
            if trust.tofu and _is_tls_verify_error(exc):
                fp = _capture_peer_fingerprint(url, timeout=timeout_s)
                _record_tofu_pin(trust.origin or tls_origin(url), fp)
                pinned = replace(trust, mode="pin", fingerprint=fp, tofu=False)
                opener = _opener_for_trust(pinned)
                with opener.open(req, timeout=timeout_s) as resp:
                    raw = _read_limited(resp).decode("utf-8", errors="replace")
            else:
                raise
        return json.loads(raw) if raw else {}

    system: dict[str, Any] = {}
    try:
        loaded = _get("/api/system")
        if isinstance(loaded, dict):
            system = loaded
    except Exception:
        system = {}

    site = normalized["site"]
    devices: list[dict[str, Any]] = []
    clients: list[dict[str, Any]] = []
    try:
        raw_devices = _page_items(_get(f"/proxy/network/api/s/{site}/stat/device"))
    except Exception:
        raw_devices = []
    for row in raw_devices:
        mac = normalize_mac(row.get("mac"))
        nip = normalize_ip(row.get("ip"))
        ip = nip.ip if (nip and nip.is_lan_eligible) else None
        if not mac and not ip:
            continue
        raw_type = sanitize_plain_text(row.get("type") or row.get("model")).lower()
        features = row.get("features") if isinstance(row.get("features"), list) else []
        feats = {str(f).lower() for f in features}
        is_gw = (
            "gateway" in feats
            or bool(row.get("is_gateway"))
            or any(tok in raw_type for tok in ("ugw", "udm", "ucg", "uxg", "gateway", "udr"))
        )
        devices.append(
            {
                "id": sanitize_plain_text(row.get("id") or row.get("_id")) or mac,
                "name": sanitize_plain_text(row.get("name") or row.get("hostname")) or None,
                "kind": "gateway" if is_gw else "device",
                "mac": mac,
                "ip": ip,
                "state": "up" if _legacy_online(row.get("state")) else "down",
            }
        )
    try:
        raw_clients = _page_items(_get(f"/proxy/network/api/s/{site}/stat/sta"))
    except Exception:
        raw_clients = []
    for row in raw_clients:
        mac = normalize_mac(row.get("mac"))
        nip = normalize_ip(row.get("ip"))
        ip = nip.ip if (nip and nip.is_lan_eligible) else None
        if not mac and not ip:
            continue
        wireless = row.get("is_wired") is False or bool(row.get("wireless"))
        clients.append(
            {
                "name": sanitize_plain_text(row.get("name") or row.get("hostname")) or None,
                "hostname": sanitize_plain_text(row.get("hostname")) or None,
                "ip": ip,
                "mac": mac,
                "wireless": wireless,
            }
        )

    hardware = system.get("hardware") if isinstance(system.get("hardware"), dict) else {}
    short = sanitize_plain_text(hardware.get("shortname") or system.get("shortname")) or None
    model = sanitize_plain_text(system.get("model")) or short
    mac_sys = normalize_mac(system.get("mac"))
    return {
        "ok": bool(system or devices or clients),
        "url": base,
        "name": sanitize_plain_text(system.get("name") or system.get("hostname")) or None,
        "model": model,
        "shortname": short,
        "mac": mac_sys,
        "devices": devices,
        "clients": clients,
    }


class UniFiV1Client:
    """Strictly read-only HTTP GET client for UniFi OS Integration API v1."""

    def __init__(
        self,
        *,
        config: dict[str, Any] | None = None,
        secrets_path: Path | str | None = None,
        api_key: str | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        json_getter: Callable[[str, dict[str, str], float], Any] | None = None,
        fallback_collector: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self._cfg = normalize_unifi_config(config)
        self._secrets_path = Path(secrets_path) if secrets_path else None
        self._explicit_api_key = str(api_key or "").strip() or None
        self._timeout_s = float(timeout_s)
        self._json_getter = json_getter
        self._fallback_collector = fallback_collector
        self._cached_site_id: str | None = None
        self._pagination_truncated = False

    @property
    def config(self) -> dict[str, Any]:
        return dict(self._cfg)

    def api_key(self) -> str:
        if self._explicit_api_key:
            return self._explicit_api_key
        return load_unifi_secrets(self._secrets_path).get("apiKey", "")

    def _validate_https(self) -> None:
        parsed = urlparse(self._cfg["url"])
        if parsed.scheme.lower() != "https":
            raise PermissionError("UniFi HTTPS required")

    def get_json(self, path: str, *, query: dict[str, Any] | None = None) -> Any:
        key = self.api_key()
        if not key:
            raise PermissionError("No UniFi API key configured")
        self._validate_https()

        full_url = f"{self._cfg['url']}{path}"
        if query:
            full_url = f"{full_url}?{urlencode(query)}"
        headers = {
            "X-API-KEY": key,
            "Accept": "application/json",
        }
        if self._json_getter is not None:
            return self._json_getter(full_url, headers, self._timeout_s)

        trust = resolve_unifi_tls_trust(self._cfg)
        req = urllib.request.Request(full_url, headers=headers, method="GET")
        opener = _opener_for_trust(trust)
        try:
            with opener.open(req, timeout=self._timeout_s) as resp:
                raw = _read_limited(resp).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raise UniFiHttpError(exc.code, f"unifi HTTP {exc.code}") from exc
        except Exception as exc:
            if trust.tofu and _is_tls_verify_error(exc):
                fp = _capture_peer_fingerprint(full_url, timeout=self._timeout_s)
                _record_tofu_pin(trust.origin or tls_origin(full_url), fp)
                pinned = replace(trust, mode="pin", fingerprint=fp, tofu=False)
                opener = _opener_for_trust(pinned)
                try:
                    with opener.open(req, timeout=self._timeout_s) as resp:
                        raw = _read_limited(resp).decode("utf-8", errors="replace")
                except urllib.error.HTTPError as exc2:
                    raise UniFiHttpError(exc2.code, f"unifi HTTP {exc2.code}") from exc2
            else:
                raise
        return json.loads(raw) if raw else {}

    def _reset_pagination_tracking(self) -> None:
        self._pagination_truncated = False

    def get_paginated(self, path: str, *, limit: int = PAGE_LIMIT) -> list[dict[str, Any]]:
        """Fetch all pages via ``offset``/``limit`` up to ``totalCount``."""
        page_size = max(1, min(_safe_int(limit, PAGE_LIMIT), PAGE_LIMIT))
        offset = 0
        collected: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        completed = False

        for _ in range(MAX_PAGES):
            payload = self.get_json(path, query={"offset": offset, "limit": page_size})
            items = _page_items(payload)
            if not items:
                completed = True
                break
            for item in items:
                key: str | None = None
                for field in ("id", "mac", "macAddress", "internalReference", "name"):
                    val = item.get(field)
                    if val not in (None, ""):
                        key = f"{field}:{val}"
                        break
                if key is not None:
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                collected.append(item)

            total: int | None = None
            if isinstance(payload, dict) and "totalCount" in payload:
                total = _safe_optional_int(payload.get("totalCount"))
            if total is not None:
                page_count = _safe_int(payload.get("count"), len(items))
                step = page_count if page_count > 0 else len(items)
                offset += step
                if offset >= total or page_count <= 0:
                    completed = True
                    break
            else:
                if len(items) < page_size:
                    completed = True
                    break
                offset += len(items)

        if not completed:
            self._pagination_truncated = True
        return collected

    def resolve_site_id(self) -> str:
        if self._cached_site_id:
            return self._cached_site_id
        payload = self.get_json(f"{INTEGRATION_V1_PREFIX}/sites", query={"offset": 0, "limit": PAGE_LIMIT})
        site_id = pick_site_id(payload, self._cfg["site"])
        if not site_id:
            raise RuntimeError(f"UniFi site {self._cfg['site']!r} not found in /v1/sites")
        self._cached_site_id = site_id
        return site_id

    def fetch_clients(self, site_id: str) -> list[dict[str, Any]]:
        return self.get_paginated(f"{INTEGRATION_V1_PREFIX}/sites/{site_id}/clients")

    def fetch_devices(self, site_id: str) -> list[dict[str, Any]]:
        return self.get_paginated(f"{INTEGRATION_V1_PREFIX}/sites/{site_id}/devices")

    def fetch_dns_policies(self, site_id: str) -> list[dict[str, Any]]:
        return self.get_paginated(f"{INTEGRATION_V1_PREFIX}/sites/{site_id}/dns/policies")

    def collect_legacy_metadata(self) -> dict[str, Any]:
        try:
            if self._fallback_collector is not None:
                res = self._fallback_collector(self.config)
            else:
                key = self._explicit_api_key or _explicit_secrets_api_key(self._secrets_path)
                res = _default_legacy_fallback(
                    self._cfg,
                    api_key=key,
                    json_getter=self._json_getter,
                    timeout_s=self._timeout_s,
                )
            return res if isinstance(res, dict) else {}
        except Exception:
            return {}


# ---------------------------------------------------------------------------
# UniFiNetworkProvider (NetworkProvider) & UniFiDnsProvider (DnsProvider)
# ---------------------------------------------------------------------------


def _safe_unifi_error(exc: BaseException) -> str:
    if isinstance(exc, UniFiHttpError):
        return f"unifi HTTP {exc.status_code}"
    if isinstance(exc, urllib.error.HTTPError):
        return f"unifi HTTP {exc.code}"
    if isinstance(exc, PermissionError):
        return "UniFi HTTPS required"
    if isinstance(exc, ssl.SSLCertVerificationError) or _is_tls_verify_error(exc):
        return "unifi_tls_verification_failed"
    return sanitize_provider_error(exc)


def _status_for_error(exc: BaseException) -> str:
    if isinstance(exc, UniFiHttpError):
        if exc.status_code in (401, 403):
            return "auth_failed"
        if exc.status_code == 429:
            return "rate_limited"
        return "unreachable"
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code in (401, 403):
            return "auth_failed"
        if exc.code == 429:
            return "rate_limited"
        return "unreachable"
    if isinstance(exc, (ssl.SSLCertVerificationError, PermissionError)) or _is_tls_verify_error(exc):
        return "auth_failed"
    return "unreachable"


def _observations_from_legacy_fallback(
    legacy: dict[str, Any],
    *,
    source_id: str,
    observed_at: str,
) -> list[ClientObservation]:
    out: list[ClientObservation] = []
    gw_host = urlparse(str(legacy.get("url") or "")).hostname
    gw_nip = normalize_ip(gw_host) if gw_host else None
    gw_mac = normalize_mac(legacy.get("mac"))
    if (gw_nip and gw_nip.is_lan_eligible) or gw_mac:
        out.append(
            ClientObservation(
                source_id=source_id,
                observed_at=observed_at,
                name=sanitize_plain_text(legacy.get("name")) or "UniFi gateway",
                ip=gw_nip.ip if (gw_nip and gw_nip.is_lan_eligible) else None,
                mac=gw_mac,
                connected=True if legacy.get("ok") else None,
                is_gateway=True,
                device_kind="gateway",
                vendor="Ubiquiti",
                scope="lan",
                provenance="observed",
            )
        )
    for dev in legacy.get("devices") or []:
        if not isinstance(dev, dict):
            continue
        mac = normalize_mac(dev.get("mac"))
        nip = normalize_ip(dev.get("ip"))
        ip = nip.ip if (nip and nip.is_lan_eligible) else None
        if not mac and not ip:
            continue
        kind = sanitize_plain_text(dev.get("kind")) or "device"
        out.append(
            ClientObservation(
                source_id=source_id,
                observed_at=observed_at,
                client_id=sanitize_plain_text(dev.get("id")) or None,
                name=sanitize_plain_text(dev.get("name")) or None,
                ip=ip,
                mac=mac,
                connected=True if dev.get("state") == "up" else None,
                is_gateway=(kind == "gateway"),
                device_kind=kind,
                vendor="Ubiquiti",
                scope="lan",
                provenance="observed",
            )
        )
    for cli in legacy.get("clients") or []:
        if not isinstance(cli, dict):
            continue
        mac = normalize_mac(cli.get("mac"))
        nip = normalize_ip(cli.get("ip"))
        ip = nip.ip if (nip and nip.is_lan_eligible) else None
        if not mac and not ip:
            continue
        out.append(
            ClientObservation(
                source_id=source_id,
                observed_at=observed_at,
                name=_clean_unifi_client_name(cli.get("name")),
                hostname=sanitize_plain_text(cli.get("hostname")) or None,
                ip=ip,
                mac=mac,
                connected=True,
                device_kind="wireless" if cli.get("wireless") else "wired",
                scope="lan",
                provenance="observed",
            )
        )
    return out


class UniFiNetworkProvider(NetworkProvider):
    """Read-only UniFi OS Integration API v1 ``NetworkProvider`` (clients & devices)."""

    def __init__(
        self,
        *,
        client: UniFiV1Client | None = None,
        config: dict[str, Any] | None = None,
        secrets_path: Path | str | None = None,
        api_key: str | None = None,
        source_id: str = "unifi:network",
        include_devices: bool = True,
        json_getter: Callable[[str, dict[str, str], float], Any] | None = None,
        fallback_collector: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self._client = client or UniFiV1Client(
            config=config,
            secrets_path=secrets_path,
            api_key=api_key,
            json_getter=json_getter,
            fallback_collector=fallback_collector,
        )
        self._source_id = source_id
        self._include_devices = bool(include_devices)

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def capabilities(self) -> tuple[str, ...]:
        return (
            "unifi_integration_v1",
            "connected_clients_only",
            "infrastructure_devices",
            "tls_verified",
            "read_only",
        )

    def probe(self) -> dict[str, Any]:
        if not self._client.api_key():
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "capabilities": list(self.capabilities),
                "error": "No UniFi API key configured",
            }
        try:
            site_id = self._client.resolve_site_id()
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": True,
                "siteId": site_id,
                "capabilities": list(self.capabilities),
            }
        except Exception as exc:
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "capabilities": list(self.capabilities),
                "error": _safe_unifi_error(exc),
            }

    def collect(self) -> ObservationBatch:
        started = utc_now_iso()
        if not self._client.api_key():
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="disabled",
                capabilities=self.capabilities,
                error="No UniFi API key configured",
                observations=(),
            )

        self._client._reset_pagination_tracking()
        try:
            site_id = self._client.resolve_site_id()
            raw_clients = self._client.fetch_clients(site_id)
            raw_devices: list[dict[str, Any]] = []
            if self._include_devices:
                try:
                    raw_devices = self._client.fetch_devices(site_id)
                except UniFiHttpError as dev_exc:
                    if dev_exc.status_code not in (404, 405, 501):
                        raise
        except UniFiHttpError as exc:
            if exc.status_code in (404, 405, 501):
                legacy = self._client.collect_legacy_metadata()
                finished = utc_now_iso()
                if legacy and (legacy.get("ok") or legacy.get("devices") or legacy.get("clients")):
                    obs = _observations_from_legacy_fallback(
                        legacy,
                        source_id=self.source_id,
                        observed_at=finished,
                    )
                    return ObservationBatch(
                        source_id=self.source_id,
                        provider_kind=self.provider_kind,
                        started_at=started,
                        finished_at=finished,
                        status="partial",
                        capabilities=(*self.capabilities, "legacy_fallback"),
                        error="UniFi Integration v1 endpoints unavailable; fell back to legacy collector metadata",
                        observations=tuple(obs),
                        metadata={
                            "fallbackUsed": True,
                            "gateway": {
                                "name": legacy.get("name"),
                                "model": legacy.get("model"),
                                "shortname": legacy.get("shortname"),
                                "mac": legacy.get("mac"),
                            },
                        },
                    )
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status=_status_for_error(exc),
                capabilities=self.capabilities,
                error=_safe_unifi_error(exc),
                observations=(),
            )
        except Exception as exc:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status=_status_for_error(exc),
                capabilities=self.capabilities,
                error=_safe_unifi_error(exc),
                observations=(),
            )

        finished = utc_now_iso()
        client_obs, client_details = parse_unifi_v1_clients(
            raw_clients,
            source_id=self.source_id,
            observed_at=finished,
        )
        device_obs = parse_unifi_v1_devices(
            raw_devices,
            source_id=self.source_id,
            observed_at=finished,
        )
        truncated = bool(self._client._pagination_truncated)
        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=started,
            finished_at=finished,
            status="partial" if truncated else "ok",
            capabilities=self.capabilities,
            observations=tuple((*device_obs, *client_obs)),
            metadata={
                "siteId": site_id,
                "connectedClientCount": len(client_obs),
                "deviceCount": len(device_obs),
                "clientDetails": client_details,
                "paginationTruncated": truncated,
                "warnings": ["pagination_truncated"] if truncated else [],
                "notes": [
                    "Integration API v1 /clients returns connected clients only; absence does not imply offline."
                ],
            },
        )


class UniFiDnsProvider(DnsProvider):
    """Read-only UniFi OS Integration API v1 ``DnsProvider`` (``/dns/policies``)."""

    def __init__(
        self,
        *,
        client: UniFiV1Client | None = None,
        config: dict[str, Any] | None = None,
        secrets_path: Path | str | None = None,
        api_key: str | None = None,
        source_id: str = "unifi:dns",
        json_getter: Callable[[str, dict[str, str], float], Any] | None = None,
        fallback_collector: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self._client = client or UniFiV1Client(
            config=config,
            secrets_path=secrets_path,
            api_key=api_key,
            json_getter=json_getter,
            fallback_collector=fallback_collector,
        )
        self._source_id = source_id

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def capabilities(self) -> tuple[str, ...]:
        return (
            "unifi_integration_v1",
            "dns_policies",
            "duplicate_fqdn_by_id",
            "disabled_records_preserved",
            "forward_domain_excluded",
            "client_local_dns_not_inspected",
            "tls_verified",
            "read_only",
        )

    def probe(self) -> dict[str, Any]:
        if not self._client.api_key():
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "capabilities": list(self.capabilities),
                "error": "No UniFi API key configured",
            }
        try:
            site_id = self._client.resolve_site_id()
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": True,
                "siteId": site_id,
                "capabilities": list(self.capabilities),
                "limitations": [CLIENT_LOCAL_DNS_LIMITATION],
            }
        except Exception as exc:
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "capabilities": list(self.capabilities),
                "error": _safe_unifi_error(exc),
            }

    def collect(self) -> ObservationBatch:
        started = utc_now_iso()
        if not self._client.api_key():
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="disabled",
                capabilities=self.capabilities,
                error="No UniFi API key configured",
                observations=(),
            )

        self._client._reset_pagination_tracking()
        try:
            site_id = self._client.resolve_site_id()
            raw_policies = self._client.fetch_dns_policies(site_id)
        except UniFiHttpError as exc:
            if exc.status_code in (404, 405, 501):
                legacy = self._client.collect_legacy_metadata()
                finished = utc_now_iso()
                gateway_meta = {
                    "name": legacy.get("name"),
                    "model": legacy.get("model"),
                    "shortname": legacy.get("shortname"),
                    "mac": legacy.get("mac"),
                    "deviceCount": len(legacy.get("devices") or []),
                } if legacy else {}
                return ObservationBatch(
                    source_id=self.source_id,
                    provider_kind=self.provider_kind,
                    started_at=started,
                    finished_at=finished,
                    status="partial",
                    capabilities=(*self.capabilities, "dns_policies_unsupported", "legacy_gateway_fallback"),
                    error="UniFi controller lacks Integration v1 /dns/policies (requires Network 10.1+); returned legacy gateway metadata",
                    observations=(),
                    metadata={
                        "fallbackUsed": True,
                        "gatewayFallback": gateway_meta,
                        "limitations": [
                            CLIENT_LOCAL_DNS_LIMITATION,
                            "Controller does not expose /proxy/network/integration/v1/sites/{siteId}/dns/policies.",
                        ],
                    },
                )
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status=_status_for_error(exc),
                capabilities=self.capabilities,
                error=_safe_unifi_error(exc),
                observations=(),
            )
        except Exception as exc:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status=_status_for_error(exc),
                capabilities=self.capabilities,
                error=_safe_unifi_error(exc),
                observations=(),
            )

        finished = utc_now_iso()
        records, forward_domains = parse_unifi_v1_dns_policies(
            raw_policies,
            source_id=self.source_id,
            observed_at=finished,
        )
        truncated = bool(self._client._pagination_truncated)
        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=started,
            finished_at=finished,
            status="partial" if truncated else "ok",
            capabilities=self.capabilities,
            observations=tuple(records),
            metadata={
                "siteId": site_id,
                "recordCount": len(records),
                "disabledCount": sum(1 for r in records if not r.enabled),
                "forwardDomains": forward_domains,
                "clientLocalDnsInspected": False,
                "paginationTruncated": truncated,
                "warnings": ["pagination_truncated"] if truncated else [],
                "limitations": [CLIENT_LOCAL_DNS_LIMITATION],
            },
        )


def create_unifi_v1_providers(
    *,
    config: dict[str, Any] | None = None,
    secrets_path: Path | str | None = None,
    api_key: str | None = None,
    json_getter: Callable[[str, dict[str, str], float], Any] | None = None,
    fallback_collector: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> tuple[UniFiNetworkProvider, UniFiDnsProvider]:
    """Create paired UniFi Integration v1 NetworkProvider + DnsProvider sharing one client."""
    shared_client = UniFiV1Client(
        config=config,
        secrets_path=secrets_path,
        api_key=api_key,
        json_getter=json_getter,
        fallback_collector=fallback_collector,
    )
    return (
        UniFiNetworkProvider(client=shared_client),
        UniFiDnsProvider(client=shared_client),
    )
