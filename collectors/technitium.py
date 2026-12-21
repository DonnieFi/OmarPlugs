"""Extensible, strictly read-only Technitium DNS DnsProvider for Lanarchy 1.0.

Pure Python 3 standard library only — zero third-party packages, zero write or
configuration-mutation methods.

Read-only endpoints:
  - ``GET /api/zones/list``
  - ``GET /api/zones/records/get?domain=<z>&zone=<z>&listZone=true``
  - ``GET /api/dhcp/leases/list``

Security:
  - Sends ``Authorization: Bearer <token>`` loaded from a private ``0600`` JSON
    secrets file (``$XDG_STATE_HOME/lanarchy/technitium-secrets.json``) via
    ``plugin_paths.assert_private_secrets_file`` — NEVER passes the token in
    the URL query string.
  - Hardened HTTPS TLS verification (system CA / user CA / explicit SHA-256
    leaf pin / TOFU pin); plaintext HTTP allowed only for explicitly configured
    loopback/LAN URLs with a clear warning.
  - Bounded response size ceiling on every HTTP read.
"""
from __future__ import annotations

import json
import math
import ssl
import urllib.error
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import plugin_paths
from collectors.identity import (
    is_junk_or_placeholder_name,
    normalize_fqdn,
    normalize_ip,
    normalize_mac,
    sanitize_plain_text,
)
from collectors.pihole_v6 import (
    DEFAULT_BACKOFF_MAX_S,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_S,
    TlsTrust,
    TransportFn,
    _default_transport,
    epoch_to_iso,
    load_private_secrets_json,
    normalize_fingerprint,
    parse_retry_after,
    redact_secrets,
    resolve_tls_trust,
    resolver_id_for,
    tls_origin,
    validate_http_header_value,
    validate_provider_url,
)
from collectors.providers import (
    DhcpLeaseObservation,
    DnsProvider,
    DnsRecordObservation,
    Observation,
    ObservationBatch,
    ResolverStatusObservation,
    utc_now_iso,
)

# Apex/plumbing record types not surfaced as host DNS entries
_SKIP_RECORD_TYPES: frozenset[str] = frozenset({"SOA", "NS", "RRSIG", "DNSKEY", "NSEC", "NSEC3", "NSEC3PARAM", "CDS", "CDNSKEY"})
_REVERSE_ZONE_SUFFIXES: tuple[str, ...] = ("in-addr.arpa", "ip6.arpa")


def technitium_secrets_path() -> Path:
    """Default private 0600 secrets file for Technitium DNS instances."""
    return plugin_paths.state_dir() / "technitium-secrets.json"


def technitium_tls_pin_path() -> Path:
    """Default private 0600 TLS TOFU pin store for Technitium DNS instances."""
    return plugin_paths.state_dir() / "technitium-tls.json"


def _extract_token_entry(entry: Any) -> str | None:
    if isinstance(entry, str):
        val = entry.strip()
        return val or None
    if isinstance(entry, dict):
        tok = entry.get("token") or entry.get("apiToken") or entry.get("api_token") or entry.get("bearer")
        if tok is not None and str(tok).strip():
            return str(tok).strip()
    return None


def load_technitium_token(
    *,
    instance_id: str,
    url: str,
    source_id: str | None = None,
    secrets_path: Path | None = None,
) -> str | None:
    """Load Bearer API token for one Technitium instance from a private 0600 file."""
    path = Path(secrets_path) if secrets_path is not None else technitium_secrets_path()
    data = load_private_secrets_json(path)
    if not data:
        return None

    parsed = urllib.parse.urlparse(url)
    sid = source_id or f"technitium:{instance_id}"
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
                tok = _extract_token_entry(container[key])
                if tok is not None:
                    return tok

    return _extract_token_entry(data)


@dataclass(frozen=True)
class TechnitiumConfig:
    """Configuration for one read-only Technitium DNS Server instance."""

    instance_id: str
    url: str
    name: str | None = None
    resolver_ip: str | None = None
    dns_port: int = 53
    source_id: str | None = None
    zones: tuple[str, ...] = ()  # Optional explicit zone allowlist
    ca_file: str | None = None
    fingerprint: str | None = None
    tofu: bool = False
    secrets_path: Path | None = None
    tls_pin_path: Path | None = None
    timeout_s: float = DEFAULT_TIMEOUT_S
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    default_domain: str | None = None


def _is_reverse_zone(zone_name: str) -> bool:
    low = zone_name.lower().rstrip(".")
    return any(low == suf or low.endswith(f".{suf}") for suf in _REVERSE_ZONE_SUFFIXES)


def _expand_domain(name: str, default_domain: str | None) -> str | None:
    fqdn = normalize_fqdn(name)
    if not fqdn:
        return None
    if "." not in fqdn and default_domain:
        dom = normalize_fqdn(default_domain)
        if dom:
            return f"{fqdn}.{dom}"
    return fqdn


# ---------------------------------------------------------------------------
# Pure Technitium DNS payload parsers
# ---------------------------------------------------------------------------


def parse_technitium_zones(
    payload: Any,
    *,
    allowed_zones: tuple[str, ...] = (),
) -> list[dict[str, Any]]:
    """Parse ``GET /api/zones/list`` returning inspectable non-internal forward zones.

    Preserves RFC 8375 ``home.arpa`` while filtering built-in ``internal`` and
    reverse ``in-addr.arpa`` / ``ip6.arpa`` zones.
    """
    if not isinstance(payload, dict):
        return []
    resp = payload.get("response") if isinstance(payload.get("response"), dict) else payload
    raw_zones = resp.get("zones") if isinstance(resp.get("zones"), list) else []
    allow = {normalize_fqdn(z) for z in allowed_zones if normalize_fqdn(z)}

    out: list[dict[str, Any]] = []
    for item in raw_zones:
        if not isinstance(item, dict):
            continue
        zname = normalize_fqdn(item.get("name"))
        if not zname:
            continue
        if item.get("internal") is True:
            continue
        if _is_reverse_zone(zname):
            continue
        if allow and zname not in allow:
            continue
        out.append(
            {
                "name": zname,
                "type": sanitize_plain_text(item.get("type")) or "Primary",
                "disabled": bool(item.get("disabled", False)),
            }
        )
    return out


def _extract_technitium_rdata(rtype: str, rdata: dict[str, Any]) -> tuple[str | None, str, str]:
    """Return ``(canonical_value, normalized_rtype, scope)`` from Technitium ``rData``."""
    if rtype in ("A", "AAAA"):
        nip = normalize_ip(rdata.get("ipAddress") or rdata.get("address"))
        if nip is None or nip.is_unspecified or nip.is_multicast:
            return None, rtype, "lan"
        norm_type = "A" if nip.family == "ipv4" else "AAAA"
        scope = "overlay" if nip.scope == "overlay" else "lan"
        return nip.ip, norm_type, scope
    if rtype == "CNAME":
        target = normalize_fqdn(rdata.get("cname") or rdata.get("domain"))
        return target, "CNAME", "lan"
    if rtype == "ANAME":
        target = normalize_fqdn(rdata.get("domain") or rdata.get("aname"))
        return target, "CNAME", "lan"
    if rtype == "PTR":
        target = normalize_fqdn(rdata.get("ptrName") or rdata.get("domain"))
        return target, "PTR", "lan"
    if rtype == "TXT":
        txt = sanitize_plain_text(rdata.get("text"))
        return (txt or None), "TXT", "lan"
    if rtype == "MX":
        exch = normalize_fqdn(rdata.get("exchange"))
        pref = rdata.get("preference", 10)
        return (f"{int(pref)} {exch}" if exch else None), "MX", "lan"
    if rtype == "SRV":
        target = normalize_fqdn(rdata.get("target"))
        if not target:
            return None, "SRV", "lan"
        prio = int(rdata.get("priority", 0))
        weight = int(rdata.get("weight", 0))
        port = int(rdata.get("port", 0))
        return f"{prio} {weight} {port} {target}", "SRV", "lan"
    return None, rtype, "lan"


def parse_technitium_zone_records(
    payload: Any,
    *,
    source_id: str,
    observed_at: str,
    zone_disabled: bool = False,
) -> list[DnsRecordObservation]:
    """Parse ``GET /api/zones/records/get?domain=<z>&zone=<z>&listZone=true``."""
    if not isinstance(payload, dict):
        return []
    resp = payload.get("response") if isinstance(payload.get("response"), dict) else payload
    raw_records = resp.get("records") if isinstance(resp.get("records"), list) else []
    zone_meta = resp.get("zone") if isinstance(resp.get("zone"), dict) else {}
    z_disabled = zone_disabled or bool(zone_meta.get("disabled", False))

    out: list[DnsRecordObservation] = []
    seen: set[tuple[str, str, str, bool]] = set()
    for rec in raw_records:
        if not isinstance(rec, dict):
            continue
        rtype = sanitize_plain_text(rec.get("type")).upper()
        if not rtype or rtype in _SKIP_RECORD_TYPES:
            continue
        owner = normalize_fqdn(rec.get("name"))
        if not owner:
            continue
        rdata = rec.get("rData") if isinstance(rec.get("rData"), dict) else {}
        val, norm_type, scope = _extract_technitium_rdata(rtype, rdata)
        if not val:
            continue

        enabled = (not z_disabled) and (not bool(rec.get("disabled", False)))
        ttl_raw = rec.get("ttl")
        ttl = int(ttl_raw) if isinstance(ttl_raw, (int, float)) and not isinstance(ttl_raw, bool) and ttl_raw >= 0 else None

        key = (owner, norm_type, val, enabled)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            DnsRecordObservation(
                owner=owner,
                record_type=norm_type,
                value=val,
                source_id=source_id,
                observed_at=observed_at,
                origin="configured",
                ttl=ttl,
                enabled=enabled,
                scope=scope,
                provenance="configured",
            )
        )
    return out


def parse_technitium_dhcp_leases(
    payload: Any,
    *,
    source_id: str,
    observed_at: str,
    default_domain: str | None = None,
) -> tuple[list[DhcpLeaseObservation], list[DnsRecordObservation]]:
    """Parse ``GET /api/dhcp/leases/list`` distinguishing Dynamic vs Reserved leases."""
    if not isinstance(payload, dict):
        return [], []
    resp = payload.get("response") if isinstance(payload.get("response"), dict) else payload
    raw_leases = resp.get("leases") if isinstance(resp.get("leases"), list) else []

    leases: list[DhcpLeaseObservation] = []
    records: list[DnsRecordObservation] = []
    seen_recs: set[tuple[str, str, str, str]] = set()

    for row in raw_leases:
        if not isinstance(row, dict):
            continue
        nip = normalize_ip(row.get("address") or row.get("ip"))
        if nip is None or not nip.is_lan_eligible:
            continue
        mac = normalize_mac(row.get("hardwareAddress") or row.get("mac"))
        hostname = sanitize_plain_text(row.get("hostName") or row.get("hostname")) or None
        lease_type = sanitize_plain_text(row.get("type")).lower()
        is_static = lease_type == "reserved"
        expires_at = None if is_static else epoch_to_iso(row.get("leaseExpires"))
        origin = "static_lease" if is_static else "active_lease"
        prov = "configured" if is_static else "observed"

        leases.append(
            DhcpLeaseObservation(
                ip=nip.ip,
                source_id=source_id,
                observed_at=observed_at,
                mac=mac,
                hostname=hostname,
                is_static=is_static,
                expires_at=expires_at,
                domain=default_domain,
                provenance=prov,
            )
        )
        if hostname and not is_junk_or_placeholder_name(hostname):
            fqdn = _expand_domain(hostname, default_domain)
            if fqdn:
                rtype = "A" if nip.family == "ipv4" else "AAAA"
                key = (fqdn, rtype, nip.ip, origin)
                if key not in seen_recs:
                    seen_recs.add(key)
                    records.append(
                        DnsRecordObservation(
                            owner=fqdn,
                            record_type=rtype,
                            value=nip.ip,
                            source_id=source_id,
                            observed_at=observed_at,
                            origin=origin,
                            ttl=None,
                            enabled=True,
                            scope="overlay" if nip.scope == "overlay" else "lan",
                            provenance=prov,
                        )
                    )
    return leases, records


# ---------------------------------------------------------------------------
# Technitium DNS DnsProvider
# ---------------------------------------------------------------------------


class TechnitiumDnsProvider(DnsProvider):
    """Strictly read-only Technitium DNS Server provider (Bearer header, GET-only)."""

    BASE_CAPABILITIES: tuple[str, ...] = (
        "dns_zones",
        "dns_records",
        "dhcp_leases",
        "dhcp_static_leases",
    )
    _DNS_RECORD_ENDPOINTS: frozenset[str] = frozenset({"zone_records", "dhcp_leases"})

    def __init__(
        self,
        config: TechnitiumConfig,
        *,
        token: str | None = None,
        transport: TransportFn | None = None,
    ) -> None:
        self._config = config
        self._instance_id = sanitize_plain_text(config.instance_id) or "technitium"
        self._source_id = sanitize_plain_text(config.source_id) or f"technitium:{self._instance_id}"
        self._name = sanitize_plain_text(config.name) or self._instance_id
        self._explicit_token = token
        self._transport = transport or _default_transport
        if config.fingerprint is not None and str(config.fingerprint).strip():
            if not normalize_fingerprint(str(config.fingerprint)):
                raise ValueError("invalid Technitium TLS SHA-256 fingerprint")
        if int(config.max_response_bytes) <= 0:
            raise ValueError("max_response_bytes must be positive")
        if not math.isfinite(float(config.timeout_s)) or float(config.timeout_s) <= 0:
            raise ValueError("timeout_s must be positive and finite")

        base_url, is_http, http_warning = validate_provider_url(config.url, allow_local_http=True)
        self._base_url = base_url
        self._is_plaintext_http = is_http
        self._warnings: list[str] = [http_warning] if http_warning else []
        self._tofu_pinned_at: str | None = None

        parsed_host = urllib.parse.urlparse(base_url).hostname or ""
        nip = normalize_ip(config.resolver_ip) if config.resolver_ip else normalize_ip(parsed_host)
        self._resolver_address = nip.ip if nip else (parsed_host or self._instance_id)
        self._resolver_id = resolver_id_for(self._resolver_address, int(config.dns_port))

        pin_path = config.tls_pin_path if config.tls_pin_path is not None else technitium_tls_pin_path()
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

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def warnings(self) -> tuple[str, ...]:
        return tuple(self._warnings)

    @property
    def capabilities(self) -> tuple[str, ...]:
        if self._is_plaintext_http:
            return (*self.BASE_CAPABILITIES, "plaintext_http_warning")
        return self.BASE_CAPABILITIES

    def _static_redactions(self) -> list[str]:
        return [self._explicit_token] if self._explicit_token else []

    def _bearer_headers(self) -> tuple[dict[str, str], list[str]]:
        tok = (
            self._explicit_token
            if self._explicit_token is not None
            else load_technitium_token(
                instance_id=self._instance_id,
                url=self._base_url,
                source_id=self._source_id,
                secrets_path=self._config.secrets_path,
            )
        )
        if not tok:
            raise PermissionError("Technitium Bearer token not configured in private 0600 secrets file")
        header_value = validate_http_header_value(f"Bearer {tok}", "Technitium Authorization header")
        return {"Authorization": header_value}, [tok, header_value]

    def _get_api(
        self,
        path: str,
        *,
        query: dict[str, Any] | None,
        auth_headers: dict[str, str],
        redactions: list[str],
    ) -> tuple[int, dict[str, str], Any]:
        full_path = f"{path}?{urllib.parse.urlencode(query)}" if query else path
        url = f"{self._base_url}{full_path}"
        headers = {"Accept": "application/json", **auth_headers}
        for hk, hv in headers.items():
            validate_http_header_value(str(hv), f"HTTP header {hk}")
        try:
            code, resp_headers, body, new_trust = self._transport(
                "GET",
                url,
                headers,
                None,
                self._trust,
                self._config.timeout_s,
                self._config.max_response_bytes,
            )
            self._trust = new_trust
            if new_trust is not None and new_trust.pinned_at and not self._tofu_pinned_at:
                self._tofu_pinned_at = new_trust.pinned_at
                note = f"TOFU TLS pin captured at {new_trust.pinned_at}"
                if note not in self._warnings:
                    self._warnings.append(note)
        except (ssl.SSLError, urllib.error.URLError, OSError, TimeoutError, RuntimeError, ValueError) as exc:
            raise ConnectionError(redact_secrets(f"{type(exc).__name__}: {exc}", redactions)) from exc

        payload: Any = None
        if body:
            try:
                payload = json.loads(body.decode("utf-8", errors="replace"))
            except ValueError as exc:
                if code < 400:
                    raise ValueError(f"invalid JSON from Technitium {path}") from exc
        return code, resp_headers, payload

    @staticmethod
    def _envelope_error(payload: Any) -> tuple[str | None, str | None]:
        """Inspect Technitium JSON envelope ``status`` using local diagnostics only.

        Arbitrary server-supplied ``errorMessage`` text is never copied into
        probe results, batch errors, metadata, or Snapshot v3 coverage.
        """
        if not isinstance(payload, dict):
            return "error", "invalid Technitium response envelope"
        st = sanitize_plain_text(payload.get("status")).lower()
        if st == "ok":
            return None, None
        if st == "":
            return "error", "missing Technitium API status"
        if st == "invalid-token":
            return "auth_failed", "Technitium rejected Bearer token (invalid-token)"
        return "error", "Technitium API returned an error status"

    @staticmethod
    def _zones_payload_valid(payload: Any) -> bool:
        if not isinstance(payload, dict):
            return False
        response = payload.get("response")
        return isinstance(response, dict) and isinstance(response.get("zones"), list)

    @staticmethod
    def _records_payload_valid(payload: Any) -> bool:
        if not isinstance(payload, dict):
            return False
        response = payload.get("response")
        return isinstance(response, dict) and isinstance(response.get("records"), list)

    @staticmethod
    def _leases_payload_valid(payload: Any) -> bool:
        if not isinstance(payload, dict):
            return False
        response = payload.get("response")
        return isinstance(response, dict) and isinstance(response.get("leases"), list)

    def probe(self) -> dict[str, Any]:
        """Read-only reachability probe via ``GET /api/zones/list``."""
        redactions = self._static_redactions()
        try:
            auth_headers, more_redactions = self._bearer_headers()
            redactions.extend(more_redactions)
            code, _hdrs, payload = self._get_api(
                "/api/zones/list",
                query=None,
                auth_headers=auth_headers,
                redactions=redactions,
            )
            env_kind, env_err = self._envelope_error(payload)
            schema_ok = self._zones_payload_valid(payload)
            available = code == 200 and env_kind is None and schema_ok
            zones = parse_technitium_zones(payload, allowed_zones=self._config.zones) if available else []
            error: str | None = env_err
            if code != 200 and env_kind is None:
                error = f"Technitium /api/zones/list returned HTTP {code}"
            elif code == 200 and env_kind is None and not schema_ok:
                error = "invalid Technitium zones response schema"
            out = {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": available,
                "httpStatus": code,
                "zoneCount": len(zones),
                "capabilities": list(self.capabilities),
                "warnings": list(self._warnings),
                "error": error,
            }
            if self._tofu_pinned_at:
                out["tlsPinnedAt"] = self._tofu_pinned_at
            return out
        except Exception as exc:
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "capabilities": list(self.capabilities),
                "warnings": list(self._warnings),
                "error": redact_secrets(f"{type(exc).__name__}: {exc}", redactions)[:240],
            }

    def collect(self) -> ObservationBatch:
        """Perform one read-only Technitium DNS collection pass."""
        started = utc_now_iso()
        warnings = list(self._warnings)
        redactions = self._static_redactions()

        def _fail_batch(
            status: str,
            err: str,
            *,
            retry_after: float | None = None,
            extra_meta: dict[str, Any] | None = None,
        ) -> ObservationBatch:
            finished = utc_now_iso()
            resolver_obs = ResolverStatusObservation(
                resolver_id=self._resolver_id,
                address=self._resolver_address,
                source_id=self.source_id,
                observed_at=finished,
                name=self._name,
                port=int(self._config.dns_port),
                accessible=False,
                status=status,
                provenance="observed",
            )
            meta: dict[str, Any] = {
                "instanceId": self._instance_id,
                "url": self._base_url,
                "warnings": warnings,
                "dnsRecordCoverage": {
                    "complete": False,
                    "failedEndpoints": sorted(self._DNS_RECORD_ENDPOINTS),
                    "validated": False,
                },
            }
            if retry_after is not None and math.isfinite(retry_after):
                meta["retryAfterSec"] = round(min(DEFAULT_BACKOFF_MAX_S, max(0.0, retry_after)), 1)
            if extra_meta:
                meta.update(extra_meta)
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=finished,
                status=status,
                capabilities=self.capabilities,
                error=redact_secrets(str(err), redactions)[:240],
                observations=(resolver_obs,),
                metadata=meta,
            )

        try:
            auth_headers, more_redactions = self._bearer_headers()
            redactions.extend(more_redactions)
        except (PermissionError, ValueError, OSError) as exc:
            return _fail_batch("auth_failed", f"Technitium secrets error: {exc}")

        # 1. List zones
        try:
            code, resp_headers, zones_payload = self._get_api(
                "/api/zones/list",
                query=None,
                auth_headers=auth_headers,
                redactions=redactions,
            )
        except (ConnectionError, ValueError) as exc:
            return _fail_batch("unreachable", str(exc))

        if code in (401, 403):
            return _fail_batch("auth_failed", f"Technitium rejected Bearer token (HTTP {code})")
        if code == 429:
            return _fail_batch(
                "rate_limited",
                "Technitium rate limited on /api/zones/list (HTTP 429)",
                retry_after=parse_retry_after(resp_headers.get("retry-after")),
            )
        if code != 200:
            return _fail_batch("unreachable", f"Technitium /api/zones/list returned HTTP {code}")

        env_kind, env_err = self._envelope_error(zones_payload)
        if env_kind == "auth_failed":
            return _fail_batch("auth_failed", env_err or "Technitium token rejected")
        if env_kind is not None:
            return _fail_batch("unreachable", env_err or "Technitium zone listing failed")
        if not self._zones_payload_valid(zones_payload):
            return _fail_batch("unreachable", "invalid Technitium zones response schema")

        zones = parse_technitium_zones(zones_payload, allowed_zones=self._config.zones)
        observations: list[Observation] = []
        endpoint_errors: dict[str, str] = {}
        zone_coverage: dict[str, dict[str, Any]] = {}
        dns_record_count = 0
        finished = utc_now_iso()

        # 2. Fetch records for each non-internal forward zone
        for zone in zones:
            zname = zone["name"]
            try:
                zcode, zhdrs, zpayload = self._get_api(
                    "/api/zones/records/get",
                    query={"domain": zname, "zone": zname, "listZone": "true"},
                    auth_headers=auth_headers,
                    redactions=redactions,
                )
            except (ConnectionError, ValueError) as exc:
                err = redact_secrets(str(exc), redactions)[:180]
                endpoint_errors[f"zone:{zname}"] = err
                zone_coverage[zname] = {"ok": False, "error": err}
                continue

            if zcode in (401, 403):
                return _fail_batch(
                    "auth_failed",
                    f"Technitium rejected token for zone {zname} (HTTP {zcode})",
                    extra_meta={"zoneCoverage": zone_coverage},
                )
            if zcode == 429:
                return _fail_batch(
                    "rate_limited",
                    f"Technitium rate limited on zone {zname} (HTTP 429)",
                    retry_after=parse_retry_after(zhdrs.get("retry-after")),
                    extra_meta={"zoneCoverage": zone_coverage},
                )
            if zcode != 200:
                err = f"HTTP {zcode}"
                endpoint_errors[f"zone:{zname}"] = err
                zone_coverage[zname] = {"ok": False, "error": err}
                continue

            z_env_kind, z_env_err = self._envelope_error(zpayload)
            if z_env_kind == "auth_failed":
                return _fail_batch(
                    "auth_failed",
                    z_env_err or "Technitium token rejected",
                    extra_meta={"zoneCoverage": zone_coverage},
                )
            if z_env_kind is not None or not self._records_payload_valid(zpayload):
                err = z_env_err or "invalid Technitium zone records response schema"
                endpoint_errors[f"zone:{zname}"] = err
                zone_coverage[zname] = {"ok": False, "error": err}
                continue

            recs = parse_technitium_zone_records(
                zpayload,
                source_id=self.source_id,
                observed_at=finished,
                zone_disabled=bool(zone.get("disabled")),
            )
            observations.extend(recs)
            dns_record_count += len(recs)
            zone_coverage[zname] = {"ok": True, "recordCount": len(recs)}

        # 3. Fetch DHCP leases (empty list when DHCP unused is normal)
        try:
            lcode, lhdrs, lpayload = self._get_api(
                "/api/dhcp/leases/list",
                query=None,
                auth_headers=auth_headers,
                redactions=redactions,
            )
            if lcode in (401, 403):
                return _fail_batch(
                    "auth_failed",
                    f"Technitium rejected token on DHCP leases (HTTP {lcode})",
                    extra_meta={"zoneCoverage": zone_coverage},
                )
            if lcode == 429:
                return _fail_batch(
                    "rate_limited",
                    "Technitium rate limited on DHCP leases (HTTP 429)",
                    retry_after=parse_retry_after(lhdrs.get("retry-after")),
                    extra_meta={"zoneCoverage": zone_coverage},
                )
            if lcode != 200:
                endpoint_errors["dhcp_leases"] = f"HTTP {lcode}"
            else:
                l_env_kind, l_env_err = self._envelope_error(lpayload)
                if l_env_kind == "auth_failed":
                    return _fail_batch(
                        "auth_failed",
                        l_env_err or "Technitium token rejected",
                        extra_meta={"zoneCoverage": zone_coverage},
                    )
                if l_env_kind is not None or not self._leases_payload_valid(lpayload):
                    endpoint_errors["dhcp_leases"] = (
                        l_env_err or "invalid Technitium DHCP leases response schema"
                    )
                else:
                    leases, lease_recs = parse_technitium_dhcp_leases(
                        lpayload,
                        source_id=self.source_id,
                        observed_at=finished,
                        default_domain=self._config.default_domain,
                    )
                    observations.extend(leases)
                    observations.extend(lease_recs)
                    dns_record_count += len(lease_recs)
        except (ConnectionError, ValueError) as exc:
            endpoint_errors["dhcp_leases"] = redact_secrets(str(exc), redactions)[:180]

        finished = utc_now_iso()
        batch_status = "partial" if endpoint_errors else "ok"
        resolver_obs = ResolverStatusObservation(
            resolver_id=self._resolver_id,
            address=self._resolver_address,
            source_id=self.source_id,
            observed_at=finished,
            name=self._name,
            port=int(self._config.dns_port),
            accessible=True,
            status=batch_status,
            record_count=dns_record_count,
            search_domains=tuple(z["name"] for z in zones[:8]),
            provenance="observed",
        )
        observations.insert(0, resolver_obs)

        failed_zones = sorted(z for z, cov in zone_coverage.items() if not cov.get("ok"))
        failed_endpoints = sorted(
            key
            for key in endpoint_errors
            if key == "dhcp_leases" or key.startswith("zone:")
        )
        failed_capabilities: list[str] = []
        if failed_zones or "zone_records" in failed_endpoints:
            failed_capabilities.append("zone_records")
        if "dhcp_leases" in endpoint_errors:
            failed_capabilities.append("dhcp_leases")
        error_summary = (
            redact_secrets("; ".join(f"{k}: {v}" for k, v in sorted(endpoint_errors.items())), redactions)[:240]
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
                "zones": [redact_secrets(z["name"], redactions) for z in zones],
                "warnings": list(self._warnings),
                "endpointErrors": endpoint_errors,
                "zoneCoverage": zone_coverage,
                "tlsPinnedAt": self._tofu_pinned_at,
                "capabilityCoverage": {
                    "zones_list": {"ok": True, "error": None},
                    "zone_records": {
                        "ok": not failed_zones,
                        "error": None if not failed_zones else f"failed zones: {', '.join(failed_zones)}",
                    },
                    "dhcp_leases": {
                        "ok": "dhcp_leases" not in endpoint_errors,
                        "error": endpoint_errors.get("dhcp_leases"),
                    },
                },
                "dnsRecordCoverage": {
                    "complete": not failed_zones and "dhcp_leases" not in endpoint_errors,
                    "failedZones": failed_zones,
                    "failedEndpoints": [k for k in failed_endpoints if k == "dhcp_leases"],
                    "validated": True,
                },
            },
        )
