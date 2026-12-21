"""Extensible, strictly read-only AdGuard Home DnsProvider for Lanarchy 1.0.

Pure Python 3 standard library only — zero third-party packages, zero write or
configuration-mutation methods.

Read-only endpoints:
  - ``GET /control/status``
  - ``GET /control/rewrite/list`` (infers A / AAAA / CNAME from ``answer``,
    preserves optional ``enabled`` flag)
  - ``GET /control/dhcp/status`` (active ``leases`` + ``static_leases``; empty
    or disabled DHCP is not an error)

Security:
  - HTTP Basic auth loaded from a private ``0600`` JSON secrets file
    (``$XDG_STATE_HOME/lanarchy/adguard-secrets.json``) via
    ``plugin_paths.assert_private_secrets_file``.
  - Hardened HTTPS TLS verification (system CA / user CA / explicit SHA-256
    leaf pin / TOFU pin); plaintext HTTP allowed only for explicitly configured
    loopback/LAN URLs with a clear warning.
  - Bounded response size ceiling on every HTTP read.
"""
from __future__ import annotations

import base64
import json
import math
import ssl
import urllib.error
import urllib.parse
from dataclasses import dataclass, replace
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
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_S,
    TlsTrust,
    TransportFn,
    _default_transport,
    epoch_to_iso,
    load_private_secrets_json,
    DEFAULT_BACKOFF_MAX_S,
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


def adguard_secrets_path() -> Path:
    """Default private 0600 secrets file for AdGuard Home instances."""
    return plugin_paths.state_dir() / "adguard-secrets.json"


def adguard_tls_pin_path() -> Path:
    """Default private 0600 TLS TOFU pin store for AdGuard Home instances."""
    return plugin_paths.state_dir() / "adguard-tls.json"


def _extract_basic_entry(entry: Any) -> tuple[str | None, str | None]:
    if not isinstance(entry, dict):
        return None, None
    user = entry.get("username") or entry.get("user")
    pw = entry.get("password") or entry.get("pass")
    user_s = str(user).strip() if user is not None and str(user).strip() else None
    pw_s = str(pw) if pw is not None and str(pw) != "" else None
    if user_s and pw_s is not None:
        return user_s, pw_s
    return None, None


def load_adguard_secret(
    *,
    instance_id: str,
    url: str,
    source_id: str | None = None,
    secrets_path: Path | None = None,
) -> tuple[str | None, str | None]:
    """Load ``(username, password)`` for one AdGuard Home instance from a 0600 file."""
    path = Path(secrets_path) if secrets_path is not None else adguard_secrets_path()
    data = load_private_secrets_json(path)
    if not data:
        return None, None

    parsed = urllib.parse.urlparse(url)
    sid = source_id or f"adguard:{instance_id}"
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
                u, p = _extract_basic_entry(container[key])
                if u is not None:
                    return u, p

    return _extract_basic_entry(data)


@dataclass(frozen=True)
class AdGuardConfig:
    """Configuration for one read-only AdGuard Home instance."""

    instance_id: str
    url: str
    name: str | None = None
    resolver_ip: str | None = None
    dns_port: int = 53
    source_id: str | None = None
    ca_file: str | None = None
    fingerprint: str | None = None
    tofu: bool = False
    secrets_path: Path | None = None
    tls_pin_path: Path | None = None
    timeout_s: float = DEFAULT_TIMEOUT_S
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    default_domain: str | None = None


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
# Pure AdGuard Home payload parsers
# ---------------------------------------------------------------------------


def parse_adguard_rewrite_settings(payload: Any) -> dict[str, Any]:
    """Parse ``GET /control/rewrite/settings`` (global rewrite enablement)."""
    if not isinstance(payload, dict) or not isinstance(payload.get("enabled"), bool):
        raise ValueError("invalid AdGuard rewrite settings payload")
    return {"enabled": bool(payload["enabled"])}


def parse_adguard_rewrites(
    payload: Any,
    *,
    source_id: str,
    observed_at: str,
    rewrites_enabled: bool = True,
) -> list[DnsRecordObservation]:
    """Parse ``GET /control/rewrite/list`` inferring A / AAAA / CNAME from ``answer``.

    AdGuard Home uses literal ``"A"`` / ``"AAAA"`` answers as upstream-resolution
    exceptions.  They are retained as marker records so an exact exception blocks
    an otherwise applicable wildcard without producing a local address answer.
    """
    if not isinstance(payload, list):
        return []
    out: list[DnsRecordObservation] = []
    seen: set[tuple[str, str, str, bool]] = set()
    for row in payload:
        if not isinstance(row, dict):
            continue
        domain = normalize_fqdn(row.get("domain"))
        raw_answer = sanitize_plain_text(row.get("answer"))
        if not domain or not raw_answer:
            continue

        enabled = bool(row["enabled"]) if "enabled" in row else True
        if not rewrites_enabled:
            enabled = False
        marker = raw_answer.upper()
        if marker in ("A", "AAAA"):
            rtype = marker
            value = marker  # marker semantics, not an IP literal
            scope = "lan"
        else:
            nip = normalize_ip(raw_answer)
            if nip is not None:
                if nip.is_unspecified or nip.is_multicast:
                    continue
                rtype = "A" if nip.family == "ipv4" else "AAAA"
                value = nip.ip
                scope = "overlay" if nip.scope == "overlay" else "lan"
            else:
                target = normalize_fqdn(raw_answer)
                if not target:
                    continue
                rtype = "CNAME"
                value = target
                scope = "lan"

        key = (domain, rtype, value, enabled)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            DnsRecordObservation(
                owner=domain,
                record_type=rtype,
                value=value,
                source_id=source_id,
                observed_at=observed_at,
                origin="configured",
                ttl=None,
                enabled=enabled,
                scope=scope,
                provenance="configured",
            )
        )
    return out


def parse_adguard_status(payload: Any) -> dict[str, Any]:
    """Parse ``GET /control/status`` into normalized resolver health metadata."""
    if not isinstance(payload, dict):
        return {
            "version": None,
            "running": None,
            "blocking": "unknown",
            "dnsPort": None,
            "dnsAddresses": [],
        }
    prot = payload.get("protection_enabled")
    if prot is True:
        blocking = "enabled"
    elif prot is False:
        blocking = "disabled"
    else:
        blocking = "unknown"

    running = payload.get("running")
    if running is not None:
        running = bool(running)
    dns_port = int(payload["dns_port"]) if isinstance(payload.get("dns_port"), int) else None
    dns_addrs = [
        nip.ip
        for raw in (payload.get("dns_addresses") or [])
        if (nip := normalize_ip(raw)) is not None and nip.is_lan_eligible
    ]
    return {
        "version": sanitize_plain_text(payload.get("version")) or None,
        "running": running,
        "blocking": blocking,
        "dnsPort": dns_port,
        "dnsAddresses": dns_addrs,
    }


def parse_adguard_dhcp_status(
    payload: Any,
    *,
    source_id: str,
    observed_at: str,
    default_domain: str | None = None,
) -> tuple[list[DhcpLeaseObservation], list[DnsRecordObservation]]:
    """Parse ``GET /control/dhcp/status`` (``leases`` + ``static_leases``)."""
    if not isinstance(payload, dict):
        return [], []

    leases: list[DhcpLeaseObservation] = []
    records: list[DnsRecordObservation] = []
    seen_recs: set[tuple[str, str, str, str]] = set()

    def _ingest(entries: Any, *, is_static: bool) -> None:
        if not isinstance(entries, list):
            return
        origin = "static_lease" if is_static else "active_lease"
        prov = "configured" if is_static else "observed"
        for row in entries:
            if not isinstance(row, dict):
                continue
            nip = normalize_ip(row.get("ip"))
            if nip is None or not nip.is_lan_eligible:
                continue
            mac = normalize_mac(row.get("mac"))
            hostname = sanitize_plain_text(row.get("hostname")) or None
            expires_at = None if is_static else epoch_to_iso(row.get("expires"))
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

    _ingest(payload.get("static_leases"), is_static=True)
    _ingest(payload.get("leases"), is_static=False)
    return leases, records


# ---------------------------------------------------------------------------
# AdGuard Home DnsProvider
# ---------------------------------------------------------------------------


class AdGuardHomeProvider(DnsProvider):
    """Strictly read-only AdGuard Home DNS provider (GET-only + HTTP Basic)."""

    BASE_CAPABILITIES: tuple[str, ...] = (
        "dns_rewrites",
        "rewrite_settings",
        "dhcp_leases",
        "dhcp_static_leases",
        "status",
        "blocking",
    )
    _DNS_RECORD_ENDPOINTS: frozenset[str] = frozenset({"rewrites", "dhcp", "rewrite_settings"})

    def __init__(
        self,
        config: AdGuardConfig,
        *,
        username: str | None = None,
        password: str | None = None,
        transport: TransportFn | None = None,
    ) -> None:
        self._config = config
        self._instance_id = sanitize_plain_text(config.instance_id) or "adguard"
        self._source_id = sanitize_plain_text(config.source_id) or f"adguard:{self._instance_id}"
        self._name = sanitize_plain_text(config.name) or self._instance_id
        self._explicit_username = username
        self._explicit_password = password
        self._transport = transport or _default_transport
        if config.fingerprint is not None and str(config.fingerprint).strip():
            from collectors.pihole_v6 import normalize_fingerprint

            if not normalize_fingerprint(str(config.fingerprint)):
                raise ValueError("invalid AdGuard Home TLS SHA-256 fingerprint")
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

        pin_path = config.tls_pin_path if config.tls_pin_path is not None else adguard_tls_pin_path()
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
        return [s for s in (self._explicit_username, self._explicit_password) if s]

    def _auth_header_and_secrets(self) -> tuple[dict[str, str], list[str]]:
        if self._explicit_username is not None and self._explicit_password is not None:
            user, pw = self._explicit_username, self._explicit_password
        else:
            user, pw = load_adguard_secret(
                instance_id=self._instance_id,
                url=self._base_url,
                source_id=self._source_id,
                secrets_path=self._config.secrets_path,
            )
        if not user or pw is None:
            return {}, []
        token = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
        header_value = validate_http_header_value(f"Basic {token}", "AdGuard Authorization header")
        return {"Authorization": header_value}, [user, pw, token, header_value]

    def _get_json(
        self,
        path: str,
        auth_headers: dict[str, str],
        secrets_to_redact: list[str],
    ) -> tuple[int, dict[str, str], Any]:
        url = f"{self._base_url}{path}"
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
            raise ConnectionError(redact_secrets(f"{type(exc).__name__}: {exc}", secrets_to_redact)) from exc

        payload: Any = None
        if body:
            try:
                payload = json.loads(body.decode("utf-8", errors="replace"))
            except ValueError as exc:
                if code < 400:
                    raise ValueError(f"invalid JSON from AdGuard {path}") from exc
        return code, resp_headers, payload

    def probe(self) -> dict[str, Any]:
        """Cheap read-only availability check via ``GET /control/status``."""
        redactions = self._static_redactions()
        try:
            auth_headers, more = self._auth_header_and_secrets()
            redactions.extend(more)
            code, _hdrs, payload = self._get_json("/control/status", auth_headers, redactions)
            status_info = parse_adguard_status(payload) if code == 200 else {}
            version = (
                redact_secrets(str(status_info.get("version") or ""), redactions) or None
                if status_info.get("version")
                else None
            )
            out = {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": code == 200,
                "httpStatus": code,
                "version": version,
                "blocking": status_info.get("blocking"),
                "capabilities": list(self.capabilities),
                "warnings": list(self._warnings),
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
        """Perform one read-only AdGuard Home collection pass."""
        started = utc_now_iso()
        warnings = list(self._warnings)
        redactions = self._static_redactions()

        try:
            auth_headers, more_redactions = self._auth_header_and_secrets()
            redactions.extend(more_redactions)
        except (PermissionError, ValueError, OSError) as exc:
            finished = utc_now_iso()
            resolver_obs = ResolverStatusObservation(
                resolver_id=self._resolver_id,
                address=self._resolver_address,
                source_id=self.source_id,
                observed_at=finished,
                name=self._name,
                port=int(self._config.dns_port),
                accessible=False,
                status="auth_failed",
                provenance="observed",
            )
            error_text = redact_secrets(f"AdGuard secrets error: {exc}", redactions)[:240]
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=finished,
                status="auth_failed",
                capabilities=self.capabilities,
                error=error_text,
                observations=(resolver_obs,),
                metadata={
                    "instanceId": self._instance_id,
                    "url": self._base_url,
                    "warnings": warnings,
                    "dnsRecordCoverage": {"complete": False, "failedEndpoints": sorted(self._DNS_RECORD_ENDPOINTS), "validated": False},
                },
            )

        endpoints = (
            ("status", "/control/status"),
            ("rewrites", "/control/rewrite/list"),
            ("dhcp", "/control/dhcp/status"),
            ("rewrite_settings", "/control/rewrite/settings"),
        )
        payloads: dict[str, Any] = {}
        endpoint_errors: dict[str, str] = {}
        fatal_status: str | None = None
        fatal_error: str | None = None
        retry_after_s: float | None = None
        rewrite_settings_supported = True

        for key, path in endpoints:
            try:
                code, resp_headers, payload = self._get_json(path, auth_headers, redactions)
            except (ConnectionError, ValueError) as exc:
                sanitized = redact_secrets(str(exc), redactions)
                if not payloads and key == "status":
                    fatal_status = "unreachable"
                    fatal_error = sanitized[:240]
                    break
                endpoint_errors[key] = sanitized[:200]
                continue

            if code in (401, 403):
                fatal_status = "auth_failed"
                fatal_error = f"AdGuard Home rejected credentials on {path} (HTTP {code})"
                break
            if code == 429:
                fatal_status = "rate_limited"
                parsed_retry = parse_retry_after(resp_headers.get("retry-after"))
                retry_after_s = (
                    min(DEFAULT_BACKOFF_MAX_S, max(0.0, parsed_retry))
                    if parsed_retry is not None and math.isfinite(parsed_retry)
                    else None
                )
                fatal_error = f"AdGuard Home rate limited on {path} (HTTP 429)"
                break
            if key == "rewrite_settings" and code == 404:
                rewrite_settings_supported = False
                continue
            if code != 200:
                if not payloads and key == "status":
                    fatal_status = "unreachable"
                    fatal_error = f"AdGuard Home {path} returned HTTP {code}"
                    break
                endpoint_errors[key] = f"HTTP {code}"
                continue
            if key == "status":
                valid = isinstance(payload, dict) and any(
                    k in payload for k in ("version", "running", "protection_enabled", "dns_port", "dns_addresses")
                )
            elif key == "rewrites":
                valid = isinstance(payload, list)
            elif key == "dhcp":
                valid = isinstance(payload, dict) and any(
                    k in payload for k in ("enabled", "leases", "static_leases")
                )
            else:
                try:
                    parse_adguard_rewrite_settings(payload)
                    valid = True
                except ValueError:
                    valid = False
            if not valid:
                endpoint_errors[key] = f"invalid AdGuard {key} response schema"
                continue
            payloads[key] = payload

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
            if retry_after_s is not None:
                meta["retryAfterSec"] = round(retry_after_s, 1)
            meta["warnings"] = list(self._warnings)
            if self._tofu_pinned_at:
                meta["tlsPinnedAt"] = self._tofu_pinned_at
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=finished,
                status=fatal_status,
                capabilities=self.capabilities,
                error=redact_secrets(fatal_error or fatal_status, redactions)[:240],
                observations=(resolver_obs,),
                metadata=meta,
            )

        observations: list[Observation] = []
        dns_record_count = 0

        status_info = parse_adguard_status(payloads.get("status"))
        rewrite_settings: dict[str, Any] | None = None
        if "rewrite_settings" in payloads:
            rewrite_settings = parse_adguard_rewrite_settings(payloads["rewrite_settings"])
        rewrites_enabled = True if rewrite_settings is None else bool(rewrite_settings.get("enabled"))
        if "rewrites" in payloads:
            recs = parse_adguard_rewrites(
                payloads["rewrites"],
                source_id=self.source_id,
                observed_at=finished,
                rewrites_enabled=rewrites_enabled,
            )
            observations.extend(recs)
            dns_record_count += len(recs)

        if "dhcp" in payloads:
            leases, recs = parse_adguard_dhcp_status(
                payloads["dhcp"],
                source_id=self.source_id,
                observed_at=finished,
                default_domain=self._config.default_domain,
            )
            observations.extend(leases)
            observations.extend(recs)
            dns_record_count += len(recs)

        running = status_info.get("running")
        batch_status = "partial" if (endpoint_errors or running is False) else "ok"
        resolver_status = "ok" if (running is not False and not endpoint_errors) else "partial"
        dns_port = status_info.get("dnsPort") or int(self._config.dns_port)
        resolver_id = resolver_id_for(self._resolver_address, int(dns_port))

        resolver_obs = ResolverStatusObservation(
            resolver_id=resolver_id,
            address=self._resolver_address,
            source_id=self.source_id,
            observed_at=finished,
            name=self._name,
            port=dns_port,
            accessible=True,
            status=resolver_status,
            blocking=status_info.get("blocking"),
            record_count=dns_record_count,
            search_domains=(self._config.default_domain,) if self._config.default_domain else (),
            provenance="observed",
        )
        observations.insert(0, resolver_obs)

        failed_dns = [k for k in sorted(endpoint_errors) if k in self._DNS_RECORD_ENDPOINTS]
        version_out = (
            redact_secrets(str(status_info.get("version") or ""), redactions) or None
            if status_info.get("version")
            else None
        )
        error_summary = (
            redact_secrets("; ".join(f"{k}: {v}" for k, v in sorted(endpoint_errors.items())), redactions)[:240]
            if endpoint_errors
            else None
        )
        metadata: dict[str, Any] = {
            "instanceId": self._instance_id,
            "url": self._base_url,
            "version": version_out,
            "running": running,
            "blocking": status_info.get("blocking"),
            "rewriteSettings": rewrite_settings,
            "rewriteSettingsSupported": rewrite_settings_supported,
            "rewritesEnabled": rewrites_enabled,
            "warnings": list(self._warnings),
            "endpointErrors": endpoint_errors,
            "capabilityCoverage": {
                key: {
                    "ok": key not in endpoint_errors and (key != "rewrite_settings" or rewrite_settings_supported),
                    "error": endpoint_errors.get(key),
                }
                for key, _ in endpoints
            },
            "dnsRecordCoverage": {
                "complete": not failed_dns,
                "failedEndpoints": failed_dns,
                "validated": True,
            },
        }
        if self._tofu_pinned_at:
            metadata["tlsPinnedAt"] = self._tofu_pinned_at
        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=started,
            finished_at=finished,
            status=batch_status,
            capabilities=self.capabilities,
            error=error_summary,
            observations=tuple(observations),
            metadata=metadata,
        )
