"""Read-only Nginx Proxy Manager (NPM) and Static JSON ProxyProvider adapters.

Provides:
  - ``NpmProxyProvider``: strictly read-only ``GET /api/nginx/proxy-hosts``
    with mode-0600 token/session secrets and strict TLS CA/pin verification.
  - ``StaticProxyProvider``: loads read-only JSON route declarations for custom
    Nginx, HAProxy, Envoy, or manual homelab reverse-proxy setups.

Both emit identical canonical ``ProxyRouteObservation`` objects compatible with
Caddy and Traefik. Pure Python 3 standard library only.
"""
from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from collectors.caddy import (
    DEFAULT_TIMEOUT_S,
    MAX_RESPONSE_BYTES,
    build_no_redirect_opener,
    build_verified_opener,
    is_loopback_host,
    is_placeholder_value,
    parse_upstream_dial,
    read_limited_bytes,
)
from collectors.identity import normalize_fqdn, normalize_ip, sanitize_plain_text
from collectors.providers import (
    ObservationBatch,
    ProxyProvider,
    ProxyRouteObservation,
    ProxyUpstream,
    sanitize_provider_error,
    utc_now_iso,
)
from collectors.traefik import load_private_secrets

DEFAULT_NPM_URL = "http://127.0.0.1:81"


# ---------------------------------------------------------------------------
# Nginx Proxy Manager pure parsers
# ---------------------------------------------------------------------------


def _is_enabled(val: Any) -> bool:
    if val is None:
        return True
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    s = sanitize_plain_text(val).lower()
    if s in ("0", "false", "no", "off", "disabled"):
        return False
    return True


def _build_npm_upstream(scheme_raw: Any, host_raw: Any, port_raw: Any) -> ProxyUpstream | None:
    host_str = sanitize_plain_text(host_raw)
    if not host_str:
        return None
    scheme = sanitize_plain_text(scheme_raw).lower() or None
    if scheme not in ("http", "https", "ws", "wss", "h2c", None):
        scheme = None
    port: int | None = None
    if port_raw is not None and str(port_raw).strip().isdigit():
        port = int(str(port_raw).strip())
    nip = normalize_ip(host_str)
    norm_host = nip.ip if nip else (normalize_fqdn(host_str) or host_str)
    if port is not None:
        dial = f"[{norm_host}]:{port}" if ":" in norm_host else f"{norm_host}:{port}"
    else:
        dial = norm_host
    return ProxyUpstream(dial=dial, host=norm_host, port=port, scheme=scheme)


def extract_npm_routes(
    payload: Any,
    *,
    source_id: str = "proxy:npm",
    proxy_host_ip: str | None = None,
    include_disabled: bool = False,
    observed_at: str | None = None,
) -> tuple[list[ProxyRouteObservation], dict[str, Any]]:
    """Parse NPM ``GET /api/nginx/proxy-hosts`` response into canonical ``ProxyRouteObservation``s.

    Returns ``(routes, stats_metadata)``.
    Disabled proxy hosts (``enabled: 0`` or ``enabled: false``) are cleanly skipped
    by default (counted in ``stats_metadata['disabledSkipped']``), or included with
    ``unresolved='disabled'`` and recorded in ``hostStates`` when ``include_disabled=True``.
    """
    ts = observed_at or utc_now_iso()
    rows = payload if isinstance(payload, list) else (
        payload.get("data", []) if isinstance(payload, dict) and isinstance(payload.get("data"), list) else []
    )

    routes: list[ProxyRouteObservation] = []
    disabled_skipped = 0
    host_states: dict[str, bool] = {}

    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        npm_id = str(row.get("id") if row.get("id") is not None else idx)
        enabled = _is_enabled(row.get("enabled", True))
        host_states[f"route:npm:{npm_id}"] = enabled
        if not enabled and not include_disabled:
            disabled_skipped += 1
            continue

        raw_domains = row.get("domain_names")
        domains: list[str] = []
        if isinstance(raw_domains, list):
            for d in raw_domains:
                fqdn = normalize_fqdn(d)
                if fqdn and fqdn not in domains:
                    domains.append(fqdn)

        placeholder_hosts: list[str] = []
        raw_fwd_host = row.get("forward_host")
        if is_placeholder_value(raw_fwd_host):
            placeholder_hosts.append(sanitize_plain_text(raw_fwd_host) or str(raw_fwd_host))
            upstream = None
        else:
            upstream = _build_npm_upstream(
                row.get("forward_scheme"),
                raw_fwd_host,
                row.get("forward_port"),
            )
        upstreams = (upstream,) if upstream is not None else ()
        reasons: list[str] = []
        if not enabled:
            reasons.append("disabled")
        if not domains:
            reasons.append("missing_domains")
        if placeholder_hosts:
            reasons.append(f"placeholder_upstream: {', '.join(placeholder_hosts)}")
        elif not upstreams:
            reasons.append("missing_forward_host")
        unresolved = "; ".join(reasons) if reasons else None

        routes.append(
            ProxyRouteObservation(
                route_id=f"route:npm:{npm_id}",
                source_id=source_id,
                observed_at=ts,
                host_patterns=tuple(domains),
                path_patterns=(),
                upstreams=upstreams,
                proxy_host_ip=proxy_host_ip,
                unresolved=unresolved,
                provenance="configured",
            )
        )

        # Optional NPM custom location overrides on the same proxy host
        locations = row.get("locations")
        if isinstance(locations, list):
            for l_idx, loc in enumerate(locations):
                if not isinstance(loc, dict):
                    continue
                loc_path = sanitize_plain_text(loc.get("path"))
                loc_reasons: list[str] = []
                if not enabled:
                    loc_reasons.append("disabled")
                if not domains:
                    loc_reasons.append("missing_domains")
                raw_loc_host = loc.get("forward_host")
                loc_placeholder = is_placeholder_value(raw_loc_host)
                if loc_placeholder:
                    loc_reasons.append(
                        f"placeholder_upstream: {sanitize_plain_text(raw_loc_host) or str(raw_loc_host)}"
                    )
                    loc_up = None
                else:
                    loc_up = _build_npm_upstream(
                        loc.get("forward_scheme") or row.get("forward_scheme"),
                        raw_loc_host,
                        loc.get("forward_port"),
                    )
                if not loc_path or (loc_up is None and not loc_placeholder):
                    continue
                routes.append(
                    ProxyRouteObservation(
                        route_id=f"route:npm:{npm_id}:loc{l_idx}",
                        source_id=source_id,
                        observed_at=ts,
                        host_patterns=tuple(domains),
                        path_patterns=(loc_path,),
                        upstreams=(loc_up,) if loc_up is not None else (),
                        proxy_host_ip=proxy_host_ip,
                        unresolved="; ".join(loc_reasons) if loc_reasons else None,
                        provenance="configured",
                    )
                )

    stats = {
        "totalHosts": len(rows),
        "disabledSkipped": disabled_skipped,
        "hostStates": host_states,
    }
    return routes, stats


# ---------------------------------------------------------------------------
# NpmProxyProvider (ProxyProvider)
# ---------------------------------------------------------------------------


class NpmProxyProvider(ProxyProvider):
    """Strictly read-only Nginx Proxy Manager ``ProxyProvider`` (GET-only)."""

    def __init__(
        self,
        *,
        url: str = DEFAULT_NPM_URL,
        source_id: str = "proxy:npm",
        proxy_host_ip: str | None = None,
        secrets_path: Path | str | None = None,
        ca_file: str | None = None,
        fingerprint: str | None = None,
        include_disabled: bool = False,
        allow_insecure_http_auth: bool = False,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        json_getter: Callable[[str, dict[str, str], float], Any] | None = None,
    ) -> None:
        self._url = str(url).strip().rstrip("/")
        self._source_id = source_id
        self._proxy_host_ip = proxy_host_ip
        self._secrets_path = Path(secrets_path) if secrets_path else None
        self._ca_file = ca_file
        self._fingerprint = fingerprint
        self._include_disabled = bool(include_disabled)
        self._allow_insecure_http_auth = bool(allow_insecure_http_auth)
        self._timeout_s = float(timeout_s)
        self._json_getter = json_getter

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def capabilities(self) -> tuple[str, ...]:
        return ("http_routes", "npm_proxy_hosts", "read_only")

    def _build_headers(self) -> tuple[dict[str, str], bool]:
        headers = {"Accept": "application/json"}
        secrets = load_private_secrets(self._secrets_path)
        token = (
            secrets.get("token")
            or secrets.get("bearerToken")
            or secrets.get("jwt")
            or secrets.get("NPM_TOKEN")
            or os.environ.get("NPM_TOKEN")
            or ""
        ).strip()
        cookie = (secrets.get("cookie") or secrets.get("session") or "").strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"
            return headers, True
        if cookie:
            headers["Cookie"] = cookie
            return headers, True
        return headers, False

    def _check_transport(self, has_auth: bool) -> str | None:
        parsed = urlparse(self._url)
        if (
            has_auth
            and parsed.scheme == "http"
            and not is_loopback_host(parsed.hostname)
            and not self._allow_insecure_http_auth
        ):
            return (
                "Refusing to send NPM token over non-loopback plain HTTP; "
                "use HTTPS with CA/pin verification or loopback."
            )
        return None

    def _get_json(self, path: str, headers: dict[str, str]) -> Any:
        full_url = f"{self._url}{path}"
        if self._json_getter is not None:
            return self._json_getter(full_url, headers, self._timeout_s)
        req = urllib.request.Request(full_url, headers=headers, method="GET")
        parsed = urlparse(full_url)
        if parsed.scheme == "https":
            opener = build_verified_opener(
                full_url,
                ca_file=self._ca_file,
                fingerprint=self._fingerprint,
            )
            with opener.open(req, timeout=self._timeout_s) as resp:
                raw = read_limited_bytes(resp, max_bytes=MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
        else:
            with build_no_redirect_opener().open(req, timeout=self._timeout_s) as resp:
                raw = read_limited_bytes(resp, max_bytes=MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
        return json.loads(raw) if raw else []

    def probe(self) -> dict[str, Any]:
        headers, has_auth = self._build_headers()
        if not has_auth and self._json_getter is None:
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "capabilities": list(self.capabilities),
                "error": "No mode-0600 NPM token configured",
            }
        refusal = self._check_transport(has_auth)
        if refusal:
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "capabilities": list(self.capabilities),
                "error": refusal,
            }
        try:
            self._get_json("/api/nginx/proxy-hosts", headers)
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": True,
                "capabilities": list(self.capabilities),
            }
        except Exception as exc:
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "capabilities": list(self.capabilities),
                "error": sanitize_provider_error(exc),
            }

    def collect(self) -> ObservationBatch:
        started = utc_now_iso()
        headers, has_auth = self._build_headers()
        if not has_auth and self._json_getter is None:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="disabled",
                capabilities=self.capabilities,
                error="No mode-0600 NPM token configured",
                observations=(),
            )
        refusal = self._check_transport(has_auth)
        if refusal:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="disabled",
                capabilities=self.capabilities,
                error=refusal,
                observations=(),
            )

        try:
            payload = self._get_json("/api/nginx/proxy-hosts", headers)
        except urllib.error.HTTPError as exc:
            st = "auth_failed" if exc.code in (401, 403) else ("rate_limited" if exc.code == 429 else "unreachable")
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status=st,
                capabilities=self.capabilities,
                error=f"NPM HTTP {exc.code}",
                observations=(),
            )
        except Exception as exc:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="unreachable",
                capabilities=self.capabilities,
                error=sanitize_provider_error(exc),
                observations=(),
            )

        finished = utc_now_iso()
        routes, stats = extract_npm_routes(
            payload,
            source_id=self.source_id,
            proxy_host_ip=self._proxy_host_ip,
            include_disabled=self._include_disabled,
            observed_at=finished,
        )
        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=started,
            finished_at=finished,
            status="ok",
            capabilities=self.capabilities,
            observations=tuple(routes),
            metadata=stats,
        )


# ---------------------------------------------------------------------------
# StaticProxyProvider (Generic JSON route declarations for Nginx/HAProxy/manual)
# ---------------------------------------------------------------------------


def _as_str_list(val: Any) -> list[str]:
    if isinstance(val, str):
        clean = sanitize_plain_text(val)
        return [clean] if clean else []
    if isinstance(val, list):
        return [c for item in val if (c := sanitize_plain_text(item))]
    return []


def extract_static_routes(
    payload: Any,
    *,
    source_id: str = "proxy:static",
    default_proxy_host_ip: str | None = None,
    include_disabled: bool = False,
    observed_at: str | None = None,
) -> list[ProxyRouteObservation]:
    """Parse a static JSON proxy-route declaration into canonical ``ProxyRouteObservation``s."""
    ts = observed_at or utc_now_iso()
    top_proxy_ip = default_proxy_host_ip
    if isinstance(payload, dict):
        if payload.get("proxyHostIp") and not top_proxy_ip:
            top_proxy_ip = sanitize_plain_text(payload["proxyHostIp"]) or None
        raw_routes = payload.get("routes")
        if not isinstance(raw_routes, list):
            raw_routes = []
    elif isinstance(payload, list):
        raw_routes = payload
    else:
        return []

    routes: list[ProxyRouteObservation] = []
    seen_ids: set[str] = set()

    for idx, entry in enumerate(raw_routes):
        if not isinstance(entry, dict):
            continue
        enabled = _is_enabled(entry.get("enabled", True))
        if not enabled and not include_disabled:
            continue

        raw_hosts = (
            _as_str_list(entry.get("hostPatterns"))
            or _as_str_list(entry.get("hosts"))
            or _as_str_list(entry.get("domain_names"))
            or _as_str_list(entry.get("host"))
        )
        hosts: list[str] = []
        for h in raw_hosts:
            fqdn = normalize_fqdn(h)
            if fqdn and fqdn not in hosts:
                hosts.append(fqdn)

        paths = tuple(
            dict.fromkeys(
                _as_str_list(entry.get("pathPatterns"))
                or _as_str_list(entry.get("paths"))
                or _as_str_list(entry.get("path"))
            )
        )

        upstreams: list[ProxyUpstream] = []
        placeholder_dials: list[str] = []
        has_dynamic = bool(entry.get("dynamic_upstreams") or entry.get("dynamicUpstreams"))

        def _add_dial(raw_dial: str, default_scheme: str | None = None) -> None:
            if is_placeholder_value(raw_dial):
                clean = sanitize_plain_text(raw_dial) or raw_dial
                if clean not in placeholder_dials:
                    placeholder_dials.append(clean)
                return
            up = parse_upstream_dial(raw_dial, default_scheme=default_scheme)
            if up.dial:
                upstreams.append(up)

        raw_ups = entry.get("upstreams")
        if isinstance(raw_ups, list):
            for item in raw_ups:
                if isinstance(item, str):
                    _add_dial(item)
                elif isinstance(item, dict):
                    if item.get("dial"):
                        _add_dial(
                            str(item["dial"]),
                            default_scheme=sanitize_plain_text(item.get("scheme")) or None,
                        )
                    else:
                        raw_host = item.get("host")
                        if is_placeholder_value(raw_host):
                            clean = sanitize_plain_text(raw_host) or str(raw_host)
                            if clean not in placeholder_dials:
                                placeholder_dials.append(clean)
                            continue
                        up = _build_npm_upstream(item.get("scheme"), raw_host, item.get("port"))
                        if up is not None:
                            upstreams.append(up)
        else:
            for shorthand in ("target", "backend", "upstream", "dial"):
                val = entry.get(shorthand)
                if val:
                    for item in _as_str_list(val):
                        _add_dial(item)
                    break

        proxy_ip = sanitize_plain_text(entry.get("proxyHostIp")) or top_proxy_ip
        explicit_id = sanitize_plain_text(entry.get("id"))
        if explicit_id:
            rid = explicit_id
        else:
            dials = ",".join(u.dial for u in upstreams)
            digest = hashlib.sha256(
                f"{source_id}|{idx}|{','.join(hosts)}|{','.join(paths)}|{dials}".encode("utf-8")
            ).hexdigest()[:12]
            rid = f"route:static:{digest}"

        if rid in seen_ids:
            continue
        seen_ids.add(rid)

        reasons: list[str] = []
        if not enabled:
            reasons.append("disabled")
        if has_dynamic:
            reasons.append("dynamic_upstreams")
        if placeholder_dials:
            reasons.append(f"placeholder_upstream: {', '.join(placeholder_dials)}")
        if not upstreams and not has_dynamic and not placeholder_dials:
            reasons.append("no_upstreams")
        unresolved = "; ".join(reasons) if reasons else None

        routes.append(
            ProxyRouteObservation(
                route_id=rid,
                source_id=source_id,
                observed_at=ts,
                host_patterns=tuple(hosts),
                path_patterns=paths,
                upstreams=tuple(upstreams),
                proxy_host_ip=proxy_ip,
                unresolved=unresolved,
                provenance="configured",
            )
        )

    return routes


class StaticProxyProvider(ProxyProvider):
    """Read-only JSON/config route provider for custom Nginx, HAProxy, or manual setups."""

    def __init__(
        self,
        *,
        config_path: Path | str | None = None,
        routes_data: dict[str, Any] | list[dict[str, Any]] | None = None,
        source_id: str = "proxy:static",
        proxy_host_ip: str | None = None,
        include_disabled: bool = False,
    ) -> None:
        self._config_path = Path(config_path) if config_path else None
        self._routes_data = routes_data
        self._source_id = source_id
        self._proxy_host_ip = proxy_host_ip
        self._include_disabled = bool(include_disabled)

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def capabilities(self) -> tuple[str, ...]:
        return ("http_routes", "static_config", "read_only")

    def probe(self) -> dict[str, Any]:
        if self._routes_data is not None:
            available = True
            error = None
        elif self._config_path is not None and self._config_path.is_file():
            available = True
            error = None
        else:
            available = False
            error = (
                f"Static proxy routes file not found: {self._config_path}"
                if self._config_path
                else "No static proxy routes configured"
            )
        return {
            "sourceId": self.source_id,
            "providerKind": self.provider_kind,
            "available": available,
            "capabilities": list(self.capabilities),
            "error": error,
        }

    def collect(self) -> ObservationBatch:
        started = utc_now_iso()
        if self._routes_data is not None:
            payload: Any = self._routes_data
        elif self._config_path is None or not self._config_path.is_file():
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="disabled",
                capabilities=self.capabilities,
                error=(
                    f"Static proxy routes file not found: {self._config_path}"
                    if self._config_path
                    else "No static proxy routes configured"
                ),
                observations=(),
            )
        else:
            try:
                raw_bytes = self._config_path.read_bytes()
            except OSError:
                return ObservationBatch(
                    source_id=self.source_id,
                    provider_kind=self.provider_kind,
                    started_at=started,
                    finished_at=utc_now_iso(),
                    status="unreachable",
                    capabilities=self.capabilities,
                    error="static_config_read_failed",
                    observations=(),
                )
            if len(raw_bytes) > MAX_RESPONSE_BYTES:
                return ObservationBatch(
                    source_id=self.source_id,
                    provider_kind=self.provider_kind,
                    started_at=started,
                    finished_at=utc_now_iso(),
                    status="unreachable",
                    capabilities=self.capabilities,
                    error="static_config_too_large",
                    observations=(),
                )
            try:
                payload = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return ObservationBatch(
                    source_id=self.source_id,
                    provider_kind=self.provider_kind,
                    started_at=started,
                    finished_at=utc_now_iso(),
                    status="unreachable",
                    capabilities=self.capabilities,
                    error="invalid_static_json",
                    observations=(),
                )

        finished = utc_now_iso()
        routes = extract_static_routes(
            payload,
            source_id=self.source_id,
            default_proxy_host_ip=self._proxy_host_ip,
            include_disabled=self._include_disabled,
            observed_at=finished,
        )
        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=started,
            finished_at=finished,
            status="ok",
            capabilities=self.capabilities,
            observations=tuple(routes),
        )
