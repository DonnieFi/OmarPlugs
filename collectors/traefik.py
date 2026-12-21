"""Read-only Traefik reverse-proxy provider for Lanarchy 1.0.

Consumes strictly read-only GET endpoints from the Traefik API:
  - ``GET /api/http/routers``
  - ``GET /api/http/services``

Supports Traefik v2 and v3 router ``rule`` expressions (``Host(...)``,
``HostRegexp(...)``, ``Path(...)``, ``PathPrefix(...)``), loadBalancer /
weighted / mirroring / failover service resolution, optional ``0600``
Basic or Bearer authentication, and strict TLS CA/pin verification.

Pure Python 3 standard library only. Zero write/mutation methods.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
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
    parse_upstream_dial,
    read_limited_bytes,
)
from collectors.identity import normalize_fqdn, sanitize_plain_text
from collectors.providers import (
    ObservationBatch,
    ProxyProvider,
    ProxyRouteObservation,
    ProxyUpstream,
    utc_now_iso,
)
from plugin_paths import assert_private_secrets_file

DEFAULT_TRAEFIK_URL = "http://127.0.0.1:8080"
MAX_SERVICE_DEPTH = 8

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_QUOTED_ARG_RE = re.compile(r"`([^`]+)`|\"([^\"]+)\"|'([^']+)'")
_SUPPORTED_MATCHERS = frozenset({"Host", "HostRegexp", "Path", "PathPrefix"})


# ---------------------------------------------------------------------------
# 0600 secrets reader (never leaks tokens/passwords)
# ---------------------------------------------------------------------------


def load_private_secrets(path: Path | str | None) -> dict[str, str]:
    """Read a mode-0600 owner-only regular JSON or dotenv secrets file safely."""
    if not path:
        return {}
    p = Path(path)
    try:
        assert_private_secrets_file(p)
    except PermissionError:
        return {}
    try:
        raw = p.read_text(encoding="utf-8").strip()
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


def _auth_header_from_secrets(secrets: dict[str, str]) -> dict[str, str]:
    token = (
        secrets.get("bearerToken")
        or secrets.get("token")
        or secrets.get("apiToken")
        or secrets.get("TRAEFIK_TOKEN")
        or ""
    ).strip()
    if token:
        return {"Authorization": f"Bearer {token}"}
    user = (secrets.get("username") or secrets.get("TRAEFIK_USER") or "").strip()
    password = secrets.get("password") or secrets.get("TRAEFIK_PASS") or ""
    if user or password:
        raw = f"{user}:{password}".encode("utf-8")
        encoded = base64.b64encode(raw).decode("ascii")
        return {"Authorization": f"Basic {encoded}"}
    return {}


# ---------------------------------------------------------------------------
# Traefik rule & service parsers (pure, deterministic)
# ---------------------------------------------------------------------------


def _extract_quoted_args(arg_blob: str) -> list[str]:
    args: list[str] = []
    for m in _QUOTED_ARG_RE.finditer(arg_blob or ""):
        val = m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else m.group(3))
        if val is not None:
            clean = sanitize_plain_text(val)
            if clean:
                args.append(clean)
    return args


def _parse_rule_matcher_calls(rule: str) -> list[tuple[str, str, bool]]:
    """Parse Traefik rule matcher calls with boolean/negation context.

    Returns ``(matcher_name, raw_arg_blob, negated)`` for every call, including
    unsupported matchers so callers can mark routes unresolved honestly.
    """
    text = rule or ""
    n = len(text)
    calls: list[tuple[str, str, bool]] = []

    def skip_ws(i: int) -> int:
        while i < n and text[i].isspace():
            i += 1
        return i

    def consume_args(i: int) -> tuple[str, int]:
        # ``i`` points at the opening parenthesis.
        depth = 1
        start = i + 1
        j = i + 1
        quote_ch: str | None = None
        while j < n and depth > 0:
            ch = text[j]
            if quote_ch is not None:
                if ch == "\\" and quote_ch != "`" and j + 1 < n:
                    j += 2
                    continue
                if ch == quote_ch:
                    quote_ch = None
            else:
                if ch in ("`", '"', "'"):
                    quote_ch = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        return text[start:j], j + 1
            j += 1
        return text[start:n], n

    def parse_unary(i: int, negated: bool) -> int:
        i = skip_ws(i)
        if i >= n:
            return i
        if text[i] == "!":
            return parse_unary(i + 1, not negated)
        if text[i] == "(":
            j = parse_or(i + 1, negated)
            j = skip_ws(j)
            if j < n and text[j] == ")":
                j += 1
            return j
        m = _IDENT_RE.match(text, i)
        if not m:
            return i + 1
        fn = m.group(0)
        j = skip_ws(m.end())
        if j < n and text[j] == "(":
            arg_blob, after = consume_args(j)
            calls.append((fn, arg_blob, negated))
            return after
        return m.end()

    def parse_and(i: int, negated: bool) -> int:
        i = parse_unary(i, negated)
        while True:
            i = skip_ws(i)
            if text.startswith("&&", i):
                i = parse_unary(skip_ws(i + 2), negated)
            else:
                return i

    def parse_or(i: int, negated: bool) -> int:
        i = parse_and(i, negated)
        while True:
            i = skip_ws(i)
            if text.startswith("||", i):
                i = parse_and(skip_ws(i + 2), negated)
            else:
                return i

    pos = 0
    while pos < n:
        next_pos = parse_or(pos, False)
        pos = next_pos if next_pos > pos else pos + 1
    return calls


def parse_traefik_rule(rule: str) -> dict[str, Any]:
    """Parse a Traefik router ``rule`` expression into normalized hosts, paths, and regexps.

    Tracks boolean/negation context so negated ``Host`` matchers never emit
    positive hosts, and records unsupported matchers for unresolved reasons.
    """
    hosts: list[str] = []
    paths: list[str] = []
    host_regexps: list[str] = []
    negated_hosts: list[str] = []
    unsupported: list[str] = []

    for fn, arg_blob, negated in _parse_rule_matcher_calls(rule):
        args = _extract_quoted_args(arg_blob)
        if fn == "Host":
            if negated:
                for raw_host in args:
                    token = raw_host.strip() or "!Host"
                    if token not in negated_hosts:
                        negated_hosts.append(token)
                if not args and "!Host" not in negated_hosts:
                    negated_hosts.append("!Host")
                continue
            for raw_host in args:
                fqdn = normalize_fqdn(raw_host)
                if fqdn and fqdn not in hosts:
                    hosts.append(fqdn)
        elif fn == "HostRegexp":
            for pat in args:
                if pat not in host_regexps:
                    host_regexps.append(pat)
        elif fn in ("Path", "PathPrefix"):
            if negated:
                continue
            for p in args:
                if p not in paths:
                    paths.append(p)
        elif fn not in _SUPPORTED_MATCHERS:
            if fn not in unsupported:
                unsupported.append(fn)

    return {
        "hosts": tuple(hosts),
        "paths": tuple(paths),
        "hostRegexps": tuple(host_regexps),
        "negatedHosts": tuple(negated_hosts),
        "unsupported": tuple(unsupported),
    }


def _resolve_service_upstreams(
    service_name: str,
    router_provider: str,
    services_by_name: dict[str, dict[str, Any]],
    services_by_bare: dict[str, list[dict[str, Any]]],
    *,
    visited: set[str] | None = None,
    depth: int = 0,
) -> tuple[list[ProxyUpstream], str | None]:
    if depth > MAX_SERVICE_DEPTH:
        return [], f"service_cycle: {service_name}"
    seen = set(visited or ())
    key = service_name.strip()
    if not key:
        return [], "missing_service"

    svc = services_by_name.get(key)
    if svc is None and "@" not in key and router_provider:
        svc = services_by_name.get(f"{key}@{router_provider}")
    if svc is None and "@" not in key:
        cands = services_by_bare.get(key, [])
        if len(cands) == 1:
            svc = cands[0]
    if svc is None:
        return [], f"missing_service: {key}"

    canon_name = str(svc.get("name") or key)
    if canon_name in seen:
        return [], f"service_cycle: {canon_name}"
    seen.add(canon_name)

    upstreams: list[ProxyUpstream] = []
    svc_provider = str(svc.get("provider") or router_provider)

    lb = svc.get("loadBalancer")
    if isinstance(lb, dict):
        servers = lb.get("servers")
        if isinstance(servers, list):
            for srv in servers:
                if not isinstance(srv, dict):
                    continue
                raw_target = srv.get("url") or srv.get("address") or ""
                if not raw_target:
                    continue
                up = parse_upstream_dial(str(raw_target))
                if up.dial and up not in upstreams:
                    upstreams.append(up)

    weighted = svc.get("weighted")
    if isinstance(weighted, dict) and isinstance(weighted.get("services"), list):
        for child in weighted["services"]:
            if isinstance(child, dict) and child.get("name"):
                child_ups, _err = _resolve_service_upstreams(
                    str(child["name"]),
                    svc_provider,
                    services_by_name,
                    services_by_bare,
                    visited=seen,
                    depth=depth + 1,
                )
                for u in child_ups:
                    if u not in upstreams:
                        upstreams.append(u)

    mirroring = svc.get("mirroring")
    if isinstance(mirroring, dict) and mirroring.get("service"):
        child_ups, _err = _resolve_service_upstreams(
            str(mirroring["service"]),
            svc_provider,
            services_by_name,
            services_by_bare,
            visited=seen,
            depth=depth + 1,
        )
        for u in child_ups:
            if u not in upstreams:
                upstreams.append(u)

    failover = svc.get("failover")
    if isinstance(failover, dict):
        for field in ("service", "fallback"):
            if failover.get(field):
                child_ups, _err = _resolve_service_upstreams(
                    str(failover[field]),
                    svc_provider,
                    services_by_name,
                    services_by_bare,
                    visited=seen,
                    depth=depth + 1,
                )
                for u in child_ups:
                    if u not in upstreams:
                        upstreams.append(u)

    if not upstreams:
        return [], f"empty_service_servers: {canon_name}"
    return upstreams, None


def extract_traefik_routes(
    routers: Any,
    services: Any,
    *,
    source_id: str = "proxy:traefik",
    proxy_host_ip: str | None = None,
    include_internal: bool = False,
    observed_at: str | None = None,
) -> list[ProxyRouteObservation]:
    """Convert Traefik ``/api/http/routers`` + ``/api/http/services`` payloads to canonical ``ProxyRouteObservation``s."""
    ts = observed_at or utc_now_iso()
    router_rows = routers if isinstance(routers, list) else []
    service_rows = services if isinstance(services, list) else []

    services_by_name: dict[str, dict[str, Any]] = {}
    services_by_bare: dict[str, list[dict[str, Any]]] = {}
    for svc in service_rows:
        if not isinstance(svc, dict):
            continue
        name = sanitize_plain_text(svc.get("name"))
        if not name:
            continue
        services_by_name[name] = svc
        bare = name.split("@", 1)[0]
        services_by_bare.setdefault(bare, []).append(svc)

    routes: list[ProxyRouteObservation] = []
    seen_ids: set[str] = set()

    for router in router_rows:
        if not isinstance(router, dict):
            continue
        status = sanitize_plain_text(router.get("status")).lower()
        if status == "disabled":
            continue
        rname = sanitize_plain_text(router.get("name"))
        service_ref = sanitize_plain_text(router.get("service"))
        provider = sanitize_plain_text(router.get("provider"))
        if not include_internal and (
            provider == "internal"
            or rname.endswith("@internal")
            or service_ref.endswith("@internal")
        ):
            continue

        rule = sanitize_plain_text(router.get("rule"))
        parsed_rule = parse_traefik_rule(rule)
        hosts: tuple[str, ...] = parsed_rule["hosts"]
        paths: tuple[str, ...] = parsed_rule["paths"]
        host_regexps: tuple[str, ...] = parsed_rule["hostRegexps"]
        negated_hosts: tuple[str, ...] = parsed_rule["negatedHosts"]
        unsupported: tuple[str, ...] = parsed_rule["unsupported"]

        upstreams, svc_err = _resolve_service_upstreams(
            service_ref,
            provider,
            services_by_name,
            services_by_bare,
        )

        reasons: list[str] = []
        if host_regexps:
            reasons.append(f"host_regexp: {', '.join(host_regexps)} (router {rname or '<unnamed>'})")
        if negated_hosts:
            reasons.append(
                f"negated_host: {', '.join(negated_hosts)} (router {rname or '<unnamed>'})"
            )
        if unsupported:
            reasons.append(
                f"unsupported_matcher: {', '.join(unsupported)} (router {rname or '<unnamed>'})"
            )
        if svc_err:
            reasons.append(svc_err)
        unresolved = "; ".join(reasons) if reasons else None

        digest = hashlib.sha256(f"{source_id}|{rname}|{rule}|{service_ref}".encode("utf-8")).hexdigest()[:12]
        rid = f"route:traefik:{digest}"
        if rid in seen_ids:
            continue
        seen_ids.add(rid)

        routes.append(
            ProxyRouteObservation(
                route_id=rid,
                source_id=source_id,
                observed_at=ts,
                host_patterns=hosts,
                path_patterns=paths,
                upstreams=tuple(upstreams),
                proxy_host_ip=proxy_host_ip,
                unresolved=unresolved,
                provenance="configured",
            )
        )

    return routes


# ---------------------------------------------------------------------------
# TraefikProxyProvider (ProxyProvider)
# ---------------------------------------------------------------------------


class TraefikProxyProvider(ProxyProvider):
    """Strictly read-only Traefik HTTP API ``ProxyProvider``."""

    def __init__(
        self,
        *,
        url: str = DEFAULT_TRAEFIK_URL,
        source_id: str = "proxy:traefik",
        proxy_host_ip: str | None = None,
        secrets_path: Path | str | None = None,
        ca_file: str | None = None,
        fingerprint: str | None = None,
        include_internal: bool = False,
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
        self._include_internal = bool(include_internal)
        self._allow_insecure_http_auth = bool(allow_insecure_http_auth)
        self._timeout_s = float(timeout_s)
        self._json_getter = json_getter

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def capabilities(self) -> tuple[str, ...]:
        return ("http_routes", "traefik_rules", "service_loadbalancers", "read_only")

    def _build_headers(self) -> tuple[dict[str, str], bool]:
        headers = {"Accept": "application/json"}
        secrets = load_private_secrets(self._secrets_path)
        if not secrets:
            env_token = os.environ.get("TRAEFIK_TOKEN", "").strip()
            env_user = os.environ.get("TRAEFIK_USER", "").strip()
            env_pass = os.environ.get("TRAEFIK_PASS", "")
            if env_token:
                secrets["token"] = env_token
            elif env_user or env_pass:
                secrets["username"] = env_user
                secrets["password"] = env_pass
        auth = _auth_header_from_secrets(secrets)
        headers.update(auth)
        return headers, bool(auth)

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

    def _check_credential_transport(self, has_auth: bool) -> str | None:
        parsed = urlparse(self._url)
        if (
            has_auth
            and parsed.scheme == "http"
            and not is_loopback_host(parsed.hostname)
            and not self._allow_insecure_http_auth
        ):
            return (
                f"Refusing to send Traefik credentials over non-loopback plain HTTP ({self._url}); "
                "use HTTPS with CA/pin verification or loopback."
            )
        return None

    def probe(self) -> dict[str, Any]:
        headers, has_auth = self._build_headers()
        refusal = self._check_credential_transport(has_auth)
        if refusal:
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "capabilities": list(self.capabilities),
                "error": refusal,
            }
        try:
            self._get_json("/api/http/routers", headers)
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
                "error": f"{type(exc).__name__}: {exc}"[:200],
            }

    def collect(self) -> ObservationBatch:
        started = utc_now_iso()
        headers, has_auth = self._build_headers()
        refusal = self._check_credential_transport(has_auth)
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
            routers = self._get_json("/api/http/routers", headers)
            services = self._get_json("/api/http/services", headers)
        except urllib.error.HTTPError as exc:
            st = "auth_failed" if exc.code in (401, 403) else ("rate_limited" if exc.code == 429 else "unreachable")
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status=st,
                capabilities=self.capabilities,
                error=f"Traefik HTTP {exc.code}",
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
                error=f"{type(exc).__name__}: {exc}"[:240],
                observations=(),
            )

        finished = utc_now_iso()
        routes = extract_traefik_routes(
            routers,
            services,
            source_id=self.source_id,
            proxy_host_ip=self._proxy_host_ip,
            include_internal=self._include_internal,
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
            metadata={
                "routersCount": len(routers) if isinstance(routers, list) else 0,
                "servicesCount": len(services) if isinstance(services, list) else 0,
            },
        )
