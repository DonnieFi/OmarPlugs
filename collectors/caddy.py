"""Read-only Caddy reverse-proxy provider and proxy-graph helpers for Lanarchy 1.0.

Strictly read-only (GET-only / file-read / restricted BatchMode SSH read).
Never invokes Caddy admin mutation endpoints (/load, /stop, PATCH, POST, PUT,
DELETE) and refuses non-loopback plain HTTP admin URLs by default so users are
never encouraged to expose Caddy's unauthenticated :2019 admin API on the LAN.

Supported read-only sources:
  - Loopback HTTP:    ``http://127.0.0.1:2019/config/`` (or localhost / [::1])
  - Unix socket:      ``unix:///run/caddy/admin.sock`` (HTTP over AF_UNIX)
  - Exported JSON:    ``file:///path/to/caddy.json`` or local file path
  - BatchMode SSH:    ``ssh://user@host`` (reads exported JSON or loopback curl)
  - Verified HTTPS:   ``https://...`` with strict CA or SHA-256 leaf pin

Pure Python 3 standard library only.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence
from urllib.parse import urlparse

from collectors.identity import (
    normalize_fqdn,
    normalize_ip,
    sanitize_plain_text,
    short_dns_label,
)
from collectors.providers import (
    DnsRecordObservation,
    ObservationBatch,
    ProxyProvider,
    ProxyRouteObservation,
    ProxyUpstream,
    sanitize_provider_error,
    utc_now_iso,
)

DEFAULT_CADDY_ADMIN_URL = "http://127.0.0.1:2019"
DEFAULT_TIMEOUT_S = 4.0
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_SUBROUTE_DEPTH = 32
MAX_CNAME_DEPTH = 8

_PLACEHOLDER_RE = re.compile(r"\{[^{}]+\}")
_SUPPORTED_CADDY_MATCHER_KEYS = frozenset({"host", "path", "path_regexp"})
_CADDY_VERSION_RE = re.compile(r"\bcaddy(?:/|\s+v?)(\d+)\.(\d+)\.(\d+)", re.I)
_SAFE_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9._-]+(?:@[A-Za-z0-9._:-]+)?$")
_SAFE_REMOTE_PATH_RE = re.compile(r"^[A-Za-z0-9_./-]+$")

CommandRunner = Callable[[list[str], float], tuple[int, str, str]]


# ---------------------------------------------------------------------------
# Single-label RFC 4592 wildcard & upstream dial helpers
# ---------------------------------------------------------------------------


def is_placeholder_value(value: object) -> bool:
    """True when a Caddy config string contains runtime placeholders like ``{env.DOMAIN}``."""
    return bool(_PLACEHOLDER_RE.search(str(value or "")))


def match_host_pattern(pattern: str, fqdn: str) -> bool:
    """Match a Caddy/DNS host pattern against a concrete FQDN using RFC 4592 rules.

    Single-label wildcard semantics:
      - ``*.lan`` matches ``git.lan`` -> ``True``
      - ``*.lan`` NEVER matches ``a.b.lan`` (multi-label) -> ``False``
      - ``*.lan`` NEVER matches ``lan`` (apex) -> ``False``
      - Exact patterns match case-insensitively after stripping trailing dots.
      - Placeholders (``{env.DOMAIN}``) never match.
    """
    if is_placeholder_value(pattern) or is_placeholder_value(fqdn):
        return False
    norm_pat = normalize_fqdn(pattern)
    norm_fqdn = normalize_fqdn(fqdn)
    if not norm_pat or not norm_fqdn:
        return False
    if "*" in norm_fqdn:
        return False
    if norm_pat.startswith("*."):
        suffix = norm_pat[2:]
        if not suffix or "*" in suffix:
            return False
        dot_suffix = "." + suffix
        if not norm_fqdn.endswith(dot_suffix):
            return False
        prefix = norm_fqdn[: -len(dot_suffix)]
        return bool(prefix) and "." not in prefix
    if "*" in norm_pat:
        return False
    return norm_pat == norm_fqdn


def _intersect_host_patterns(
    outer: tuple[str, ...],
    inner: tuple[str, ...],
) -> tuple[str, ...]:
    """Narrow inherited outer host patterns with inner matcher patterns.

    Examples:
      - outer ``('*.lan',)`` + inner ``('git.lan',)`` -> ``('git.lan',)``
      - outer ``('*.lan',)`` + inner ``('a.b.lan',)`` -> ``()`` (RFC 4592 single-label!)
      - outer ``('git.lan', 'docs.lan')`` + inner ``('*.lan',)`` -> ``('git.lan', 'docs.lan')``
      - outer ``()`` + inner ``('git.lan',)`` -> ``('git.lan',)``
      - outer ``('git.lan',)`` + inner ``()`` -> ``('git.lan',)``
    """
    if not outer:
        return inner
    if not inner:
        return outer

    narrowed: list[str] = []
    for cand in inner:
        if cand in outer:
            if cand not in narrowed:
                narrowed.append(cand)
            continue
        if cand.startswith("*."):
            for out_pat in outer:
                if out_pat == cand:
                    if out_pat not in narrowed:
                        narrowed.append(out_pat)
                elif not out_pat.startswith("*.") and match_host_pattern(cand, out_pat):
                    if out_pat not in narrowed:
                        narrowed.append(out_pat)
        else:
            if any(match_host_pattern(out_pat, cand) for out_pat in outer):
                if cand not in narrowed:
                    narrowed.append(cand)
    return tuple(narrowed)


def parse_upstream_dial(dial: str, *, default_scheme: str | None = None) -> ProxyUpstream:
    """Normalize a reverse-proxy upstream dial or URL into a ``ProxyUpstream``.

    Handles:
      - ``192.168.1.30:2283``
      - ``[::1]:8080`` / ``[fd00::10]:8096``
      - ``grafana.lan:3000``
      - ``http://192.168.1.30:2283`` / ``https://nas.lan`` / ``h2c://app.lan:9000``
      - ``tcp/192.168.1.30:8080``
      - ``unix//run/app.sock`` / ``unix:/run/app.sock``
    """
    raw = sanitize_plain_text(dial)
    if not raw:
        return ProxyUpstream(dial="", host=None, port=None, scheme=default_scheme)
    if is_placeholder_value(raw):
        scheme = default_scheme
        if "://" in raw:
            try:
                scheme = urlparse(raw).scheme.lower() or default_scheme
            except ValueError:
                scheme = default_scheme
        return ProxyUpstream(dial=raw, host=None, port=None, scheme=scheme)

    lower = raw.lower()
    if lower.startswith("unix/") or lower.startswith("unix:"):
        return ProxyUpstream(dial=raw, host=None, port=None, scheme="unix")

    scheme: str | None = default_scheme
    target = raw

    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme:
            scheme = parsed.scheme.lower()
        host_part = parsed.hostname
        port: int | None = None
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port is None and scheme in ("http", "ws"):
            port = 80
        elif port is None and scheme in ("https", "wss"):
            port = 443
        norm_host: str | None = None
        if host_part:
            nip = normalize_ip(host_part)
            norm_host = nip.ip if nip else (normalize_fqdn(host_part) or host_part)
        if norm_host and port is not None:
            canon_dial = f"[{norm_host}]:{port}" if ":" in norm_host else f"{norm_host}:{port}"
        else:
            canon_dial = norm_host or raw
        return ProxyUpstream(dial=canon_dial, host=norm_host, port=port, scheme=scheme)

    # Strip Caddy network prefix like "tcp/host:port" or "tcp4/host:port"
    for prefix in ("tcp/", "tcp4/", "tcp6/"):
        if lower.startswith(prefix):
            target = raw[len(prefix) :]
            break

    host_str: str | None = None
    port_val: int | None = None

    if target.startswith("["):
        end = target.find("]")
        if end > 0:
            host_str = target[1:end]
            rest = target[end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                port_val = int(rest[1:])
    elif target.count(":") == 1:
        h, p = target.rsplit(":", 1)
        host_str = h
        if p.isdigit():
            port_val = int(p)
        else:
            # Non-numeric port (e.g. placeholder or named port) — keep raw host only if clean
            host_str = h if not is_placeholder_value(h) else None
    else:
        # Bare IPv6 or bare host without port
        nip = normalize_ip(target)
        if nip:
            host_str = nip.ip
        else:
            host_str = target

    norm_host = None
    if host_str and not is_placeholder_value(host_str):
        nip = normalize_ip(host_str)
        norm_host = nip.ip if nip else (normalize_fqdn(host_str) or host_str)

    return ProxyUpstream(dial=raw, host=norm_host, port=port_val, scheme=scheme)


# ---------------------------------------------------------------------------
# Caddy config recursive route extractor (pure, deterministic)
# ---------------------------------------------------------------------------


def _normalize_matcher_hosts(raw_hosts: Any) -> tuple[tuple[str, ...], list[str]]:
    """Split a Caddy matcher ``host`` array into normalized patterns + placeholder tokens."""
    if not isinstance(raw_hosts, list):
        return (), []
    patterns: list[str] = []
    placeholders: list[str] = []
    for item in raw_hosts:
        text = sanitize_plain_text(item)
        if not text:
            continue
        if is_placeholder_value(text):
            placeholders.append(text)
            continue
        fqdn = normalize_fqdn(text)
        if fqdn and fqdn not in patterns:
            patterns.append(fqdn)
    return tuple(patterns), placeholders


def _normalize_matcher_paths(raw_set: dict[str, Any]) -> tuple[str, ...]:
    paths: list[str] = []
    raw_paths = raw_set.get("path")
    if isinstance(raw_paths, list):
        for p in raw_paths:
            clean = sanitize_plain_text(p)
            if clean and clean not in paths:
                paths.append(clean)
    path_re = raw_set.get("path_regexp")
    if isinstance(path_re, dict) and path_re.get("pattern"):
        clean = sanitize_plain_text(path_re["pattern"])
        if clean:
            tok = f"~{clean}"
            if tok not in paths:
                paths.append(tok)
    return tuple(paths)


def _route_id(source_id: str, server_name: str, key: str) -> str:
    digest = hashlib.sha256(f"{source_id}|{server_name}|{key}".encode("utf-8")).hexdigest()[:12]
    return f"route:caddy:{digest}"


def _extract_servers_map(config: Any) -> dict[str, Any]:
    if not isinstance(config, dict):
        return {}
    apps = config.get("apps")
    if isinstance(apps, dict):
        http_app = apps.get("http")
        if isinstance(http_app, dict) and isinstance(http_app.get("servers"), dict):
            return http_app["servers"]
    if isinstance(config.get("servers"), dict):
        return config["servers"]
    # Direct servers dict (output of GET /config/apps/http/servers)
    if config and all(isinstance(v, dict) and ("routes" in v or "listen" in v) for v in config.values()):
        return config
    return {}


def extract_caddy_routes(
    config: dict[str, Any],
    *,
    source_id: str = "proxy:caddy",
    proxy_host_ip: str | None = None,
    observed_at: str | None = None,
) -> list[ProxyRouteObservation]:
    """Recursively extract canonical ``ProxyRouteObservation`` objects from Caddy JSON.

    Rules enforced:
      - Walks ``apps.http.servers.*.routes`` recursively.
      - Carries ``match[].host[]`` and path context into nested ``handler == 'subroute'``.
      - Narrows outer wildcards with inner host matchers (e.g. ``*.lan`` + ``git.lan`` -> ``git.lan``)
        using single-label RFC 4592 wildcard semantics.
      - Marks placeholder hosts/upstreams (``{env.DOMAIN}``) and ``dynamic_upstreams``
        as ``unresolved`` instead of emitting fake hostnames.
    """
    ts = observed_at or utc_now_iso()
    servers = _extract_servers_map(config)
    routes_out: list[ProxyRouteObservation] = []
    seen_ids: set[str] = set()

    def _emit(
        server_name: str,
        hosts: tuple[str, ...],
        paths: tuple[str, ...],
        upstreams: tuple[ProxyUpstream, ...],
        unresolved: str | None,
        trail: str,
    ) -> None:
        dials = ",".join(u.dial for u in upstreams)
        key = f"{trail}|{','.join(hosts)}|{','.join(paths)}|{dials}|{unresolved or ''}"
        rid = _route_id(source_id, server_name, key)
        if rid in seen_ids:
            return
        seen_ids.add(rid)
        routes_out.append(
            ProxyRouteObservation(
                route_id=rid,
                source_id=source_id,
                observed_at=ts,
                host_patterns=hosts,
                path_patterns=paths,
                upstreams=upstreams,
                proxy_host_ip=proxy_host_ip,
                unresolved=unresolved,
                provenance="configured",
            )
        )

    def _walk_routes(
        server_name: str,
        route_list: Any,
        inherited_hosts: tuple[str, ...],
        inherited_paths: tuple[str, ...],
        inherited_unresolved: str | None,
        depth: int,
        trail: str,
    ) -> None:
        if depth > MAX_SUBROUTE_DEPTH or not isinstance(route_list, list):
            return

        for idx, route in enumerate(route_list):
            if not isinstance(route, dict):
                continue
            r_trail = f"{trail}.{idx}" if trail else str(idx)
            raw_match = route.get("match")
            matcher_sets: list[dict[str, Any]]
            if isinstance(raw_match, list) and raw_match:
                matcher_sets = [m for m in raw_match if isinstance(m, dict)]
                if not matcher_sets:
                    matcher_sets = [{}]
            else:
                matcher_sets = [{}]

            # Build effective matcher contexts for this route.
            # If any matcher set explicitly specifies hosts and narrows to empty
            # against outer hosts (e.g. outer *.lan + inner a.b.lan), that branch
            # is unreachable and skipped.
            branch_contexts: list[tuple[tuple[str, ...], tuple[str, ...], str | None]] = []
            for mset in matcher_sets:
                m_paths = _normalize_matcher_paths(mset)
                eff_paths = m_paths if m_paths else inherited_paths
                mset_reasons: list[str] = []
                if inherited_unresolved:
                    mset_reasons.append(inherited_unresolved)
                for key in sorted(mset.keys()):
                    if key == "not":
                        mset_reasons.append("negated_matcher: not")
                    elif key not in _SUPPORTED_CADDY_MATCHER_KEYS:
                        mset_reasons.append(f"unsupported_matcher: {key}")
                mset_unres = "; ".join(mset_reasons) if mset_reasons else None

                if "host" in mset:
                    inner_hosts, placeholders = _normalize_matcher_hosts(mset.get("host"))
                    if placeholders and not inner_hosts:
                        unres = "; ".join(
                            part for part in (mset_unres, f"placeholder_host: {', '.join(placeholders)}") if part
                        )
                        branch_contexts.append(((), eff_paths, unres))
                        continue
                    if not inner_hosts:
                        continue
                    narrowed = _intersect_host_patterns(inherited_hosts, inner_hosts)
                    if not narrowed:
                        # Inner host matcher incompatible with outer wildcard/host context.
                        continue
                    unres = mset_unres
                    if placeholders:
                        unres = "; ".join(
                            part for part in (unres, f"placeholder_host: {', '.join(placeholders)}") if part
                        )
                    branch_contexts.append((narrowed, eff_paths, unres))
                else:
                    branch_contexts.append((inherited_hosts, eff_paths, mset_unres))

            if not branch_contexts:
                continue

            # Coalesce contexts that share identical path + unresolved to avoid duplicates
            merged_contexts: list[tuple[tuple[str, ...], tuple[str, ...], str | None]] = []
            for hosts_c, paths_c, unres_c in branch_contexts:
                merged = False
                for m_idx, (mh, mp, mu) in enumerate(merged_contexts):
                    if mp == paths_c and mu == unres_c and bool(mh) == bool(hosts_c):
                        comb = tuple(dict.fromkeys((*mh, *hosts_c)))
                        merged_contexts[m_idx] = (comb, mp, mu)
                        merged = True
                        break
                if not merged:
                    merged_contexts.append((hosts_c, paths_c, unres_c))

            handlers = route.get("handle")
            if not isinstance(handlers, list):
                continue

            for h_idx, handler in enumerate(handlers):
                if not isinstance(handler, dict):
                    continue
                h_type = str(handler.get("handler") or "").strip().lower()
                h_trail = f"{r_trail}.h{h_idx}"

                if h_type == "subroute":
                    sub_routes = handler.get("routes")
                    for c_idx, (hosts_c, paths_c, unres_c) in enumerate(merged_contexts):
                        _walk_routes(
                            server_name,
                            sub_routes,
                            hosts_c,
                            paths_c,
                            unres_c,
                            depth + 1,
                            f"{h_trail}.c{c_idx}",
                        )
                elif h_type == "reverse_proxy":
                    transport = handler.get("transport")
                    default_scheme: str | None = None
                    if isinstance(transport, dict) and transport.get("tls") is not None:
                        default_scheme = "https"

                    has_dynamic = bool(handler.get("dynamic_upstreams"))
                    raw_upstreams = handler.get("upstreams")
                    upstreams: list[ProxyUpstream] = []
                    placeholder_dials: list[str] = []

                    if isinstance(raw_upstreams, list):
                        for up in raw_upstreams:
                            if not isinstance(up, dict):
                                continue
                            dial = sanitize_plain_text(up.get("dial"))
                            if not dial:
                                continue
                            if is_placeholder_value(dial):
                                placeholder_dials.append(dial)
                                continue
                            upstreams.append(parse_upstream_dial(dial, default_scheme=default_scheme))

                    for hosts_c, paths_c, unres_c in merged_contexts:
                        reasons: list[str] = []
                        if unres_c:
                            reasons.append(unres_c)
                        if has_dynamic:
                            reasons.append("dynamic_upstreams")
                        if placeholder_dials:
                            reasons.append(f"placeholder_upstream: {', '.join(placeholder_dials)}")
                        if not upstreams and not has_dynamic and not placeholder_dials:
                            reasons.append("no_upstreams")
                        final_unresolved = "; ".join(reasons) if reasons else None
                        _emit(
                            server_name,
                            hosts_c,
                            paths_c,
                            tuple(upstreams),
                            final_unresolved,
                            h_trail,
                        )

    for server_name in sorted(servers.keys()):
        srv = servers[server_name]
        if not isinstance(srv, dict):
            continue
        _walk_routes(server_name, srv.get("routes"), (), (), None, 0, server_name)

    return routes_out


# ---------------------------------------------------------------------------
# Backend host attachment & DNS wildcard coverage helpers
# ---------------------------------------------------------------------------


def _record_fields(rec: Any) -> tuple[str | None, str, str, bool, str]:
    if isinstance(rec, DnsRecordObservation):
        return (
            normalize_fqdn(rec.owner),
            rec.record_type.upper(),
            rec.value,
            bool(rec.enabled),
            sanitize_plain_text(getattr(rec, "scope", "lan")) or "lan",
        )
    if isinstance(rec, dict):
        return (
            normalize_fqdn(rec.get("owner")),
            str(rec.get("type") or rec.get("record_type") or "").upper(),
            sanitize_plain_text(rec.get("value")),
            bool(rec.get("enabled", True)),
            sanitize_plain_text(rec.get("scope") or "lan") or "lan",
        )
    return None, "", "", False, "lan"


def resolve_dns_name_to_ips(
    fqdn: str,
    records: Sequence[DnsRecordObservation | dict[str, Any]],
    *,
    scope: str | None = "lan",
) -> list[str]:
    """Resolve a local hostname through canonical DNS records (exact -> CNAME -> RFC 4592 wildcard)."""
    start = normalize_fqdn(fqdn)
    if not start:
        return []

    exact_ips: dict[str, list[str]] = {}
    cnames: dict[str, str] = {}
    wildcard_ips: list[tuple[str, str]] = []
    wildcard_cnames: list[tuple[str, str]] = []

    for rec in records:
        owner, rtype, val, enabled, rec_scope = _record_fields(rec)
        if scope is not None and rec_scope != scope:
            continue
        if not enabled or not owner or not val:
            continue
        if rtype in ("A", "AAAA"):
            nip = normalize_ip(val)
            if not nip:
                continue
            if owner.startswith("*."):
                wildcard_ips.append((owner, nip.ip))
            else:
                exact_ips.setdefault(owner, [])
                if nip.ip not in exact_ips[owner]:
                    exact_ips[owner].append(nip.ip)
        elif rtype == "CNAME":
            target = normalize_fqdn(val)
            if not target:
                continue
            if owner.startswith("*."):
                wildcard_cnames.append((owner, target))
            else:
                cnames.setdefault(owner, target)

    current = start
    visited: set[str] = set()
    for _ in range(MAX_CNAME_DEPTH):
        if current in visited:
            return []
        visited.add(current)
        if current in exact_ips:
            return list(exact_ips[current])
        if current in cnames:
            current = cnames[current]
            continue
        # Wildcard applies only when no exact record exists for current
        matched_w_ips = [ip for pat, ip in wildcard_ips if match_host_pattern(pat, current)]
        if matched_w_ips:
            return list(dict.fromkeys(matched_w_ips))
        matched_w_cname = next(
            (tgt for pat, tgt in wildcard_cnames if match_host_pattern(pat, current)),
            None,
        )
        if matched_w_cname:
            current = matched_w_cname
            continue
        break
    return []


def route_covered_by_dns(
    host_pattern: str,
    records: Sequence[DnsRecordObservation | dict[str, Any]],
    *,
    scope: str | None = "lan",
) -> bool:
    """True when an enabled DNS record covers ``host_pattern`` directly or via single-label wildcard."""
    norm = normalize_fqdn(host_pattern)
    if not norm:
        return False
    for rec in records:
        owner, rtype, _val, enabled, rec_scope = _record_fields(rec)
        if scope is not None and rec_scope != scope:
            continue
        if not enabled or not owner or rtype not in ("A", "AAAA", "CNAME"):
            continue
        if owner == norm:
            return True
        if not norm.startswith("*.") and match_host_pattern(owner, norm):
            return True
    return False


def attach_routes_to_hosts(
    routes: Sequence[ProxyRouteObservation],
    hosts: Sequence[dict[str, Any]],
    records: Sequence[DnsRecordObservation | dict[str, Any]] = (),
) -> dict[str, Any]:
    """Resolve reverse-proxy routes onto canonical backend hosts (not the proxy edge).

    Returns a dict with:
      - ``routes``: resolved route summaries including ``backendHostIds`` & per-upstream ``backendHostId``
      - ``servicesByHostId``: mapping ``host_id -> list[service_dict]`` for concrete virtual hosts
        (wildcards like ``*.lan`` never create synthetic services on hosts)
      - ``unresolvedBackends``: list of ``{routeId, hostPatterns, dial, host, port}`` that did not map to a host
    """
    host_by_ip: dict[str, str] = {}
    host_by_name: dict[str, str] = {}
    short_candidates: dict[str, list[str]] = {}

    for host in hosts:
        hid = str(host.get("id") or "")
        if not hid:
            continue
        # Index primary IP & addressIds ("addr:<ip>" or "addr:<host>:<ip>")
        pip = host.get("primaryIp")
        if pip:
            nip = normalize_ip(pip)
            if nip:
                host_by_ip[nip.ip] = hid
        for aid in host.get("addressIds") or []:
            raw_aid = str(aid or "")
            if raw_aid.startswith("addr:"):
                prefix = f"addr:{hid}:"
                if raw_aid.startswith(prefix):
                    candidate_ip = raw_aid[len(prefix) :]
                else:
                    candidate_ip = raw_aid[5:]
                nip = normalize_ip(candidate_ip)
                if nip:
                    host_by_ip.setdefault(nip.ip, hid)
        for addr in host.get("addresses") or []:
            ip_val = addr.get("ip") if isinstance(addr, dict) else addr
            nip = normalize_ip(ip_val)
            if nip:
                host_by_ip.setdefault(nip.ip, hid)

        names: list[str] = []
        for dn in host.get("dnsNames") or []:
            nf = normalize_fqdn(dn)
            if nf:
                names.append(nf)
        for alias in host.get("aliases") or []:
            if isinstance(alias, dict) and not alias.get("demoted"):
                nf = normalize_fqdn(alias.get("value"))
                if nf:
                    names.append(nf)
        dname = normalize_fqdn(host.get("displayName"))
        if dname:
            names.append(dname)

        for name in names:
            host_by_name.setdefault(name, hid)
            short = short_dns_label(name)
            if short:
                short_candidates.setdefault(short, [])
                if hid not in short_candidates[short]:
                    short_candidates[short].append(hid)

    for short, hids in short_candidates.items():
        if len(hids) == 1:
            host_by_name.setdefault(short, hids[0])

    resolved_routes: list[dict[str, Any]] = []
    services_by_host: dict[str, list[dict[str, Any]]] = {}
    unresolved_backends: list[dict[str, Any]] = []

    for route in routes:
        proxy_host_id: str | None = None
        if route.proxy_host_ip:
            nip = normalize_ip(route.proxy_host_ip)
            if nip:
                proxy_host_id = host_by_ip.get(nip.ip)

        backend_host_ids: list[str] = []
        upstreams_out: list[dict[str, Any]] = []

        for up in route.upstreams:
            up_host = up.host
            up_port = up.port
            if not up_host and up.dial:
                parsed = parse_upstream_dial(up.dial, default_scheme=up.scheme)
                up_host = parsed.host
                if up_port is None:
                    up_port = parsed.port

            bid: str | None = None
            resolved_ips: list[str] = []
            method: str | None = None

            if up_host:
                nip = normalize_ip(up_host)
                if nip:
                    resolved_ips = [nip.ip]
                    bid = host_by_ip.get(nip.ip)
                    if bid:
                        method = "ip"
                else:
                    fqdn = normalize_fqdn(up_host)
                    if fqdn:
                        # 1. Try local DNS resolution first (follows CNAMEs & wildcards)
                        dns_ips = resolve_dns_name_to_ips(fqdn, records)
                        if dns_ips:
                            resolved_ips = dns_ips
                            for dip in dns_ips:
                                if dip in host_by_ip:
                                    bid = host_by_ip[dip]
                                    method = "dns_record"
                                    break
                        # 2. Fallback to host name/alias match
                        if bid is None:
                            bid = host_by_name.get(fqdn) or host_by_name.get(short_dns_label(fqdn))
                            if bid:
                                method = "hostname"

            if bid and bid not in backend_host_ids:
                backend_host_ids.append(bid)
            elif not route.unresolved and up.scheme != "unix":
                unresolved_backends.append(
                    {
                        "routeId": route.route_id,
                        "hostPatterns": list(route.host_patterns),
                        "dial": up.dial,
                        "host": up_host,
                        "port": up_port,
                    }
                )

            upstreams_out.append(
                {
                    "dial": up.dial,
                    "host": up_host,
                    "port": up_port,
                    "scheme": up.scheme,
                    "backendHostId": bid,
                    "resolvedIps": resolved_ips,
                    "resolutionMethod": method,
                }
            )

            if bid and not route.unresolved:
                svc_list = services_by_host.setdefault(bid, [])
                for pattern in route.host_patterns:
                    if pattern.startswith("*."):
                        # Never materialize wildcard patterns as fake concrete services
                        continue
                    svc = {
                        "name": pattern,
                        "serviceType": "proxy_vhost",
                        "port": up_port,
                        "ingress": route.source_id,
                        "dial": up.dial,
                        "pathPatterns": list(route.path_patterns),
                        "dnsCovered": route_covered_by_dns(pattern, records) if records else None,
                        "sourceId": route.source_id,
                        "observedAt": route.observed_at,
                        "provenance": route.provenance,
                    }
                    if not any(
                        s["name"] == pattern and s["dial"] == up.dial and s["ingress"] == route.source_id
                        for s in svc_list
                    ):
                        svc_list.append(svc)

        resolved_routes.append(
            {
                "id": route.route_id,
                "hostPatterns": list(route.host_patterns),
                "pathPatterns": list(route.path_patterns),
                "upstreams": upstreams_out,
                "proxyHostId": proxy_host_id,
                "backendHostIds": backend_host_ids,
                "unresolved": route.unresolved,
                "sourceId": route.source_id,
                "observedAt": route.observed_at,
                "provenance": route.provenance,
            }
        )

    return {
        "routes": resolved_routes,
        "servicesByHostId": services_by_host,
        "unresolvedBackends": unresolved_backends,
    }


# ---------------------------------------------------------------------------
# Hardened read-only transports (Loopback HTTP, AF_UNIX, File, BatchMode SSH, Verified HTTPS)
# ---------------------------------------------------------------------------


def is_loopback_host(host: str | None) -> bool:
    """True only for localhost, 127.0.0.0/8, or ::1."""
    clean = sanitize_plain_text(host).lower().strip("[]")
    if not clean:
        return False
    if clean in ("localhost", "localhost.localdomain"):
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def _normalize_fingerprint(raw: str | None) -> str:
    text = str(raw or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[7:]
    hexes = "".join(ch for ch in text if ch in "0123456789abcdef")
    return hexes if len(hexes) == 64 else ""


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Stdlib HTTP/1.1 client over an AF_UNIX domain socket."""

    def __init__(self, socket_path: str, timeout: float = DEFAULT_TIMEOUT_S) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """Verify leaf certificate SHA-256 before transmitting any HTTP request bytes."""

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
                raise ssl.SSLCertVerificationError(f"TLS pin mismatch (got {got[:16]}...)")

        conn.connect = connect_and_pin  # type: ignore[method-assign]
        return conn


class RefuseRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects for read-only credentialed API clients.

    Returning ``None`` from ``redirect_request`` makes urllib raise the 3xx
    ``HTTPError`` instead of following the redirect, so Authorization/Cookie/
    X-API-KEY headers are never forwarded to another host or downgraded to HTTP.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def build_no_redirect_opener() -> urllib.request.OpenerDirector:
    """Build an opener for plain HTTP clients that refuses every redirect."""
    return urllib.request.build_opener(RefuseRedirectHandler())


def build_verified_opener(
    url: str,
    *,
    ca_file: str | None = None,
    fingerprint: str | None = None,
) -> urllib.request.OpenerDirector:
    """Build a strict TLS urllib opener (system CA, custom CA PEM, or leaf SHA-256 pin).

    NEVER disables TLS verification. Refuses all redirects to avoid credential leaks.
    """
    pin = _normalize_fingerprint(fingerprint)
    if pin:
        return urllib.request.build_opener(_PinnedHTTPSHandler(pin), RefuseRedirectHandler())
    if ca_file:
        ctx = ssl.create_default_context(cafile=str(ca_file))
    else:
        ctx = ssl.create_default_context()
    ctx.verify_mode = ssl.CERT_REQUIRED
    host = urlparse(url).hostname or ""
    try:
        ipaddress.ip_address(host)
        ctx.check_hostname = False
    except ValueError:
        ctx.check_hostname = bool(host)
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), RefuseRedirectHandler())


def read_limited_bytes(resp: Any, *, max_bytes: int = MAX_RESPONSE_BYTES) -> bytes:
    """Read at most ``max_bytes`` from an HTTP response object."""
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise RuntimeError(f"response exceeds {max_bytes} bytes")
    return data


def _http_get_unix(socket_path: str, path: str, *, timeout: float) -> tuple[int, dict[str, str], bytes]:
    conn = _UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Host": "localhost", "Accept": "application/json"})
        resp = conn.getresponse()
        body = read_limited_bytes(resp)
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, body
    finally:
        conn.close()


def _http_get_url(
    url: str,
    *,
    timeout: float,
    ca_file: str | None = None,
    fingerprint: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    parsed = urlparse(url)
    if parsed.scheme == "https":
        opener = build_verified_opener(url, ca_file=ca_file, fingerprint=fingerprint)
        with opener.open(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), headers, read_limited_bytes(resp)
    with build_no_redirect_opener().open(req, timeout=timeout) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        return int(resp.status), headers, read_limited_bytes(resp)


def _default_run_cmd(args: list[str], timeout: float) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except (FileNotFoundError, OSError) as exc:
        return 127, "", type(exc).__name__


_CADDY_ALLOWED_ERROR_CODES = frozenset(
    {
        "ssh_read_failed",
        "caddy_response_too_large",
        "caddy_http_error",
        "caddy_unix_http_error",
        "unsupported_caddy_transport",
    }
)


def _safe_caddy_error(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"Caddy HTTP {exc.code}"
    if isinstance(exc, json.JSONDecodeError):
        return "invalid_caddy_json"
    if isinstance(exc, PermissionError):
        return "caddy_permission_denied"
    if isinstance(exc, OSError):
        return "caddy_read_failed"
    if isinstance(exc, RuntimeError) and str(exc) in _CADDY_ALLOWED_ERROR_CODES:
        return str(exc)
    return sanitize_provider_error(exc)


def _check_caddy_version_advisory(server_header: str | None) -> str | None:
    if not server_header:
        return None
    m = _CADDY_VERSION_RE.search(server_header)
    if not m:
        return None
    ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if ver < (2, 11, 1):
        return (
            f"Caddy {ver[0]}.{ver[1]}.{ver[2]} detected (< 2.11.1); "
            "review CVE-2026-27589 admin origin protection."
        )
    return None


def parse_upstream_health(payload: Any) -> dict[str, dict[str, Any]]:
    """Parse Caddy ``GET /reverse_proxy/upstreams`` into a map keyed by upstream address."""
    if not isinstance(payload, list):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for row in payload:
        if not isinstance(row, dict):
            continue
        addr = sanitize_plain_text(row.get("address"))
        if not addr:
            continue
        out[addr] = {
            "address": addr,
            "numRequests": int(row.get("num_requests") or 0),
            "fails": int(row.get("fails") or 0),
        }
    return out


# ---------------------------------------------------------------------------
# CaddyProxyProvider (ProxyProvider)
# ---------------------------------------------------------------------------


class CaddyProxyProvider(ProxyProvider):
    """Strictly read-only Caddy reverse-proxy provider.

    Refuses non-loopback plain HTTP admin URLs by default (``allow_non_loopback_http=False``).
    """

    def __init__(
        self,
        *,
        endpoint: str | Path = DEFAULT_CADDY_ADMIN_URL,
        source_id: str = "proxy:caddy",
        proxy_host_ip: str | None = None,
        allow_non_loopback_http: bool = False,
        fetch_upstreams_health: bool = True,
        ca_file: str | None = None,
        fingerprint: str | None = None,
        ssh_export_path: str | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        http_getter: Callable[[str, float], tuple[int, dict[str, str], bytes]] | None = None,
        unix_getter: Callable[[str, str, float], tuple[int, dict[str, str], bytes]] | None = None,
        runner: CommandRunner = _default_run_cmd,
    ) -> None:
        self._endpoint = str(endpoint).strip()
        self._source_id = source_id
        self._proxy_host_ip = proxy_host_ip
        self._allow_non_loopback_http = bool(allow_non_loopback_http)
        self._fetch_upstreams_health = bool(fetch_upstreams_health)
        self._ca_file = ca_file
        self._fingerprint = fingerprint
        self._ssh_export_path = ssh_export_path
        self._timeout_s = float(timeout_s)
        self._http_getter = http_getter
        self._unix_getter = unix_getter
        self._runner = runner

    @property
    def source_id(self) -> str:
        return self._source_id

    @property
    def capabilities(self) -> tuple[str, ...]:
        caps = ["http_routes", "subroute_narrowing", "rfc4592_wildcards", "read_only"]
        mode, _target = self._classify_endpoint()
        caps.append(f"transport_{mode}")
        if self._fetch_upstreams_health and mode in ("http", "https", "unix"):
            caps.append("upstream_health")
        if mode == "http" and self._allow_non_loopback_http and not self._is_endpoint_loopback():
            caps.append("insecure_non_loopback_http_override")
        return tuple(caps)

    def _classify_endpoint(self) -> tuple[str, str]:
        ep = self._endpoint
        if ep.startswith("unix://"):
            return "unix", ep[len("unix://") :]
        if ep.startswith("unix:"):
            return "unix", ep[len("unix:") :]
        if ep.startswith("file://"):
            return "file", ep[len("file://") :]
        if ep.startswith("ssh://"):
            return "ssh", ep[len("ssh://") :]
        if ep.startswith("http://"):
            return "http", ep.rstrip("/")
        if ep.startswith("https://"):
            return "https", ep.rstrip("/")
        return "file", ep

    def _is_endpoint_loopback(self) -> bool:
        mode, target = self._classify_endpoint()
        if mode not in ("http", "https"):
            return True
        parsed = urlparse(target)
        return is_loopback_host(parsed.hostname)

    def _validate_transport_policy(self) -> tuple[str | None, list[str]]:
        """Return ``(refusal_error, security_warnings)`` for the configured endpoint."""
        mode, target = self._classify_endpoint()
        warnings: list[str] = []
        if mode == "http":
            parsed = urlparse(target)
            if not is_loopback_host(parsed.hostname):
                if not self._allow_non_loopback_http:
                    return (
                        f"Refusing non-loopback plain HTTP Caddy admin URL ({target}); "
                        "keep :2019 bound to loopback, use unix:///run/caddy/admin.sock, "
                        "an exported JSON file, or BatchMode SSH.",
                        warnings,
                    )
                warnings.append(
                    f"Non-loopback plain HTTP Caddy admin URL override active ({target}); "
                    "exposing unauthenticated :2019 on a LAN is discouraged."
                )
        elif mode == "ssh":
            ssh_host = target.split("/", 1)[0]
            if not _SAFE_SSH_TARGET_RE.match(ssh_host):
                return f"Invalid SSH target {ssh_host!r}", warnings
            if self._ssh_export_path and not _SAFE_REMOTE_PATH_RE.match(self._ssh_export_path):
                return f"Invalid SSH export path {self._ssh_export_path!r}", warnings
        return None, warnings

    def probe(self) -> dict[str, Any]:
        refusal, warnings = self._validate_transport_policy()
        if refusal:
            return {
                "sourceId": self.source_id,
                "providerKind": self.provider_kind,
                "available": False,
                "capabilities": list(self.capabilities),
                "error": refusal,
                "securityWarnings": warnings,
            }
        mode, target = self._classify_endpoint()
        available = False
        error: str | None = None
        if mode == "file":
            p = Path(target)
            available = p.is_file()
            if not available:
                error = f"Caddy export file not found: {target}"
        elif mode == "unix":
            p = Path(target)
            available = p.exists()
            if not available:
                error = f"Caddy admin socket not found: {target}"
        elif mode in ("http", "https"):
            try:
                status, _hdrs, _body = self._fetch_http(f"{target}/config/")
                available = 200 <= status < 300
                if not available:
                    error = f"Caddy admin returned HTTP {status}"
            except Exception as exc:
                error = _safe_caddy_error(exc)
        elif mode == "ssh":
            ssh_host = target.split("/", 1)[0]
            args = [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                f"ConnectTimeout={max(1, int(self._timeout_s))}",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "--",
                ssh_host,
                "true",
            ]
            try:
                rc, _out, _err = self._runner(args, self._timeout_s + 2.0)
                available = rc == 0
                if not available:
                    error = "ssh_probe_failed"
            except Exception as exc:
                available = False
                error = _safe_caddy_error(exc)
        return {
            "sourceId": self.source_id,
            "providerKind": self.provider_kind,
            "available": available,
            "capabilities": list(self.capabilities),
            "error": error,
            "securityWarnings": warnings,
        }

    def _fetch_http(self, url: str) -> tuple[int, dict[str, str], bytes]:
        if self._http_getter is not None:
            return self._http_getter(url, self._timeout_s)
        return _http_get_url(
            url,
            timeout=self._timeout_s,
            ca_file=self._ca_file,
            fingerprint=self._fingerprint,
        )

    def _fetch_unix(self, socket_path: str, path: str) -> tuple[int, dict[str, str], bytes]:
        if self._unix_getter is not None:
            return self._unix_getter(socket_path, path, self._timeout_s)
        return _http_get_unix(socket_path, path, timeout=self._timeout_s)

    def _fetch_via_ssh(self, target: str) -> bytes:
        # Target format: "user@host" or "user@host/path/to/export.json"
        if "/" in target:
            ssh_host, rel_path = target.split("/", 1)
            export_path = self._ssh_export_path or ("/" + rel_path.lstrip("/"))
        else:
            ssh_host = target
            export_path = self._ssh_export_path

        if export_path:
            if not _SAFE_REMOTE_PATH_RE.match(export_path):
                raise ValueError(f"unsafe remote path {export_path!r}")
            remote_cmd = f"cat -- {export_path}"
        else:
            remote_cmd = "curl -fsS --max-time 4 http://127.0.0.1:2019/config/"

        args = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={max(1, int(self._timeout_s))}",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "--",
            ssh_host,
            remote_cmd,
        ]
        rc, stdout, stderr = self._runner(args, self._timeout_s + 2.0)
        if rc != 0:
            raise RuntimeError("ssh_read_failed")
        raw = stdout.encode("utf-8")
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError("caddy_response_too_large")
        return raw

    def collect(self) -> ObservationBatch:
        started = utc_now_iso()
        refusal, warnings = self._validate_transport_policy()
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
                metadata={"securityWarnings": warnings, "transportRefused": True},
            )

        mode, target = self._classify_endpoint()
        headers: dict[str, str] = {}
        upstream_health: dict[str, dict[str, Any]] = {}

        try:
            if mode == "file":
                p = Path(target)
                if not p.is_file():
                    return ObservationBatch(
                        source_id=self.source_id,
                        provider_kind=self.provider_kind,
                        started_at=started,
                        finished_at=utc_now_iso(),
                        status="disabled",
                        capabilities=self.capabilities,
                        error=f"Caddy export file not found: {target}",
                        observations=(),
                        metadata={"securityWarnings": warnings},
                    )
                raw_bytes = p.read_bytes()
                if len(raw_bytes) > MAX_RESPONSE_BYTES:
                    raise RuntimeError("caddy_response_too_large")
            elif mode == "unix":
                status, headers, raw_bytes = self._fetch_unix(target, "/config/")
                if status >= 400:
                    raise RuntimeError("caddy_unix_http_error")
                if self._fetch_upstreams_health:
                    try:
                        u_status, _uh, u_body = self._fetch_unix(target, "/reverse_proxy/upstreams")
                        if 200 <= u_status < 300 and u_body:
                            upstream_health = parse_upstream_health(json.loads(u_body.decode("utf-8")))
                    except Exception:
                        pass
            elif mode in ("http", "https"):
                status, headers, raw_bytes = self._fetch_http(f"{target}/config/")
                if status >= 400:
                    raise RuntimeError("caddy_http_error")
                if self._fetch_upstreams_health:
                    try:
                        u_status, _uh, u_body = self._fetch_http(f"{target}/reverse_proxy/upstreams")
                        if 200 <= u_status < 300 and u_body:
                            upstream_health = parse_upstream_health(json.loads(u_body.decode("utf-8")))
                    except Exception:
                        pass
            elif mode == "ssh":
                raw_bytes = self._fetch_via_ssh(target)
            else:
                raise RuntimeError("unsupported_caddy_transport")

            config = json.loads(raw_bytes.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            st = "auth_failed" if exc.code in (401, 403) else "unreachable"
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status=st,
                capabilities=self.capabilities,
                error=f"Caddy HTTP {exc.code}",
                observations=(),
                metadata={"securityWarnings": warnings},
            )
        except Exception as exc:
            return ObservationBatch(
                source_id=self.source_id,
                provider_kind=self.provider_kind,
                started_at=started,
                finished_at=utc_now_iso(),
                status="unreachable",
                capabilities=self.capabilities,
                error=_safe_caddy_error(exc),
                observations=(),
                metadata={"securityWarnings": warnings},
            )

        advisory = _check_caddy_version_advisory(headers.get("server"))
        if advisory:
            warnings.append(advisory)

        finished = utc_now_iso()
        routes = extract_caddy_routes(
            config,
            source_id=self.source_id,
            proxy_host_ip=self._proxy_host_ip,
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
                "transport": mode,
                "upstreamHealth": upstream_health,
                "securityWarnings": warnings,
            },
        )
