"""Immutable Snapshot v3 builder, graph validator, atomic writer, and CLI.

Schema ``schemaVersion: 3`` top-level contract:
  - ``schemaVersion``:     3
  - ``meta``:              revision, collectedAt, durationMs, cadenceSec, networkScope
  - ``coverage``:          per-source observation health and capabilities
  - ``hosts``:             canonical physical LAN / overlay Host entities
  - ``interfaces``:        canonical physical Interface entities (link speed != byte rate)
  - ``addresses``:         canonical LAN / overlay Address entities
  - ``resolvers``:         independent DNS resolver entities
  - ``records``:           canonical local DNS records (may exist without a host)
  - ``dnsDiffs``:          normalized cross-resolver effective/structural comparisons
  - ``routes``:            reverse-proxy routes resolved onto backend hosts
  - ``externalEndpoints``: independent external/public endpoints (Workers/Tunnels/Funnel)
  - ``edges``:             typed, provenance-tagged graph relationships
  - ``incidents``:         debounced actionable anomalies
  - ``history``:           bounded 24h separated RTT and byte-rate series
  - ``summary``:           single deduplicated, coverage-aware health summary

CLI usage (zero-config, read-only):
  python3 -m collectors.snapshot --dry-run
  python3 -m collectors.snapshot --write
  python3 -m collectors.snapshot --out /path/to/export.json
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
import math
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

import plugin_paths
from collectors.identity import (
    IdentityResolutionResult,
    is_ha_uuid_hostname,
    is_junk_or_placeholder_name,
    is_randomized_mac,
    is_virtual_interface,
    normalize_fqdn,
    normalize_ip,
    resolve_identities,
    sanitize_plain_text,
)
from collectors.local_net import COLLECTION_DEADLINE_S, LocalDnsProvider, LocalNetworkProvider
from collectors.providers import (
    DnsRecordObservation,
    ExternalEndpointObservation,
    ObservationBatch,
    ProviderRegistry,
    ProxyRouteObservation,
    ResolverStatusObservation,
    VALID_PROVIDER_KINDS,
    VALID_PROVIDER_STATUSES,
    VALID_PROVENANCES,
    utc_now_iso,
)

SCHEMA_VERSION = 3
DEFAULT_CADENCE_SEC = 30
MAX_CNAME_DEPTH = 8
REQUIRED_TOP_LEVEL_KEYS: tuple[str, ...] = (
    "meta",
    "coverage",
    "hosts",
    "interfaces",
    "addresses",
    "resolvers",
    "records",
    "dnsDiffs",
    "routes",
    "externalEndpoints",
    "edges",
    "incidents",
    "history",
    "summary",
)
_HEALTHY_COVERAGE_STATUSES: frozenset[str] = frozenset({"ok", "partial"})
_UNAVAILABLE_COVERAGE_STATUSES: frozenset[str] = frozenset(
    {"unreachable", "auth_failed", "rate_limited", "stale"}
)


def _hash_id(prefix: str, key: str) -> str:
    return f"{prefix}:{hashlib.sha256(key.encode('utf-8')).hexdigest()[:12]}"


def _infer_subnets(addresses: list[dict[str, Any]]) -> list[str]:
    nets: list[str] = []
    seen: set[str] = set()
    for addr in addresses:
        if addr.get("scope") != "lan":
            continue
        ip_str = addr.get("ip")
        plen = addr.get("prefixLen")
        if not ip_str or plen is None:
            continue
        try:
            net = str(ipaddress.ip_interface(f"{ip_str}/{plen}").network)
        except ValueError:
            continue
        if net not in seen:
            seen.add(net)
            nets.append(net)
    return sorted(nets)


def _parse_dial_host_port(dial: str) -> tuple[str | None, int | None]:
    raw = sanitize_plain_text(dial)
    if not raw or raw.startswith("unix/"):
        return None, None
    if raw.startswith("["):
        end = raw.find("]")
        if end > 0:
            host = raw[1:end]
            rest = raw[end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, None
    if normalize_ip(raw):
        return raw, None
    if ":" in raw:
        host, port_s = raw.rsplit(":", 1)
        if port_s.isdigit():
            return host, int(port_s)
    return raw, None


def _clean_resolver_name(candidate: str | None, fallback_host_name: str | None, address: str) -> str:
    for raw in (candidate, fallback_host_name):
        cleaned = sanitize_plain_text(raw)
        if cleaned and not is_junk_or_placeholder_name(cleaned):
            return cleaned
    return address


def _resolve_target_host_id(
    host_str: str | None,
    ident: IdentityResolutionResult,
    cname_map: dict[str, set[str]],
    a_map: dict[str, set[str]],
    search_domains: Iterable[str] = (),
) -> str | None:
    """Resolve an IP, exact normalized FQDN, or single-label hostname to a canonical hostId.

    Strict anti-misattribution rules:
      - Exact normalized FQDN match is always checked first (must be unambiguous).
      - Follows bounded CNAME chains (max depth 8, cycle-safe).
      - Multi-label queries keep their entire domain.
      - Single labels expand via search domains when configured. Otherwise
        they must have an unambiguous short-name match.
      - Never resolves through display aliases alone.
    """
    if not host_str:
        return None
    raw = sanitize_plain_text(host_str)
    if not raw:
        return None

    nip = normalize_ip(raw)
    if nip is not None:
        return ident.host_by_ip.get(nip.ip)

    fqdn = normalize_fqdn(raw)
    if not fqdn:
        return None

    def _resolve_exact_fqdn(start_fqdn: str) -> str | None:
        frontier: list[str] = [start_fqdn]
        visited: set[str] = set()
        candidate_host_ids: set[str] = set()

        for _depth in range(MAX_CNAME_DEPTH + 1):
            if not frontier:
                break
            next_frontier: list[str] = []
            for name in frontier:
                if name in visited:
                    continue
                visited.add(name)
                direct = ident.host_ids_by_fqdn.get(name)
                if direct:
                    candidate_host_ids |= direct
                for ip in a_map.get(name, ()):
                    hid = ident.host_by_ip.get(ip)
                    if not hid:
                        return None
                    candidate_host_ids.add(hid)
                for target in cname_map.get(name, ()):
                    if target not in visited:
                        next_frontier.append(target)
            frontier = next_frontier

        if not frontier and len(candidate_host_ids) == 1:
            return next(iter(candidate_host_ids))
        return None

    if "." in raw or fqdn in a_map or fqdn in cname_map or fqdn in ident.host_ids_by_fqdn:
        return _resolve_exact_fqdn(fqdn)
    if search_domains:
        hits = {_resolve_exact_fqdn(f"{fqdn}.{domain}") for domain in search_domains}
        hits.discard(None)
    else:
        hits = ident.host_ids_by_short.get(fqdn, set())
    return next(iter(hits)) if len(hits) == 1 else None


def compute_summary(
    *,
    hosts: list[dict[str, Any]],
    resolvers: list[dict[str, Any]],
    records: list[dict[str, Any]],
    dns_diffs: list[dict[str, Any]],
    routes: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    external_endpoints: list[dict[str, Any]] | None = None,
    coverage: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute the single deduplicated, coverage-aware health summary."""
    hosts_total = len(hosts)
    hosts_online = sum(1 for h in hosts if h.get("presence") == "online")
    hosts_seen_recently = sum(1 for h in hosts if h.get("presence") == "seen_recently")
    hosts_unknown = sum(1 for h in hosts if h.get("presence") == "unknown")
    hosts_offline = sum(1 for h in hosts if h.get("presence") == "offline")

    open_incidents = [
        inc for inc in incidents if str(inc.get("state") or "open") not in ("resolved", "muted")
    ]
    incident_host_ids: set[str] = set()
    for inc in open_incidents:
        sev = str(inc.get("severity") or "info").lower()
        if sev in ("warn", "warning", "error", "critical"):
            for sid in inc.get("subjects") or []:
                if isinstance(sid, str):
                    incident_host_ids.add(sid)

    hosts_attention = sum(
        1
        for h in hosts
        if h.get("presence") == "offline" or str(h.get("id") or "") in incident_host_ids
    )

    resolvers_total = len(resolvers)
    resolvers_healthy = sum(1 for r in resolvers if str(r.get("status") or "") == "ok" and r.get("fresh", True))
    dns_diff_count = sum(1 for d in dns_diffs if str(d.get("kind") or "") != "agree")
    incidents_count = len(open_incidents)
    ext_total = len(external_endpoints or ())

    # Coverage-aware health: if all active providers failed/are stale, NEVER report "healthy"!
    active_cov = [
        c for c in (coverage or ()) if isinstance(c, dict) and str(c.get("status") or "") != "disabled"
    ]
    sources_total = len(active_cov)
    sources_healthy = sum(1 for c in active_cov if str(c.get("status") or "") in _HEALTHY_COVERAGE_STATUSES)
    sources_degraded = sum(
        1 for c in active_cov if str(c.get("status") or "") in _UNAVAILABLE_COVERAGE_STATUSES
    )

    all_sources_unavailable = sources_total > 0 and sources_healthy == 0

    has_error = (
        any(str(inc.get("severity") or "").lower() in ("error", "critical") for inc in open_incidents)
        or (resolvers_total > 0 and resolvers_healthy == 0)
        or hosts_offline > 0
    )
    has_attention = (
        hosts_attention > 0
        or dns_diff_count > 0
        or incidents_count > 0
        or sources_degraded > 0
        or (resolvers_total > 0 and resolvers_healthy < resolvers_total)
    )

    if all_sources_unavailable:
        overall_status = "unavailable"
    elif has_error:
        overall_status = "degraded"
    elif has_attention:
        overall_status = "attention"
    else:
        overall_status = "healthy"

    return {
        "hostsTotal": hosts_total,
        "hostsOnline": hosts_online,
        "hostsSeenRecently": hosts_seen_recently,
        "hostsUnknown": hosts_unknown,
        "hostsOffline": hosts_offline,
        "hostsAttention": hosts_attention,
        "dnsRecordsTotal": len(records),
        "dnsDiffCount": dns_diff_count,
        "routesTotal": len(routes),
        "externalEndpointsTotal": ext_total,
        "incidentsCount": incidents_count,
        "resolversHealthy": resolvers_healthy,
        "resolversTotal": resolvers_total,
        "sourcesTotal": sources_total,
        "sourcesHealthy": sources_healthy,
        "sourcesDegraded": sources_degraded,
        "overallStatus": overall_status,
    }


def build_snapshot_v3(
    batches: Iterable[ObservationBatch],
    *,
    revision: int = 1,
    cadence_sec: int = DEFAULT_CADENCE_SEC,
    duration_ms: int = 0,
    collected_at: str | None = None,
    user_aliases: dict[str, str] | None = None,
    extra_evidence: dict[str, list[dict[str, Any]]] | None = None,
    previous_presence: dict[str, dict[str, Any]] | None = None,
    known_host_anchors: dict[str, str] | None = None,
    dns_diffs: list[dict[str, Any]] | None = None,
    incidents: list[dict[str, Any]] | None = None,
    history: dict[str, Any] | None = None,
    extra_edges: list[dict[str, Any]] | None = None,
    previous_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble an immutable Snapshot v3 document from provider ObservationBatches."""
    ts = collected_at or utc_now_iso()
    batch_list = list(batches)

    # Reconcile previously co-observed NICs even when only one is visible now.
    previous = previous_snapshot or {}
    prior_hosts = {h["id"]: h for h in previous.get("hosts", [])}
    anchors = {f"mac:{i['mac']}": i["hostId"] for i in previous.get("interfaces", []) if i.get("mac")}
    anchors.update(known_host_anchors or {})

    # 1. Resolve canonical hosts, interfaces, addresses
    ident = resolve_identities(
        batch_list,
        user_aliases=user_aliases,
        extra_evidence=extra_evidence,
        previous_presence=previous_presence if previous_presence is not None else prior_hosts,
        known_host_anchors=anchors,
        now_iso=ts,
    )
    hosts_by_id = {h["id"]: h for h in ident.hosts}
    for hid, host in hosts_by_id.items():
        if hid in prior_hosts:
            host["firstSeen"] = prior_hosts[hid].get("firstSeen") or host["firstSeen"]

    # 2. Coverage from every batch
    coverage = [b.to_coverage_dict() for b in batch_list]

    # 3. Extract DNS records, resolvers, proxy routes, external endpoints
    raw_records: list[tuple[DnsRecordObservation, bool]] = []
    raw_resolvers: list[tuple[ResolverStatusObservation, bool]] = []
    raw_routes: list[tuple[ProxyRouteObservation, bool]] = []
    raw_external: list[tuple[ExternalEndpointObservation, bool]] = []
    search_domains: list[str] = []
    route_meta: dict[str, Any] = {}
    local_hostname = ""
    resolver_ids: dict[tuple[str, str | None], set[str]] = {}

    for batch in batch_list:
        if batch.status == "disabled":
            continue
        if batch.metadata.get("route") and not route_meta:
            route_meta = dict(batch.metadata["route"])
        if batch.metadata.get("hostname") and not local_hostname:
            local_hostname = sanitize_plain_text(batch.metadata["hostname"])
        is_stale = batch.status not in _HEALTHY_COVERAGE_STATUSES
        for obs in batch.observations:
            if isinstance(obs, DnsRecordObservation):
                raw_records.append((obs, is_stale))
            elif isinstance(obs, ResolverStatusObservation):
                raw_resolvers.append((obs, is_stale))
                for dom in obs.search_domains:
                    if dom and dom not in search_domains:
                        search_domains.append(dom)
            elif isinstance(obs, ProxyRouteObservation):
                raw_routes.append((obs, is_stale))
            elif isinstance(obs, ExternalEndpointObservation):
                raw_external.append((obs, is_stale))

    # Merge only the same explicit instance and endpoint. A native ID reused
    # for several endpoints needs deterministic disambiguation before linking records.
    grouped = {}
    keys_by_id = {}
    for robs, is_stale in raw_resolvers:
        nip = normalize_ip(robs.address)
        addr = nip.ip if nip else sanitize_plain_text(robs.address)
        if not addr:
            continue
        port = int(robs.port)
        scope = sanitize_plain_text(robs.scope) or "link"
        native = sanitize_plain_text(robs.resolver_id) or f"resolver:{addr}:{port}:{scope}"
        key = (native, addr, port, scope, robs.interface or "")
        keys_by_id.setdefault(native, set()).add(key)
        grouped.setdefault(key, []).append((robs, is_stale))

    resolvers = []
    for key, contributors in sorted(grouped.items()):
        native, addr, port, scope, _ = key
        rid = native if len(keys_by_id[native]) == 1 else _hash_id("resolver", json.dumps(key))
        # Prefer fresh, directly managed observations over local discovery.
        contributors.sort(key=lambda pair: (pair[1], pair[0].source_id.startswith("local:"), pair[0].source_id))
        robs, is_stale = contributors[0]
        for item, _ in contributors:
            for ref in (None, item.resolver_id):
                resolver_ids.setdefault((item.source_id, ref), set()).add(rid)

        host_id = ident.host_by_ip.get(addr)
        host_name = hosts_by_id[host_id]["displayName"] if host_id and host_id in hosts_by_id else None
        display_name = _clean_resolver_name(robs.name, host_name, addr)

        resolver = {
            "id": rid,
            "name": display_name,
            "address": addr,
            "port": port,
            "scope": scope,
            "hostId": host_id,
            "interface": robs.interface,
            "isCurrent": any(r.is_current and not stale for r, stale in contributors),
            "accessible": robs.accessible,
            "status": "stale" if is_stale else robs.status,
            "fresh": not is_stale,
            "rttMs": robs.rtt_ms,
            "blocking": robs.blocking,
            "recordCount": robs.record_count,
            "searchDomains": sorted({dom for r, _ in contributors for dom in r.search_domains}),
            "mdnsEnabled": robs.mdns_enabled,
            "contributingSourceIds": sorted({r.source_id for r, _ in contributors}),
            "sourceId": robs.source_id,
            "observedAt": robs.observed_at,
            "provenance": robs.provenance,
        }
        resolvers.append(resolver)

    # Build CNAME & A/AAAA lookup maps from enabled DNS records for bounded chain resolution
    cname_map: dict[str, set[str]] = {}
    a_map: dict[str, set[str]] = {}
    for dobs, _is_stale in raw_records:
        if not dobs.enabled:
            continue
        owner = normalize_fqdn(dobs.owner)
        if not owner or owner.startswith("*."):
            continue
        rtype = dobs.record_type.strip().upper()
        if rtype == "CNAME":
            target = normalize_fqdn(dobs.value)
            if target:
                cname_map.setdefault(owner, set()).add(target)
        elif rtype in ("A", "AAAA"):
            nip = normalize_ip(dobs.value)
            if nip and nip.is_lan_eligible:
                a_map.setdefault(owner, set()).add(nip.ip)

    # Canonicalize DNS records with sourceId-namespaced native IDs & explicit nullable resolverId
    records: list[dict[str, Any]] = []
    seen_rec_ids: set[str] = set()
    for dobs, _is_stale in raw_records:
        owner = normalize_fqdn(dobs.owner)
        if not owner:
            continue
        rtype = dobs.record_type.strip().upper()
        if rtype in ("A", "AAAA"):
            nip = normalize_ip(dobs.value)
            value = nip.ip if nip else sanitize_plain_text(dobs.value)
            host_id = ident.host_by_ip.get(value)
        elif rtype == "CNAME":
            value = normalize_fqdn(dobs.value) or sanitize_plain_text(dobs.value)
            host_id = _resolve_target_host_id(value, ident, cname_map, a_map, search_domains)
        else:
            value = sanitize_plain_text(dobs.value)
            host_id = None

        # Keep ambiguous ownership and hosts-file records unassigned.
        candidates = resolver_ids.get((dobs.source_id, dobs.resolver_id), set())
        resolver_id = next(iter(candidates)) if len(candidates) == 1 and dobs.origin != "hosts_file" else None
        native_id = sanitize_plain_text(dobs.record_id) or None
        identity = [dobs.source_id, dobs.scope, dobs.view, resolver_id,
                    native_id or [owner, rtype, value]]
        rec_id = _hash_id(f"rec:{dobs.source_id}", json.dumps(identity))
        if rec_id in seen_rec_ids:
            continue
        seen_rec_ids.add(rec_id)
        records.append(
            {
                "id": rec_id,
                "nativeId": native_id,
                "resolverId": resolver_id,
                "owner": owner,
                "type": rtype,
                "value": value,
                "ttl": dobs.ttl,
                "enabled": bool(dobs.enabled),
                "origin": dobs.origin,
                "scope": dobs.scope,
                "view": sanitize_plain_text(dobs.view) or None,
                "hostId": host_id,
                "sourceId": dobs.source_id,
                "observedAt": dobs.observed_at,
                "provenance": dobs.provenance,
            }
        )
    records.sort(key=lambda r: (r["owner"], r["type"], r["sourceId"], r["value"], r["id"]))

    # Canonicalize proxy routes, external endpoints, and edges
    routes: list[dict[str, Any]] = []
    seen_route_ids: set[str] = set()
    edges: list[dict[str, Any]] = []
    seen_edge_ids: set[str] = set()

    def _add_edge(edge: dict[str, Any]) -> None:
        eid = str(edge["id"])
        if eid in seen_edge_ids:
            return
        seen_edge_ids.add(eid)
        edges.append(edge)

    for pobs, _is_stale in raw_routes:
        proxy_host_id = None
        if pobs.proxy_host_ip:
            nip = normalize_ip(pobs.proxy_host_ip)
            if nip:
                proxy_host_id = ident.host_by_ip.get(nip.ip)

        norm_patterns = [
            fqdn for p in pobs.host_patterns if (fqdn := normalize_fqdn(p)) is not None
        ]
        norm_paths = [sanitize_plain_text(p) for p in pobs.path_patterns if sanitize_plain_text(p)]
        raw_route_id = sanitize_plain_text(pobs.route_id)
        unique_upstreams = sorted(set(pobs.upstreams), key=lambda up: json.dumps(up.to_dict()))
        route_key = [pobs.source_id, raw_route_id, norm_patterns, norm_paths, pobs.proxy_host_ip,
                     [up.to_dict() for up in unique_upstreams]]
        route_id = _hash_id("route", json.dumps(route_key))
        if route_id in seen_route_ids:
            continue
        seen_route_ids.add(route_id)

        backend_host_ids: list[str] = []
        upstreams_out: list[dict[str, Any]] = []

        for idx, up in enumerate(unique_upstreams):
            up_host, up_port = up.host, up.port
            if not up_host:
                up_host, parsed_port = _parse_dial_host_port(up.dial)
                if up_port is None:
                    up_port = parsed_port
            bid = _resolve_target_host_id(up_host, ident, cname_map, a_map, search_domains)
            if bid and bid not in backend_host_ids:
                backend_host_ids.append(bid)
            clean_dial = sanitize_plain_text(up.dial)
            upstream_id = _hash_id("up", f"{route_id}|{idx}|{clean_dial}")
            upstreams_out.append(
                {
                    "id": upstream_id,
                    "dial": clean_dial,
                    "host": up_host,
                    "port": up_port,
                    "scheme": up.scheme,
                    "backendHostId": bid,
                }
            )
            if bid and bid in hosts_by_id:
                backend_host = hosts_by_id[bid]
                for pattern in norm_patterns:
                    if pattern.startswith("*."):
                        continue
                    svc = {
                        "name": pattern,
                        "serviceType": "proxy_vhost",
                        "routeId": route_id,
                        "upstreamId": upstream_id,
                        "pathPatterns": list(norm_paths),
                        "port": up_port,
                        "ingress": pobs.source_id,
                        "dial": clean_dial,
                        "sourceId": pobs.source_id,
                        "observedAt": pobs.observed_at,
                        "provenance": pobs.provenance,
                    }
                    # Deduplicate by (routeId, name, pathPatterns, dial, sourceId)
                    if not any(
                        s.get("serviceType") == "proxy_vhost"
                        and s.get("routeId") == route_id
                        and s.get("name") == pattern
                        and s.get("upstreamId") == upstream_id
                        and s.get("pathPatterns") == norm_paths
                        for s in backend_host["services"]
                    ):
                        backend_host["services"].append(svc)
            if proxy_host_id and bid and proxy_host_id != bid:
                label = ", ".join(norm_patterns) if norm_patterns else clean_dial
                path_suffix = ",".join(norm_paths)
                _add_edge(
                    {
                        "id": _hash_id(
                            "edge",
                            f"proxy_route|{pobs.source_id}|{route_id}|{proxy_host_id}|{bid}|{path_suffix}|{upstream_id}",
                        ),
                        "kind": "proxy_route",
                        "fromId": proxy_host_id,
                        "toId": bid,
                        "routeId": route_id,
                        "upstreamId": upstream_id,
                        "label": label,
                        "hostPatterns": list(norm_patterns),
                        "pathPatterns": list(norm_paths),
                        "dial": clean_dial,
                        "sourceId": pobs.source_id,
                        "observedAt": pobs.observed_at,
                        "provenance": pobs.provenance,
                    }
                )

        routes.append(
            {
                "id": route_id,
                "nativeId": raw_route_id,
                "hostPatterns": norm_patterns,
                "pathPatterns": norm_paths,
                "upstreams": upstreams_out,
                "proxyHostId": proxy_host_id,
                "backendHostIds": backend_host_ids,
                "unresolved": pobs.unresolved,
                "sourceId": pobs.source_id,
                "observedAt": pobs.observed_at,
                "provenance": pobs.provenance,
            }
        )

    # Canonicalize external endpoints (Cloudflare Workers/Tunnels, Tailscale Funnel, etc.)
    external_endpoints: list[dict[str, Any]] = []
    seen_ext_ids: set[str] = set()
    for eobs, is_stale in raw_external:
        raw_eid = sanitize_plain_text(eobs.endpoint_id) or _hash_id(
            "ext", f"{eobs.source_id}|{eobs.platform}|{eobs.hostname or eobs.url}"
        )
        eid = _hash_id("ext", json.dumps([eobs.source_id, raw_eid]))
        if eid in seen_ext_ids:
            continue
        seen_ext_ids.add(eid)

        norm_host = normalize_fqdn(eobs.hostname) if eobs.hostname else None
        origin_host_id = eobs.origin_ref if eobs.origin_ref in hosts_by_id else _resolve_target_host_id(
            eobs.origin_ref, ident, cname_map, a_map, search_domains
        )
        ext_upstreams: list[dict[str, Any]] = []
        for idx, up in enumerate(eobs.upstreams):
            up_host, up_port = up.host, up.port
            if not up_host:
                up_host, parsed_port = _parse_dial_host_port(up.dial)
                if up_port is None:
                    up_port = parsed_port
            bid = _resolve_target_host_id(up_host, ident, cname_map, a_map, search_domains)
            ext_upstreams.append(
                {
                    "id": _hash_id("extup", f"{eid}|{idx}|{up.dial}"),
                    "dial": sanitize_plain_text(up.dial),
                    "host": up_host,
                    "port": up_port,
                    "scheme": up.scheme,
                    "backendHostId": bid,
                }
            )

        targets = {up["backendHostId"] for up in ext_upstreams if up["backendHostId"]}
        if origin_host_id:
            targets.add(origin_host_id)
        elif len(targets) == 1 and not eobs.origin_ref:
            origin_host_id = next(iter(targets))
        external_endpoints.append(
            {
                "id": eid,
                "endpointId": raw_eid,
                "platform": sanitize_plain_text(eobs.platform),
                "account": sanitize_plain_text(eobs.account) or None,
                "environment": sanitize_plain_text(eobs.environment) or None,
                "kind": sanitize_plain_text(eobs.kind) or "service",
                "hostname": norm_host,
                "url": sanitize_plain_text(eobs.url) or None,
                "originRef": sanitize_plain_text(eobs.origin_ref) or None,
                "originHostId": origin_host_id,
                "upstreams": ext_upstreams,
                "status": "stale" if is_stale else sanitize_plain_text(eobs.status) or "ok",
                "sourceId": eobs.source_id,
                "observedAt": eobs.observed_at,
                "provenance": eobs.provenance,
            }
        )
        for target in sorted(targets):
            _add_edge(
                {
                    "id": _hash_id("edge", f"external_ingress|{eid}|{target}"),
                    "kind": "external_ingress",
                    "fromId": eid,
                    "toId": target,
                    "label": norm_host or sanitize_plain_text(eobs.url) or eobs.platform,
                    "sourceId": eobs.source_id,
                    "observedAt": eobs.observed_at,
                    "provenance": eobs.provenance,
                }
            )
    external_endpoints.sort(key=lambda e: (e["platform"], e["hostname"] or "", e["id"]))

    # 4. Derive truthful observed topology edges
    if ident.local_host_id and ident.gateway_host_id and ident.local_host_id != ident.gateway_host_id:
        _add_edge(
            {
                "id": _hash_id("edge", f"default_route|{ident.local_host_id}|{ident.gateway_host_id}"),
                "kind": "default_route",
                "fromId": ident.local_host_id,
                "toId": ident.gateway_host_id,
                "label": route_meta.get("iface") or "default",
                "sourceId": "local:network",
                "observedAt": ts,
                "provenance": "observed",
            }
        )

    # Observed controller uplinks (ClientObservation.uplink_id)
    for host in ident.hosts:
        uplink_hid = host.get("uplinkHostId")
        if uplink_hid and uplink_hid in hosts_by_id and uplink_hid != host["id"]:
            _add_edge(
                {
                    "id": _hash_id("edge", f"uplink|{host['id']}|{uplink_hid}"),
                    "kind": "uplink",
                    "fromId": host["id"],
                    "toId": uplink_hid,
                    "label": "uplink",
                    "sourceId": host["uplinkSourceId"],
                    "observedAt": host["lastSeen"],
                    "provenance": "observed",
                }
            )

    # Observed resolver usage from local host -> active resolvers
    if ident.local_host_id:
        for res in resolvers:
            if not res["isCurrent"] or not res["fresh"] or res.get("scope") == "fallback":
                continue
            target_id = res["hostId"] or res["id"]
            if target_id == ident.local_host_id:
                continue
            _add_edge(
                {
                    "id": _hash_id("edge", f"uses_resolver|{ident.local_host_id}|{res['id']}"),
                    "kind": "uses_resolver",
                    "fromId": ident.local_host_id,
                    "toId": target_id,
                    "resolverId": res["id"],
                    "label": res["name"],
                    "sourceId": res["sourceId"],
                    "observedAt": res["observedAt"],
                    "provenance": "observed",
                }
            )

    for rec in records:
        if rec["resolverId"] and rec["enabled"]:
            _add_edge({
                "id": _hash_id("edge", f"serves_record|{rec['resolverId']}|{rec['id']}"),
                "kind": "serves_record", "fromId": rec["resolverId"], "toId": rec["id"],
                "label": rec["owner"], "sourceId": rec["sourceId"],
                "observedAt": rec["observedAt"], "provenance": rec["provenance"],
            })
        if not rec["enabled"] or not rec["hostId"]:
            continue
        if rec["type"] in ("A", "AAAA"):
            _add_edge(
                {
                    "id": _hash_id("edge", f"dns_a|{rec['id']}|{rec['hostId']}"),
                    "kind": "dns_a",
                    "fromId": rec["id"],
                    "toId": rec["hostId"],
                    "label": rec["owner"],
                    "sourceId": rec["sourceId"],
                    "observedAt": rec["observedAt"],
                    "provenance": rec["provenance"],
                }
            )
        elif rec["type"] == "CNAME":
            _add_edge(
                {
                    "id": _hash_id("edge", f"dns_cname|{rec['id']}|{rec['hostId']}"),
                    "kind": "dns_cname",
                    "fromId": rec["id"],
                    "toId": rec["hostId"],
                    "label": f"{rec['owner']} -> {rec['value']}",
                    "sourceId": rec["sourceId"],
                    "observedAt": rec["observedAt"],
                    "provenance": rec["provenance"],
                }
            )

    for custom_edge in extra_edges or []:
        if isinstance(custom_edge, dict) and custom_edge.get("id"):
            _add_edge(copy.deepcopy(custom_edge))

    # 5. Preserve the first sighting while refreshing current claimants.
    all_incidents: list[dict[str, Any]] = []
    seen_inc_ids: set[str] = set()
    for inc in incidents or []:
        inc_copy = copy.deepcopy(inc)
        iid = str(inc_copy.get("id") or "")
        if iid and iid in seen_inc_ids:
            continue
        if iid:
            seen_inc_ids.add(iid)
        all_incidents.append(inc_copy)

    prior_incidents = {inc["id"]: inc for inc in previous.get("incidents", [])}
    supplied_conflicts = {inc["id"]: inc for inc in all_incidents if inc.get("kind") == "IP_CONFLICT" and inc.get("id")}
    for conflict in ident.conflicts:
        inc_id = _hash_id("inc", f"ip_conflict|{conflict['ip']}")
        if inc_id in supplied_conflicts:
            supplied_conflicts[inc_id].update(subjects=conflict["hostIds"], lastSeen=conflict["observedAt"],
                                              observedAt=conflict["observedAt"])
            continue
        if inc_id in seen_inc_ids:
            continue
        seen_inc_ids.add(inc_id)
        subjects = conflict["hostIds"]
        all_incidents.append(
            {
                "id": inc_id,
                "kind": "IP_CONFLICT",
                "severity": "error",
                "confidence": 0.95,
                "state": "open",
                "title": f"IP conflict on {conflict['ip']}",
                "detail": f"Multiple MACs claim {conflict['ip']}: {', '.join(conflict['macs'])}",
                "subjects": subjects,
                "firstSeen": prior_incidents.get(inc_id, {}).get("firstSeen", conflict["observedAt"]),
                "lastSeen": conflict["observedAt"],
                "sourceId": conflict["sourceId"],
                "observedAt": conflict["observedAt"],
                "provenance": "derived",
            }
        )

    all_diffs = [copy.deepcopy(d) for d in (dns_diffs or [])]

    # 6. History (strictly separated RTT vs byte-rate series, deep-copied)
    history_out = (
        copy.deepcopy(history)
        if isinstance(history, dict)
        else {
            "windowHours": 24,
            "rttSeries": {},
            "byteRateSeries": {},
        }
    )
    history_out.setdefault("windowHours", 24)
    history_out.setdefault("rttSeries", {})
    history_out.setdefault("byteRateSeries", {})

    # 7. Deduplicated coverage-aware summary
    summary = compute_summary(
        hosts=ident.hosts,
        resolvers=resolvers,
        records=records,
        dns_diffs=all_diffs,
        routes=routes,
        incidents=all_incidents,
        external_endpoints=external_endpoints,
        coverage=coverage,
    )

    gateway_host = hosts_by_id.get(ident.gateway_host_id or "")
    local_host = hosts_by_id.get(ident.local_host_id or "")

    return {
        "schemaVersion": SCHEMA_VERSION,
        "meta": {
            "schemaVersion": SCHEMA_VERSION,
            "revision": int(revision),
            "collectedAt": ts,
            "durationMs": int(duration_ms),
            "cadenceSec": int(cadence_sec),
            "networkScope": {
                "name": "lan",
                "gatewayIp": route_meta.get("gateway") or (gateway_host.get("primaryIp") if gateway_host else None),
                "gatewayMac": gateway_host.get("primaryMac") if gateway_host else None,
                "gatewayHostId": ident.gateway_host_id,
                "localHostId": ident.local_host_id,
                "localHostname": local_hostname or (local_host.get("displayName") if local_host else None),
                "searchDomains": search_domains,
                "subnets": _infer_subnets(ident.addresses),
            },
        },
        "coverage": coverage,
        "hosts": ident.hosts,
        "interfaces": ident.interfaces,
        "addresses": ident.addresses,
        "resolvers": resolvers,
        "records": records,
        "dnsDiffs": all_diffs,
        "routes": routes,
        "externalEndpoints": external_endpoints,
        "edges": edges,
        "incidents": all_incidents,
        "history": history_out,
        "summary": summary,
    }


def validate_snapshot_v3(snapshot: dict[str, Any]) -> list[str]:
    """Check the wire format and both directions of graph links before publication."""
    if not isinstance(snapshot, dict):
        return ["snapshot must be a JSON object"]
    errors = []
    if snapshot.get("schemaVersion") != SCHEMA_VERSION:
        errors.append("invalid schemaVersion")
    objects = {"meta", "summary", "history"}
    for key in REQUIRED_TOP_LEVEL_KEYS:
        expected = dict if key in objects else list
        if not isinstance(snapshot.get(key), expected):
            errors.append(f"{key} must be a {expected.__name__}")
    if errors:
        return errors

    meta = snapshot["meta"]
    if meta.get("schemaVersion") != SCHEMA_VERSION or type(meta.get("revision")) is not int:
        errors.append("invalid meta schemaVersion or revision")

    def valid_id(value):
        return isinstance(value, str) and bool(value.strip())

    def number(value):
        return type(value) is int or (type(value) is float and math.isfinite(value))

    def timestamp(value):
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            return dt if dt.tzinfo else None
        except ValueError:
            return None

    def enum(value, choices):
        return isinstance(value, str) and value in choices

    def items(row, field):
        values = row.get(field)
        if not isinstance(values, list) or not all(isinstance(v, dict) for v in values):
            errors.append(f"{row.get('id')} {field} must be a list of objects")
            return []
        return values

    indexes = {}
    used = set()
    for key in REQUIRED_TOP_LEVEL_KEYS:
        if key in objects:
            continue
        index = indexes[key] = {}
        for row in items(snapshot, key):
            if key == "coverage":
                sid = row.get("sourceId")
                if not valid_id(sid) or sid in index:
                    errors.append(f"invalid or duplicate coverage sourceId {sid!r}")
                    continue
                index[sid] = row
                if not enum(row.get("providerKind"), VALID_PROVIDER_KINDS) or not enum(
                    row.get("status"), VALID_PROVIDER_STATUSES
                ):
                    errors.append(f"invalid coverage for {sid}")
                continue
            eid = row.get("id")
            if not valid_id(eid) or eid in used:
                errors.append(f"invalid or duplicate id in {key}: {eid!r}")
                continue
            used.add(eid)
            index[eid] = row
            if key not in ("incidents", "dnsDiffs"):
                if not enum(row.get("provenance"), VALID_PROVENANCES):
                    errors.append(f"{eid} invalid provenance")
                if key != "hosts" and (not valid_id(row.get("sourceId")) or not row.get("observedAt")):
                    errors.append(f"{eid} missing sourceId or observedAt")

    hosts, interfaces, addresses = (indexes[k] for k in ("hosts", "interfaces", "addresses"))
    resolvers, records, routes = (indexes[k] for k in ("resolvers", "records", "routes"))
    nodes = used - indexes["incidents"].keys() - indexes["edges"].keys() - indexes["dnsDiffs"].keys()

    def link(row, field, targets, *, nullable=False):
        ref = row.get(field)
        if nullable and ref is None:
            return None
        if not valid_id(ref) or ref not in targets:
            errors.append(f"{row.get('id')} invalid {field} {ref!r}")
            return None
        return ref

    def links(row, field, targets):
        refs = row.get(field)
        if not isinstance(refs, list) or not all(valid_id(ref) for ref in refs):
            errors.append(f"{row.get('id')} {field} must be a list of ids")
            return set()
        result = set(refs)
        if len(refs) != len(result) or result.difference(targets):
            errors.append(f"{row.get('id')} duplicate or missing references in {field}")
        return result.intersection(targets)

    scope = meta.get("networkScope")
    if not isinstance(scope, dict):
        errors.append("meta.networkScope must be an object")
    else:
        for field in ("gatewayHostId", "localHostId"):
            link(scope, field, hosts, nullable=True)

    def reciprocal(parents, children, field, backref, *, nullable=False):
        memberships = {}
        for pid, parent in parents.items():
            memberships[pid] = links(parent, field, children)
            for child in memberships[pid]:
                if children[child].get(backref) != pid:
                    errors.append(f"{pid} non-reciprocal {field} for {child}")
        for cid, child in children.items():
            parent = link(child, backref, parents, nullable=nullable)
            if parent and cid not in memberships[parent]:
                errors.append(f"{cid} not listed in {parent}.{field}")

    reciprocal(hosts, interfaces, "interfaceIds", "hostId")
    reciprocal(hosts, addresses, "addressIds", "hostId")
    reciprocal(interfaces, addresses, "addressIds", "interfaceId", nullable=True)

    proxy_services = []
    for hid, host in hosts.items():
        name = host.get("displayName")
        if not valid_id(name) or name.lower() in ("unix?", "unknown device", "—", "-") or is_ha_uuid_hostname(name):
            errors.append(f"{hid} junk displayName: {name!r}")
        if host.get("randomizedMac") and host.get("vendor") is not None:
            errors.append(f"{hid} guessed vendor for randomized MAC")
        if host.get("presence") not in ("online", "seen_recently", "unknown", "offline"):
            errors.append(f"{hid} invalid presence")
        link(host, "uplinkHostId", hosts, nullable=True)
        for svc in items(host, "services"):
            if str(svc.get("name")).lower() == "unix?":
                errors.append(f"{hid} junk service name")
            if svc.get("serviceType") == "proxy_vhost":
                proxy_services.append(svc)

    for iid, iface in interfaces.items():
        if iface.get("isVirtual") or is_virtual_interface(iface.get("name")):
            errors.append(f"virtual interface {iid}")
        if is_randomized_mac(iface.get("mac")) and (not iface.get("randomizedMac") or iface.get("vendor") is not None):
            errors.append(f"{iid} unflagged randomized MAC or guessed vendor")
        speed = iface.get("linkSpeedMbit")
        if speed is not None and (not number(speed) or speed <= 0):
            errors.append(f"{iid} non-positive linkSpeedMbit")

    for aid, addr in addresses.items():
        ip = normalize_ip(addr.get("ip"))
        if not ip or not ip.is_lan_eligible:
            errors.append(f"{aid} non-LAN address")
        iid = addr.get("interfaceId")
        if valid_id(iid) and iid in interfaces and interfaces[iid].get("hostId") != addr.get("hostId"):
            errors.append(f"{aid} belongs to a different host from {iid}")

    for rid, res in resolvers.items():
        link(res, "hostId", hosts, nullable=True)
        if not valid_id(res.get("name")) or res["name"].lower() == "unix?":
            errors.append(f"{rid} junk resolver name")
        if not valid_id(res.get("address")) or not valid_id(res.get("scope")) or (
            type(res.get("port")) is not int or not 1 <= res["port"] <= 65535
        ):
            errors.append(f"{rid} invalid resolver endpoint")
    for rec in records.values():
        link(rec, "hostId", hosts, nullable=True)
        link(rec, "resolverId", resolvers, nullable=True)
        if "resolverId" not in rec:
            errors.append(f"{rec['id']} missing resolverId")
    for diff in indexes["dnsDiffs"].values():
        answers = diff.get("resolvers", {})
        if not isinstance(answers, dict):
            errors.append(f"{diff['id']} invalid resolvers")
            continue
        for rid, answer in answers.items():
            if rid not in resolvers or not isinstance(answer, dict):
                errors.append(f"{diff['id']} invalid resolver {rid!r}")
            elif "recordIds" in answer:
                links(answer, "recordIds", records)

    upstreams = {}
    for key in ("routes", "externalEndpoints"):
        for eid, entity in indexes[key].items():
            backends = set()
            for up in items(entity, "upstreams"):
                uid = up.get("id")
                if not valid_id(uid) or uid in used:
                    errors.append(f"{eid} invalid or duplicate upstream id")
                else:
                    used.add(uid)
                    upstreams[uid] = eid
                bid = link(up, "backendHostId", hosts, nullable=True)
                if bid:
                    backends.add(bid)
            if key == "routes":
                link(entity, "proxyHostId", hosts, nullable=True)
                if links(entity, "backendHostIds", hosts) != backends:
                    errors.append(f"{eid} inconsistent backendHostIds")
            else:
                link(entity, "originHostId", hosts, nullable=True)
                if not all(valid_id(entity.get(f)) for f in ("platform", "kind", "status")):
                    errors.append(f"{eid} incomplete external endpoint")

    def route_links(row):
        rid = link(row, "routeId", routes)
        uid = link(row, "upstreamId", upstreams)
        if rid and uid and upstreams[uid] != rid:
            errors.append(f"{uid} belongs to a different route")
        if rid and routes[rid].get("sourceId") != row.get("sourceId"):
            errors.append(f"{rid} sourceId mismatch")

    for svc in proxy_services:
        route_links(svc)
    for edge in indexes["edges"].values():
        link(edge, "fromId", nodes)
        link(edge, "toId", nodes)
        link(edge, "resolverId", resolvers, nullable=True)
        if edge.get("kind") == "proxy_route" or "routeId" in edge:
            route_links(edge)
    for inc in indexes["incidents"].values():
        links(inc, "subjects", nodes | indexes["dnsDiffs"].keys())

    history = snapshot["history"]
    end = timestamp(meta.get("collectedAt"))
    hours = history.get("windowHours")
    if not end or not number(hours) or not 0 < hours <= 24:
        errors.append("invalid collection timestamp or history window")
    else:
        for field, units, forbidden, owners in (
            ("rttSeries", ("rttMs",), ("rxBytesPerSec", "txBytesPerSec"), hosts.keys() | resolvers.keys()),
            ("byteRateSeries", ("rxBytesPerSec", "txBytesPerSec"), ("rttMs",), hosts.keys() | interfaces.keys()),
        ):
            series = history.get(field)
            if not isinstance(series, dict):
                errors.append(f"history.{field} must be an object")
                continue
            for owner, points in series.items():
                if owner not in owners or not isinstance(points, list):
                    errors.append(f"invalid {field} for {owner}")
                    continue
                for point in points:
                    ts = timestamp(point.get("ts")) if isinstance(point, dict) else None
                    if not ts or not timedelta(0) <= end - ts <= timedelta(hours=hours):
                        errors.append(f"{field} point outside history window")
                        break
                    if any(k in point for k in forbidden) or any(
                        not number(point.get(k)) or point[k] < 0 for k in units
                    ):
                        errors.append(f"invalid {field} units or value")
                        break

    expected = compute_summary(
        hosts=list(hosts.values()), resolvers=list(resolvers.values()), records=list(records.values()),
        dns_diffs=list(indexes["dnsDiffs"].values()), routes=list(routes.values()),
        incidents=[i for i in indexes["incidents"].values() if isinstance(i.get("subjects"), list)],
        external_endpoints=list(indexes["externalEndpoints"].values()), coverage=list(indexes["coverage"].values()),
    )
    for key, value in expected.items():
        if snapshot["summary"].get(key) != value:
            errors.append(f"summary.{key} mismatch: expected {value!r}")
    return errors


def default_snapshot_v3_path() -> Path:
    """Default atomic output path under ``$XDG_STATE_HOME/lanarchy/snapshot-v3.json``.

    Deliberately distinct from legacy ``snapshot.json`` so Snapshot v3 never
    clobbers the live legacy Panel.qml snapshot during incremental rollout.
    """
    return plugin_paths.state_dir_path() / "snapshot-v3.json"


def write_snapshot_v3(snapshot: dict[str, Any], path: Path | None = None, *, indent: int | None = 2) -> Path:
    """Validate and atomically persist Snapshot v3.

    - Validates graph integrity BEFORE writing (never publishes a broken snapshot).
    - Refuses to write inside the watched plugin directory.
    - Enforces ``0700`` private directory mode ONLY inside Lanarchy's own
      ``state_dir()``; explicit export paths preserve their existing parent
      directory permissions.
    """
    validation_errors = validate_snapshot_v3(snapshot)
    if validation_errors:
        raise ValueError(f"refusing to publish invalid Snapshot v3: {'; '.join(validation_errors[:5])}")

    target = Path(path) if path is not None else default_snapshot_v3_path()
    plugin_root = plugin_paths.plugin_config_dir().resolve()
    # Atomic rename replaces a final symlink itself. Check both paths.
    destination = target.parent.resolve() / target.name
    resolved_target = target.resolve()
    if any(p == plugin_root or plugin_root in p.parents for p in (destination, resolved_target)):
        raise ValueError(f"refusing to write runtime snapshot inside plugin directory: {target}")

    state_path = plugin_paths.state_dir_path()
    state_root = state_path.resolve()
    if state_root / "snapshot.json" in (destination, resolved_target):
        raise ValueError("refusing to overwrite the legacy panel snapshot")
    return plugin_paths.atomic_write_json(
        target, snapshot, indent=indent,
        private_parent=destination.parent == state_root and not state_path.is_symlink(),
    )


def create_default_registry() -> ProviderRegistry:
    """Create a zero-config ProviderRegistry with local network & local DNS providers."""
    registry = ProviderRegistry()
    registry.register(LocalNetworkProvider())
    registry.register(LocalDnsProvider())
    return registry


def collect_zero_config_snapshot(
    *,
    registry: ProviderRegistry | None = None,
    revision: int = 1,
    user_aliases: dict[str, str] | None = None,
    timeout_s: float = COLLECTION_DEADLINE_S,
    previous_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one zero-config passive fast pass within ``timeout_s`` and return Snapshot v3."""
    t0 = time.monotonic()
    reg = registry if registry is not None else create_default_registry()
    batches = reg.collect_all(timeout_s=timeout_s)
    duration_ms = int((time.monotonic() - t0) * 1000)
    return build_snapshot_v3(
        batches,
        revision=revision,
        previous_snapshot=previous_snapshot,
        duration_ms=duration_ms,
        user_aliases=user_aliases,
    )


def collect_configured_snapshot(
    *,
    registry: ProviderRegistry | None = None,
    sources_path: Path | None = None,
    auto_detect: bool = True,
    revision: int = 1,
    user_aliases: dict[str, str] | None = None,
    timeout_s: float = COLLECTION_DEADLINE_S,
    previous_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run passive local + configured read-only providers and return Snapshot v3.

    Computes cross-resolver DNS diffs via ``collectors.dns_health.compute_dns_diffs``
    whenever multiple DNS resolvers/records are present.
    """
    from collectors.config import build_configured_registry
    from collectors.dns_health import compute_dns_diffs

    t0 = time.monotonic()
    reg = (
        registry
        if registry is not None
        else build_configured_registry(sources_path=sources_path, auto_detect=auto_detect)
    )
    batches = reg.collect_all(timeout_s=timeout_s)
    duration_ms = int((time.monotonic() - t0) * 1000)
    prelim = build_snapshot_v3(
        batches,
        revision=revision,
        previous_snapshot=previous_snapshot,
        duration_ms=duration_ms,
        user_aliases=user_aliases,
    )
    if prelim["records"] and len(prelim["resolvers"]) >= 2:
        try:
            report = compute_dns_diffs(
                prelim["records"],
                prelim["resolvers"],
                prelim["hosts"],
                batches,
                observed_at=prelim["meta"]["collectedAt"],
            )
            if report.diffs or report.incidents:
                return build_snapshot_v3(
                    batches,
                    revision=revision,
                    previous_snapshot=previous_snapshot,
                    duration_ms=duration_ms,
                    user_aliases=user_aliases,
                    dns_diffs=report.diffs,
                    incidents=report.incidents,
                )
        except Exception:
            pass
    return prelim


def collect_and_write_v3(
    *,
    sources_path: Path | None = None,
    auto_detect: bool = True,
    out_path: Path | None = None,
    indent: int | None = 2,
) -> dict[str, Any]:
    """Collect configured Snapshot v3, increment revision, and atomically persist it."""
    previous = None
    target = Path(out_path) if out_path is not None else default_snapshot_v3_path()
    try:
        prior = json.loads(target.read_text(encoding="utf-8"))
        if not validate_snapshot_v3(prior):
            previous = prior
    except (OSError, ValueError):
        pass
    revision = previous["meta"]["revision"] + 1 if previous else 1
    snapshot = collect_configured_snapshot(
        sources_path=sources_path,
        auto_detect=auto_detect,
        previous_snapshot=previous,
        revision=revision,
    )
    write_snapshot_v3(snapshot, target, indent=indent)
    return snapshot


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m collectors.snapshot",
        description="Lanarchy 1.0 read-only Snapshot v3 collector.",
    )
    parser.add_argument(
        "--zero-config",
        action="store_true",
        help="Run only zero-config passive local providers (ignore sources.json and auto-detected connectors).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Collect live Snapshot v3 and print JSON to stdout without writing state.",
    )
    parser.add_argument(
        "--write",
        nargs="?",
        const="",
        default=None,
        metavar="PATH",
        help="Collect and atomically write Snapshot v3 to PATH (defaults to $XDG_STATE_HOME/lanarchy/snapshot-v3.json).",
    )
    parser.add_argument(
        "--out",
        default=None,
        metavar="PATH",
        help="Explicit output path for Snapshot v3 (preserves existing parent directory permissions).",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON.",
    )
    args = parser.parse_args(argv)

    previous = None
    if args.write == "" and args.out is None and not args.dry_run:
        try:
            prior = json.loads(default_snapshot_v3_path().read_text(encoding="utf-8"))
            if not validate_snapshot_v3(prior):
                previous = prior
        except (OSError, ValueError):
            pass
    revision = previous["meta"]["revision"] + 1 if previous else 1
    if args.zero_config:
        snapshot = collect_zero_config_snapshot(previous_snapshot=previous, revision=revision)
    else:
        snapshot = collect_configured_snapshot(previous_snapshot=previous, revision=revision)
    indent = None if args.compact else 2

    target_raw = args.out if args.out is not None else args.write
    if target_raw is not None and not args.dry_run:
        out_path = Path(target_raw) if target_raw else None
        written = write_snapshot_v3(snapshot, out_path, indent=indent)
        print(json.dumps({"ok": True, "path": str(written), "summary": snapshot["summary"]}, indent=indent))
        return 0

    errors = validate_snapshot_v3(snapshot)
    if errors:
        parser.error("; ".join(errors[:5]))
    json.dump(snapshot, sys.stdout, indent=indent, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
