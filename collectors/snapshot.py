"""Immutable Snapshot v3 builder, validator, atomic writer, and CLI.

Schema ``schemaVersion: 3`` top-level contract:
  - ``schemaVersion``: 3
  - ``meta``:          revision, collectedAt, durationMs, cadenceSec, networkScope
  - ``coverage``:      per-source observation health and capabilities
  - ``hosts``:         canonical physical LAN / overlay Host entities
  - ``interfaces``:    canonical physical Interface entities (link speed != byte rate)
  - ``addresses``:     canonical LAN / overlay Address entities
  - ``resolvers``:     independent DNS resolver entities
  - ``records``:       canonical local DNS records (may exist without a host)
  - ``dnsDiffs``:      normalized cross-resolver effective/structural comparisons
  - ``routes``:        reverse-proxy routes resolved onto backend hosts
  - ``edges``:         typed, provenance-tagged graph relationships
  - ``incidents``:     debounced actionable anomalies
  - ``history``:       bounded 24h separated RTT and byte-rate series
  - ``summary``:       single deduplicated health summary shared by every surface

CLI usage (zero-config, read-only):
  python3 -m collectors.snapshot --dry-run
  python3 -m collectors.snapshot --write
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import sys
import time
from pathlib import Path
from typing import Any, Iterable

import plugin_paths
from collectors.identity import (
    is_ha_uuid_hostname,
    is_junk_or_placeholder_name,
    is_randomized_mac,
    is_virtual_interface,
    normalize_fqdn,
    normalize_ip,
    resolve_identities,
    sanitize_plain_text,
    short_dns_label,
)
from collectors.local_net import LocalDnsProvider, LocalNetworkProvider
from collectors.providers import (
    DnsRecordObservation,
    ObservationBatch,
    ProviderRegistry,
    ProxyRouteObservation,
    ResolverStatusObservation,
    VALID_PROVENANCES,
    utc_now_iso,
)

SCHEMA_VERSION = 3
DEFAULT_CADENCE_SEC = 30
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
    "edges",
    "incidents",
    "history",
    "summary",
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


def _resolve_upstream_host_id(
    host_str: str | None,
    host_by_ip: dict[str, str],
    host_by_name: dict[str, str],
) -> str | None:
    if not host_str:
        return None
    nip = normalize_ip(host_str)
    if nip:
        return host_by_ip.get(nip.ip)
    fqdn = normalize_fqdn(host_str)
    if not fqdn:
        return None
    if fqdn in host_by_name:
        return host_by_name[fqdn]
    short = short_dns_label(fqdn)
    return host_by_name.get(short)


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
    if ":" in raw:
        host, port_s = raw.rsplit(":", 1)
        if port_s.isdigit():
            return host, int(port_s)
    return raw, None


def compute_summary(
    *,
    hosts: list[dict[str, Any]],
    resolvers: list[dict[str, Any]],
    records: list[dict[str, Any]],
    dns_diffs: list[dict[str, Any]],
    routes: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute the single deduplicated health summary shared by all UI/IPC consumers."""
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
    resolvers_healthy = sum(1 for r in resolvers if str(r.get("status") or "") == "ok")
    dns_diff_count = sum(1 for d in dns_diffs if str(d.get("kind") or "") != "agree")
    incidents_count = len(open_incidents)

    has_error = (
        any(str(inc.get("severity") or "").lower() in ("error", "critical") for inc in open_incidents)
        or (resolvers_total > 0 and resolvers_healthy == 0)
        or hosts_offline > 0
    )
    has_attention = (
        hosts_attention > 0
        or dns_diff_count > 0
        or incidents_count > 0
        or (resolvers_total > 0 and resolvers_healthy < resolvers_total)
    )
    if has_error:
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
        "incidentsCount": incidents_count,
        "resolversHealthy": resolvers_healthy,
        "resolversTotal": resolvers_total,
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
    dns_diffs: list[dict[str, Any]] | None = None,
    incidents: list[dict[str, Any]] | None = None,
    history: dict[str, Any] | None = None,
    extra_edges: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble an immutable Snapshot v3 document from provider ObservationBatches."""
    ts = collected_at or utc_now_iso()
    batch_list = list(batches)

    # 1. Resolve canonical hosts, interfaces, addresses
    ident = resolve_identities(
        batch_list,
        user_aliases=user_aliases,
        extra_evidence=extra_evidence,
        now_iso=ts,
    )
    hosts_by_id = {h["id"]: h for h in ident.hosts}

    # 2. Coverage from every batch
    coverage = [b.to_coverage_dict() for b in batch_list]

    # 3. Extract DNS records, resolvers, and proxy routes from non-disabled batches
    raw_records: list[DnsRecordObservation] = []
    raw_resolvers: list[ResolverStatusObservation] = []
    raw_routes: list[ProxyRouteObservation] = []
    search_domains: list[str] = []
    route_meta: dict[str, Any] = {}
    local_hostname = ""

    for batch in batch_list:
        if isinstance(batch.metadata, dict):
            if batch.metadata.get("route") and not route_meta:
                route_meta = dict(batch.metadata["route"])
            if batch.metadata.get("hostname") and not local_hostname:
                local_hostname = sanitize_plain_text(batch.metadata["hostname"])
        if batch.status == "disabled":
            continue
        for obs in batch.observations:
            if isinstance(obs, DnsRecordObservation):
                raw_records.append(obs)
            elif isinstance(obs, ResolverStatusObservation):
                raw_resolvers.append(obs)
                for dom in obs.search_domains:
                    if dom and dom not in search_domains:
                        search_domains.append(dom)
            elif isinstance(obs, ProxyRouteObservation):
                raw_routes.append(obs)

    # Canonicalize resolvers (deduplicated by address, enriched with canonical hostId/displayName)
    resolvers_by_addr: dict[str, dict[str, Any]] = {}
    resolver_order: list[str] = []
    for robs in raw_resolvers:
        nip = normalize_ip(robs.address)
        addr = nip.ip if nip else sanitize_plain_text(robs.address)
        if not addr:
            continue
        host_id = ident.host_by_ip.get(addr)
        if not host_id and robs.name:
            host_id = ident.host_by_name.get(short_dns_label(robs.name))
        host_name = hosts_by_id[host_id]["displayName"] if host_id and host_id in hosts_by_id else None
        display_name = sanitize_plain_text(robs.name) or host_name or addr
        entry = {
            "id": robs.resolver_id or f"resolver:{addr}",
            "name": display_name,
            "address": addr,
            "port": int(robs.port),
            "hostId": host_id,
            "interface": robs.interface,
            "isCurrent": bool(robs.is_current),
            "accessible": robs.accessible,
            "status": robs.status,
            "rttMs": robs.rtt_ms,
            "blocking": robs.blocking,
            "recordCount": robs.record_count,
            "searchDomains": list(robs.search_domains),
            "mdnsEnabled": robs.mdns_enabled,
            "sourceId": robs.source_id,
            "observedAt": robs.observed_at,
            "provenance": robs.provenance,
        }
        if addr not in resolvers_by_addr:
            resolver_order.append(addr)
            resolvers_by_addr[addr] = entry
        else:
            # Prefer richer provider record (e.g. Pi-hole API over local resolvectl)
            prev = resolvers_by_addr[addr]
            if prev.get("blocking") is None and entry.get("blocking") is not None:
                prev["blocking"] = entry["blocking"]
            if prev.get("rttMs") is None and entry.get("rttMs") is not None:
                prev["rttMs"] = entry["rttMs"]
            if prev.get("recordCount") is None and entry.get("recordCount") is not None:
                prev["recordCount"] = entry["recordCount"]
            if entry["isCurrent"]:
                prev["isCurrent"] = True
            if not prev.get("name") or prev["name"] == addr:
                prev["name"] = entry["name"]
    resolvers = [resolvers_by_addr[addr] for addr in resolver_order]

    # Canonicalize DNS records — records may have hostId=None (dangling records are never hidden)
    records: list[dict[str, Any]] = []
    seen_rec_ids: set[str] = set()
    for dobs in raw_records:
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
            host_id = ident.host_by_name.get(value) or ident.host_by_name.get(short_dns_label(value))
        else:
            value = sanitize_plain_text(dobs.value)
            host_id = None

        rec_id = (
            sanitize_plain_text(dobs.record_id)
            if dobs.record_id
            else _hash_id("rec", f"{dobs.source_id}|{owner}|{rtype}|{value}")
        )
        if rec_id in seen_rec_ids:
            continue
        seen_rec_ids.add(rec_id)
        records.append(
            {
                "id": rec_id,
                "owner": owner,
                "type": rtype,
                "value": value,
                "ttl": dobs.ttl,
                "enabled": bool(dobs.enabled),
                "origin": dobs.origin,
                "scope": dobs.scope,
                "hostId": host_id,
                "sourceId": dobs.source_id,
                "observedAt": dobs.observed_at,
                "provenance": dobs.provenance,
            }
        )
    records.sort(key=lambda r: (r["owner"], r["type"], r["sourceId"], r["value"]))

    # Canonicalize proxy routes and attach virtual-host services onto backend hosts
    routes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_edge_ids: set[str] = set()

    def _add_edge(edge: dict[str, Any]) -> None:
        eid = str(edge["id"])
        if eid in seen_edge_ids:
            return
        seen_edge_ids.add(eid)
        edges.append(edge)

    for pobs in raw_routes:
        proxy_host_id = None
        if pobs.proxy_host_ip:
            nip = normalize_ip(pobs.proxy_host_ip)
            if nip:
                proxy_host_id = ident.host_by_ip.get(nip.ip)

        norm_patterns = [
            fqdn for p in pobs.host_patterns if (fqdn := normalize_fqdn(p)) is not None
        ]
        backend_host_ids: list[str] = []
        upstreams_out: list[dict[str, Any]] = []

        for up in pobs.upstreams:
            up_host, up_port = up.host, up.port
            if not up_host:
                up_host, parsed_port = _parse_dial_host_port(up.dial)
                if up_port is None:
                    up_port = parsed_port
            bid = _resolve_upstream_host_id(up_host, ident.host_by_ip, ident.host_by_name)
            if bid and bid not in backend_host_ids:
                backend_host_ids.append(bid)
            upstreams_out.append(
                {
                    "dial": sanitize_plain_text(up.dial),
                    "host": up_host,
                    "port": up_port,
                    "scheme": up.scheme,
                    "backendHostId": bid,
                }
            )
            # Attach named proxy routes onto backend host services (not proxy edge)
            if bid and bid in hosts_by_id:
                backend_host = hosts_by_id[bid]
                for pattern in norm_patterns:
                    if pattern.startswith("*."):
                        continue
                    svc = {
                        "name": pattern,
                        "serviceType": "proxy_vhost",
                        "port": up_port,
                        "ingress": pobs.source_id,
                        "dial": sanitize_plain_text(up.dial),
                        "sourceId": pobs.source_id,
                        "observedAt": pobs.observed_at,
                        "provenance": pobs.provenance,
                    }
                    if not any(
                        s.get("name") == pattern and s.get("serviceType") == "proxy_vhost"
                        for s in backend_host["services"]
                    ):
                        backend_host["services"].append(svc)
            if proxy_host_id and bid and proxy_host_id != bid:
                label = ", ".join(norm_patterns) if norm_patterns else sanitize_plain_text(up.dial)
                _add_edge(
                    {
                        "id": _hash_id("edge", f"proxy_route|{proxy_host_id}|{bid}|{label}"),
                        "kind": "proxy_route",
                        "fromId": proxy_host_id,
                        "toId": bid,
                        "label": label,
                        "hostPatterns": norm_patterns,
                        "dial": sanitize_plain_text(up.dial),
                        "sourceId": pobs.source_id,
                        "observedAt": pobs.observed_at,
                        "provenance": pobs.provenance,
                    }
                )

        routes.append(
            {
                "id": sanitize_plain_text(pobs.route_id) or _hash_id("route", f"{pobs.source_id}|{norm_patterns}"),
                "hostPatterns": norm_patterns,
                "pathPatterns": [sanitize_plain_text(p) for p in pobs.path_patterns],
                "upstreams": upstreams_out,
                "proxyHostId": proxy_host_id,
                "backendHostIds": backend_host_ids,
                "unresolved": pobs.unresolved,
                "sourceId": pobs.source_id,
                "observedAt": pobs.observed_at,
                "provenance": pobs.provenance,
            }
        )

    # 4. Derive truthful topology edges (default_route + dns_a / dns_cname)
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

    for rec in records:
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
            _add_edge(dict(custom_edge))

    # 5. Incidents: include detected IP conflicts + caller-supplied incidents
    all_incidents: list[dict[str, Any]] = [dict(i) for i in (incidents or [])]
    for conflict in ident.conflicts:
        all_incidents.append(
            {
                "id": _hash_id("inc", f"ip_conflict|{conflict['ip']}"),
                "kind": "IP_CONFLICT",
                "severity": "error",
                "confidence": 0.9,
                "state": "open",
                "title": f"IP conflict on {conflict['ip']}",
                "detail": f"Multiple MACs claim {conflict['ip']}: {', '.join(conflict['macs'])}",
                "subjects": [f"ip:{conflict['ip']}"],
                "firstSeen": conflict["observedAt"],
                "lastSeen": conflict["observedAt"],
                "sourceId": conflict["sourceId"],
                "observedAt": conflict["observedAt"],
                "provenance": "derived",
            }
        )

    all_diffs = [dict(d) for d in (dns_diffs or [])]

    # 6. History (strictly separated RTT vs byte-rate series)
    history_out = (
        dict(history)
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

    # 7. Deduplicated summary
    summary = compute_summary(
        hosts=ident.hosts,
        resolvers=resolvers,
        records=records,
        dns_diffs=all_diffs,
        routes=routes,
        incidents=all_incidents,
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
        "edges": edges,
        "incidents": all_incidents,
        "history": history_out,
        "summary": summary,
    }


def validate_snapshot_v3(snapshot: dict[str, Any]) -> list[str]:
    """Validate Snapshot v3 schema, provenance, cleanliness, and summary consistency.

    Returns a list of error strings (empty list == valid).
    """
    errors: list[str] = []
    if not isinstance(snapshot, dict):
        return ["snapshot must be a JSON object"]

    if snapshot.get("schemaVersion") != SCHEMA_VERSION:
        errors.append(f"top-level schemaVersion must be {SCHEMA_VERSION}")

    for key in REQUIRED_TOP_LEVEL_KEYS:
        if key not in snapshot:
            errors.append(f"missing required top-level key: {key}")

    meta = snapshot.get("meta")
    if isinstance(meta, dict):
        if meta.get("schemaVersion") != SCHEMA_VERSION:
            errors.append(f"meta.schemaVersion must be {SCHEMA_VERSION}")
    else:
        errors.append("meta must be an object")

    if errors:
        return errors

    # Check host hygiene & randomized MAC invariants
    for host in snapshot["hosts"]:
        hid = host.get("id")
        dname = str(host.get("displayName") or "")
        if not dname:
            errors.append(f"host {hid} has empty displayName")
        elif dname.lower() in ("unix?", "unknown device", "—", "-") or is_ha_uuid_hostname(dname):
            errors.append(f"host {hid} has junk displayName: {dname!r}")
        if host.get("randomizedMac") and host.get("vendor") is not None:
            errors.append(f"host {hid} has randomizedMac=True but guessed vendor={host.get('vendor')!r}")
        if host.get("provenance") not in VALID_PROVENANCES:
            errors.append(f"host {hid} has invalid provenance: {host.get('provenance')!r}")
        if host.get("presence") not in ("online", "seen_recently", "unknown", "offline"):
            errors.append(f"host {hid} has invalid presence: {host.get('presence')!r}")

    # Check interfaces: no virtual interfaces, no vendor on randomized MAC, unit separation
    for iface in snapshot["interfaces"]:
        iid = iface.get("id")
        if iface.get("isVirtual") or is_virtual_interface(iface.get("name")):
            errors.append(f"virtual interface leaked into physical interfaces[]: {iface.get('name')!r}")
        if iface.get("mac") and is_randomized_mac(iface["mac"]):
            if not iface.get("randomizedMac"):
                errors.append(f"interface {iid} randomized MAC not flagged")
            if iface.get("vendor") is not None:
                errors.append(f"interface {iid} guessed vendor for randomized MAC")
        if iface.get("linkSpeedMbit") is not None and float(iface["linkSpeedMbit"]) <= 0:
            errors.append(f"interface {iid} has non-positive linkSpeedMbit: {iface['linkSpeedMbit']}")
        if iface.get("provenance") not in VALID_PROVENANCES:
            errors.append(f"interface {iid} invalid provenance")
        if not iface.get("sourceId") or not iface.get("observedAt"):
            errors.append(f"interface {iid} missing sourceId or observedAt")

    # Check addresses: no link-local, multicast, loopback, unspecified
    for addr in snapshot["addresses"]:
        nip = normalize_ip(addr.get("ip"))
        if nip is None or not nip.is_lan_eligible:
            errors.append(f"non-LAN address leaked into addresses[]: {addr.get('ip')!r}")
        if addr.get("provenance") not in VALID_PROVENANCES:
            errors.append(f"address {addr.get('id')} invalid provenance")
        if not addr.get("sourceId") or not addr.get("observedAt"):
            errors.append(f"address {addr.get('id')} missing sourceId or observedAt")

    # Check provenance + sourceId + observedAt on records, resolvers, routes, edges
    for coll_name in ("resolvers", "records", "routes", "edges"):
        for item in snapshot[coll_name]:
            if item.get("provenance") not in VALID_PROVENANCES:
                errors.append(f"{coll_name} item {item.get('id')} invalid provenance: {item.get('provenance')!r}")
            if not item.get("sourceId") or not item.get("observedAt"):
                errors.append(f"{coll_name} item {item.get('id')} missing sourceId or observedAt")

    # Check summary matches arrays 100% identically
    expected_summary = compute_summary(
        hosts=snapshot["hosts"],
        resolvers=snapshot["resolvers"],
        records=snapshot["records"],
        dns_diffs=snapshot["dnsDiffs"],
        routes=snapshot["routes"],
        incidents=snapshot["incidents"],
    )
    actual_summary = snapshot["summary"]
    for key, expected_val in expected_summary.items():
        if actual_summary.get(key) != expected_val:
            errors.append(
                f"summary.{key} mismatch: expected {expected_val!r}, got {actual_summary.get(key)!r}"
            )

    return errors


def default_snapshot_v3_path() -> Path:
    """Default atomic output path under ``$XDG_STATE_HOME/lanarchy/`` (never plugin tree)."""
    return plugin_paths.state_dir() / "snapshot.json"


def write_snapshot_v3(snapshot: dict[str, Any], path: Path | None = None, *, indent: int | None = 2) -> Path:
    """Atomically persist Snapshot v3 to state dir via ``plugin_paths.atomic_write_json``.

    Refuses to write inside the watched plugin directory.
    """
    target = Path(path) if path is not None else default_snapshot_v3_path()
    plugin_root = plugin_paths.plugin_config_dir().resolve()
    resolved_target = target.resolve()
    if resolved_target == plugin_root or plugin_root in resolved_target.parents:
        raise ValueError(f"refusing to write runtime snapshot inside plugin directory: {target}")
    return plugin_paths.atomic_write_json(target, snapshot, indent=indent)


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
) -> dict[str, Any]:
    """Run one zero-config passive fast pass and return an immutable Snapshot v3."""
    t0 = time.monotonic()
    reg = registry if registry is not None else create_default_registry()
    batches = reg.collect_all()
    duration_ms = int((time.monotonic() - t0) * 1000)
    return build_snapshot_v3(
        batches,
        revision=revision,
        duration_ms=duration_ms,
        user_aliases=user_aliases,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m collectors.snapshot",
        description="Lanarchy 1.0 zero-config read-only Snapshot v3 collector.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Collect live zero-config Snapshot v3 and print JSON to stdout without writing state.",
    )
    parser.add_argument(
        "--write",
        nargs="?",
        const="",
        default=None,
        metavar="PATH",
        help="Collect and atomically write Snapshot v3 to PATH (defaults to $XDG_STATE_HOME/lanarchy/snapshot.json).",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON.",
    )
    args = parser.parse_args(argv)

    snapshot = collect_zero_config_snapshot()
    indent = None if args.compact else 2

    if args.write is not None and not args.dry_run:
        out_path = Path(args.write) if args.write else None
        written = write_snapshot_v3(snapshot, out_path, indent=indent)
        print(json.dumps({"ok": True, "path": str(written), "summary": snapshot["summary"]}, indent=indent))
        return 0

    json.dump(snapshot, sys.stdout, indent=indent, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
