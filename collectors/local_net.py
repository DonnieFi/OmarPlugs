"""Zero-config local Linux collector for Lanarchy 1.0.

Works out-of-the-box with zero configuration, zero root privileges, and zero
API keys, completing a passive fast pass within a bounded wall-clock budget
(<= 3 seconds) using only the Python 3 standard library and local read-only
Linux utilities/files:
  - ``ip -j link``, ``ip -j addr``, ``ip -j route show default``
  - ``/sys/class/net/*/speed``, ``/sys/class/net/*/wireless``, ``/proc/net/dev``
  - ``ip -j neigh`` (handling JSON array ``state`` honestly)
  - ``/etc/hosts``
  - ``resolvectl status --json=short`` (with graceful ``/etc/resolv.conf`` fallback)
  - ``avahi-browse -artpkc`` (cache dump, ``=`` resolved lines only, escape-aware)
  - Deadline-bounded parallel PTR lookup (no process-global socket timeout mutation)

Strictly read-only: zero writes, zero ping sweeps, zero port scans, zero SSH.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import selectors
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

from collectors.identity import (
    extract_mac_from_mdns,
    is_isp_ptr,
    is_junk_or_placeholder_name,
    is_virtual_interface,
    normalize_fqdn,
    normalize_ip,
    normalize_mac,
    sanitize_plain_text,
    unescape_mdns_text,
)
from collectors.providers import (
    DnsProvider,
    DnsRecordObservation,
    InterfaceObservation,
    MdnsObservation,
    NeighborObservation,
    NetworkProvider,
    Observation,
    ObservationBatch,
    ResolverStatusObservation,
    run_with_deadline,
    utc_now_iso,
)

C_LOCALE: dict[str, str] = dict(os.environ, LC_ALL="C", LANG="C")

CMD_TIMEOUT_S = 2.0
AVAHI_TIMEOUT_S = 2.2
PTR_TIMEOUT_S = 0.8
PTR_MAX_WORKERS = 12
PING_TIMEOUT_S = 1.5
COLLECTION_DEADLINE_S = 2.8
MAX_CMD_OUTPUT_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap per subprocess stream

SYNTHETIC_HOST_NAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "broadcasthost",
        "broadcast",
        "_gateway",
        "_outbound",
    }
)

_TXT_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_PING_TTL_RE = re.compile(r"\bttl[=\s]*(\d{1,3})", re.I)
_PING_RTT_RE = re.compile(r"time[=<]\s*([0-9.]+)\s*ms", re.I)

CommandRunner = Callable[[list[str], float], tuple[int, str, str]]
FileReader = Callable[[Path], str]


def _default_run(
    args: list[str],
    timeout: float = CMD_TIMEOUT_S,
    *,
    max_output_bytes: int = MAX_CMD_OUTPUT_BYTES,
) -> tuple[int, str, str]:
    """Run a subprocess with shell=False, wall-clock timeout, and bounded output capture."""
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=C_LOCALE,
        )
    except (FileNotFoundError, OSError) as exc:
        return 127, "", str(exc)

    deadline = time.monotonic() + timeout
    stdout, stderr = bytearray(), bytearray()
    with proc, selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ, stdout)
        selector.register(proc.stderr, selectors.EVENT_READ, stderr)
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(args, timeout)
                for key, _ in selector.select(remaining):
                    buf = key.data
                    room = max_output_bytes - len(buf)
                    chunk = os.read(key.fd, min(16384, room + 1))
                    if not chunk:
                        selector.unregister(key.fd)
                    elif len(chunk) > room:
                        proc.kill()
                        return 125, "", "output limit exceeded"[:max_output_bytes]
                    else:
                        buf.extend(chunk)
            rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = 124
    return rc, stdout.decode(errors="replace"), stderr.decode(errors="replace")


def _default_read_file(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# Pure parsers (100% deterministic and unit-testable)
# ---------------------------------------------------------------------------


def parse_proc_net_dev(text: str) -> dict[str, dict[str, int]]:
    """Parse ``/proc/net/dev`` into ``{iface: {'rx_bytes': int, 'tx_bytes': int}}``."""
    out: dict[str, dict[str, int]] = {}
    for raw in (text or "").splitlines():
        if ":" not in raw:
            continue
        iface, _, rest = raw.partition(":")
        name = iface.strip()
        fields = rest.split()
        if not name or len(fields) < 16:
            continue
        try:
            out[name] = {
                "rx_bytes": int(fields[0]),
                "tx_bytes": int(fields[8]),
            }
        except ValueError:
            continue
    return out


def compute_byte_rates(
    prev_counters: dict[str, dict[str, Any]] | None,
    curr_counters: dict[str, dict[str, int]],
    now_ts: float,
) -> dict[str, dict[str, float]]:
    """Compute honest byte rates in bytes/sec (never Mbit/s) from counter deltas."""
    if not prev_counters:
        return {}
    rates: dict[str, dict[str, float]] = {}
    for iface, cur in curr_counters.items():
        prev = prev_counters.get(iface)
        if not isinstance(prev, dict):
            continue
        prev_ts = prev.get("ts_mono")
        if prev_ts is None:
            prev_ts = prev.get("ts_epoch")
        if prev_ts is None:
            continue
        dt = float(now_ts) - float(prev_ts)
        if dt <= 0:
            continue
        prev_rx = prev.get("rx_bytes")
        prev_tx = prev.get("tx_bytes")
        if prev_rx is None or prev_tx is None:
            continue
        rx_delta = int(cur["rx_bytes"]) - int(prev_rx)
        tx_delta = int(cur["tx_bytes"]) - int(prev_tx)
        if rx_delta < 0 or tx_delta < 0:
            continue
        rates[iface] = {
            "rx_bytes_per_sec": round(rx_delta / dt, 2),
            "tx_bytes_per_sec": round(tx_delta / dt, 2),
        }
    return rates


def parse_default_route(route_json: str) -> dict[str, str | None]:
    """Parse ``ip -j route show default`` (or empty) into ``{gateway, iface, prefsrc}``."""
    try:
        rows = json.loads(route_json or "[]")
    except (ValueError, TypeError):
        rows = []
    if not isinstance(rows, list):
        return {"gateway": None, "iface": None, "prefsrc": None}
    for row in rows:
        if not isinstance(row, dict):
            continue
        gw = row.get("gateway")
        if gw:
            nip = normalize_ip(gw)
            return {
                "gateway": nip.ip if nip else str(gw),
                "iface": sanitize_plain_text(row.get("dev")) or None,
                "prefsrc": sanitize_plain_text(row.get("prefsrc")) or None,
            }
    return {"gateway": None, "iface": None, "prefsrc": None}


def parse_sysfs_speed_mbit(raw: str | None) -> float | None:
    """Parse ``/sys/class/net/<iface>/speed`` into positive Mbit/s or None."""
    s = (raw or "").strip()
    if not s:
        return None
    try:
        val = float(s)
    except ValueError:
        return None
    return val if val > 0 else None


def parse_ip_link_and_addr(
    link_json: str,
    addr_json: str,
    *,
    route_json: str = "",
    proc_net_dev: str = "",
    speeds_mbit: dict[str, float | None] | None = None,
    wireless_ifaces: set[str] | None = None,
    prev_counters: dict[str, dict[str, Any]] | None = None,
    now_epoch: float | None = None,
    hostname: str = "",
    source_id: str = "local:network",
    observed_at: str = "",
) -> tuple[list[InterfaceObservation], dict[str, dict[str, Any]], dict[str, Any]]:
    """Parse ``ip -j link`` + ``ip -j addr`` + counters into InterfaceObservations.

    Returns ``(observations, next_counters, route_info)``.
    Strictly separates ``link_speed_mbit`` (Mbit/s) from ``rx_bytes_per_sec`` /
    ``tx_bytes_per_sec`` (bytes/s), and separates Linux ``temporary`` from
    ``mngtmpaddr`` (template address flag).
    """
    ts = observed_at or utc_now_iso()
    sample_ts = time.monotonic() if now_epoch is None else float(now_epoch)
    try:
        links = json.loads(link_json or "[]")
    except (ValueError, TypeError):
        links = []
    try:
        addrs = json.loads(addr_json or "[]")
    except (ValueError, TypeError):
        addrs = []

    addr_by_ifname: dict[str, list[dict[str, Any]]] = {}
    if isinstance(addrs, list):
        for entry in addrs:
            if not isinstance(entry, dict):
                continue
            ifname = sanitize_plain_text(entry.get("ifname"))
            if not ifname:
                continue
            parsed_addrs: list[dict[str, Any]] = []
            for ai in entry.get("addr_info") or []:
                if not isinstance(ai, dict):
                    continue
                nip = normalize_ip(ai.get("local"))
                if nip is None:
                    continue
                parsed_addrs.append(
                    {
                        "ip": nip.ip,
                        "family": nip.family,
                        "prefixLen": ai.get("prefixlen"),
                        "scope": nip.scope,
                        # Strictly separate RFC 4941 temporary privacy addresses from
                        # Linux's mngtmpaddr template flag!
                        "temporary": bool(ai.get("temporary")),
                        "mngtmpaddr": bool(ai.get("mngtmpaddr")),
                        "validLifeTime": ai.get("valid_life_time"),
                        "preferredLifeTime": ai.get("preferred_life_time"),
                    }
                )
            addr_by_ifname[ifname] = parsed_addrs

    counters = parse_proc_net_dev(proc_net_dev)
    rates = compute_byte_rates(prev_counters, counters, sample_ts)
    next_counters: dict[str, dict[str, Any]] = {
        iface: {
            "rx_bytes": vals["rx_bytes"],
            "tx_bytes": vals["tx_bytes"],
            "ts_mono": sample_ts,
        }
        for iface, vals in counters.items()
    }
    route_info = parse_default_route(route_json)
    speeds = speeds_mbit or {}
    wireless = wireless_ifaces or set()

    observations: list[InterfaceObservation] = []
    if not isinstance(links, list):
        return observations, next_counters, route_info

    for entry in links:
        if not isinstance(entry, dict):
            continue
        ifname = sanitize_plain_text(entry.get("ifname"))
        if not ifname:
            continue
        virtual = is_virtual_interface(ifname) or str(entry.get("link_type") or "") == "loopback"
        mac = normalize_mac(entry.get("address"))
        oper = str(entry.get("operstate") or "unknown").strip().lower()
        if oper not in ("up", "down", "dormant", "unknown"):
            oper = "unknown"
        if oper == "dormant":
            oper = "up"
        cinfo = counters.get(ifname)
        rinfo = rates.get(ifname)
        speed_val = speeds.get(ifname)
        if speed_val is not None and speed_val <= 0:
            speed_val = None
        gw = route_info.get("gateway") if route_info.get("iface") == ifname else None

        observations.append(
            InterfaceObservation(
                name=ifname,
                host_name=sanitize_plain_text(hostname),
                source_id=source_id,
                observed_at=ts,
                mac=mac,
                operstate=oper,
                is_virtual=virtual,
                is_wireless=(ifname in wireless) if wireless_ifaces is not None else None,
                link_speed_mbit=speed_val,
                rx_bytes=cinfo["rx_bytes"] if cinfo else None,
                tx_bytes=cinfo["tx_bytes"] if cinfo else None,
                rx_bytes_per_sec=rinfo["rx_bytes_per_sec"] if rinfo else None,
                tx_bytes_per_sec=rinfo["tx_bytes_per_sec"] if rinfo else None,
                addresses=tuple(addr_by_ifname.get(ifname, ())),
                default_gateway=gw,
                is_local_host=True,
                provenance="observed",
            )
        )

    return observations, next_counters, route_info


def parse_ip_neigh(
    neigh_json: str,
    *,
    gateway_ip: str | None = None,
    include_virtual: bool = False,
    ptr_map: dict[str, str] | None = None,
    source_id: str = "local:network",
    observed_at: str = "",
) -> list[NeighborObservation]:
    """Parse ``ip -j neigh`` handling JSON list ``state`` values accurately."""
    ts = observed_at or utc_now_iso()
    ptrs = ptr_map or {}
    gw_norm = normalize_ip(gateway_ip).ip if gateway_ip and normalize_ip(gateway_ip) else None
    try:
        rows = json.loads(neigh_json or "[]")
    except (ValueError, TypeError):
        return []
    if not isinstance(rows, list):
        return []

    out: list[NeighborObservation] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        iface = sanitize_plain_text(row.get("dev"))
        if not include_virtual and is_virtual_interface(iface):
            continue
        nip = normalize_ip(row.get("dst"))
        if nip is None or not nip.is_lan_eligible:
            continue
        raw_state = row.get("state")
        if isinstance(raw_state, list):
            states = tuple(sanitize_plain_text(s).upper() for s in raw_state if sanitize_plain_text(s))
        elif isinstance(raw_state, str) and raw_state.strip():
            states = (sanitize_plain_text(raw_state).upper(),)
        else:
            states = ()
        mac = normalize_mac(row.get("lladdr"))
        out.append(
            NeighborObservation(
                ip=nip.ip,
                mac=mac,
                interface=iface,
                states=states,
                source_id=source_id,
                observed_at=ts,
                is_gateway=(gw_norm is not None and nip.ip == gw_norm),
                hostname=ptrs.get(nip.ip),
                provenance="observed",
            )
        )
    return out


def parse_etc_hosts(
    text: str,
    *,
    source_id: str = "local:dns",
    observed_at: str = "",
) -> list[DnsRecordObservation]:
    """Parse ``/etc/hosts`` into ``hosts_file`` DNS records."""
    ts = observed_at or utc_now_iso()
    records: list[DnsRecordObservation] = []
    seen: set[tuple[str, str, str]] = set()

    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        nip = normalize_ip(parts[0])
        if nip is None or not nip.is_lan_eligible:
            continue
        rtype = "A" if nip.family == "ipv4" else "AAAA"
        for token in parts[1:]:
            fqdn = normalize_fqdn(token)
            if not fqdn or fqdn in SYNTHETIC_HOST_NAMES:
                continue
            key = (fqdn, rtype, nip.ip)
            if key in seen:
                continue
            seen.add(key)
            records.append(
                DnsRecordObservation(
                    owner=fqdn,
                    record_type=rtype,
                    value=nip.ip,
                    source_id=source_id,
                    observed_at=ts,
                    origin="hosts_file",
                    ttl=None,
                    enabled=True,
                    scope="overlay" if nip.scope == "overlay" else "lan",
                    provenance="configured",
                )
            )
    return records


def _extract_server_ip(server_obj: dict[str, Any]) -> str | None:
    if not isinstance(server_obj, dict):
        return None
    addr_str = server_obj.get("addressString")
    if addr_str:
        nip = normalize_ip(addr_str)
        if nip:
            return nip.ip
    raw_bytes = server_obj.get("address")
    if isinstance(raw_bytes, list) and all(isinstance(b, int) and 0 <= b <= 255 for b in raw_bytes):
        if len(raw_bytes) == 4:
            return ".".join(str(b) for b in raw_bytes)
        if len(raw_bytes) == 16:
            try:
                return str(ipaddress.IPv6Address(bytes(raw_bytes)))
            except ValueError:
                return None
    return None


def _parse_mdns_flag(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    s = sanitize_plain_text(val).lower()
    if s in ("yes", "true", "resolve", "1"):
        return True
    if s in ("no", "false", "0"):
        return False
    return None


def _parse_search_domains(raw_domains: Any) -> tuple[str, ...]:
    """Parse systemd searchDomains in both dict-form (systemd >=250) and string-form."""
    out: list[str] = []
    if not isinstance(raw_domains, list):
        return ()
    for item in raw_domains:
        if isinstance(item, dict):
            if item.get("routeOnly"):
                continue
            raw_name = item.get("name")
        elif isinstance(item, str):
            if item.startswith("~"):
                continue
            raw_name = item
        else:
            continue
        dom = normalize_fqdn(raw_name)
        if dom and dom not in out:
            out.append(dom)
    return tuple(out)


def parse_resolvectl_status(
    json_text: str,
    *,
    include_virtual: bool = False,
    source_id: str = "local:dns",
    observed_at: str = "",
) -> list[ResolverStatusObservation]:
    """Parse ``resolvectl status --json=short`` into active ResolverStatus items.

    Preserves distinct ``(address, port, scope)`` endpoints, parses both dict
    and string-form ``searchDomains``, reads global ``servers``, and includes
    ``fallbackServers`` (with ``scope='fallback'``) when no link or global
    servers are configured.
    """
    ts = observed_at or utc_now_iso()
    try:
        data = json.loads(json_text or "[]")
    except (ValueError, TypeError):
        return []
    if not isinstance(data, list):
        return []

    global_mdns: bool | None = None
    global_search: tuple[str, ...] = ()
    global_servers: list[dict[str, Any]] = []
    global_current = None
    fallback_servers: list[dict[str, Any]] = []

    resolvers_by_key: dict[tuple[str, int, str, str | None], ResolverStatusObservation] = {}
    order: list[tuple[str, int, str, str | None]] = []

    def endpoint(srv):
        try:
            return _extract_server_ip(srv), int(srv.get("port") or 53)
        except (ValueError, TypeError):
            return None, None

    def _add_resolver(
        srv: dict[str, Any],
        *,
        ifname: str | None,
        scope: str,
        is_current: bool,
        search_domains: tuple[str, ...],
        mdns_enabled: bool | None,
    ) -> None:
        ip, port = endpoint(srv)
        if not ip or not 1 <= port <= 65535:
            return
        accessible = srv.get("accessible")
        if accessible is not None:
            accessible = bool(accessible)
        srv_name = normalize_fqdn(srv.get("name")) if srv.get("name") else None
        status = "ok" if accessible is not False else "unreachable"
        key = (ip, port, scope, ifname)
        rid = f"resolver:{ip}:{port}:{scope}" + (f":{ifname}" if ifname else "")

        existing = resolvers_by_key.get(key)
        if existing is None:
            order.append(key)
            resolvers_by_key[key] = ResolverStatusObservation(
                resolver_id=rid,
                address=ip,
                source_id=source_id,
                observed_at=ts,
                name=srv_name,
                port=port,
                interface=ifname,
                scope=scope,
                is_current=is_current,
                accessible=accessible,
                status=status,
                search_domains=search_domains,
                mdns_enabled=mdns_enabled,
                provenance="observed",
            )
        else:
            merged_domains = tuple(dict.fromkeys((*existing.search_domains, *search_domains)))
            resolvers_by_key[key] = ResolverStatusObservation(
                resolver_id=existing.resolver_id,
                address=ip,
                source_id=source_id,
                observed_at=ts,
                name=existing.name or srv_name,
                port=port,
                interface=existing.interface or ifname,
                scope=scope,
                is_current=existing.is_current or is_current,
                accessible=True if (existing.accessible or accessible) else accessible,
                status="ok" if (existing.status == "ok" or status == "ok") else status,
                search_domains=merged_domains,
                mdns_enabled=existing.mdns_enabled if existing.mdns_enabled is not None else mdns_enabled,
                provenance="observed",
            )

    for item in data:
        if not isinstance(item, dict):
            continue
        ifname = sanitize_plain_text(item.get("ifname"))
        if not ifname:
            global_mdns = _parse_mdns_flag(item.get("mDNS"))
            global_search = _parse_search_domains(item.get("searchDomains"))
            cur_g = item.get("currentServer") if isinstance(item.get("currentServer"), dict) else None
            global_current = endpoint(cur_g) if cur_g else None
            global_servers = [s for s in (item.get("servers") or []) if isinstance(s, dict)]
            if cur_g and not any(endpoint(s) == global_current for s in global_servers):
                global_servers.insert(0, cur_g)
            fallback_servers = [s for s in (item.get("fallbackServers") or []) if isinstance(s, dict)]
            continue
        if not include_virtual and is_virtual_interface(ifname):
            continue

        link_mdns = _parse_mdns_flag(item.get("mDNS"))
        if link_mdns is None:
            link_mdns = global_mdns
        search_domains = _parse_search_domains(item.get("searchDomains"))

        current_obj = item.get("currentServer") if isinstance(item.get("currentServer"), dict) else None
        current = endpoint(current_obj) if current_obj else None

        servers = [s for s in (item.get("servers") or []) if isinstance(s, dict)]
        if current_obj and not any(endpoint(s) == current for s in servers):
            servers.insert(0, current_obj)

        for srv in servers:
            _add_resolver(
                srv,
                ifname=ifname,
                scope="link",
                is_current=(current == endpoint(srv)),
                search_domains=search_domains,
                mdns_enabled=link_mdns,
            )

    # Add global configured servers if present
    for srv in global_servers:
        _add_resolver(
            srv,
            ifname=None,
            scope="global",
            is_current=(global_current == endpoint(srv)),
            search_domains=global_search,
            mdns_enabled=global_mdns,
        )

    # Only fall back to fallbackServers when no link or global servers exist
    if not order and fallback_servers:
        for srv in fallback_servers:
            _add_resolver(
                srv,
                ifname=None,
                scope="fallback",
                is_current=False,
                search_domains=global_search,
                mdns_enabled=global_mdns,
            )

    return [resolvers_by_key[key] for key in order]


def parse_resolv_conf(
    text: str,
    *,
    source_id: str = "local:dns",
    observed_at: str = "",
) -> list[ResolverStatusObservation]:
    """Graceful fallback parser for ``/etc/resolv.conf`` when resolvectl is unavailable."""
    ts = observed_at or utc_now_iso()
    nameservers: list[str] = []
    search_domains: list[str] = []

    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        key = parts[0].lower()
        if key == "nameserver":
            nip = normalize_ip(parts[1])
            if nip and nip.ip not in nameservers:
                nameservers.append(nip.ip)
        elif key in ("search", "domain"):
            for tok in parts[1:]:
                dom = normalize_fqdn(tok)
                if dom and dom not in search_domains:
                    search_domains.append(dom)

    non_stub = [ip for ip in nameservers if not ip.startswith("127.") and ip != "::1"]
    chosen = non_stub if non_stub else nameservers

    return [
        ResolverStatusObservation(
            resolver_id=f"resolver:{ip}",
            address=ip,
            source_id=source_id,
            observed_at=ts,
            port=53,
            scope="global",
            is_current=(idx == 0),
            accessible=None,
            status="ok",
            search_domains=tuple(search_domains),
            mdns_enabled=None,
            provenance="observed",
        )
        for idx, ip in enumerate(chosen)
    ]


def split_avahi_fields(line: str, max_splits: int = 9) -> list[str]:
    """Split an ``avahi-browse -p`` line on unescaped ``;`` delimiters only.

    Preserves ``\\;``, ``\\\\``, ``\\.``, and ``\\DDD`` intact inside fields so
    names such as ``My\\;Phone`` are never corrupted into shifted columns.
    """
    fields: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(line)
    splits = 0
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n and splits < max_splits:
            buf.append(ch)
            buf.append(line[i + 1])
            i += 2
            continue
        if ch == ";" and splits < max_splits:
            fields.append("".join(buf))
            buf = []
            splits += 1
            i += 1
            continue
        buf.append(ch)
        i += 1
    fields.append("".join(buf))
    return fields


def parse_avahi_txt(raw_txt: str) -> dict[str, str]:
    """Parse Avahi parsable TXT field (``"k=v" "k2=v2"``) into a clean dict."""
    if not raw_txt:
        return {}
    out: dict[str, str] = {}
    for match in _TXT_QUOTED_RE.finditer(raw_txt):
        token = unescape_mdns_text(match.group(1))
        if not token or "=" not in token:
            continue
        k, _, v = token.partition("=")
        key = sanitize_plain_text(k)
        val = sanitize_plain_text(v)
        if key:
            out[key] = val
    return out


def parse_avahi_browse(
    text: str,
    *,
    include_virtual: bool = False,
    source_id: str = "local:network",
    observed_at: str = "",
) -> list[MdnsObservation]:
    """Parse ``avahi-browse -artp`` / ``-artpk`` / ``-artpkc`` output.

    Rules enforced:
      - Consumes ONLY ``=`` (resolved) lines; ignores ``+`` and ``-`` lines.
      - Splits fields using escape-aware ``split_avahi_fields`` (honoring ``\\;``).
      - Full Avahi ``\\DDD`` unescaping on instance names, host targets, and TXT.
      - Deduplicates IPv4/IPv6 and multi-interface records per
        ``(service_type, instance_name, host_target)`` while keeping distinct
        IPv4 hosts isolated when no MAC corroborates merging.
      - Excludes virtual interfaces and link-local/multicast/loopback addresses.
    """
    ts = observed_at or utc_now_iso()
    grouped: dict[tuple, dict[str, Any]] = {}
    order: list[tuple] = []

    for raw in (text or "").splitlines():
        if not raw.startswith("="):
            continue
        parts = split_avahi_fields(raw, max_splits=9)
        if len(parts) < 9:
            continue
        _event, iface_raw, _proto, name_raw, stype_raw, domain_raw, host_raw, addr_raw, port_raw = parts[:9]
        txt_raw = parts[9] if len(parts) > 9 else ""

        iface = sanitize_plain_text(iface_raw)
        if not include_virtual and is_virtual_interface(iface):
            continue

        nip = normalize_ip(addr_raw)
        if nip is None or not nip.is_lan_eligible:
            continue

        instance_name = unescape_mdns_text(name_raw)
        service_type = sanitize_plain_text(stype_raw)
        domain = normalize_fqdn(unescape_mdns_text(domain_raw)) or "local"
        host_target = normalize_fqdn(unescape_mdns_text(host_raw))
        try:
            port = int(port_raw) if port_raw.strip() else None
        except ValueError:
            port = None
        txt = parse_avahi_txt(txt_raw)

        dedupe_key = (
            service_type.lower(),
            instance_name.lower(),
            (host_target or "").lower(),
            iface, port, tuple(sorted(txt.items())),
        )
        entry = grouped.get(dedupe_key)
        if entry is None:
            order.append(dedupe_key)
            grouped[dedupe_key] = {
                "service_type": service_type,
                "instance_name": instance_name,
                "host_target": host_target,
                "addresses": [nip.ip],
                "port": port,
                "txt": dict(txt),
                "interface": iface,
                "domain": domain,
            }
        else:
            if nip.ip not in entry["addresses"]:
                entry["addresses"].append(nip.ip)
            for k, v in txt.items():
                if k not in entry["txt"] or (not entry["txt"][k] and v):
                    entry["txt"][k] = v
            if entry["port"] is None and port is not None:
                entry["port"] = port

    results: list[MdnsObservation] = []
    for key in order:
        item = grouped[key]
        sorted_addrs = tuple(
            sorted(
                item["addresses"],
                key=lambda ip: (0 if ":" not in ip else 1, ip),
            )
        )
        draft = MdnsObservation(
            service_type=item["service_type"],
            instance_name=item["instance_name"],
            host_target=item["host_target"],
            addresses=sorted_addrs,
            port=item["port"],
            txt=item["txt"],
            interface=item["interface"],
            domain=item["domain"],
            source_id=source_id,
            observed_at=ts,
            mac=None,
            provenance="observed",
        )
        mac = extract_mac_from_mdns(draft)
        if mac:
            draft = MdnsObservation(
                service_type=draft.service_type,
                instance_name=draft.instance_name,
                host_target=draft.host_target,
                addresses=draft.addresses,
                port=draft.port,
                txt=draft.txt,
                interface=draft.interface,
                domain=draft.domain,
                source_id=draft.source_id,
                observed_at=draft.observed_at,
                mac=mac,
                provenance=draft.provenance,
            )
        results.append(draft)
    return results


# ---------------------------------------------------------------------------
# Deadline-bounded parallel PTR lookup (NO process-global socket timeout!)
# ---------------------------------------------------------------------------


def reverse_dns_one(
    ip: str,
    resolver: Callable[[str], tuple[str, list[str], list[str]]] = socket.gethostbyaddr,
) -> str | None:
    """Resolve one IP via PTR, rejecting synthetic and ISP reverse names."""
    try:
        raw_name = resolver(str(ip))[0]
    except (OSError, UnicodeError, IndexError):
        return None
    fqdn = normalize_fqdn(raw_name)
    if not fqdn or fqdn in SYNTHETIC_HOST_NAMES or fqdn.startswith("_"):
        return None
    if fqdn == str(ip).lower():
        return None
    if is_isp_ptr(fqdn) or is_junk_or_placeholder_name(fqdn):
        return None
    return fqdn


def reverse_dns_batch(
    ips: list[str],
    *,
    resolver: Callable[[str], tuple[str, list[str], list[str]]] = socket.gethostbyaddr,
    timeout_s: float = PTR_TIMEOUT_S,
) -> dict[str, str]:
    """Resolve PTR records with a real wall-clock deadline and drop stragglers.

    Does NOT mutate process-global ``socket.setdefaulttimeout`` (which does not
    bound glibc NSS ``gethostbyaddr`` anyway).
    """
    unique = list(dict.fromkeys(ip for ip in ips if ip))
    if not unique or timeout_s <= 0:
        return {}
    futures = run_with_deadline(
        lambda ip: reverse_dns_one(ip, resolver), unique, PTR_MAX_WORKERS, timeout_s
    )
    out = {}
    for ip, future in zip(unique, futures):
        if future.done() and not future.cancelled() and not future.exception():
            name = future.result()
            if name:
                out[ip] = name
    return out


# ---------------------------------------------------------------------------
# Auto-host ping fallback helper (on-demand only; never sweeps; ICMP != offline)
# ---------------------------------------------------------------------------


def ping_once(
    host: str,
    *,
    run: CommandRunner = _default_run,
    timeout_s: float = PING_TIMEOUT_S,
) -> tuple[str, float | None, int | None]:
    """Single-packet ICMP probe returning ``(status, rtt_ms, ttl)``."""
    target = sanitize_plain_text(host)
    if not target:
        return "unknown", None, None
    rc, stdout, stderr = run(["ping", "-c", "1", "-W", "1", "--", target], timeout_s + 1.0)
    combined = stdout + "\n" + stderr
    low = combined.lower()
    if rc in (124, 125, 127) or any(
        msg in low
        for msg in (
            "name or service not known",
            "temporary failure",
            "unknown host",
            "cannot resolve",
            "no address associated",
        )
    ):
        return "unknown", None, None
    if rc != 0:
        return "inconclusive", None, None
    ttl: int | None = None
    mt = _PING_TTL_RE.search(combined)
    if mt:
        try:
            ttl = int(mt.group(1))
        except ValueError:
            ttl = None
    rtt: float | None = None
    mr = _PING_RTT_RE.search(combined)
    if mr:
        try:
            rtt = float(mr.group(1))
        except ValueError:
            rtt = None
    return "up", rtt, ttl


def ping_host_with_fallback(
    host: str | None,
    fallback_ip: str | None = None,
    *,
    pinger: Callable[[str], tuple[str, float | None, int | None]] = ping_once,
) -> dict[str, Any]:
    """Ping a host by name, falling back to its known IP if DNS is unresolved.

    Honest presence contract:
      - ICMP reply -> ``status="reachable"``, ``presenceSignal="icmp_reply"``
      - ICMP timeout / filtered -> ``status="inconclusive"``, ``presenceSignal="icmp_timeout"``
        (NEVER marks the host offline!)
      - DNS unresolved with no usable fallback -> ``status="unresolved"``
    """
    primary = sanitize_plain_text(host)
    fallback = sanitize_plain_text(fallback_ip)
    used_target = primary or fallback
    used_fallback = False

    if not used_target:
        return {
            "target": None,
            "originalHost": primary or None,
            "usedFallback": False,
            "status": "unresolved",
            "reachable": None,
            "rttMs": None,
            "ttl": None,
            "presenceSignal": "icmp_timeout",
        }

    status, rtt_ms, ttl = pinger(used_target)
    if status == "unknown" and primary and fallback and fallback != primary:
        alt_status, alt_rtt, alt_ttl = pinger(fallback)
        if alt_status != "unknown":
            used_target = fallback
            used_fallback = True
            status, rtt_ms, ttl = alt_status, alt_rtt, alt_ttl

    if status == "up":
        return {
            "target": used_target,
            "originalHost": primary or None,
            "usedFallback": used_fallback,
            "status": "reachable",
            "reachable": True,
            "rttMs": rtt_ms,
            "ttl": ttl,
            "presenceSignal": "icmp_reply",
        }
    if status == "unknown":
        return {
            "target": used_target,
            "originalHost": primary or None,
            "usedFallback": used_fallback,
            "status": "unresolved",
            "reachable": None,
            "rttMs": None,
            "ttl": None,
            "presenceSignal": "icmp_timeout",
        }
    return {
        "target": used_target,
        "originalHost": primary or None,
        "usedFallback": used_fallback,
        "status": "inconclusive",
        "reachable": None,
        "rttMs": None,
        "ttl": None,
        "presenceSignal": "icmp_timeout",
    }


# ---------------------------------------------------------------------------
# Zero-config local providers
# ---------------------------------------------------------------------------


def _read_sysfs_net_metadata(sys_net_root: Path = Path("/sys/class/net")) -> tuple[dict[str, float | None], set[str]]:
    speeds: dict[str, float | None] = {}
    wireless: set[str] = set()
    try:
        entries = list(sys_net_root.iterdir())
    except OSError:
        return speeds, wireless
    for iface_dir in entries:
        name = iface_dir.name
        if (iface_dir / "wireless").is_dir():
            wireless.add(name)
        try:
            raw_speed = (iface_dir / "speed").read_text(encoding="utf-8", errors="replace")
            speeds[name] = parse_sysfs_speed_mbit(raw_speed)
        except OSError:
            speeds[name] = None
    return speeds, wireless


class LocalNetworkProvider(NetworkProvider):
    """Zero-config local Linux NetworkProvider (links, addrs, neighbors, mDNS, PTR)."""

    def __init__(
        self,
        *,
        run: CommandRunner = _default_run,
        read_file: FileReader = _default_read_file,
        sys_net_root: Path = Path("/sys/class/net"),
        hostname_fn: Callable[[], str] = socket.gethostname,
        ptr_lookup_fn: Callable[..., dict[str, str]] | None = reverse_dns_batch,
        include_mdns: bool = True,
        prev_counters: dict[str, dict[str, Any]] | None = None,
        max_duration_s: float = COLLECTION_DEADLINE_S,
    ) -> None:
        self._run = run
        self._read_file = read_file
        self._sys_net_root = sys_net_root
        self._hostname_fn = hostname_fn
        self._ptr_lookup_fn = ptr_lookup_fn
        self._include_mdns = include_mdns
        self._prev_counters: dict[str, dict[str, Any]] | None = prev_counters
        self._max_duration_s = float(max_duration_s)
        self.last_counters: dict[str, dict[str, Any]] = {}

    @property
    def source_id(self) -> str:
        return "local:network"

    @property
    def capabilities(self) -> tuple[str, ...]:
        caps = ["interfaces", "neighbors"]
        if self._include_mdns:
            caps.append("mdns")
        if self._ptr_lookup_fn is not None:
            caps.append("ptr")
        return tuple(caps)

    def probe(self) -> dict[str, Any]:
        rc, _, _ = self._run(["ip", "-V"], CMD_TIMEOUT_S)
        return {
            "sourceId": self.source_id,
            "providerKind": self.provider_kind,
            "available": rc == 0,
            "capabilities": list(self.capabilities),
        }

    def collect(self) -> ObservationBatch:
        started_at = utc_now_iso()
        deadline = time.monotonic() + self._max_duration_s
        errors: list[str] = []

        cmd_budget = min(CMD_TIMEOUT_S, max(0.2, deadline - time.monotonic()))
        avahi_budget = min(AVAHI_TIMEOUT_S, max(0.2, deadline - time.monotonic()))

        with ThreadPoolExecutor(max_workers=5) as pool:
            link_f = pool.submit(self._run, ["ip", "-j", "link"], cmd_budget)
            addr_f = pool.submit(self._run, ["ip", "-j", "addr"], cmd_budget)
            route_f = pool.submit(self._run, ["ip", "-j", "route", "show", "default"], cmd_budget)
            neigh_f = pool.submit(self._run, ["ip", "-j", "neigh"], cmd_budget)
            avahi_f = (
                pool.submit(self._run, ["avahi-browse", "-artpkc"], avahi_budget)
                if self._include_mdns
                else None
            )

            link_rc, link_out, link_err = link_f.result()
            addr_rc, addr_out, addr_err = addr_f.result()
            _route_rc, route_out, _route_err = route_f.result()
            neigh_rc, neigh_out, neigh_err = neigh_f.result()
            avahi_res = avahi_f.result() if avahi_f is not None else (0, "", "")

        if link_rc != 0:
            errors.append(f"ip link: {link_err.strip() or f'exit {link_rc}'}")
        if addr_rc != 0:
            errors.append(f"ip addr: {addr_err.strip() or f'exit {addr_rc}'}")
        if neigh_rc != 0:
            errors.append(f"ip neigh: {neigh_err.strip() or f'exit {neigh_rc}'}")

        # Timestamp right at counter read using monotonic clock to avoid sampling skew.
        proc_net_dev = self._read_file(Path("/proc/net/dev"))
        counter_ts_mono = time.monotonic()
        speeds, wireless = _read_sysfs_net_metadata(self._sys_net_root)
        hostname = sanitize_plain_text(self._hostname_fn())

        observed_at = utc_now_iso()
        iface_observations, next_counters, route_info = parse_ip_link_and_addr(
            link_out,
            addr_out,
            route_json=route_out,
            proc_net_dev=proc_net_dev,
            speeds_mbit=speeds,
            wireless_ifaces=wireless,
            prev_counters=self._prev_counters,
            now_epoch=counter_ts_mono,
            hostname=hostname,
            source_id=self.source_id,
            observed_at=observed_at,
        )
        self._prev_counters = next_counters
        self.last_counters = next_counters

        raw_neighbors = parse_ip_neigh(
            neigh_out,
            gateway_ip=route_info.get("gateway"),
            source_id=self.source_id,
            observed_at=observed_at,
        )
        ptr_map: dict[str, str] = {}
        remaining_for_ptr = min(PTR_TIMEOUT_S, max(0.0, deadline - time.monotonic()))
        if self._ptr_lookup_fn is not None and raw_neighbors and remaining_for_ptr > 0.05:
            neighbor_ips = [
                n.ip for n in raw_neighbors if n.mac or "REACHABLE" in n.states or "STALE" in n.states
            ]
            try:
                if self._ptr_lookup_fn is reverse_dns_batch:
                    ptr_map = reverse_dns_batch(neighbor_ips, timeout_s=remaining_for_ptr)
                else:
                    ptr_map = self._ptr_lookup_fn(neighbor_ips)
            except Exception:
                ptr_map = {}

        neigh_observations = (
            parse_ip_neigh(
                neigh_out,
                gateway_ip=route_info.get("gateway"),
                ptr_map=ptr_map,
                source_id=self.source_id,
                observed_at=observed_at,
            )
            if ptr_map
            else raw_neighbors
        )

        mdns_observations: list[MdnsObservation] = []
        if self._include_mdns:
            avahi_rc, avahi_out, _avahi_err = avahi_res
            if avahi_rc in (0, 124) and avahi_out:
                mdns_observations = parse_avahi_browse(
                    avahi_out,
                    source_id=self.source_id,
                    observed_at=observed_at,
                )

        observations: list[Observation] = [
            *iface_observations,
            *neigh_observations,
            *mdns_observations,
        ]
        if link_rc != 0 and addr_rc != 0 and neigh_rc != 0:
            status = "unreachable"
        elif errors:
            status = "partial"
        else:
            status = "ok"

        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=started_at,
            finished_at=utc_now_iso(),
            status=status,
            capabilities=self.capabilities,
            error="; ".join(errors) if errors else None,
            observations=tuple(observations),
            metadata={"route": route_info, "hostname": hostname},
        )


class LocalDnsProvider(DnsProvider):
    """Zero-config local Linux DnsProvider (/etc/hosts + resolvectl / resolv.conf)."""

    def __init__(
        self,
        *,
        run: CommandRunner = _default_run,
        read_file: FileReader = _default_read_file,
        hosts_path: Path = Path("/etc/hosts"),
        resolv_conf_path: Path = Path("/etc/resolv.conf"),
        ptr_lookup_fn: Callable[..., dict[str, str]] | None = reverse_dns_batch,
    ) -> None:
        self._run = run
        self._read_file = read_file
        self._hosts_path = hosts_path
        self._resolv_conf_path = resolv_conf_path
        self._ptr_lookup_fn = ptr_lookup_fn

    @property
    def source_id(self) -> str:
        return "local:dns"

    @property
    def capabilities(self) -> tuple[str, ...]:
        return ("hosts_file", "resolvectl", "resolv_conf_fallback")

    def probe(self) -> dict[str, Any]:
        return {
            "sourceId": self.source_id,
            "providerKind": self.provider_kind,
            "available": self._hosts_path.exists() or self._resolv_conf_path.exists(),
            "capabilities": list(self.capabilities),
        }

    def collect(self) -> ObservationBatch:
        started_at = utc_now_iso()
        observed_at = utc_now_iso()
        errors: list[str] = []

        hosts_text = self._read_file(self._hosts_path)
        host_records = parse_etc_hosts(hosts_text, source_id=self.source_id, observed_at=observed_at)

        rc, resolvectl_out, _err = self._run(["resolvectl", "status", "--json=short"], CMD_TIMEOUT_S)
        resolvers: list[ResolverStatusObservation] = []
        used_fallback = False
        if rc == 0 and resolvectl_out.strip():
            resolvers = parse_resolvectl_status(
                resolvectl_out,
                source_id=self.source_id,
                observed_at=observed_at,
            )
        if not resolvers:
            used_fallback = True
            resolv_conf_text = self._read_file(self._resolv_conf_path)
            resolvers = parse_resolv_conf(
                resolv_conf_text,
                source_id=self.source_id,
                observed_at=observed_at,
            )
            if not resolvers and rc != 0:
                errors.append("resolvectl and /etc/resolv.conf yielded no resolvers")

        if self._ptr_lookup_fn is not None and resolvers:
            unnamed_ips = [r.address for r in resolvers if not r.name]
            if unnamed_ips:
                try:
                    if self._ptr_lookup_fn is reverse_dns_batch:
                        ptr_map = reverse_dns_batch(unnamed_ips, timeout_s=min(0.6, PTR_TIMEOUT_S))
                    else:
                        ptr_map = self._ptr_lookup_fn(unnamed_ips)
                except Exception:
                    ptr_map = {}
                if ptr_map:
                    enriched: list[ResolverStatusObservation] = []
                    for r in resolvers:
                        ptr = ptr_map.get(r.address)
                        if ptr and not r.name:
                            short = ptr.split(".", 1)[0]
                            enriched.append(
                                ResolverStatusObservation(
                                    resolver_id=r.resolver_id,
                                    address=r.address,
                                    source_id=r.source_id,
                                    observed_at=r.observed_at,
                                    name=short,
                                    port=r.port,
                                    interface=r.interface,
                                    scope=r.scope,
                                    is_current=r.is_current,
                                    accessible=r.accessible,
                                    status=r.status,
                                    rtt_ms=r.rtt_ms,
                                    blocking=r.blocking,
                                    record_count=r.record_count,
                                    search_domains=r.search_domains,
                                    mdns_enabled=r.mdns_enabled,
                                    provenance=r.provenance,
                                )
                            )
                        else:
                            enriched.append(r)
                    resolvers = enriched

        observations: list[Observation] = [*host_records, *resolvers]
        status = "partial" if errors else "ok"
        return ObservationBatch(
            source_id=self.source_id,
            provider_kind=self.provider_kind,
            started_at=started_at,
            finished_at=utc_now_iso(),
            status=status,
            capabilities=self.capabilities,
            error="; ".join(errors) if errors else None,
            observations=tuple(observations),
            metadata={"usedResolvConfFallback": used_fallback},
        )
