"""Hysteresis Incident Engine & Meaningful Change Memory for Lanarchy 1.0.

Replaces raw transition spam and naive link grading with an evidence-driven,
debounced state machine aligned with Snapshot v3:

  - Silent first-run baseline (and silent re-baseline on new network/gateway scope):
    zero alerts, zero change noise, zero notification spam on cold start.
  - Collector restart boundary detection: gap > max(3 * cadence, 120s) or
    PID / boot boundary records a clean restart marker and prevents false
    ``unknown -> up x21`` flap storms.
  - Correlated source-outage grouping: one ``source_degraded`` incident per
    unreachable/degraded source, immediately suppressing cascading downstream
    DNS, proxy, and host false alarms.
  - Hysteresis & debounce:
      * ``host_unreachable``: N consecutive confirmed failures (default 3) over
        >= 60s; NEVER opens on ``unknown``, ICMP silence alone, or sleeping
        personal/IoT devices.
      * DNS anomalies (``dns_effective_drift``, ``dns_dangling_a``,
        ``dns_dangling_cname``, ``cname_conflict``, ``resolver_unreachable``):
        2 consecutive consistent observations (or >= 60s) with compared
        resolvers healthy; auto-resolves after 2 consecutive clean checks.
      * Proxy anomalies (``proxy_route_failed``, ``proxy_no_route``): debounced
        cleanly and suppressed when proxy source is degraded.
      * Baseline-aware ``link_degraded``: learns each wired interface's verified
        baseline speed over consecutive healthy samples and ONLY alerts when
        negotiated speed drops below its established baseline (e.g. 1000 -> 100),
        never misclassifying native 100 Mbit/s IoT/embedded hardware.
      * Rolling 1h flap counting & suppression: marks noisy subjects as
        ``flapping`` without notification spam.
      * Per-host ``muted`` preference: muted hosts stay visible in UI
        (``state: "muted"``), excluded from bar alarms and desktop notifications.
  - Meaningful Change Memory (``changes[]``):
      * ``new_arrival`` (confirmed after baseline, cleared on adopt/acknowledge).
      * ``dns_record_changed`` (previous -> current values, 24h expiry).
      * ``recovered`` (concise recovery text with exact outage duration).
  - Atomic state persistence at ``$XDG_STATE_HOME/lanarchy/incidents-v3.json``
    (refuses to write inside the plugin directory).

Canonical engine kinds are lowercase: host_unreachable, source_degraded,
resolver_unreachable, dns_effective_drift, dns_dangling_a, dns_dangling_cname,
cname_conflict, proxy_route_failed, proxy_no_route, link_degraded and flapping.
Snapshot-owned ip_conflict is merged by address. Use snapshot_incident_kind()
at boundaries requiring the demo fixture's uppercase vocabulary.

Pure Python 3 standard library only.
"""
from __future__ import annotations

import math
import os
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

import plugin_paths
from collectors.history_v3 import checked_state_path
from collectors.identity import CAPABLE_NEGATIVE_SIGNALS, normalize_fqdn, normalize_ip, normalize_mac, sanitize_plain_text
from collectors.providers import utc_now_iso

INCIDENTS_SCHEMA_VERSION = 3
SOURCE_ID_ENGINE = "incidents:engine"

DEGRADED_SOURCE_STATUSES: frozenset[str] = frozenset(
    {"unreachable", "auth_failed", "rate_limited", "stale"}
)

SLEEPING_EXEMPT_ROLES: frozenset[str] = frozenset({"personal", "iot"})

POSITIVE_PRESENCE_SIGNALS: frozenset[str] = frozenset(
    {
        "local_host",
        "neighbor_reachable",
        "unifi_connected",
        "tcp_reachable",
        "icmp_reply",
        "recent_query_strong",
        "neighbor_stale",
        "neighbor_delay",
        "neighbor_probe",
        "neighbor_permanent",
        "mdns_resolved",
        "dhcp_active_lease",
        "recent_query",
    }
)

DNS_DIFF_KIND_MAP: dict[str, str] = {
    "effective_drift": "dns_effective_drift",
    "dns_effective_drift": "dns_effective_drift",
    "source_drift": "dns_effective_drift",
    "dns_conflict": "dns_effective_drift",
    "conflict": "dns_effective_drift",
    "split_dns": "dns_effective_drift",
    "dangling_a": "dns_dangling_a",
    "dangling_aaaa": "dns_dangling_a",
    "dns_dangling_a": "dns_dangling_a",
    "dns_dangling_a_aaaa": "dns_dangling_a",
    "dangling_cname": "dns_dangling_cname",
    "dns_dangling_cname": "dns_dangling_cname",
    "cname_conflict": "cname_conflict",
    "cname_loop": "cname_conflict",
    "proxy_no_route": "proxy_no_route",
}

DNS_ANOMALY_KINDS: frozenset[str] = frozenset(
    {
        "dns_effective_drift",
        "dns_dangling_a",
        "dns_dangling_cname",
        "cname_conflict",
        "resolver_unreachable",
    }
)

PROXY_ANOMALY_KINDS: frozenset[str] = frozenset(
    {
        "proxy_route_failed",
        "proxy_no_route",
    }
)


def snapshot_incident_kind(kind: str) -> str:
    """Translate canonical engine names to the legacy Snapshot v3 vocabulary."""
    return {"dns_effective_drift": "SOURCE_DRIFT", "dns_dangling_a": "DNS_DANGLING_A_AAAA"}.get(
        kind, kind.upper()
    )


@dataclass(frozen=True)
class IncidentPolicy:
    """Tunable hysteresis, debounce, baseline, and retention thresholds."""

    host_fail_checks: int = 3
    host_fail_min_sec: float = 60.0
    host_resolve_checks: int = 1

    dns_fail_checks: int = 2
    dns_fail_min_sec: float = 60.0
    dns_resolve_checks: int = 2

    proxy_fail_checks: int = 2
    proxy_fail_min_sec: float = 60.0
    proxy_resolve_checks: int = 2

    source_fail_checks: int = 1
    source_resolve_checks: int = 1

    link_baseline_samples: int = 3
    link_degraded_checks: int = 2
    link_resolve_checks: int = 2
    link_drop_ratio: float = 0.75

    restart_gap_multiplier: float = 3.0
    restart_min_gap_sec: float = 120.0

    flap_window_sec: float = 3600.0
    flap_threshold: int = 6

    new_arrival_confirm_checks: int = 2
    change_retention_hours: float = 24.0
    notification_cooldown_sec: float = 300.0
    new_arrival_notify: bool = True


DEFAULT_POLICY = IncidentPolicy()


# ---------------------------------------------------------------------------
# Time, formatting, and boot helpers
# ---------------------------------------------------------------------------


def _parse_ts(ts: str | datetime | None) -> datetime | None:
    if isinstance(ts, datetime):
        dt = ts
    elif isinstance(ts, str):
        raw = ts.strip()
        if not raw:
            return None
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            return None
    else:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    try:
        return dt.astimezone(timezone.utc)
    except OverflowError:
        return None


def _format_ts(ts: str | datetime | None) -> str:
    parsed = _parse_ts(ts)
    if parsed is not None:
        return parsed.isoformat(timespec="seconds").replace("+00:00", "Z")
    return utc_now_iso()


def _read_system_boot_id() -> str | None:
    try:
        raw = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        return raw or None
    except OSError:
        return None


def format_duration(seconds: float) -> str:
    """Format an outage duration concisely (e.g. ``3 min``, ``1 hr 12 min``)."""
    sec = max(0.0, float(seconds))
    if sec < 60.0:
        return f"{max(1, int(round(sec)))} sec"
    if sec < 3600.0:
        mins = max(1, int(round(sec / 60.0)))
        return f"{mins} min"
    if sec < 86400.0:
        total_min = int(round(sec / 60.0))
        hrs, mins = divmod(total_min, 60)
        return f"{hrs} hr {mins} min" if mins else f"{hrs} hr"
    total_hrs = int(round(sec / 3600.0))
    days, hrs = divmod(total_hrs, 24)
    return f"{days} d {hrs} hr" if hrs else f"{days} d"


def format_link_speed(mbit: float) -> str:
    """Format a negotiated link speed cleanly (``100 Mbit/s``, ``1 Gbit/s``, ``2.5 Gbit/s``)."""
    val = float(mbit)
    if val >= 1000.0:
        gbit = val / 1000.0
        if abs(gbit - round(gbit)) < 0.05:
            return f"{int(round(gbit))} Gbit/s"
        return f"{gbit:.1f} Gbit/s"
    if abs(val - round(val)) < 0.05:
        return f"{int(round(val))} Mbit/s"
    return f"{val:.1f} Mbit/s"


# ---------------------------------------------------------------------------
# Atomic state persistence ($XDG_STATE_HOME/lanarchy/incidents-v3.json)
# ---------------------------------------------------------------------------


def default_incidents_state_path() -> Path:
    """Canonical path under ``$XDG_STATE_HOME/lanarchy/incidents-v3.json``."""
    return checked_state_path(None, "incidents-v3.json")


def empty_incidents_state() -> dict[str, Any]:
    """Return a clean, un-baselined incident engine state document."""
    return {
        "schemaVersion": INCIDENTS_SCHEMA_VERSION,
        "networkScope": None,
        "baselinedAt": None,
        "lastCollectedAt": None,
        "lastCadenceSec": 30,
        "lastPid": None,
        "lastBootId": None,
        "restarts": [],
        "trackers": {},
        "hostStates": {},
        "knownHosts": {},
        "knownDnsRecords": {},
        "linkBaselines": {},
        "transitions": {},
        "flapContext": {},
        "coverageSources": [],
        "changes": [],
        "mutedSubjects": [],
        "lastNotifiedAt": {},
    }


def _ensure_state_shape(state: dict[str, Any]) -> dict[str, Any]:
    defaults = empty_incidents_state()
    for key, val in defaults.items():
        if key not in state or (isinstance(val, dict) and not isinstance(state.get(key), dict)) or (
            isinstance(val, list) and not isinstance(state.get(key), list)
        ):
            state[key] = dict(val) if isinstance(val, dict) else (list(val) if isinstance(val, list) else val)
    return state


def _strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _counter(value: Any) -> bool:
    return type(value) is int and 0 <= value < 2**63


def _valid_tracker(key: str, entry: Any) -> bool:
    return (
        isinstance(entry, dict)
        and entry.get("id") == key
        and isinstance(entry.get("kind"), str)
        and entry.get("state") in ("open", "pending")
        and _parse_ts(entry.get("firstSeen")) is not None
        and _parse_ts(entry.get("lastSeen")) is not None
        and _strings(entry.get("subjects")) and bool(entry["subjects"])
        and _strings(entry.get("dependencies", []))
        and _strings(entry.get("resolverIds", []))
        and isinstance(entry.get("flapSubject", ""), str)
        and isinstance(entry.get("evidence", []), list)
        and all(isinstance(e, dict) for e in entry.get("evidence", []))
        and _counter(entry.get("cleanStreak"))
        and _counter(entry.get("consecutiveFailures"))
        and type(entry.get("confidence")) in (float, int)
        and 0 <= entry["confidence"] <= 1
    )


def _validate_loaded_state(raw: dict[str, Any]) -> dict[str, Any]:
    state = _ensure_state_shape(raw)
    if not _counter(state["lastPid"]):
        state["lastPid"] = None
    if not _counter(state["lastCadenceSec"]) or not 0 < state["lastCadenceSec"] <= 86400:
        state["lastCadenceSec"] = 30
    if not isinstance(state["lastBootId"], str):
        state["lastBootId"] = None
    for field in ("baselinedAt", "lastCollectedAt"):
        if _parse_ts(state[field]) is None:
            state[field] = None
    scope = state["networkScope"]
    if not isinstance(scope, dict) or not _strings(scope.get("subnets", [])):
        state["networkScope"] = None

    state["trackers"] = {k: v for k, v in state["trackers"].items() if _valid_tracker(k, v)}
    state["knownHosts"] = {
        k: v for k, v in state["knownHosts"].items()
        if isinstance(v, dict) and isinstance(v.get("hostId"), str)
        and _counter(v.get("sightings")) and _parse_ts(v.get("firstSeen"))
        and _parse_ts(v["firstSeen"]).year < 9999
        and (v.get("confirmedAt") is None or _parse_ts(v["confirmedAt"]))
    }
    state["knownDnsRecords"] = {k: v for k, v in state["knownDnsRecords"].items() if _strings(v)}
    state["linkBaselines"] = {
        k: v for k, v in state["linkBaselines"].items()
        if isinstance(v, dict) and _counter(v.get("candidateStreak")) and _counter(v.get("upgradeStreak"))
        and all(v.get(field) is None or _positive_float(v[field]) is not None
                for field in ("candidateMbit", "upgradeMbit", "baselineMbit"))
    }
    state["hostStates"] = {k: v for k, v in state["hostStates"].items()
                           if v in ("online", "seen_recently", "offline")}
    state["changes"] = [c for c in state["changes"] if isinstance(c, dict)
                        and isinstance(c.get("id"), str) and _parse_ts(c.get("ts"))
                        and _parse_ts(c.get("expiresAt"))]
    state["mutedSubjects"] = [v for v in state["mutedSubjects"] if isinstance(v, str)]
    state["coverageSources"] = [s for s in state["coverageSources"] if isinstance(s, str)]
    state["flapContext"] = {
        k: v for k, v in state["flapContext"].items() if isinstance(v, dict)
        and _strings(v.get("subjects")) and _strings(v.get("dependencies"))
    }
    state["transitions"] = {k: v for k, v in state["transitions"].items() if _strings(v)}
    return state


def load_incidents_state(path: Path | None = None) -> dict[str, Any]:
    """Load persisted incident engine state; return clean state if absent/corrupt."""
    target = checked_state_path(path, "incidents-v3.json")
    raw = plugin_paths.load_json_or(target, None)
    if not isinstance(raw, dict) or raw.get("schemaVersion") != INCIDENTS_SCHEMA_VERSION:
        return empty_incidents_state()
    return _validate_loaded_state(raw)


def save_incidents_state(
    state: dict[str, Any],
    path: Path | None = None,
    *,
    indent: int | None = 2,
) -> Path:
    """Atomically write ``incidents-v3.json`` to state dir (never inside plugin tree)."""
    target = checked_state_path(path, "incidents-v3.json")
    _ensure_state_shape(state)
    return plugin_paths.atomic_write_json(target, state, indent=indent)


# ---------------------------------------------------------------------------
# User preferences & acknowledgement helpers
# ---------------------------------------------------------------------------


def mute_subject(state: dict[str, Any], subject_id: str) -> None:
    """Mute alarms and desktop notifications for a host or subject ID."""
    _ensure_state_shape(state)
    sid = str(subject_id or "").strip()
    if sid and sid not in state["mutedSubjects"]:
        state["mutedSubjects"].append(sid)


def unmute_subject(state: dict[str, Any], subject_id: str) -> None:
    """Restore alarms and desktop notifications for a previously muted subject."""
    _ensure_state_shape(state)
    sid = str(subject_id or "").strip()
    state["mutedSubjects"] = [m for m in state["mutedSubjects"] if m != sid]


def is_subject_muted(
    state: dict[str, Any],
    subject_ids: Iterable[str],
    *,
    muted_hosts: Iterable[str] | None = None,
    host_preferences: dict[str, dict[str, Any]] | None = None,
) -> bool:
    """True when any subject in ``subject_ids`` is muted in state or runtime prefs."""
    muted = {str(m) for m in (state.get("mutedSubjects") or ()) if m}
    if muted_hosts:
        muted |= {str(m) for m in muted_hosts if m}
    if host_preferences:
        for hid, pref in host_preferences.items():
            if isinstance(pref, dict) and pref.get("muted") is True:
                muted.add(str(hid))
    return any(str(s) in muted for s in subject_ids if s)


def acknowledge_arrival(state: dict[str, Any], identifier: str) -> bool:
    """Clear a ``new_arrival`` change after the user adopts or acknowledges a host.

    Accepts a canonical host ID (``host:...``) or MAC address.
    Returns ``True`` if a matching arrival or known-host entry was acknowledged.
    """
    _ensure_state_shape(state)
    ident = str(identifier or "").strip()
    if not ident:
        return False
    norm_mac = normalize_mac(ident)
    matched = False

    for key, entry in list(state["knownHosts"].items()):
        if not isinstance(entry, dict):
            continue
        if (
            key == ident
            or entry.get("hostId") == ident
            or (norm_mac and entry.get("mac") == norm_mac)
        ):
            entry["acknowledged"] = True
            matched = True

    remaining: list[dict[str, Any]] = []
    for chg in state["changes"]:
        if not isinstance(chg, dict):
            continue
        if chg.get("kind") == "new_arrival" and (
            chg.get("subjectId") == ident
            or chg.get("id") == ident
            or (norm_mac and normalize_mac(chg.get("mac")) == norm_mac)
        ):
            matched = True
            continue
        remaining.append(chg)
    state["changes"] = remaining
    return matched


adopt_host = acknowledge_arrival


def bar_alarm_incidents(incidents: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return only active, non-muted incidents eligible for bar alarm counts."""
    return [
        inc
        for inc in (incidents or ())
        if isinstance(inc, dict)
        and str(inc.get("state") or "open") not in ("resolved", "muted")
        and not inc.get("muted")
    ]


def dispatch_notifications(
    notifications: Iterable[dict[str, Any]],
    *,
    sender: Callable[[str, str], None] | None = None,
) -> int:
    """Deliver pending desktop notifications via ``omarchy-notification-send``."""
    count = 0
    for note in notifications or ():
        if not isinstance(note, dict):
            continue
        title = sanitize_plain_text(note.get("title"))
        body = sanitize_plain_text(note.get("body"))
        if not title:
            continue
        if sender is not None:
            sender(title, body)
        else:
            try:
                subprocess.run(
                    ["omarchy-notification-send", title, body],
                    check=False,
                    capture_output=True,
                    timeout=5,
                )
            except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
                pass
        count += 1
    return count


# ---------------------------------------------------------------------------
# Scope comparison, restart detection, and flap accounting
# ---------------------------------------------------------------------------


def _extract_scope(snapshot: dict[str, Any]) -> dict[str, Any]:
    meta = snapshot.get("meta") if isinstance(snapshot.get("meta"), dict) else {}
    ns = meta.get("networkScope") if isinstance(meta.get("networkScope"), dict) else {}
    gw_mac = normalize_mac(ns.get("gatewayMac"))
    gw_ip = sanitize_plain_text(ns.get("gatewayIp")) or None
    subnets = sorted(
        {
            sanitize_plain_text(s)
            for s in (ns.get("subnets") or ())
            if sanitize_plain_text(s)
        }
    )
    name = sanitize_plain_text(ns.get("name")) or "lan"
    return {
        "name": name,
        "gatewayMac": gw_mac,
        "gatewayIp": gw_ip,
        "subnets": subnets,
    }


def _scope_changed(prev: dict[str, Any] | None, curr: dict[str, Any]) -> bool:
    if not isinstance(prev, dict):
        return False
    prev_mac = prev.get("gatewayMac")
    curr_mac = curr.get("gatewayMac")
    if prev_mac and curr_mac and prev_mac != curr_mac:
        return True
    prev_ip = prev.get("gatewayIp")
    curr_ip = curr.get("gatewayIp")
    if prev_ip and curr_ip and prev_ip != curr_ip:
        return True
    prev_subs = set(prev.get("subnets") or ())
    curr_subs = set(curr.get("subnets") or ())
    if prev_subs and curr_subs and not (prev_subs & curr_subs):
        return True
    return False


def _merge_scope(prev: dict[str, Any] | None, curr: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(prev, dict):
        return dict(curr)
    return {
        "name": curr.get("name") or prev.get("name") or "lan",
        "gatewayMac": curr.get("gatewayMac") or prev.get("gatewayMac"),
        "gatewayIp": curr.get("gatewayIp") or prev.get("gatewayIp"),
        "subnets": curr.get("subnets") or prev.get("subnets") or [],
    }


def _detect_restart(
    state: dict[str, Any],
    *,
    now_dt: datetime,
    cadence_sec: int,
    collector_pid: int | None,
    boot_id: str | None,
    restarted: bool,
    policy: IncidentPolicy,
) -> dict[str, Any] | None:
    prev_ts = state.get("lastCollectedAt")
    prev_dt = _parse_ts(prev_ts)
    prev_pid = state.get("lastPid")
    prev_boot = state.get("lastBootId")
    effective_cadence = max(1, int(cadence_sec or state.get("lastCadenceSec") or 30))
    gap_threshold = max(policy.restart_gap_multiplier * effective_cadence, policy.restart_min_gap_sec)

    gap_sec = (now_dt - prev_dt).total_seconds() if prev_dt is not None else 0.0
    reason: str | None = None
    if restarted:
        reason = "manual"
    elif boot_id and prev_boot and boot_id != prev_boot:
        reason = "boot_change"
    elif prev_dt is not None and gap_sec > gap_threshold:
        reason = "gap"
    elif collector_pid is not None and prev_pid is not None and int(collector_pid) != int(prev_pid):
        reason = "pid_change"

    if reason is None:
        return None
    return {
        "ts": _format_ts(now_dt),
        "previousTs": prev_ts,
        "gapSec": round(max(0.0, gap_sec), 1),
        "reason": reason,
        "previousPid": prev_pid,
        "pid": collector_pid,
    }


def _prune_transitions(state: dict[str, Any], now_dt: datetime, policy: IncidentPolicy) -> None:
    cutoff = now_dt - timedelta(seconds=max(1.0, float(policy.flap_window_sec)))
    trans_map = state["transitions"]
    for sid, timestamps in list(trans_map.items()):
        if not isinstance(timestamps, list):
            del trans_map[sid]
            continue
        kept = [
            ts for ts in timestamps
            if (dt := _parse_ts(ts)) is not None and dt >= cutoff
        ]
        if kept:
            trans_map[sid] = kept
        else:
            del trans_map[sid]
            state["flapContext"].pop(sid, None)


def _record_transition(state: dict[str, Any], subject_id: str, now_iso: str) -> int:
    sid = str(subject_id or "").strip()
    if not sid:
        return 0
    bucket = state["transitions"].setdefault(sid, [])
    bucket.append(now_iso)
    return len(bucket)


def _flap_count(state: dict[str, Any], subject_id: str) -> int:
    entries = state["transitions"].get(str(subject_id or ""))
    return len(entries) if isinstance(entries, list) else 0


def _is_flapping(state: dict[str, Any], subject_ids: Iterable[str], policy: IncidentPolicy) -> tuple[bool, int]:
    max_count = 0
    for sid in subject_ids:
        c = _flap_count(state, sid)
        if c > max_count:
            max_count = c
    return max_count >= policy.flap_threshold, max_count


def _prune_changes(state: dict[str, Any], now_dt: datetime, policy: IncidentPolicy) -> None:
    retention = timedelta(hours=max(1.0, float(policy.change_retention_hours)))
    kept: list[dict[str, Any]] = []
    for chg in state["changes"]:
        if not isinstance(chg, dict):
            continue
        exp = _parse_ts(chg.get("expiresAt"))
        if exp is None:
            ts_dt = _parse_ts(chg.get("ts"))
            exp = (ts_dt + retention) if ts_dt is not None else None
        if exp is not None and now_dt >= exp:
            continue
        kept.append(chg)
    state["changes"] = kept[-100:]


def _upsert_change(state: dict[str, Any], change: dict[str, Any]) -> None:
    cid = str(change.get("id") or "")
    changes = state["changes"]
    for idx, existing in enumerate(changes):
        if isinstance(existing, dict) and str(existing.get("id") or "") == cid:
            changes[idx] = change
            return
    changes.append(change)


# ---------------------------------------------------------------------------
# Host & DNS record classification helpers
# ---------------------------------------------------------------------------


def _host_is_sleeping_exempt(host: dict[str, Any], host_prefs: dict[str, dict[str, Any]]) -> bool:
    hid = str(host.get("id") or "")
    pref = host_prefs.get(hid) or {}
    if pref.get("alertOffline") is True or host.get("alwaysOn") is True:
        return False
    if pref.get("alertOffline") is False:
        return True
    role = str(host.get("role") or "").strip().lower()
    if role in SLEEPING_EXEMPT_ROLES:
        return True
    badges = {str(b).strip().lower() for b in (host.get("badges") or ())}
    if "iot" in badges and role not in ("infra", "server"):
        return True
    if "randomized-mac" in badges and role not in ("infra", "server", "workstation"):
        return True
    return False


def _is_confirmed_host_failure(host: dict[str, Any]) -> bool:
    """True ONLY for confirmed offline evidence — never ``unknown`` or ICMP silence alone."""
    presence = str(host.get("presence") or "unknown").strip().lower()
    if presence != "offline":
        return False
    evidence = host.get("presenceEvidence")
    # Minimal payloads without evidence rely on the upstream offline verdict.
    if evidence is None or evidence == []:
        return True
    if not isinstance(evidence, list):
        return False
    signals = {
        str(e.get("signal") or "").strip().lower()
        for e in evidence
        if isinstance(e, dict) and str(e.get("signal") or "").strip()
    }
    return bool(signals & CAPABLE_NEGATIVE_SIGNALS) and not (signals & POSITIVE_PRESENCE_SIGNALS)


def _host_sources(host: dict[str, Any]) -> set[str]:
    signals = CAPABLE_NEGATIVE_SIGNALS if host.get("presence") == "offline" else POSITIVE_PRESENCE_SIGNALS
    sources = {str(e["sourceId"]) for e in host.get("presenceEvidence") or ()
               if isinstance(e, dict) and e.get("sourceId") and e.get("signal") in signals}
    return sources or _sources(host)


def _sources(item: dict[str, Any]) -> set[str]:
    return {str(s) for s in [item.get("sourceId"), *(item.get("sourceIds") or ())] if s}


def _resolver_sources(resolver: dict[str, Any], dns_sources: set[str]) -> set[str]:
    sources = _sources(resolver)
    if not sources or sources == {"local:dns"}:
        name = str(resolver.get("name") or "").lower()
        if name:
            sources.update(s for s in dns_sources if s.lower().endswith(f":{name}"))
    return sources


def _unique(items: Iterable[dict[str, Any]], key: str = "id") -> list[dict[str, Any]]:
    return list({str(item[key]): item for item in items if isinstance(item, dict) and item.get(key)}.values())


def _route_subjects(subjects: list[str], *routes: dict[str, Any]) -> list[str]:
    for route in routes:
        subjects.extend([route.get("proxyHostId"), *(route.get("backendHostIds") or ())])
    return list(dict.fromkeys(str(s) for s in subjects if s))


def _host_stable_arrival_key(host: dict[str, Any]) -> str | None:
    mac = normalize_mac(host.get("primaryMac"))
    if mac:
        return f"mac:{mac}"
    hid = str(host.get("id") or "").strip()
    return hid or None


def _extract_dns_record_map(
    records: Iterable[dict[str, Any]],
    *,
    excluded_sources: set[str] | None = None,
) -> dict[tuple[str, str, str], list[str]]:
    """Map ``(sourceId, owner, type) -> sorted canonical values`` for enabled records."""
    blocked = excluded_sources or set()
    grouped: dict[tuple[str, str, str], set[str]] = {}
    for rec in records or ():
        if not isinstance(rec, dict):
            continue
        if rec.get("enabled") is False:
            continue
        sid = str(rec.get("sourceId") or "").strip()
        if not sid or sid in blocked:
            continue
        owner = normalize_fqdn(rec.get("owner"))
        rtype = str(rec.get("type") or "").strip().upper()
        val = sanitize_plain_text(rec.get("value"))
        if not owner or not rtype or not val:
            continue
        if rtype == "CNAME":
            val = normalize_fqdn(val) or val
        grouped.setdefault((sid, owner, rtype), set()).add(val)
    return {k: sorted(vals) for k, vals in grouped.items()}


def _canonical_dns_diff_kind(raw_kind: Any) -> str | None:
    s = sanitize_plain_text(raw_kind).lower()
    if not s or s == "agree":
        return None
    return DNS_DIFF_KIND_MAP.get(s)


def _record_key_to_str(key: tuple[str, str, str]) -> str:
    return f"{key[0]}|{key[1]}|{key[2]}"


def _str_to_record_key(raw: str) -> tuple[str, str, str] | None:
    parts = raw.split("|", 2)
    if len(parts) != 3:
        return None
    return parts[0], parts[1], parts[2]


# ---------------------------------------------------------------------------
# Baseline seeding & tracker evaluation primitives
# ---------------------------------------------------------------------------


def _seed_baseline(
    state: dict[str, Any],
    snapshot: dict[str, Any],
    *,
    now_iso: str,
    cadence_sec: int,
    collector_pid: int | None,
    boot_id: str | None,
    scope: dict[str, Any],
) -> None:
    """Silently record the initial world with zero incidents, changes, or notifications."""
    preserved_muted = list(state.get("mutedSubjects") or [])
    fresh = empty_incidents_state()
    fresh["mutedSubjects"] = preserved_muted
    fresh["networkScope"] = scope
    fresh["baselinedAt"] = now_iso
    fresh["lastCollectedAt"] = now_iso
    fresh["lastCadenceSec"] = cadence_sec
    fresh["lastPid"] = collector_pid
    fresh["lastBootId"] = boot_id

    coverage = _unique(snapshot.get("coverage") or (), "sourceId")
    fresh["coverageSources"] = [c["sourceId"] for c in coverage]
    blocked = {c["sourceId"] for c in coverage if c.get("status") != "ok"}
    for host in snapshot.get("hosts") or ():
        if not isinstance(host, dict):
            continue
        hid = str(host.get("id") or "").strip()
        if not hid:
            continue
        presence = str(host.get("presence") or "unknown").lower()
        if not _host_sources(host) & blocked and (
            presence in ("online", "seen_recently") or _is_confirmed_host_failure(host)
        ):
            fresh["hostStates"][hid] = presence
        akey = _host_stable_arrival_key(host)
        if akey:
            fresh["knownHosts"][akey] = {
                "hostId": hid,
                "mac": normalize_mac(host.get("primaryMac")),
                "displayName": sanitize_plain_text(host.get("displayName")) or hid,
                "firstSeen": now_iso,
                "lastSeen": now_iso,
                "sightings": 1,
                "baseline": True,
                "acknowledged": True,
                "notified": True,
            }

    # Seed baseline DNS records from non-degraded, non-disabled sources
    rec_map = _extract_dns_record_map(
        snapshot.get("records") or (),
        excluded_sources=blocked,
    )
    for k, vals in rec_map.items():
        fresh["knownDnsRecords"][_record_key_to_str(k)] = vals

    # Seed first sample of wired interface speeds toward baseline learning
    for iface in snapshot.get("interfaces") or ():
        if not isinstance(iface, dict) or iface.get("isVirtual"):
            continue
        if iface.get("isWireless") is True or _sources(iface) & blocked:
            continue
        iid = str(iface.get("id") or "").strip()
        speed = _positive_float(iface.get("linkSpeedMbit"))
        if not iid or speed is None or str(iface.get("operstate") or "").lower() == "down":
            continue
        expected = _positive_float(iface.get("expectedSpeedMbit") or iface.get("verifiedSpeedMbit"))
        fresh["linkBaselines"][iid] = {
            "hostId": str(iface.get("hostId") or ""),
            "ifaceName": sanitize_plain_text(iface.get("name")) or iid,
            "baselineMbit": expected,
            "candidateMbit": speed,
            "candidateStreak": 1,
            "upgradeMbit": None,
            "upgradeStreak": 0,
            "lastObservedMbit": speed,
            "verifiedAt": now_iso if expected is not None else None,
        }

    state.clear()
    state.update(fresh)


def _positive_float(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(val) or val <= 0:
        return None
    return val


def _is_source_degraded(cov: dict[str, Any]) -> bool:
    status = str(cov.get("status") or "").strip().lower()
    if status in DEGRADED_SOURCE_STATUSES:
        return True
    if status == "partial" and cov.get("error"):
        return True
    return False


def _may_emit_notification(
    state: dict[str, Any],
    inc_id: str,
    now_dt: datetime,
    policy: IncidentPolicy,
) -> bool:
    last_iso = state["lastNotifiedAt"].get(inc_id)
    if not last_iso:
        return True
    last_dt = _parse_ts(last_iso)
    if last_dt is None:
        return True
    return (now_dt - last_dt).total_seconds() >= policy.notification_cooldown_sec


def _build_recovery_change(
    tracker: dict[str, Any],
    *,
    now_dt: datetime,
    now_iso: str,
    policy: IncidentPolicy,
) -> dict[str, Any]:
    inc_id = str(tracker.get("id") or "")
    kind = str(tracker.get("kind") or "")
    first_seen = str(tracker.get("firstSeen") or now_iso)
    first_dt = _parse_ts(first_seen) or now_dt
    dur_sec = max(0.0, (now_dt - first_dt).total_seconds())
    dur_text = format_duration(dur_sec)
    subject_name = sanitize_plain_text(tracker.get("subjectName") or tracker.get("title") or inc_id)
    subjects = list(tracker.get("subjects") or ())
    primary_subject = subjects[0] if subjects else inc_id

    if kind == "link_degraded":
        title = f"{subject_name} link restored"
        summary = f"{subject_name} link restored · Degraded for {dur_text}"
    elif kind == "dns_effective_drift":
        title = f"{subject_name} resolvers agree again"
        summary = f"{subject_name} resolvers agree again · Drifted for {dur_text}"
    elif kind in ("dns_dangling_a", "dns_dangling_cname", "cname_conflict"):
        title = f"{subject_name} DNS record resolved"
        summary = f"{subject_name} DNS issue cleared · Lasted {dur_text}"
    else:
        title = f"{subject_name} responding again"
        summary = f"{subject_name} responding again · Interrupted for {dur_text}"

    expires_iso = _format_ts(now_dt + timedelta(hours=policy.change_retention_hours))
    return {
        "id": f"chg:recovered:{inc_id}:{now_iso}",
        "kind": "recovered",
        "subjectId": primary_subject,
        "displayName": subject_name,
        "incidentId": inc_id,
        "incidentKind": kind,
        "title": title,
        "summary": summary,
        "durationSec": round(dur_sec, 1),
        "durationText": dur_text,
        "interruptedFrom": first_seen,
        "ts": now_iso,
        "expiresAt": expires_iso,
        "provenance": "derived",
    }


def _advance_tracker_failure(
    state: dict[str, Any],
    *,
    inc_id: str,
    kind: str,
    severity: str,
    confidence: float,
    title: str,
    detail: str,
    subjects: list[str],
    subject_name: str,
    evidence: list[dict[str, Any]],
    signature: str,
    fail_checks: int,
    fail_min_sec: float,
    require_both_checks_and_time: bool,
    now_dt: datetime,
    now_iso: str,
    muted: bool,
    policy: IncidentPolicy,
    notifications_out: list[dict[str, Any]],
    count_flap_on_open: bool = True,
    flap_subject: str | None = None,
) -> dict[str, Any]:
    """Update a pending/open incident tracker on a failing observation."""
    trackers = state["trackers"]
    t = trackers.get(inc_id)
    if not isinstance(t, dict) or t.get("state") == "resolved":
        t = {
            "id": inc_id,
            "kind": kind,
            "state": "pending",
            "firstSeen": now_iso,
            "openedAt": None,
            "lastSeen": now_iso,
            "consecutiveFailures": 0,
            "cleanStreak": 0,
            "signature": signature,
            "notified": False,
        }
        trackers[inc_id] = t

    if t.get("state") == "pending" and t.get("signature") != signature and signature:
        # Inconsistent observation resets pending debounce streak
        t["firstSeen"] = now_iso
        t["consecutiveFailures"] = 0
        t["signature"] = signature

    t["consecutiveFailures"] = int(t.get("consecutiveFailures") or 0) + 1
    t["cleanStreak"] = 0
    t["lastSeen"] = now_iso
    t["kind"] = kind
    t["severity"] = severity
    t["confidence"] = round(float(confidence), 3)
    t["title"] = title
    t["detail"] = detail
    t["subjects"] = list(subjects)
    t["subjectName"] = subject_name
    t["flapSubject"] = flap_subject or (subjects[0] if subjects else inc_id)
    t["evidence"] = list(evidence)
    t["signature"] = signature

    first_dt = _parse_ts(t.get("firstSeen")) or now_dt
    elapsed = max(0.0, (now_dt - first_dt).total_seconds())
    hits = int(t["consecutiveFailures"])

    if require_both_checks_and_time:
        should_open = hits >= fail_checks and elapsed >= fail_min_sec
    else:
        should_open = hits >= fail_checks or (fail_min_sec > 0 and hits >= 2 and elapsed >= fail_min_sec)

    was_open = t.get("state") == "open"
    if not was_open and should_open:
        t["state"] = "open"
        t["openedAt"] = now_iso
        if count_flap_on_open and t.get("flapSubject"):
            _record_transition(state, str(t["flapSubject"]), now_iso)

    flap_keys = [str(t["flapSubject"])] if t.get("flapSubject") else list(subjects)
    flapping, flap_count = _is_flapping(state, flap_keys, policy)
    if t.get("state") == "open" and not t.get("notified") and not muted and not flapping:
        if _may_emit_notification(state, inc_id, now_dt, policy):
            notifications_out.append(
                {
                    "incidentId": inc_id,
                    "kind": kind,
                    "severity": severity,
                    "title": f"Lanarchy: {title}",
                    "body": detail,
                    "subjects": list(subjects),
                    "ts": now_iso,
                }
            )
            t["notified"] = True
            state["lastNotifiedAt"][inc_id] = now_iso
    t["flapping"] = flapping
    t["flapCount"] = flap_count
    return t


def _advance_tracker_clean(
    state: dict[str, Any],
    inc_id: str,
    *,
    resolve_checks: int,
    now_dt: datetime,
    now_iso: str,
    policy: IncidentPolicy,
    count_flap_on_resolve: bool = True,
) -> bool:
    """Advance clean streak for an existing tracker; resolve when threshold met."""
    t = state["trackers"].get(inc_id)
    if not isinstance(t, dict):
        return False
    cur_state = t.get("state")
    if cur_state == "pending":
        # Pending observation cleared before ever opening -> drop silently.
        del state["trackers"][inc_id]
        return False
    if cur_state != "open":
        return False

    t["cleanStreak"] = int(t.get("cleanStreak") or 0) + 1
    t["consecutiveFailures"] = 0
    if t["cleanStreak"] >= max(1, int(resolve_checks)):
        fsub = t.get("flapSubject") or ((t.get("subjects") or [None])[0])
        if count_flap_on_resolve and fsub:
            _record_transition(state, str(fsub), now_iso)
            state["flapContext"][str(fsub)] = {
                "subjects": t["subjects"], "dependencies": t.get("dependencies", []),
            }
        recovery = _build_recovery_change(t, now_dt=now_dt, now_iso=now_iso, policy=policy)
        _upsert_change(state, recovery)
        del state["trackers"][inc_id]
        return True
    return False


def _serialize_incident(
    tracker: dict[str, Any],
    *,
    now_iso: str,
    muted: bool,
    flapping: bool,
    flap_count: int,
) -> dict[str, Any]:
    return {
        "id": str(tracker["id"]),
        "kind": str(tracker["kind"]),
        "severity": str(tracker.get("severity") or "warn"),
        "confidence": float(tracker.get("confidence") or 0.9),
        "state": "muted" if muted else "open",
        "title": str(tracker.get("title") or tracker["id"]),
        "detail": str(tracker.get("detail") or ""),
        "subjects": list(tracker.get("subjects") or ()),
        "evidence": list(tracker.get("evidence") or ()),
        "firstSeen": str(tracker.get("firstSeen") or now_iso),
        "lastSeen": str(tracker.get("lastSeen") or now_iso),
        "sourceId": SOURCE_ID_ENGINE,
        "observedAt": now_iso,
        "provenance": "derived",
        "muted": bool(muted),
        "flapping": bool(flapping),
        "flapCount": int(flap_count),
        "checksConfirmed": int(tracker.get("consecutiveFailures") or 0),
    }


# ---------------------------------------------------------------------------
# Main evaluation step
# ---------------------------------------------------------------------------


def _snapshot_conflicts(snapshot: dict[str, Any], muted: set[str]) -> list[dict[str, Any]]:
    """Preserve Phase 1 IDs and union claimants of duplicate per-IP conflicts."""
    rows = [i for i in snapshot.get("incidents") or ()
            if isinstance(i, dict) and str(i.get("kind")).lower() == "ip_conflict"]
    # Phase 1 already hashes the normalized IP into the ID. Older snapshots
    # also carry ip: subjects, which let us merge supplied IDs for the same IP.
    addresses = {}
    for item in rows:
        address = normalize_ip(item.get("ip") or next(
            (s[3:] for s in item.get("subjects") or () if isinstance(s, str) and s.startswith("ip:")), None
        ))
        if address:
            addresses[item["id"]] = address.ip

    conflicts: dict[str, dict[str, Any]] = {}
    for item in rows:
        key = addresses.get(item["id"], item["id"])
        conflict = conflicts.setdefault(key, dict(item, kind="IP_CONFLICT", subjects=[], macs=[]))
        conflict["subjects"].extend(s for s in item.get("subjects") or () if s.startswith("host:"))
        conflict["macs"].extend(item.get("macs") or ())

    for key, conflict in conflicts.items():
        subjects = conflict["subjects"]
        macs = {mac for m in conflict["macs"] if (mac := normalize_mac(m))}
        for host in snapshot.get("hosts") or ():
            address = normalize_ip(host.get("primaryIp"))
            mac = normalize_mac(host.get("primaryMac"))
            if (address and address.ip == key) or host.get("id") in subjects or mac in macs:
                if host.get("id"):
                    subjects.append(host["id"])
                if mac:
                    macs.add(mac)
        conflict["subjects"] = sorted(set(subjects))
        conflict["macs"] = sorted(macs)
        if key in addresses.values() and len(macs) > 1:
            conflict["detail"] = f"Multiple MACs claim {key}: {', '.join(sorted(macs))}"
        if muted.intersection(subjects):
            conflict.update(state="muted", muted=True)
    return list(conflicts.values())


def _incident_summary(snapshot: dict[str, Any], incidents: list[dict[str, Any]], muted: set[str]) -> dict[str, Any]:
    """Keep factual counts while deriving actionable health from unmuted subjects."""
    from inspect import signature
    from collectors.snapshot import compute_summary

    hosts = snapshot.get("hosts") or []
    resolvers = snapshot.get("resolvers") or []
    diffs = snapshot.get("dnsDiffs") or []
    common = dict(records=snapshot.get("records") or [], routes=snapshot.get("routes") or [], incidents=incidents)
    # Phase 1 adds coverage and external endpoint counts to the same contract.
    if "coverage" in signature(compute_summary).parameters:
        common.update(coverage=snapshot.get("coverage"), external_endpoints=snapshot.get("externalEndpoints"))
    summary = compute_summary(hosts=hosts, resolvers=resolvers, dns_diffs=diffs, **common)
    if muted:
        quiet = muted.union(*(i["subjects"] for i in incidents if i.get("state") == "muted"))
        actionable = compute_summary(
            hosts=[h for h in hosts if h.get("id") not in muted],
            resolvers=[r for r in resolvers if r.get("id") not in quiet and r.get("hostId") not in muted],
            dns_diffs=[d for d in diffs if d.get("id") not in quiet],
            **common,
        )
        for key in ("hostsAttention", "overallStatus"):
            summary[key] = actionable[key]
    return summary


def evaluate_incidents(
    state: dict[str, Any],
    snapshot: dict[str, Any],
    *,
    now: str | datetime | None = None,
    policy: IncidentPolicy = DEFAULT_POLICY,
    muted_hosts: Iterable[str] | None = None,
    host_preferences: dict[str, dict[str, Any]] | None = None,
    proxy_probes: dict[str, dict[str, Any]] | None = None,
    proxy_anomalies: Iterable[dict[str, Any]] | None = None,
    collector_pid: int | None = None,
    boot_id: str | None = None,
    restarted: bool = False,
) -> dict[str, Any]:
    """Evaluate one Snapshot v3 pass against persistent incident state.

    Mutates ``state`` in place (caller persists via ``save_incidents_state``)
    and returns a structured dict containing:
      - ``incidents``: Snapshot-v3-compatible list of active open/muted incidents
      - ``summary``: mute-aware replacement for the snapshot summary. Publish it
        alongside ``incidents`` without modifying the input snapshot.
      - ``changes``: non-expired meaningful change memory entries (newest first)
      - ``notifications``: newly emitted desktop notification payloads (0 on
        baseline, 0 for muted hosts, 0 for flapping subjects)
      - ``flappingSubjects``: subjects currently above the 1h flap threshold
      - ``restartDetected``: True if this pass recorded a collector restart boundary
      - ``baselineEstablished``: True if this pass established a silent baseline
      - ``suppressedSources``: sorted list of degraded source IDs currently gating
        downstream alarms
    """
    _ensure_state_shape(state)
    meta = snapshot.get("meta") if isinstance(snapshot.get("meta"), dict) else {}
    now_iso = _format_ts(now or meta.get("collectedAt"))
    now_dt = _parse_ts(now_iso) or datetime.now(timezone.utc)
    cadence_sec = max(1, int(meta.get("cadenceSec") or state.get("lastCadenceSec") or 30))
    pid = os.getpid() if collector_pid is None else collector_pid
    curr_boot = boot_id if boot_id is not None else _read_system_boot_id()
    scope = _extract_scope(snapshot)
    prefs = host_preferences or {}
    # Combine muted_hosts with host_preferences[hid]["muted"] == True
    effective_muted: set[str] = {str(m) for m in (muted_hosts or ()) if m}
    for hid, pref in prefs.items():
        if isinstance(pref, dict) and pref.get("muted") is True:
            effective_muted.add(str(hid))
    effective_muted.update(state["mutedSubjects"])
    muted_hosts = effective_muted
    conflicts = _snapshot_conflicts(snapshot, effective_muted)

    # 1. Silent first-run baseline or new network/gateway scope
    if not state.get("baselinedAt") or _scope_changed(state.get("networkScope"), scope):
        _seed_baseline(
            state,
            snapshot,
            now_iso=now_iso,
            cadence_sec=cadence_sec,
            collector_pid=pid,
            boot_id=curr_boot,
            scope=scope,
        )
        return {
            "incidents": conflicts,
            "summary": _incident_summary(snapshot, conflicts, effective_muted),
            "changes": [],
            "notifications": [],
            "flappingSubjects": {},
            "restartDetected": False,
            "baselineEstablished": True,
            "suppressedSources": [],
        }

    state["networkScope"] = _merge_scope(state.get("networkScope"), scope)

    # 2. Collector restart / observation gap boundary detection
    restart_marker = _detect_restart(
        state,
        now_dt=now_dt,
        cadence_sec=cadence_sec,
        collector_pid=pid,
        boot_id=curr_boot,
        restarted=restarted,
        policy=policy,
    )
    restart_detected = restart_marker is not None
    if restart_marker is not None:
        state["restarts"].append(restart_marker)
        state["restarts"] = state["restarts"][-50:]
        state["hostStates"].clear()
        for tid, tracker in list(state["trackers"].items()):
            if tracker["state"] == "pending":
                del state["trackers"][tid]
            else:
                tracker["cleanStreak"] = tracker["consecutiveFailures"] = 0
        for baseline in state["linkBaselines"].values():
            baseline["candidateStreak"] = baseline["upgradeStreak"] = 0

    # Prune rolling windows before evaluating new observations
    _prune_transitions(state, now_dt, policy)
    _prune_changes(state, now_dt, policy)

    notifications: list[dict[str, Any]] = []
    coverage = _unique(snapshot.get("coverage") or (), "sourceId")
    hosts = _unique(snapshot.get("hosts") or ())
    interfaces = _unique(snapshot.get("interfaces") or ())
    resolvers = _unique(snapshot.get("resolvers") or ())
    records = [r for r in (snapshot.get("records") or ()) if isinstance(r, dict)]
    dns_diffs = [d for d in (snapshot.get("dnsDiffs") or ()) if isinstance(d, dict)]
    routes = _unique(snapshot.get("routes") or ())
    hosts_by_id = {h["id"]: h for h in hosts}
    resolvers_by_id = {r["id"]: r for r in resolvers}
    routes_by_id = {r["id"]: r for r in routes}

    # Only providers that have advertised coverage are expected to report every
    # pass. Derived sources (e.g. dns:diff) need not own a coverage entry.
    degraded_sources = {c["sourceId"] for c in coverage if _is_source_degraded(c)}
    healthy = {c["sourceId"] for c in coverage if c.get("status") == "ok"}
    known = set(state["coverageSources"]) | {c["sourceId"] for c in coverage}
    state["coverageSources"] = sorted(known)
    blocked = known - healthy
    dns_sources = {c["sourceId"] for c in coverage if c.get("providerKind") == "dns"}
    proxy_sources = {c["sourceId"] for c in coverage if c.get("providerKind") == "proxy"}
    failed_ids: set[str] = set()
    clean_checks: dict[str, int] = {}

    def fail(dependencies: set[str], *, inc_id: str, resolver_ids: Iterable[str] = (), **kwargs: Any) -> None:
        previous = state["trackers"].get(inc_id, {})
        if not dependencies:
            dependencies = set(previous.get("dependencies", ()))
        if inc_id in failed_ids or dependencies & blocked:
            return
        failed_ids.add(inc_id)
        tracker = _advance_tracker_failure(
            state, inc_id=inc_id, now_dt=now_dt, now_iso=now_iso, policy=policy,
            count_flap_on_open=not restart_detected and kwargs["kind"] != "host_unreachable",
            notifications_out=notifications, **kwargs,
        )
        tracker["dependencies"] = sorted(dependencies)
        tracker["resolverIds"] = sorted(resolver_ids)
        if tracker["state"] == "open" and tracker["flapSubject"] in state["transitions"]:
            state["flapContext"][tracker["flapSubject"]] = {
                "subjects": tracker["subjects"], "dependencies": tracker["dependencies"],
            }

    # 3. Source health. Disabled, partial and missing coverage are indeterminate.
    for cov in coverage:
        sid = cov["sourceId"]
        status = str(cov.get("status") or "").strip().lower()
        if sid in degraded_sources:
            sev = "error" if status in ("unreachable", "auth_failed") else "warn"
            err_text = sanitize_plain_text(cov.get("error"))
            detail = f"{sid} is {status}" + (f" ({err_text})" if err_text else "")
            subjects = [sid]
            muted = is_subject_muted(state, subjects, muted_hosts=muted_hosts)
            fail(
                set(),
                inc_id=f"inc:source_degraded:{sid}",
                kind="source_degraded",
                severity=sev,
                confidence=0.95,
                title=f"Source {sid} degraded",
                detail=detail,
                subjects=subjects,
                subject_name=sid,
                evidence=[
                    {
                        "signal": f"source_{status}",
                        "sourceId": sid,
                        "observedAt": str(cov.get("observedAt") or now_iso),
                        "detail": detail,
                    }
                ],
                signature=f"{sid}:{status}",
                fail_checks=policy.source_fail_checks,
                fail_min_sec=0.0,
                require_both_checks_and_time=False,
                muted=muted,
            )
        elif sid in healthy:
            clean_checks[f"inc:source_degraded:{sid}"] = policy.source_resolve_checks

    # 4. Host reachability hysteresis + substantive transition / flap tracking + new arrivals
    for host in hosts:
        hid = str(host.get("id") or "").strip()
        if not hid:
            continue
        dname = sanitize_plain_text(host.get("displayName")) or hid
        presence = str(host.get("presence") or "unknown").strip().lower()
        inc_id = f"inc:host_unreachable:{hid}"
        muted = is_subject_muted(state, [hid], muted_hosts=muted_hosts)
        sleeping_exempt = _host_is_sleeping_exempt(host, prefs)

        dependencies = _host_sources(host)
        if dependencies & blocked:
            continue

        # Track substantive healthy <-> offline transitions (NEVER unknown -> up, NEVER on restart,
        # NEVER for sleeping personal/IoT devices, NEVER while source is degraded)
        prev_pres = state["hostStates"].get(hid)
        confirmed_fail = _is_confirmed_host_failure(host)
        if not restart_detected and not sleeping_exempt:
            was_healthy = prev_pres in ("online", "seen_recently")
            was_offline = prev_pres == "offline"
            if (was_healthy and confirmed_fail) or (was_offline and presence in ("online", "seen_recently")):
                _record_transition(state, hid, now_iso)
                state["flapContext"][hid] = {"subjects": [hid], "dependencies": sorted(dependencies)}

        # Only store confirmed presence.
        if presence in ("online", "seen_recently"):
            state["hostStates"][hid] = presence
        elif confirmed_fail:
            state["hostStates"][hid] = "offline"

        # New arrival tracking (after baseline)
        akey = _host_stable_arrival_key(host)
        if akey and presence in ("online", "seen_recently"):
            kentry = state["knownHosts"].get(akey)
            if kentry is None:
                kentry = {
                    "hostId": hid,
                    "mac": normalize_mac(host.get("primaryMac")),
                    "displayName": dname,
                    "firstSeen": now_iso,
                    "lastSeen": now_iso,
                    "sightings": 0,
                    "baseline": False,
                    "acknowledged": False,
                    "notified": False,
                }
                state["knownHosts"][akey] = kentry
            kentry["hostId"] = hid
            kentry["displayName"] = dname
            kentry["lastSeen"] = now_iso
            kentry["sightings"] = int(kentry.get("sightings") or 0) + 1
            if (
                not kentry.get("baseline")
                and not kentry.get("acknowledged")
                and kentry["sightings"] >= policy.new_arrival_confirm_checks
            ):
                first_dt = _parse_ts(kentry.get("firstSeen")) or now_dt
                expires_dt = first_dt + timedelta(hours=policy.change_retention_hours)
                if now_dt < expires_dt:
                    kentry.setdefault("confirmedAt", now_iso)
                    change = {
                        "id": f"chg:new_arrival:{hid}",
                        "kind": "new_arrival",
                        "subjectId": hid,
                        "displayName": dname,
                        "title": dname,
                        "summary": f"{dname} · New",
                        "ip": host.get("primaryIp"),
                        "mac": kentry.get("mac"),
                        "randomizedMac": bool(host.get("randomizedMac")),
                        "firstSeen": str(kentry.get("firstSeen") or now_iso),
                        "ts": kentry["confirmedAt"],
                        "expiresAt": _format_ts(expires_dt),
                        "acknowledged": False,
                        "provenance": "derived",
                    }
                    _upsert_change(state, change)
                    if policy.new_arrival_notify and not kentry.get("notified") and not muted:
                        where = " · ".join(
                            p for p in (str(host.get("primaryIp") or ""), str(kentry.get("mac") or "")) if p
                        )
                        body = where or "Observed on local network"
                        if host.get("randomizedMac"):
                            body += " · randomized MAC"
                        notifications.append(
                            {
                                "incidentId": change["id"],
                                "kind": "new_arrival",
                                "severity": "info",
                                "title": f"Lanarchy: new on your network · {dname}",
                                "body": body,
                                "subjects": [hid],
                                "ts": now_iso,
                            }
                        )
                        kentry["notified"] = True

        # Host failure hysteresis
        if sleeping_exempt:
            state["trackers"].pop(inc_id, None)
            continue

        if presence in ("online", "seen_recently"):
            clean_checks[inc_id] = policy.host_resolve_checks
        elif confirmed_fail:
            checks_label = f"{policy.host_fail_checks} checks"
            ip_str = sanitize_plain_text(host.get("primaryIp"))
            detail = f"Unreachable · {checks_label}" + (f" · {ip_str}" if ip_str else "")
            fail(
                dependencies,
                inc_id=inc_id,
                kind="host_unreachable",
                severity="error",
                confidence=0.92,
                title=f"{dname} unreachable",
                detail=detail,
                subjects=[hid],
                subject_name=dname,
                evidence=list(host.get("presenceEvidence") or ()),
                signature=f"{hid}:offline",
                fail_checks=policy.host_fail_checks,
                fail_min_sec=policy.host_fail_min_sec,
                require_both_checks_and_time=True,
                muted=muted,
            )

    # 5. Direct resolver health
    unhealthy_resolver_ids: set[str] = set()
    for res in resolvers:
        rid = str(res.get("id") or "").strip()
        if not rid:
            continue
        rname = sanitize_plain_text(res.get("name")) or str(res.get("address") or rid)
        rsrc = str(res.get("sourceId") or "").strip()
        rhost = str(res.get("hostId") or "").strip()
        rstatus = str(res.get("status") or "").strip().lower()
        accessible = res.get("accessible")
        is_unhealthy = (rstatus != "ok") or (accessible is False)
        inc_id = f"inc:resolver_unreachable:{rid}"

        dependencies = _resolver_sources(res, dns_sources)
        if is_unhealthy or dependencies & blocked:
            unhealthy_resolver_ids.add(rid)
        if res.get("fresh") is False:
            unhealthy_resolver_ids.add(rid)
            continue
        if dependencies & blocked or (rstatus in ("", "unknown", "disabled") and accessible is not False):
            continue
        if is_unhealthy:
            subjects = [s for s in (rhost, rid) if s]
            muted = is_subject_muted(state, subjects, muted_hosts=muted_hosts)
            fail(
                dependencies,
                inc_id=inc_id,
                kind="resolver_unreachable",
                severity="error",
                confidence=0.95,
                title=f"{rname} did not respond",
                detail=f"Resolver {rname} ({res.get('address') or rid}) status: {rstatus}",
                subjects=subjects,
                subject_name=rname,
                evidence=[
                    {
                        "signal": "resolver_unreachable",
                        "sourceId": rsrc or SOURCE_ID_ENGINE,
                        "observedAt": str(res.get("observedAt") or now_iso),
                        "detail": f"status={rstatus}",
                    }
                ],
                signature=f"{rid}:{rstatus}",
                fail_checks=policy.dns_fail_checks,
                fail_min_sec=policy.dns_fail_min_sec,
                require_both_checks_and_time=False,
                muted=muted,
                flap_subject=rid,
            )
        else:
            clean_checks[inc_id] = policy.dns_resolve_checks

    # 6. Require a matching, complete comparison to confirm DNS recovery.
    for diff in dns_diffs:
        kind = _canonical_dns_diff_kind(diff.get("kind"))
        owner = normalize_fqdn(diff.get("owner")) or sanitize_plain_text(diff.get("owner"))
        diff_id = str(diff.get("id") or f"diff:{owner or kind}")
        diff_src = str(diff.get("sourceId") or "").strip()
        diff_resolvers = diff.get("resolvers") or {}
        if not isinstance(diff_resolvers, dict):
            continue
        dependencies = _sources(diff) - {"dns:diff"}
        for rid, answer in diff_resolvers.items():
            if isinstance(answer, dict):
                resolver = {**resolvers_by_id.get(rid, {}), **answer}
                dependencies.update(_resolver_sources(resolver, dns_sources))
        if kind == "proxy_no_route" and not dependencies.intersection(proxy_sources):
            dependencies.update(proxy_sources)
        elif not dependencies or dependencies == {"local:dns"}:
            dependencies.update(dns_sources)
        if diff_src:
            dependencies.add(diff_src)
        if (dependencies & blocked or unhealthy_resolver_ids.intersection(diff_resolvers)
                or diff.get("status", "ok") != "ok" or diff.get("complete") is False or diff.get("error")
                or any(not isinstance(rv, dict) or rv.get("status") != "ok" or rv.get("accessible") is False
                       or rv.get("fresh") is False or rv.get("error") for rv in diff_resolvers.values())):
            continue
        if kind is None:
            if str(diff.get("kind")).lower() == "agree":
                if not diff_resolvers and unhealthy_resolver_ids:
                    continue
                for anomaly in DNS_ANOMALY_KINDS - {"resolver_unreachable"}:
                    tid = f"inc:{anomaly}:{owner or diff_id}"
                    tracker = state["trackers"].get(tid)
                    if not tracker or not set(tracker.get("resolverIds", ())).issubset(diff_resolvers):
                        continue
                    if anomaly == "dns_effective_drift" and len(diff_resolvers) < 2:
                        continue
                    clean_checks[tid] = policy.dns_resolve_checks
            continue
        inc_id = f"inc:{kind}:{owner or diff_id}"
        if kind == "proxy_no_route":
            subjects = _route_subjects([diff_id], diff)
            muted = is_subject_muted(state, subjects, muted_hosts=muted_hosts)
            fail(
                dependencies,
                inc_id=inc_id,
                kind="proxy_no_route",
                severity="warn",
                confidence=0.9,
                title=f"No proxy route for {owner}",
                detail=sanitize_plain_text(diff.get("summary")) or f"{owner} resolves to proxy edge without a matching route",
                subjects=subjects,
                subject_name=owner or diff_id,
                evidence=[{"signal": "proxy_no_route", "sourceId": diff_src or SOURCE_ID_ENGINE, "observedAt": now_iso}],
                signature=f"{owner}:{diff.get('summary') or ''}",
                fail_checks=policy.proxy_fail_checks,
                fail_min_sec=policy.proxy_fail_min_sec,
                require_both_checks_and_time=False,
                muted=muted,
                flap_subject=diff_id,
            )
            continue

        if kind == "dns_effective_drift" and (
            (not diff_resolvers and unhealthy_resolver_ids) or len(diff_resolvers) == 1
        ):
            continue

        # Build deterministic signature from normalized resolver answers / summary
        sig_parts: list[str] = [kind, owner]
        if diff_resolvers:
            for rkey in sorted(diff_resolvers.keys()):
                rval = diff_resolvers[rkey]
                if isinstance(rval, dict):
                    ans = sorted(str(a) for a in (rval.get("answers") or ()))
                    sig_parts.append(f"{rkey}={','.join(ans)}")
        else:
            sig_parts.append(sanitize_plain_text(diff.get("summary")))
        signature = "|".join(sig_parts)

        subjects: list[str] = []
        for rkey in sorted(diff_resolvers.keys()):
            rinfo = resolvers_by_id.get(rkey) or diff_resolvers[rkey]
            if rinfo.get("hostId") and rinfo["hostId"] not in subjects:
                subjects.append(str(rinfo["hostId"]))
        if diff_id not in subjects:
            subjects.append(diff_id)

        raw_sev = str(diff.get("severity") or "").strip().lower()
        if raw_sev in ("info", "warn", "error"):
            sev = raw_sev
        elif kind == "cname_conflict":
            sev = "error"
        else:
            sev = "warn"

        title_map = {
            "dns_effective_drift": f"Resolver drift on {owner}",
            "dns_dangling_a": f"Dangling A record {owner}",
            "dns_dangling_cname": f"Dangling CNAME {owner}",
            "cname_conflict": f"CNAME conflict on {owner}",
        }
        title = title_map.get(kind, f"DNS anomaly on {owner}")
        detail = sanitize_plain_text(diff.get("summary")) or title
        muted = is_subject_muted(state, subjects, muted_hosts=muted_hosts)

        fail(
            dependencies,
            inc_id=inc_id,
            kind=kind,
            resolver_ids=diff_resolvers,
            severity=sev,
            confidence=0.92,
            title=title,
            detail=detail,
            subjects=subjects,
            subject_name=owner or diff_id,
            evidence=[
                {
                    "signal": kind,
                    "sourceId": diff_src or "dns:diff",
                    "observedAt": str(diff.get("observedAt") or now_iso),
                    "detail": detail,
                }
            ],
            signature=signature,
            fail_checks=policy.dns_fail_checks,
            fail_min_sec=policy.dns_fail_min_sec,
            require_both_checks_and_time=False,
            muted=muted,
            flap_subject=diff_id,
        )

    # 7. Proxy anomalies
    probes_map = proxy_probes or {}
    for route in routes:
        rt_id = str(route.get("id") or "").strip()
        rsrc = str(route.get("sourceId") or "").strip()
        patterns = [str(p) for p in (route.get("hostPatterns") or ()) if p]
        rname = patterns[0] if patterns else rt_id
        probe = probes_map.get(rt_id, probes_map.get(rname))
        dependencies = _sources(route)
        if dependencies & blocked:
            continue
        for pattern in patterns:
            tid = f"inc:proxy_no_route:{normalize_fqdn(pattern)}"
            missing = state["trackers"].get(tid)
            if missing and (not missing.get("dependencies") or dependencies.intersection(missing["dependencies"])):
                clean_checks[tid] = policy.proxy_resolve_checks
        if isinstance(probe, dict):
            dependencies.update(_sources(probe))
            code = probe.get("code", probe.get("httpCode"))
            status = probe.get("status")
            ok = probe.get("ok")
        else:
            code = route.get("httpCode")
            status = route.get("probeStatus")
            if not status and route.get("status") in ("failed", "error", "unreachable", "timeout"):
                status = route["status"]
            ok = None
        if dependencies & blocked:
            continue
        status = str(status or "").lower()
        try:
            code = int(code) if code is not None and not isinstance(code, bool) else None
        except (TypeError, ValueError, OverflowError):
            code = None
        inc_id = f"inc:proxy_route_failed:{rt_id}"
        failed = ok is False or status in ("failed", "error", "unreachable", "timeout")
        if failed or code == 0 or (code is not None and 500 <= code <= 599):
            subjects = _route_subjects([rt_id], route)
            code_label = f"HTTPS {code}" if code and int(code) > 0 else "Connection failed"
            muted = is_subject_muted(state, subjects, muted_hosts=muted_hosts)
            fail(
                dependencies,
                inc_id=inc_id,
                kind="proxy_route_failed",
                severity="error",
                confidence=0.92,
                title=f"{rname} · {code_label}",
                detail=f"Proxy route {rname} failed health check ({code_label})",
                subjects=subjects,
                subject_name=rname,
                evidence=[
                    {
                        "signal": "proxy_route_failed",
                        "sourceId": rsrc or SOURCE_ID_ENGINE,
                        "observedAt": now_iso,
                        "detail": code_label,
                    }
                ],
                signature=f"{rt_id}:{code_label}",
                fail_checks=policy.proxy_fail_checks,
                fail_min_sec=policy.proxy_fail_min_sec,
                require_both_checks_and_time=False,
                muted=muted,
                flap_subject=rt_id,
            )

        elif ok is True or status in ("ok", "healthy", "success") or (code is not None and 200 <= code < 500):
            clean_checks[inc_id] = policy.proxy_resolve_checks

    # 7b. Explicit proxy_anomalies (e.g. proxy_no_route / proxy_route_failed passed in)
    for anom in proxy_anomalies or ():
        if not isinstance(anom, dict):
            continue
        akind = sanitize_plain_text(anom.get("kind")).lower()
        if akind not in PROXY_ANOMALY_KINDS:
            continue
        asrc = str(anom.get("sourceId") or "").strip()
        target = (str(anom.get("routeId") or "") if akind == "proxy_route_failed" else "")
        target = target or normalize_fqdn(anom.get("owner") or anom.get("host")) or sanitize_plain_text(anom.get("id"))
        if not target:
            continue
        route = routes_by_id.get(target, {})
        dependencies = _sources(anom) | _sources(route)
        if dependencies & blocked:
            continue
        inc_id = f"inc:{akind}:{target}"
        if anom.get("ok") is True:
            clean_checks[inc_id] = policy.proxy_resolve_checks
            continue
        subjects = _route_subjects([target, *(anom.get("subjects") or ())], route, anom)
        code = anom.get("code") or anom.get("httpCode")
        if akind == "proxy_route_failed":
            code_label = f"HTTPS {code}" if code and int(code) > 0 else "Route failed"
            title = sanitize_plain_text(anom.get("title")) or f"{target} · {code_label}"
            sev = "error"
        else:
            title = sanitize_plain_text(anom.get("title")) or f"No proxy route for {target}"
            sev = "warn"
        detail = sanitize_plain_text(anom.get("detail") or anom.get("summary")) or title
        muted = is_subject_muted(state, subjects, muted_hosts=muted_hosts)
        fail(
            dependencies,
            inc_id=inc_id,
            kind=akind,
            severity=sev,
            confidence=0.9,
            title=title,
            detail=detail,
            subjects=subjects,
            subject_name=target,
            evidence=[{"signal": akind, "sourceId": asrc or SOURCE_ID_ENGINE, "observedAt": now_iso, "detail": detail}],
            signature=f"{akind}:{target}:{detail}",
            fail_checks=policy.proxy_fail_checks,
            fail_min_sec=policy.proxy_fail_min_sec,
            require_both_checks_and_time=False,
            muted=muted,
            flap_subject=target,
        )

    # 8. Baseline-Aware Link Degradation (link_degraded)
    observed_links = set()
    for iface in interfaces:
        dependencies = _sources(iface)
        if dependencies & blocked:
            continue
        if iface.get("isVirtual") or iface.get("isWireless") is True:
            continue
        iid = str(iface.get("id") or "").strip()
        if not iid:
            continue
        if str(iface.get("operstate") or "").lower() == "down":
            continue
        speed = _positive_float(iface.get("linkSpeedMbit"))
        if speed is None:
            continue
        hid = str(iface.get("hostId") or "").strip()
        observed_links.add(iid)
        host = hosts_by_id.get(hid) or {}
        dname = sanitize_plain_text(host.get("displayName")) or sanitize_plain_text(iface.get("name")) or iid
        iface_name = sanitize_plain_text(iface.get("name")) or iid
        expected = _positive_float(iface.get("expectedSpeedMbit") or iface.get("verifiedSpeedMbit"))

        bl = state["linkBaselines"].get(iid)
        if not isinstance(bl, dict):
            bl = {
                "hostId": hid,
                "ifaceName": iface_name,
                "baselineMbit": expected,
                "candidateMbit": speed,
                "candidateStreak": 1,
                "upgradeMbit": None,
                "upgradeStreak": 0,
                "lastObservedMbit": speed,
                "verifiedAt": now_iso if expected is not None else None,
            }
            state["linkBaselines"][iid] = bl
            # First observation ever for this interface: cannot flag yet unless explicit expectedSpeedMbit given
            if expected is None:
                continue
        else:
            bl["hostId"] = hid or bl.get("hostId")
            bl["ifaceName"] = iface_name
            bl["lastObservedMbit"] = speed
            if expected is not None and bl.get("baselineMbit") is None:
                bl["baselineMbit"] = expected
                bl["verifiedAt"] = now_iso

        baseline_mbit = _positive_float(bl.get("baselineMbit"))
        inc_id = f"inc:link_degraded:{iid}"

        if baseline_mbit is None:
            # Learning phase: require consecutive consistent samples at the same speed
            cand = _positive_float(bl.get("candidateMbit"))
            if cand is not None and abs(speed - cand) <= max(1.0, cand * 0.05):
                bl["candidateStreak"] = int(bl.get("candidateStreak") or 0) + 1
            else:
                bl["candidateMbit"] = speed
                bl["candidateStreak"] = 1
            if int(bl["candidateStreak"]) >= policy.link_baseline_samples:
                bl["baselineMbit"] = float(bl["candidateMbit"])
                bl["verifiedAt"] = now_iso
            continue

        # Handle permanent hardware upgrade (e.g. 1 Gbit/s -> 2.5 Gbit/s)
        if speed > baseline_mbit * 1.1:
            up_cand = _positive_float(bl.get("upgradeMbit"))
            if up_cand is not None and abs(speed - up_cand) <= max(1.0, up_cand * 0.05):
                bl["upgradeStreak"] = int(bl.get("upgradeStreak") or 0) + 1
            else:
                bl["upgradeMbit"] = speed
                bl["upgradeStreak"] = 1
            if int(bl["upgradeStreak"]) >= policy.link_baseline_samples:
                bl["baselineMbit"] = speed
                bl["verifiedAt"] = now_iso
                bl["upgradeMbit"] = None
                bl["upgradeStreak"] = 0
                baseline_mbit = speed
        else:
            bl["upgradeMbit"] = None
            bl["upgradeStreak"] = 0

        if speed < baseline_mbit * policy.link_drop_ratio:
            subjects = [s for s in (hid, iid) if s]
            muted = is_subject_muted(state, subjects, muted_hosts=muted_hosts)
            detail = f"{format_link_speed(speed)} · normally {format_link_speed(baseline_mbit)}"
            fail(
                dependencies,
                inc_id=inc_id,
                kind="link_degraded",
                severity="warn",
                confidence=0.95,
                title=f"{dname} link degraded",
                detail=detail,
                subjects=subjects,
                subject_name=dname,
                evidence=[
                    {
                        "signal": "link_speed_drop",
                        "sourceId": str(iface.get("sourceId") or SOURCE_ID_ENGINE),
                        "observedAt": str(iface.get("observedAt") or now_iso),
                        "detail": detail,
                    }
                ],
                signature=f"{iid}:{int(round(speed))}<{int(round(baseline_mbit))}",
                fail_checks=policy.link_degraded_checks,
                fail_min_sec=0.0,
                require_both_checks_and_time=False,
                muted=muted,
                flap_subject=iid,
            )
        else:
            clean_checks[inc_id] = policy.link_resolve_checks

    for iid, baseline in state["linkBaselines"].items():
        if iid not in observed_links:
            baseline["candidateStreak"] = baseline["upgradeStreak"] = 0

    # Failure takes precedence over duplicate clean inputs. Missing evidence
    # breaks either streak but cannot close an open incident.
    for tid, tracker in list(state["trackers"].items()):
        if tid in failed_ids:
            continue
        if tid in clean_checks and not blocked.intersection(tracker.get("dependencies", ())):
            _advance_tracker_clean(
                state, tid, resolve_checks=clean_checks[tid], now_dt=now_dt, now_iso=now_iso,
                policy=policy, count_flap_on_resolve=not restart_detected and tracker["kind"] != "host_unreachable",
            )
        elif tracker["state"] == "pending":
            del state["trackers"][tid]
        else:
            tracker["cleanStreak"] = tracker["consecutiveFailures"] = 0

    # 9. Meaningful Change Memory: DNS Record Mutations (previous -> current)
    #    Only compare records from non-degraded, non-disabled sources so source
    #    outages never manufacture false DNS change events.
    curr_dns_map = _extract_dns_record_map(records, excluded_sources=blocked)
    known_dns = state["knownDnsRecords"]
    mutations: dict[tuple[str, str, tuple[str, ...], tuple[str, ...]], dict[str, Any]] = {}

    for rec_key, curr_vals in curr_dns_map.items():
        sid, owner, rtype = rec_key
        skey = _record_key_to_str(rec_key)
        prev_vals = known_dns.get(skey)
        if prev_vals is not None and prev_vals != curr_vals:
            prev_str = ", ".join(prev_vals)
            curr_str = ", ".join(curr_vals)
            entry = mutations.setdefault(
                (owner, rtype, tuple(prev_vals), tuple(curr_vals)),
                {
                    "owner": owner,
                    "recordType": rtype,
                    "previous": prev_str,
                    "current": curr_str,
                    "previousValues": list(prev_vals),
                    "currentValues": list(curr_vals),
                    "sourceIds": [],
                },
            )
            if sid not in entry["sourceIds"]:
                entry["sourceIds"].append(sid)
        known_dns[skey] = curr_vals

    expires_dns = _format_ts(now_dt + timedelta(hours=policy.change_retention_hours))
    for (owner, rtype, _, _), info in mutations.items():
        _upsert_change(
            state,
            {
                "id": f"chg:dns_record_changed:{owner}:{rtype}:{','.join(sorted(info['sourceIds']))}",
                "kind": "dns_record_changed",
                "subjectId": f"dns:{owner}",
                "owner": owner,
                "recordType": rtype,
                "sourceIds": sorted(info["sourceIds"]),
                "previous": info["previous"],
                "current": info["current"],
                "previousValues": info["previousValues"],
                "currentValues": info["currentValues"],
                "title": f"{owner} changed",
                "summary": f"{owner}: {info['previous']} -> {info['current']}",
                "ts": now_iso,
                "expiresAt": expires_dns,
                "provenance": "derived",
            },
        )

    # 10. Assemble flapping subjects & active incidents (open + muted)
    flapping_subjects: dict[str, dict[str, Any]] = {}
    for sid, timestamps in state["transitions"].items():
        if blocked.intersection(state["flapContext"].get(sid, {}).get("dependencies", ())):
            continue
        if len(timestamps) >= policy.flap_threshold:
            flapping_subjects[sid] = {
                "subjectId": sid,
                "flapping": True,
                "flapCount": len(timestamps),
                "windowSec": int(policy.flap_window_sec),
                "lastTransitionAt": timestamps[-1],
            }

    emitted_incidents = conflicts
    open_host_subjects: set[str] = set()
    for tid in sorted(state["trackers"].keys()):
        t = state["trackers"][tid]
        if not isinstance(t, dict) or t.get("state") != "open":
            continue
        if blocked.intersection(t.get("dependencies", ())):
            continue
        subjects = list(t.get("subjects") or ())
        flap_keys = [str(t["flapSubject"])] if t.get("flapSubject") else subjects
        muted = is_subject_muted(state, subjects, muted_hosts=muted_hosts)
        flapping, fcount = _is_flapping(state, flap_keys, policy)
        emitted_incidents.append(
            _serialize_incident(t, now_iso=now_iso, muted=muted, flapping=flapping, flap_count=fcount)
        )
        for s in subjects:
            open_host_subjects.add(s)
        if t.get("flapSubject"):
            open_host_subjects.add(str(t["flapSubject"]))

    # Emit a single quiet "flapping" marker incident for noisy subjects that are
    # oscillating even if momentarily back online (zero desktop notification spam!)
    for sid, finfo in sorted(flapping_subjects.items()):
        if sid in open_host_subjects:
            continue
        host = hosts_by_id.get(sid)
        dname = sanitize_plain_text(host.get("displayName")) if isinstance(host, dict) else sid
        subjects = state["flapContext"].get(sid, {}).get("subjects", [sid])
        muted = is_subject_muted(state, subjects, muted_hosts=muted_hosts)
        emitted_incidents.append(
            {
                "id": f"inc:flapping:{sid}",
                "kind": "flapping",
                "severity": "warn",
                "confidence": 0.9,
                "state": "muted" if muted else "open",
                "title": f"{dname} is flapping",
                "detail": f"{finfo['flapCount']} state transitions in the last hour · notifications suppressed",
                "subjects": list(subjects),
                "evidence": [
                    {
                        "signal": "flapping",
                        "sourceId": SOURCE_ID_ENGINE,
                        "observedAt": finfo["lastTransitionAt"],
                        "detail": f"{finfo['flapCount']} transitions in {int(policy.flap_window_sec // 60)} min",
                    }
                ],
                "firstSeen": state["transitions"][sid][0],
                "lastSeen": finfo["lastTransitionAt"],
                "sourceId": SOURCE_ID_ENGINE,
                "observedAt": now_iso,
                "provenance": "derived",
                "muted": muted,
                "flapping": True,
                "flapCount": finfo["flapCount"],
                "checksConfirmed": finfo["flapCount"],
            }
        )

    # Update pass bookkeeping
    state["lastCollectedAt"] = now_iso
    state["lastCadenceSec"] = cadence_sec
    state["lastPid"] = pid
    state["lastBootId"] = curr_boot

    # Return newest-first meaningful changes
    sorted_changes = sorted(
        (dict(c) for c in state["changes"] if isinstance(c, dict)),
        key=lambda c: str(c.get("ts") or ""),
        reverse=True,
    )

    return {
        "incidents": emitted_incidents,
        "summary": _incident_summary(snapshot, emitted_incidents, effective_muted),
        "changes": sorted_changes,
        "notifications": notifications,
        "flappingSubjects": flapping_subjects,
        "restartDetected": restart_detected,
        "baselineEstablished": False,
        "suppressedSources": sorted(degraded_sources),
    }
