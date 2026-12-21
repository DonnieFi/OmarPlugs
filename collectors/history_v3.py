"""Clean separated 24h time-series store for Lanarchy 1.0 (Snapshot v3).

Single atomic JSON store at ``$XDG_STATE_HOME/lanarchy/history-v3.json`` (never
inside the watched plugin directory). Strictly separates measurement domains so
unrelated quantities are never conflated on one axis or mislabelled:

  - ``rttSeries[id]``:            ``{ts, ms}`` for ICMP / host latency ONLY
                                  (preserves ``null`` gaps when unobserved).
  - ``dnsLatencySeries[resId]``:  ``{ts, ms}`` for direct resolver query RTT.
  - ``httpTtfbSeries[routeId]``:  ``{ts, ms, code}`` for HTTP proxy probes
                                  (NEVER mixed into ICMP ``rttSeries``).
  - ``byteRateSeries[id]``:       ``{ts, rxBytesPerSec, txBytesPerSec}`` in
                                  honest bytes/sec (never Mbit/s).

Pure Python 3 standard library only.
"""
from __future__ import annotations

import heapq
import math
import os
import statistics
from bisect import bisect_left, bisect_right
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

import plugin_paths
from collectors.providers import utc_now_iso

HISTORY_SCHEMA_VERSION = 3
DEFAULT_RETENTION_HOURS = 24
DEFAULT_CADENCE_SEC = 30
DEFAULT_MAX_EXPORT_POINTS = 48
DEFAULT_MAX_SUBJECTS = 1024
MIN_STATS_VALID_SAMPLES = 2

SERIES_NAMES: tuple[str, ...] = (
    "rttSeries",
    "dnsLatencySeries",
    "httpTtfbSeries",
    "byteRateSeries",
)

ALLOWED_HOST_RTT_KINDS: frozenset[str] = frozenset({"icmp", "tcp"})
FORBIDDEN_HOST_RTT_KINDS: frozenset[str] = frozenset(
    {"http", "https", "http_ttfb", "ttfb", "dns", "dns_query", "proxy"}
)


# ---------------------------------------------------------------------------
# Timestamp and numeric hygiene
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
    if isinstance(ts, str) and ts.strip():
        parsed = _parse_ts(ts)
        if parsed is not None:
            return parsed.isoformat(timespec="seconds").replace("+00:00", "Z")
    if isinstance(ts, datetime):
        parsed = _parse_ts(ts)
        if parsed is not None:
            return parsed.isoformat(timespec="seconds").replace("+00:00", "Z")
    return utc_now_iso()


def _clean_non_negative_float(value: Any, *, field_name: str, decimals: int = 3) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be a number or None, got bool")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be numeric, got {value!r}") from exc
    if not math.isfinite(num):
        raise ValueError(f"{field_name} must be finite, got {value!r}")
    if num < 0:
        raise ValueError(f"{field_name} must be >= 0, got {num}")
    return round(num, decimals)


def _clean_http_code(code: Any) -> int | None:
    if code is None:
        return None
    if isinstance(code, bool):
        raise ValueError("HTTP status code must be an int or None, got bool")
    try:
        val = int(code)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"HTTP status code must be an int, got {code!r}") from exc
    if val < 0 or val > 999:
        raise ValueError(f"HTTP status code out of range: {val}")
    return val


def _extract_finite_number(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        num = float(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(num):
        return None
    return num


# ---------------------------------------------------------------------------
# Atomic store creation, load, save, and pruning
# ---------------------------------------------------------------------------


def checked_state_path(path: Path | None, filename: str) -> Path:
    """Validate before mkdir, chmod, quarantine or atomic replacement in either v3 store."""
    if path is None:
        # plugin_paths.state_dir() would create/chmod the directory before validation.
        root = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
        path = root / "lanarchy" / filename
    target = Path(path)
    plugin = plugin_paths.plugin_config_dir().resolve()
    parent = target.parent.resolve()
    if (target.is_symlink() or parent.is_relative_to(plugin)
            or target.resolve().is_relative_to(plugin)):
        raise ValueError(f"unsafe state path (symlink or plugin directory): {target}")
    # Use the same resolved parent for the temporary file and destination.
    return parent / target.name


def default_history_v3_path() -> Path:
    """Canonical path under ``$XDG_STATE_HOME/lanarchy/history-v3.json``."""
    return checked_state_path(None, "history-v3.json")


def empty_history_v3(
    *,
    retention_hours: int = DEFAULT_RETENTION_HOURS,
    cadence_sec: int = DEFAULT_CADENCE_SEC,
    max_subjects: int = DEFAULT_MAX_SUBJECTS,
) -> dict[str, Any]:
    """Return a clean, empty v3 separated time-series store."""
    return {
        "schemaVersion": HISTORY_SCHEMA_VERSION,
        "retentionHours": max(1, int(retention_hours)),
        "cadenceSec": max(1, int(cadence_sec)),
        "maxSubjects": max(1, int(max_subjects)),
        "rttSeries": {},
        "dnsLatencySeries": {},
        "httpTtfbSeries": {},
        "byteRateSeries": {},
    }


def _ensure_store_shape(store: dict[str, Any]) -> dict[str, Any]:
    store.setdefault("schemaVersion", HISTORY_SCHEMA_VERSION)
    store.setdefault("retentionHours", DEFAULT_RETENTION_HOURS)
    store.setdefault("cadenceSec", DEFAULT_CADENCE_SEC)
    store.setdefault("maxSubjects", DEFAULT_MAX_SUBJECTS)
    for name in SERIES_NAMES:
        val = store.get(name)
        if not isinstance(val, dict):
            store[name] = {}
    return store


def _valid_sample(name: str, sample: Any) -> bool:
    if not isinstance(sample, dict) or _parse_ts(sample.get("ts")) is None:
        return False
    if name == "rttSeries" and sample.get("kind", "icmp") not in ("icmp", "tcp"):
        return False
    if name != "httpTtfbSeries" and "code" in sample:
        return False
    if name == "httpTtfbSeries":
        code = sample.get("code")
        if code is not None and (type(code) is not int or not 0 <= code <= 999):
            return False
        sample.setdefault("code", None)
    fields = ("rxBytesPerSec", "txBytesPerSec") if name == "byteRateSeries" else ("ms",)
    return all(key in sample and (
        sample[key] is None or (type(sample[key]) in (int, float)
                                and _extract_finite_number(sample[key]) is not None and sample[key] >= 0)
    ) for key in fields)


def load_history_v3(path: Path | None = None) -> dict[str, Any]:
    """Load the separated v3 history store; recover cleanly on missing/corrupt JSON."""
    target = checked_state_path(path, "history-v3.json")
    raw = plugin_paths.load_json_or(target, None)
    if not isinstance(raw, dict):
        return empty_history_v3()
    if raw.get("schemaVersion") != HISTORY_SCHEMA_VERSION:
        # Do not silently mix legacy v1/v2 conflated samples into v3 rings.
        return empty_history_v3()
    _ensure_store_shape(raw)
    for field, default in (("cadenceSec", DEFAULT_CADENCE_SEC),
                           ("retentionHours", DEFAULT_RETENTION_HOURS),
                           ("maxSubjects", DEFAULT_MAX_SUBJECTS)):
        if type(raw[field]) is not int or not 1 <= raw[field] <= 86400:
            raw[field] = default
    fastest = raw.get("minCadenceSec")
    if type(fastest) is not int or not 1 <= fastest <= raw["cadenceSec"]:
        raw["minCadenceSec"] = raw["cadenceSec"]
    for name in SERIES_NAMES:
        valid = {}
        for sid, samples in raw[name].items():
            if not sid.strip() or not isinstance(samples, list):
                continue
            cleaned = [s for s in samples if _valid_sample(name, s)]
            if cleaned:
                cleaned.sort(key=lambda s: _parse_ts(s["ts"]))
                for sample in cleaned:
                    sample["ts"] = _format_ts(sample["ts"])
                valid[sid] = cleaned
        raw[name] = valid
    _evict_inactive(raw)
    return raw


def save_history_v3(
    store: dict[str, Any],
    path: Path | None = None,
    *,
    indent: int | None = None,
) -> Path:
    """Atomically write ``history-v3.json`` to state dir (never inside plugin tree)."""
    target = checked_state_path(path, "history-v3.json")
    _ensure_store_shape(store)
    return plugin_paths.atomic_write_json(target, store, indent=indent)


def _max_samples_cap(retention_hours: float, cadence_sec: int) -> int:
    expected = int((float(retention_hours) * 3600.0) // max(1, int(cadence_sec)))
    return max(96, expected + 64)


def _evict_inactive(store: dict[str, Any]) -> None:
    """Count each ID once across domains and evict least recently observed IDs first."""
    budget = store["maxSubjects"]
    if sum(len(store[name]) for name in SERIES_NAMES) <= budget:
        return
    latest: dict[str, str] = {}
    for name in SERIES_NAMES:
        for sid, samples in store[name].items():
            if samples:
                latest[sid] = max(latest.get(sid, ""), samples[-1]["ts"])
    for sid in sorted(latest, key=lambda key: (latest[key], key))[:max(0, len(latest) - budget)]:
        for name in SERIES_NAMES:
            store[name].pop(sid, None)


def _append(store: dict[str, Any], name: str, sid: str, sample: dict[str, Any]) -> None:
    # Keep canonical UTC timestamps sorted, including when backfilling older samples.
    series = store[name]
    new_subject = sid not in series
    samples = series.setdefault(sid, [])
    if samples and samples[-1]["ts"] > sample["ts"]:
        samples.insert(bisect_right(samples, sample["ts"], key=lambda s: s["ts"]), sample)
    else:
        samples.append(sample)
    if new_subject:
        _evict_inactive(store)


def prune_history(
    store: dict[str, Any],
    *,
    now: str | datetime | None = None,
    retention_hours: float | None = None,
) -> dict[str, Any]:
    """Prune samples older than ``retentionHours`` across all four separated series."""
    _ensure_store_shape(store)
    retention = float(
        retention_hours
        if retention_hours is not None
        else (store.get("retentionHours") or DEFAULT_RETENTION_HOURS)
    )
    # A slower cadence must not truncate faster samples still inside the window.
    cadence = min(store["cadenceSec"], store.get("minCadenceSec", store["cadenceSec"]))
    now_dt = _parse_ts(now) if now is not None else datetime.now(timezone.utc)
    if now_dt is None:
        now_dt = datetime.now(timezone.utc)
    cutoff_dt = now_dt - timedelta(hours=max(0.0, retention))
    if cutoff_dt.microsecond:
        cutoff_dt += timedelta(seconds=1)
    cutoff = _format_ts(cutoff_dt)
    cap = _max_samples_cap(retention, cadence)
    for series_name in SERIES_NAMES:
        series = store[series_name]
        for sid, samples in list(series.items()):
            # Avoid re-parsing the entire day of samples on every ten-second tick.
            start = bisect_left(samples, cutoff, key=lambda s: s["ts"])
            del samples[:max(start, len(samples) - cap)]
            if not samples:
                del series[sid]
    _evict_inactive(store)
    return store


# ---------------------------------------------------------------------------
# Strictly separated sample ingestion
# ---------------------------------------------------------------------------


def record_rtt(
    store: dict[str, Any],
    subject_id: str,
    ms: float | None,
    *,
    ts: str | datetime | None = None,
    probe_kind: str = "icmp",
    now: str | datetime | None = None,
    auto_prune: bool = True,
) -> dict[str, Any]:
    """Append an ICMP/host latency sample ``{ts, ms}`` (preserving ``None`` gaps).

    Refuses HTTP TTFB or DNS probe kinds so latency families are never conflated.
    """
    sid = str(subject_id or "").strip()
    if not sid:
        raise ValueError("subject_id must be non-empty")
    kind = str(probe_kind or "icmp").strip().lower()
    if kind in FORBIDDEN_HOST_RTT_KINDS or kind not in ALLOWED_HOST_RTT_KINDS:
        raise ValueError(
            f"probe_kind {probe_kind!r} cannot be recorded in rttSeries; "
            "use record_http_ttfb() for HTTP probes or record_dns_latency() for DNS queries"
        )
    _ensure_store_shape(store)
    stamp = _format_ts(ts)
    val = _clean_non_negative_float(ms, field_name="ms")
    sample: dict[str, Any] = {"ts": stamp, "ms": val}
    if kind != "icmp":
        sample["kind"] = kind
    _append(store, "rttSeries", sid, sample)
    if auto_prune:
        prune_history(store, now=now or stamp)
    return sample


def record_dns_latency(
    store: dict[str, Any],
    resolver_id: str,
    ms: float | None,
    *,
    ts: str | datetime | None = None,
    now: str | datetime | None = None,
    auto_prune: bool = True,
) -> dict[str, Any]:
    """Append a direct resolver query RTT sample ``{ts, ms}`` (preserving ``None`` gaps)."""
    rid = str(resolver_id or "").strip()
    if not rid:
        raise ValueError("resolver_id must be non-empty")
    _ensure_store_shape(store)
    stamp = _format_ts(ts)
    val = _clean_non_negative_float(ms, field_name="ms")
    sample: dict[str, Any] = {"ts": stamp, "ms": val}
    _append(store, "dnsLatencySeries", rid, sample)
    if auto_prune:
        prune_history(store, now=now or stamp)
    return sample


def record_http_ttfb(
    store: dict[str, Any],
    target_id: str,
    ms: float | None,
    *,
    code: int | None = None,
    ts: str | datetime | None = None,
    now: str | datetime | None = None,
    auto_prune: bool = True,
) -> dict[str, Any]:
    """Append an HTTP proxy probe TTFB sample ``{ts, ms, code}`` (never mixed into ICMP RTT)."""
    tid = str(target_id or "").strip()
    if not tid:
        raise ValueError("target_id must be non-empty")
    _ensure_store_shape(store)
    stamp = _format_ts(ts)
    val = _clean_non_negative_float(ms, field_name="ms")
    status_code = _clean_http_code(code)
    sample: dict[str, Any] = {"ts": stamp, "ms": val, "code": status_code}
    _append(store, "httpTtfbSeries", tid, sample)
    if auto_prune:
        prune_history(store, now=now or stamp)
    return sample


def record_byte_rate(
    store: dict[str, Any],
    subject_id: str,
    rx_bytes_per_sec: float | None,
    tx_bytes_per_sec: float | None,
    *,
    ts: str | datetime | None = None,
    now: str | datetime | None = None,
    auto_prune: bool = True,
) -> dict[str, Any]:
    """Append an honest byte-rate sample ``{ts, rxBytesPerSec, txBytesPerSec}``."""
    sid = str(subject_id or "").strip()
    if not sid:
        raise ValueError("subject_id must be non-empty")
    _ensure_store_shape(store)
    stamp = _format_ts(ts)
    rx = _clean_non_negative_float(rx_bytes_per_sec, field_name="rxBytesPerSec", decimals=2)
    tx = _clean_non_negative_float(tx_bytes_per_sec, field_name="txBytesPerSec", decimals=2)
    sample: dict[str, Any] = {
        "ts": stamp,
        "rxBytesPerSec": rx,
        "txBytesPerSec": tx,
    }
    _append(store, "byteRateSeries", sid, sample)
    if auto_prune:
        prune_history(store, now=now or stamp)
    return sample


def record_gap(
    store: dict[str, Any],
    series_name: str,
    subject_id: str,
    *,
    ts: str | datetime | None = None,
    now: str | datetime | None = None,
    auto_prune: bool = True,
) -> dict[str, Any]:
    """Insert an explicit ``None`` gap marker into one of the four separated series."""
    if series_name == "rttSeries":
        return record_rtt(store, subject_id, None, ts=ts, now=now, auto_prune=auto_prune)
    if series_name == "dnsLatencySeries":
        return record_dns_latency(store, subject_id, None, ts=ts, now=now, auto_prune=auto_prune)
    if series_name == "httpTtfbSeries":
        return record_http_ttfb(store, subject_id, None, code=None, ts=ts, now=now, auto_prune=auto_prune)
    if series_name == "byteRateSeries":
        return record_byte_rate(store, subject_id, None, None, ts=ts, now=now, auto_prune=auto_prune)
    raise ValueError(f"unknown series_name {series_name!r}; expected one of {SERIES_NAMES}")


def ingest_snapshot_telemetry(
    store: dict[str, Any],
    snapshot: dict[str, Any],
    *,
    host_rtts_ms: dict[str, float | None] | None = None,
    http_probes: dict[str, dict[str, Any]] | None = None,
    ts: str | datetime | None = None,
) -> dict[str, Any]:
    """Ingest separated telemetry from a Snapshot v3 pass into ``history-v3`` store.

    - ``host_rtts_ms`` -> ``rttSeries[hostId]``
    - ``snapshot["resolvers"][*]["rttMs"]`` -> ``dnsLatencySeries[resolverId]``
    - ``http_probes`` -> ``httpTtfbSeries[routeOrProxyId]``
    - ``snapshot["interfaces"]`` byte rates aggregated per physical host -> ``byteRateSeries[hostId]``
    """
    _ensure_store_shape(store)
    meta = snapshot.get("meta") if isinstance(snapshot.get("meta"), dict) else {}
    stamp = _format_ts(ts or meta.get("collectedAt"))

    cadence = meta.get("cadenceSec")
    if type(cadence) is int and cadence > 0:
        previous = store.get("minCadenceSec", store["cadenceSec"])
        store["minCadenceSec"] = min(cadence, previous) if any(store[n] for n in SERIES_NAMES) else cadence
        store["cadenceSec"] = cadence

    # 1. Host ICMP/TCP RTT (never HTTP TTFB)
    for host_id, rtt_val in (host_rtts_ms or {}).items():
        if isinstance(rtt_val, dict):
            record_rtt(
                store,
                host_id,
                rtt_val.get("ms"),
                probe_kind=str(rtt_val.get("kind") or "icmp"),
                ts=stamp,
                auto_prune=False,
            )
        else:
            record_rtt(store, host_id, rtt_val, ts=stamp, auto_prune=False)

    # 2. Direct resolver query RTT
    resolvers = {str(r["id"]): r for r in snapshot.get("resolvers") or () if isinstance(r, dict) and r.get("id")}
    for resolver in resolvers.values():
        if not isinstance(resolver, dict):
            continue
        rid = str(resolver.get("id") or "").strip()
        if not rid:
            continue
        status = str(resolver.get("status") or "").lower()
        healthy = status == "ok" and resolver.get("fresh") is not False and resolver.get("accessible") is not False
        rtt = resolver.get("rttMs") if healthy else None
        record_dns_latency(store, rid, rtt, ts=stamp, auto_prune=False)

    # 3. HTTP proxy probe TTFB (strictly separated)
    for target_id, probe in (http_probes or {}).items():
        if not isinstance(probe, dict):
            continue
        ms = probe.get("ms") if "ms" in probe else probe.get("ttfbMs")
        code = probe.get("code") if "code" in probe else probe.get("httpCode")
        record_http_ttfb(store, target_id, ms, code=code, ts=stamp, auto_prune=False)

    # 4. Per-host physical interface byte rates (B/s)
    rx_by_host: dict[str, float] = {}
    tx_by_host: dict[str, float] = {}
    observed_rate_hosts: set[str] = set()
    for iface in snapshot.get("interfaces") or []:
        if not isinstance(iface, dict) or iface.get("isVirtual"):
            continue
        hid = str(iface.get("hostId") or "").strip()
        if not hid:
            continue
        rx = _extract_finite_number(iface.get("rxBytesPerSec"))
        tx = _extract_finite_number(iface.get("txBytesPerSec"))
        if rx is None and tx is None and hid not in store["byteRateSeries"]:
            continue
        observed_rate_hosts.add(hid)
        if rx is not None and rx >= 0:
            rx_by_host[hid] = rx_by_host.get(hid, 0.0) + rx
        if tx is not None and tx >= 0:
            tx_by_host[hid] = tx_by_host.get(hid, 0.0) + tx
    for hid in sorted(observed_rate_hosts):
        record_byte_rate(
            store,
            hid,
            rx_by_host.get(hid),
            tx_by_host.get(hid),
            ts=stamp,
            auto_prune=False,
        )

    # Mark disappearance once. Repeated absence must not keep retired IDs alive.
    observed = {
        "rttSeries": set(host_rtts_ms or {}),
        "dnsLatencySeries": set(resolvers),
        "httpTtfbSeries": {k for k, v in (http_probes or {}).items() if isinstance(v, dict)},
        "byteRateSeries": observed_rate_hosts,
    }
    for name, ids in observed.items():
        for sid in store[name].keys() - ids:
            last = store[name][sid][-1]
            if any(last.get(k) is not None for k in ("ms", "code", "rxBytesPerSec", "txBytesPerSec")):
                record_gap(store, name, sid, ts=stamp, auto_prune=False)
    return prune_history(store, now=stamp)


# ---------------------------------------------------------------------------
# Summary statistics (for Astra's 24h inspector HistoryChart.qml)
# ---------------------------------------------------------------------------


def _sample_value(sample: Any, value_key: str | None) -> float | None:
    if isinstance(sample, dict):
        if value_key is not None:
            return _extract_finite_number(sample.get(value_key))
        for key in ("ms", "rttMs", "rxBytesPerSec", "txBytesPerSec", "value"):
            if key in sample:
                return _extract_finite_number(sample.get(key))
        return None
    return _extract_finite_number(sample)


def series_stats(
    samples: Iterable[Any],
    *,
    value_key: str | None = None,
    min_valid: int = MIN_STATS_VALID_SAMPLES,
) -> dict[str, Any] | None:
    """Compute ``{current, min, median, peak, validCount}`` over valid samples.

    Returns ``None`` (omitting chart stats) whenever fewer than ``min_valid``
    (default 2) valid numeric samples exist. Preserves honesty when the latest
    sample is a ``None`` gap (``current`` is ``None`` rather than fabricating a
    stale value as current).
    """
    sample_list = list(samples or ())
    if not sample_list:
        return None

    valid: list[float] = []
    latest_val: float | None = None
    for idx, sample in enumerate(sample_list):
        val = _sample_value(sample, value_key)
        if val is not None:
            valid.append(val)
        if idx == len(sample_list) - 1:
            latest_val = val

    if len(valid) < max(1, int(min_valid)):
        return None

    return {
        "current": round(latest_val, 3) if latest_val is not None else None,
        "min": round(min(valid), 3),
        "median": round(float(statistics.median(valid)), 3),
        "peak": round(max(valid), 3),
        "validCount": len(valid),
    }


def byte_rate_stats(
    samples: Iterable[dict[str, Any]],
    *,
    min_valid: int = MIN_STATS_VALID_SAMPLES,
) -> dict[str, Any] | None:
    """Compute separated RX and TX summary stats for a ``byteRateSeries`` list."""
    sample_list = list(samples or ())
    rx = series_stats(sample_list, value_key="rxBytesPerSec", min_valid=min_valid)
    tx = series_stats(sample_list, value_key="txBytesPerSec", min_valid=min_valid)
    if rx is None and tx is None:
        return None
    return {"rx": rx, "tx": tx}


# ---------------------------------------------------------------------------
# Snapshot v3 export (gap-preserving, peak-preserving downsampling)
# ---------------------------------------------------------------------------


def _downsample(
    samples: list[dict[str, Any]], max_points: int, fields: tuple[str, ...] = ("ms",),
) -> list[dict[str, Any]]:
    """Select real observations in time order, preserving their paired values."""
    if max_points <= 0:
        return []
    if len(samples) <= max_points:
        return [dict(s) for s in samples]

    # Reserve the right edge independently. Failures can have no latency at all.
    last = len(samples) - 1
    selected = {last}
    failures, starts, ends, peaks, lows = [], [], [], [], []
    failing = False
    for i, sample in enumerate(samples):
        code = sample.get("code")
        failed = code is not None and (code == 0 or code >= 400)
        if failed and not failing:
            failures.append(i)
        failing = failed
    for field in fields:
        values = [s[field] for s in samples]
        valid = [i for i, v in enumerate(values) if v is not None]
        if valid:
            high, low = max(valid, key=values.__getitem__), min(valid, key=values.__getitem__)
            if high != low:
                peaks.append(high)
                lows.append(low)
        for i, value in enumerate(values):
            if value is None:
                if i == 0 or values[i - 1] is not None:
                    starts.append(i)
                if i == last or values[i + 1] is not None:
                    ends.append(i)

    for idx in (failures[:1] + peaks + starts + failures[1:] + ends + [0] + lows):
        if len(selected) >= max_points:
            break
        selected.add(idx)

    # Fill remaining slots by splitting the widest interval at a local peak
    # near its midpoint. Flat stretches (including long gaps) split evenly.
    ordered = sorted(selected)
    intervals = [(a - b, a, b) for a, b in zip(ordered, ordered[1:]) if b - a > 1]
    heapq.heapify(intervals)
    while len(selected) < max_points and intervals:
        _, left, right = heapq.heappop(intervals)
        mid = (left + right) // 2
        radius = (right - left) // 4

        def rank(i: int) -> tuple[float, int]:
            return max((samples[i][f] or 0) for f in fields), -abs(i - mid)

        pivot = max(range(mid - radius, mid + radius + 1), key=rank)
        selected.add(pivot)
        for a, b in ((left, pivot), (pivot, right)):
            if b - a > 1:
                heapq.heappush(intervals, (a - b, a, b))
    return [dict(samples[i]) for i in sorted(selected)]


def _select_keys(series_map: dict[str, list[dict[str, Any]]], allowed_ids: set[str] | None) -> list[str]:
    if allowed_ids is None:
        return sorted(series_map.keys())
    return [sid for sid in sorted(series_map.keys()) if sid in allowed_ids]


def export_snapshot_history(
    store: dict[str, Any],
    ids: Iterable[str] | None = None,
    max_points: int = DEFAULT_MAX_EXPORT_POINTS,
    *,
    now: str | datetime | None = None,
    include_stats: bool = True,
) -> dict[str, Any]:
    """Export bounded separated series matching Snapshot v3's ``history`` contract.

    Parameters
    ----------
    store:
        Loaded ``history-v3`` store dict.
    ids:
        Optional iterable of entity IDs (host, resolver, route/proxy IDs) to
        include. When ``None``, all non-empty series in the store are exported.
    max_points:
        Maximum exported points per series (default 48). Downsamples longer
        24h histories without erasing ``None`` gaps or masking spikes.
    now:
        Pruning reference timestamp, defaulting to the current UTC time.
    include_stats:
        When ``True``, attaches ``stats`` computed over the full un-downsampled
        24h window (omitting any subject with fewer than 2 valid samples).
    """
    reference = _parse_ts(now) or datetime.now(timezone.utc)
    prune_history(store, now=reference)
    end = _format_ts(reference)

    def window(samples: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # Historical exports must not include or delete later observations.
        if samples and samples[-1]["ts"] > end:
            return samples[:bisect_right(samples, end, key=lambda s: s["ts"])]
        return samples

    allowed = {str(i) for i in ids if i} if ids is not None else None
    window_hours = int(store.get("retentionHours") or DEFAULT_RETENTION_HOURS)

    rtt_out: dict[str, list[dict[str, Any]]] = {}
    dns_out: dict[str, list[dict[str, Any]]] = {}
    http_out: dict[str, list[dict[str, Any]]] = {}
    byte_out: dict[str, list[dict[str, Any]]] = {}

    rtt_stats: dict[str, dict[str, Any]] = {}
    dns_stats: dict[str, dict[str, Any]] = {}
    http_stats: dict[str, dict[str, Any]] = {}
    byte_stats: dict[str, dict[str, Any]] = {}

    for sid in _select_keys(store["rttSeries"], allowed):
        raw_samples = window(store["rttSeries"][sid])
        if not raw_samples:
            continue
        sampled = _downsample(raw_samples, max_points)
        rtt_out[sid] = [
            {
                "ts": p["ts"],
                "ms": p["ms"],
                "rttMs": p["ms"],
                "kind": p.get("kind", "icmp"),
            }
            for p in sampled
        ]
        if include_stats:
            st = series_stats(raw_samples, value_key="ms")
            if st is not None:
                rtt_stats[sid] = st

    for rid in _select_keys(store["dnsLatencySeries"], allowed):
        raw_samples = window(store["dnsLatencySeries"][rid])
        if not raw_samples:
            continue
        sampled = _downsample(raw_samples, max_points)
        dns_out[rid] = [{"ts": p["ts"], "ms": p["ms"]} for p in sampled]
        if include_stats:
            st = series_stats(raw_samples, value_key="ms")
            if st is not None:
                dns_stats[rid] = st

    for tid in _select_keys(store["httpTtfbSeries"], allowed):
        raw_samples = window(store["httpTtfbSeries"][tid])
        if not raw_samples:
            continue
        sampled = _downsample(raw_samples, max_points)
        http_out[tid] = [{"ts": p["ts"], "ms": p["ms"], "code": p.get("code")} for p in sampled]
        if include_stats:
            st = series_stats(raw_samples, value_key="ms")
            if st is not None:
                http_stats[tid] = st

    for sid in _select_keys(store["byteRateSeries"], allowed):
        raw_samples = window(store["byteRateSeries"][sid])
        if not raw_samples:
            continue
        byte_out[sid] = _downsample(raw_samples, max_points, ("rxBytesPerSec", "txBytesPerSec"))
        if include_stats:
            st = byte_rate_stats(raw_samples)
            if st is not None:
                byte_stats[sid] = st

    result: dict[str, Any] = {
        "windowHours": window_hours,
        "rttSeries": rtt_out,
        "dnsLatencySeries": dns_out,
        "httpTtfbSeries": http_out,
        "byteRateSeries": byte_out,
    }
    if include_stats:
        result["stats"] = {
            "rtt": rtt_stats,
            "dnsLatency": dns_stats,
            "httpTtfb": http_stats,
            "byteRate": byte_stats,
        }
    return result
