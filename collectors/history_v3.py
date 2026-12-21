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

import math
import os
import statistics
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

import plugin_paths
from collectors.providers import utc_now_iso

HISTORY_SCHEMA_VERSION = 3
DEFAULT_RETENTION_HOURS = 24
DEFAULT_CADENCE_SEC = 30
DEFAULT_MAX_EXPORT_POINTS = 48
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
) -> dict[str, Any]:
    """Return a clean, empty v3 separated time-series store."""
    return {
        "schemaVersion": HISTORY_SCHEMA_VERSION,
        "retentionHours": max(1, int(retention_hours)),
        "cadenceSec": max(1, int(cadence_sec)),
        "rttSeries": {},
        "dnsLatencySeries": {},
        "httpTtfbSeries": {},
        "byteRateSeries": {},
    }


def _ensure_store_shape(store: dict[str, Any]) -> dict[str, Any]:
    store.setdefault("schemaVersion", HISTORY_SCHEMA_VERSION)
    store.setdefault("retentionHours", DEFAULT_RETENTION_HOURS)
    store.setdefault("cadenceSec", DEFAULT_CADENCE_SEC)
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
    for field, default in (("cadenceSec", DEFAULT_CADENCE_SEC), ("retentionHours", DEFAULT_RETENTION_HOURS)):
        if type(raw[field]) is not int or not 1 <= raw[field] <= 86400:
            raw[field] = default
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
    cadence = int(store.get("cadenceSec") or DEFAULT_CADENCE_SEC)
    now_dt = _parse_ts(now) if now is not None else datetime.now(timezone.utc)
    if now_dt is None:
        now_dt = datetime.now(timezone.utc)
    cutoff = now_dt - timedelta(hours=max(0.0, retention))
    cap = _max_samples_cap(retention, cadence)

    for series_name in SERIES_NAMES:
        bucket_map = store[series_name]
        for subject_id, samples in list(bucket_map.items()):
            if not isinstance(samples, list):
                del bucket_map[subject_id]
                continue
            kept: list[dict[str, Any]] = []
            for sample in samples:
                if not isinstance(sample, dict):
                    continue
                sample_dt = _parse_ts(sample.get("ts"))
                if sample_dt is None:
                    continue
                if sample_dt >= cutoff:
                    kept.append(sample)
            if len(kept) > cap:
                kept = kept[-cap:]
            if kept:
                bucket_map[subject_id] = kept
            else:
                del bucket_map[subject_id]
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
    store["rttSeries"].setdefault(sid, []).append(sample)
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
    store["dnsLatencySeries"].setdefault(rid, []).append(sample)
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
    store["httpTtfbSeries"].setdefault(tid, []).append(sample)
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
    store["byteRateSeries"].setdefault(sid, []).append(sample)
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
    for resolver in snapshot.get("resolvers") or []:
        if not isinstance(resolver, dict):
            continue
        rid = str(resolver.get("id") or "").strip()
        if not rid:
            continue
        status = str(resolver.get("status") or "").lower()
        rtt = resolver.get("rttMs") if status == "ok" else None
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
        if rx is None and tx is None:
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


def _partition_indices(total: int, buckets: int) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for i in range(buckets):
        start = (i * total) // buckets
        end = ((i + 1) * total) // buckets
        if end > start:
            out.append((start, end))
    return out


def _downsample_scalar_series(
    samples: list[dict[str, Any]],
    max_points: int,
    *,
    include_code: bool = False,
) -> list[dict[str, Any]]:
    if max_points <= 0:
        return []
    if len(samples) <= max_points:
        return [dict(s) for s in samples]

    buckets = _partition_indices(len(samples), max_points)
    out: list[dict[str, Any]] = []
    for b_idx, (start, end) in enumerate(buckets):
        chunk = samples[start:end]
        if b_idx == len(buckets) - 1:
            # Preserve exact latest observation at the right edge of the chart.
            out.append(dict(chunk[-1]))
            continue
        valid = [s for s in chunk if _extract_finite_number(s.get("ms")) is not None]
        if not valid:
            # Entire bucket is unobserved: preserve null gap honestly!
            gap: dict[str, Any] = {"ts": chunk[-1]["ts"], "ms": None}
            if include_code:
                codes = [s.get("code") for s in chunk if s.get("code") is not None]
                gap["code"] = codes[-1] if codes else None
            elif "kind" in chunk[-1]:
                gap["kind"] = chunk[-1]["kind"]
            out.append(gap)
            continue
        if include_code:
            failing = [
                s for s in valid
                if s.get("code") is not None and (int(s["code"]) == 0 or int(s["code"]) >= 400)
            ]
            pool = failing if failing else valid
            chosen = max(pool, key=lambda s: float(s["ms"]))
            out.append({"ts": chosen["ts"], "ms": chosen["ms"], "code": chosen.get("code")})
        else:
            chosen = max(valid, key=lambda s: float(s["ms"]))
            point: dict[str, Any] = {"ts": chosen["ts"], "ms": chosen["ms"]}
            if "kind" in chosen:
                point["kind"] = chosen["kind"]
            out.append(point)
    return out


def _downsample_byte_rate_series(
    samples: list[dict[str, Any]],
    max_points: int,
) -> list[dict[str, Any]]:
    if max_points <= 0:
        return []
    if len(samples) <= max_points:
        return [dict(s) for s in samples]

    buckets = _partition_indices(len(samples), max_points)
    out: list[dict[str, Any]] = []
    for b_idx, (start, end) in enumerate(buckets):
        chunk = samples[start:end]
        if b_idx == len(buckets) - 1:
            out.append(dict(chunk[-1]))
            continue
        rx_vals = [
            v for s in chunk
            if (v := _extract_finite_number(s.get("rxBytesPerSec"))) is not None
        ]
        tx_vals = [
            v for s in chunk
            if (v := _extract_finite_number(s.get("txBytesPerSec"))) is not None
        ]
        if not rx_vals and not tx_vals:
            out.append({"ts": chunk[-1]["ts"], "rxBytesPerSec": None, "txBytesPerSec": None})
            continue
        out.append(
            {
                "ts": chunk[-1]["ts"],
                "rxBytesPerSec": round(sum(rx_vals) / len(rx_vals), 2) if rx_vals else None,
                "txBytesPerSec": round(sum(tx_vals) / len(tx_vals), 2) if tx_vals else None,
            }
        )
    return out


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
        Optional reference timestamp for pruning prior to export.
    include_stats:
        When ``True``, attaches ``stats`` computed over the full un-downsampled
        24h window (omitting any subject with fewer than 2 valid samples).
    """
    _ensure_store_shape(store)
    if now is not None:
        prune_history(store, now=now)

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
        raw_samples = store["rttSeries"][sid]
        if not raw_samples:
            continue
        sampled = _downsample_scalar_series(raw_samples, max_points, include_code=False)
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
        raw_samples = store["dnsLatencySeries"][rid]
        if not raw_samples:
            continue
        sampled = _downsample_scalar_series(raw_samples, max_points, include_code=False)
        dns_out[rid] = [{"ts": p["ts"], "ms": p["ms"]} for p in sampled]
        if include_stats:
            st = series_stats(raw_samples, value_key="ms")
            if st is not None:
                dns_stats[rid] = st

    for tid in _select_keys(store["httpTtfbSeries"], allowed):
        raw_samples = store["httpTtfbSeries"][tid]
        if not raw_samples:
            continue
        sampled = _downsample_scalar_series(raw_samples, max_points, include_code=True)
        http_out[tid] = [{"ts": p["ts"], "ms": p["ms"], "code": p.get("code")} for p in sampled]
        if include_stats:
            st = series_stats(raw_samples, value_key="ms")
            if st is not None:
                http_stats[tid] = st

    for sid in _select_keys(store["byteRateSeries"], allowed):
        raw_samples = store["byteRateSeries"][sid]
        if not raw_samples:
            continue
        byte_out[sid] = _downsample_byte_rate_series(raw_samples, max_points)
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
