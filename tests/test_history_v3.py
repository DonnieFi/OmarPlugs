"""Unit tests for collectors.history_v3 (separated 24h time-series store)."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import plugin_paths
from collectors.history_v3 import (
    DEFAULT_RETENTION_HOURS,
    HISTORY_SCHEMA_VERSION,
    byte_rate_stats,
    default_history_v3_path,
    empty_history_v3,
    export_snapshot_history,
    ingest_snapshot_telemetry,
    load_history_v3,
    prune_history,
    record_byte_rate,
    record_dns_latency,
    record_gap,
    record_http_ttfb,
    record_rtt,
    save_history_v3,
    series_stats,
)
from collectors.providers import NeighborObservation, ObservationBatch, ResolverStatusObservation
from collectors.snapshot import build_snapshot_v3, validate_snapshot_v3

BASE_DT = datetime(2026, 12, 21, 15, 0, 0, tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


class TestHistoryV3(unittest.TestCase):
    def test_atomic_persistence_corrupt_recovery_and_plugin_dir_refusal(self) -> None:
        store = empty_history_v3()
        self.assertEqual(store["schemaVersion"], HISTORY_SCHEMA_VERSION)
        self.assertEqual(store["retentionHours"], DEFAULT_RETENTION_HOURS)

        record_rtt(store, "host:deba", 0.85, ts=_iso(BASE_DT))
        record_dns_latency(store, "resolver:192.168.1.7", 1.2, ts=_iso(BASE_DT))
        record_http_ttfb(store, "route:git.lan", 14.6, code=200, ts=_iso(BASE_DT))
        record_byte_rate(store, "host:deba", 12500.0, 4200.0, ts=_iso(BASE_DT))

        # Must refuse writing inside the plugin directory
        with self.assertRaises(ValueError):
            save_history_v3(store, plugin_paths.plugin_config_dir() / "history-v3.json")

        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch.dict(os.environ, {"XDG_STATE_HOME": tmpdir}):
                default_p = default_history_v3_path()
                self.assertEqual(default_p, Path(tmpdir) / "lanarchy" / "history-v3.json")

            target = Path(tmpdir) / "history-v3.json"
            written = save_history_v3(store, target)
            self.assertEqual(written, target)

            reloaded = load_history_v3(target)
            self.assertEqual(reloaded["schemaVersion"], 3)
            self.assertEqual(reloaded["rttSeries"]["host:deba"][0]["ms"], 0.85)
            self.assertEqual(reloaded["dnsLatencySeries"]["resolver:192.168.1.7"][0]["ms"], 1.2)
            self.assertEqual(reloaded["httpTtfbSeries"]["route:git.lan"][0]["code"], 200)
            self.assertEqual(reloaded["byteRateSeries"]["host:deba"][0]["rxBytesPerSec"], 12500.0)

            # Corrupt file recovers cleanly without crashing
            target.write_text("{corrupt-json", encoding="utf-8")
            recovered = load_history_v3(target)
            self.assertEqual(recovered["rttSeries"], {})
            self.assertTrue((Path(tmpdir) / "history-v3.json.corrupt").is_file())

            # Legacy v1 history file is not conflated into v3 rings
            target.write_text(json.dumps({"schemaVersion": 1, "series": {"x": []}}), encoding="utf-8")
            fresh = load_history_v3(target)
            self.assertEqual(fresh["schemaVersion"], 3)
            self.assertEqual(fresh["rttSeries"], {})

    def test_structurally_corrupt_store_keeps_only_valid_samples(self):
        ts = _iso(BASE_DT)
        raw = dict(empty_history_v3(), cadenceSec="bad", retentionHours=[],
                   rttSeries={"host:a": [{"ts": ts}, {"ts": ts, "ms": 5}, {"ts": ts, "ms": True}]},
                   dnsLatencySeries={"dns": [None, {"ts": ts, "ms": -1}]},
                   byteRateSeries={"host:a": [{"ts": ts, "rxBytesPerSec": 1}]},
                   httpTtfbSeries={"route": [{"ts": ts, "ms": None, "code": "bad"}]})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history"
            path.write_text(json.dumps(raw))
            store = load_history_v3(path)
        result = export_snapshot_history(store, now=ts)
        self.assertEqual([p["ms"] for p in result["rttSeries"]["host:a"]], [5])
        for key in ("dnsLatencySeries", "byteRateSeries", "httpTtfbSeries"):
            self.assertEqual(result[key], {})
        self.assertEqual(result["windowHours"], 24)
        self.assertEqual(store["cadenceSec"], 30)

    def test_strict_separation_of_icmp_dns_http_ttfb_and_byte_rates(self) -> None:
        store = empty_history_v3()
        ts = _iso(BASE_DT)

        record_rtt(store, "host:yanagiba", 0.42, ts=ts)
        record_dns_latency(store, "resolver:192.168.1.7", 1.35, ts=ts)
        record_http_ttfb(store, "route:git.lan", 28.4, code=200, ts=ts)
        record_byte_rate(store, "host:yanagiba", 2140000.0, 980000.0, ts=ts)

        # HTTP TTFB and DNS latency must NEVER be mixed into rttSeries
        self.assertIn("host:yanagiba", store["rttSeries"])
        self.assertNotIn("route:git.lan", store["rttSeries"])
        self.assertNotIn("resolver:192.168.1.7", store["rttSeries"])
        self.assertNotIn("code", store["rttSeries"]["host:yanagiba"][0])
        self.assertNotIn("rxBytesPerSec", store["rttSeries"]["host:yanagiba"][0])

        # Attempting to record HTTP TTFB or DNS probe into rttSeries raises ValueError
        for bad_kind in ("http", "https", "http_ttfb", "ttfb", "dns"):
            with self.assertRaises(ValueError):
                record_rtt(store, "host:yanagiba", 25.0, probe_kind=bad_kind, ts=ts)

        # Negative values and booleans are rejected cleanly
        with self.assertRaises(ValueError):
            record_rtt(store, "host:yanagiba", -1.0, ts=ts)
        with self.assertRaises(ValueError):
            record_byte_rate(store, "host:yanagiba", -50.0, 0.0, ts=ts)
        with self.assertRaises(ValueError):
            record_http_ttfb(store, "route:git.lan", 10.0, code=True, ts=ts)

        # HTTP TTFB carries {ts, ms, code} cleanly
        http_sample = store["httpTtfbSeries"]["route:git.lan"][0]
        self.assertEqual(http_sample, {"ts": ts, "ms": 28.4, "code": 200})

        # Byte-rate series carries honest {ts, rxBytesPerSec, txBytesPerSec}
        rate_sample = store["byteRateSeries"]["host:yanagiba"][0]
        self.assertEqual(
            rate_sample,
            {"ts": ts, "rxBytesPerSec": 2140000.0, "txBytesPerSec": 980000.0},
        )

    def test_24h_pruning_across_all_four_series(self) -> None:
        store = empty_history_v3(retention_hours=24)
        old_ts = _iso(BASE_DT - timedelta(hours=25))
        edge_ts = _iso(BASE_DT - timedelta(hours=23, minutes=59))
        now_ts = _iso(BASE_DT)

        record_rtt(store, "host:a", 1.0, ts=old_ts, auto_prune=False)
        record_rtt(store, "host:a", 2.0, ts=edge_ts, auto_prune=False)
        record_rtt(store, "host:expired_only", 3.0, ts=old_ts, auto_prune=False)

        record_dns_latency(store, "resolver:suji", 1.1, ts=old_ts, auto_prune=False)
        record_dns_latency(store, "resolver:suji", 1.4, ts=now_ts, auto_prune=False)

        record_http_ttfb(store, "route:ha.lan", 30.0, code=200, ts=old_ts, auto_prune=False)
        record_http_ttfb(store, "route:ha.lan", 18.0, code=200, ts=now_ts, auto_prune=False)

        record_byte_rate(store, "host:a", 100.0, 50.0, ts=old_ts, auto_prune=False)
        record_byte_rate(store, "host:a", 200.0, 80.0, ts=now_ts, auto_prune=False)

        prune_history(store, now=now_ts)

        self.assertEqual(len(store["rttSeries"]["host:a"]), 1)
        self.assertEqual(store["rttSeries"]["host:a"][0]["ms"], 2.0)
        self.assertNotIn("host:expired_only", store["rttSeries"])
        self.assertEqual(len(store["dnsLatencySeries"]["resolver:suji"]), 1)
        self.assertEqual(store["dnsLatencySeries"]["resolver:suji"][0]["ms"], 1.4)
        self.assertEqual(len(store["httpTtfbSeries"]["route:ha.lan"]), 1)
        self.assertEqual(store["httpTtfbSeries"]["route:ha.lan"][0]["ms"], 18.0)
        self.assertEqual(len(store["byteRateSeries"]["host:a"]), 1)
        self.assertEqual(store["byteRateSeries"]["host:a"][0]["rxBytesPerSec"], 200.0)

    def test_null_gap_preservation_in_store_and_downsampled_export(self) -> None:
        store = empty_history_v3()
        # 120 samples: 40 valid, 40 None gaps in the middle, 40 valid
        for i in range(120):
            ts = _iso(BASE_DT - timedelta(minutes=120 - i))
            val = None if 40 <= i < 80 else (1.0 + (i % 5) * 0.2)
            record_rtt(store, "host:deba", val, ts=ts, auto_prune=False)

        # Direct gap helper works for all 4 series
        record_gap(store, "dnsLatencySeries", "resolver:aka", ts=_iso(BASE_DT), auto_prune=False)
        record_gap(store, "httpTtfbSeries", "route:git.lan", ts=_iso(BASE_DT), auto_prune=False)
        record_gap(store, "byteRateSeries", "host:deba", ts=_iso(BASE_DT), auto_prune=False)

        self.assertIsNone(store["dnsLatencySeries"]["resolver:aka"][0]["ms"])
        self.assertIsNone(store["httpTtfbSeries"]["route:git.lan"][0]["ms"])
        self.assertIsNone(store["byteRateSeries"]["host:deba"][0]["rxBytesPerSec"])

        exported = export_snapshot_history(store, ["host:deba"], max_points=12, now=BASE_DT)
        pts = exported["rttSeries"]["host:deba"]
        self.assertEqual(len(pts), 12)
        # Middle gap buckets must remain explicit None (never interpolated across!)
        null_indices = [idx for idx, p in enumerate(pts) if p["ms"] is None and p["rttMs"] is None]
        self.assertGreaterEqual(len(null_indices), 3)
        self.assertTrue(all(3 <= idx <= 8 for idx in null_indices))

    def test_downsample_preserves_short_gaps_spikes_failures_and_latest(self):
        store = empty_history_v3()
        for i, value in enumerate((1, None, 1, 1, 1, 1, 900, 1)):
            stamp = BASE_DT - timedelta(seconds=7 - i)
            record_rtt(store, "host:a", value, ts=stamp)
            record_dns_latency(store, "dns", value, ts=stamp)
            record_http_ttfb(store, "route", value, code=0 if value is None else 200, ts=stamp)
            record_byte_rate(store, "host:a", value, 800 if i == 5 else 2, ts=stamp)
        result = export_snapshot_history(store, max_points=4, now=BASE_DT)
        for series, sid in (("rttSeries", "host:a"), ("dnsLatencySeries", "dns"), ("httpTtfbSeries", "route")):
            points = result[series][sid]
            self.assertEqual([p["ms"] for p in points], [1, None, 900, 1])
            self.assertEqual(points[-1]["ts"], _iso(BASE_DT))
        self.assertEqual(result["httpTtfbSeries"]["route"][1]["code"], 0)
        rates = result["byteRateSeries"]["host:a"]
        self.assertEqual([(p["rxBytesPerSec"], p["txBytesPerSec"]) for p in rates],
                         [(None, 2), (1, 800), (900, 2), (1, 2)])
        self.assertEqual(export_snapshot_history(store, now=BASE_DT, max_points=1)["byteRateSeries"]["host:a"],
                         [rates[-1]])

    def test_ingest_missing_measurements_clear_current_in_all_domains(self):
        store = empty_history_v3()
        for i in (1, 2, None):
            ingest_snapshot_telemetry(
                store, {"interfaces": [{"hostId": "h", "rxBytesPerSec": i, "txBytesPerSec": i}],
                        "resolvers": [{"id": "d", "status": "ok", "rttMs": i}] if i else []},
                host_rtts_ms={"h": i} if i else {}, http_probes={"p": {"ms": i, "code": 200}} if i else {},
                ts=BASE_DT - timedelta(seconds=3 - (i or 3)),
            )
        stats = export_snapshot_history(store, now=BASE_DT)["stats"]
        for series in (stats["rtt"]["h"], stats["dnsLatency"]["d"], stats["httpTtfb"]["p"],
                       stats["byteRate"]["h"]["rx"], stats["byteRate"]["h"]["tx"]):
            self.assertIsNone(series["current"])
            self.assertEqual(series["validCount"], 2)

    def test_ten_second_cadence_keeps_full_day_across_slowdown_and_reload(self):
        store = empty_history_v3()
        for i in range(8640):
            ingest_snapshot_telemetry(store, {"meta": {"cadenceSec": 10}}, host_rtts_ms={"h": 1},
                                      ts=BASE_DT - timedelta(seconds=(8640 - i) * 10))
        self.assertEqual(store["cadenceSec"], 10)
        ingest_snapshot_telemetry(store, {"meta": {"cadenceSec": 60}}, host_rtts_ms={"h": 2}, ts=BASE_DT)
        self.assertEqual(store["cadenceSec"], 60)
        with tempfile.TemporaryDirectory() as tmp:
            store = load_history_v3(save_history_v3(store, Path(tmp) / "history"))
        result = export_snapshot_history(store, now=BASE_DT)
        self.assertEqual(result["stats"]["rtt"]["h"]["validCount"], 8641)
        self.assertEqual(store["rttSeries"]["h"][0]["ts"], _iso(BASE_DT - timedelta(days=1)))
        prune_history(store, now=BASE_DT + timedelta(seconds=60))
        self.assertEqual(len(store["rttSeries"]["h"]), 8635)

    def test_export_defaults_to_wall_clock_for_stale_store(self):
        store = empty_history_v3()
        record_rtt(store, "stale", 42, ts=datetime.now(timezone.utc) - timedelta(days=2))
        self.assertEqual(export_snapshot_history(store)["rttSeries"], {})
        self.assertEqual(store["rttSeries"], {})

    def test_export_excludes_future_measurements_without_deleting_them(self):
        store = empty_history_v3()
        record_rtt(store, "h", 1, ts=BASE_DT)
        record_rtt(store, "h", 2, ts=BASE_DT + timedelta(seconds=10))
        exported = export_snapshot_history(store, now=BASE_DT)
        self.assertEqual([s["ms"] for s in exported["rttSeries"]["h"]], [1])
        self.assertNotIn("h", exported["stats"]["rtt"])
        self.assertEqual(len(store["rttSeries"]["h"]), 2)

    def test_subject_budget_evicts_inactive_id_across_all_domains(self):
        store = empty_history_v3(max_subjects=2)
        record_rtt(store, "old", 1, ts=BASE_DT)
        record_byte_rate(store, "old", 1, 2, ts=BASE_DT)
        record_dns_latency(store, "dns", 1, ts=BASE_DT + timedelta(seconds=1))
        self.assertIn("old", store["rttSeries"])
        record_http_ttfb(store, "http", 1, ts=BASE_DT + timedelta(seconds=2))
        self.assertEqual(store["rttSeries"], {})
        self.assertEqual(store["byteRateSeries"], {})
        self.assertIn("http", store["httpTtfbSeries"])
        self.assertIn("dns", store["dnsLatencySeries"])

    def test_series_stats_median_peak_min_current_and_min_valid_omission(self) -> None:
        # < 2 valid samples MUST omit chart stats (return None)
        self.assertIsNone(series_stats([]))
        self.assertIsNone(series_stats([{"ts": _iso(BASE_DT), "ms": None}]))
        self.assertIsNone(
            series_stats(
                [
                    {"ts": _iso(BASE_DT - timedelta(minutes=2)), "ms": 0.4},
                    {"ts": _iso(BASE_DT - timedelta(minutes=1)), "ms": None},
                ]
            )
        )

        # Odd number of valid samples with middle null gap and spike
        samples_odd = [
            {"ts": _iso(BASE_DT - timedelta(minutes=5)), "ms": 0.2},
            {"ts": _iso(BASE_DT - timedelta(minutes=4)), "ms": 0.3},
            {"ts": _iso(BASE_DT - timedelta(minutes=3)), "ms": None},
            {"ts": _iso(BASE_DT - timedelta(minutes=2)), "ms": 11.8},
            {"ts": _iso(BASE_DT - timedelta(minutes=1)), "ms": 0.4},
            {"ts": _iso(BASE_DT), "ms": 0.2},
        ]
        st = series_stats(samples_odd)
        self.assertIsNotNone(st)
        self.assertEqual(st["current"], 0.2)
        self.assertEqual(st["min"], 0.2)
        self.assertEqual(st["median"], 0.3)
        self.assertEqual(st["peak"], 11.8)
        self.assertEqual(st["validCount"], 5)

        # Even number of valid samples + trailing None gap -> current is None (honest!)
        samples_even_gap_tail = [
            {"ts": _iso(BASE_DT - timedelta(minutes=4)), "ms": 1.0},
            {"ts": _iso(BASE_DT - timedelta(minutes=3)), "ms": 2.0},
            {"ts": _iso(BASE_DT - timedelta(minutes=2)), "ms": 4.0},
            {"ts": _iso(BASE_DT - timedelta(minutes=1)), "ms": 10.0},
            {"ts": _iso(BASE_DT), "ms": None},
        ]
        st2 = series_stats(samples_even_gap_tail)
        self.assertIsNotNone(st2)
        self.assertIsNone(st2["current"])
        self.assertEqual(st2["min"], 1.0)
        self.assertEqual(st2["median"], 3.0)
        self.assertEqual(st2["peak"], 10.0)
        self.assertEqual(st2["validCount"], 4)

        # Byte-rate stats separates RX and TX cleanly
        rates = [
            {"ts": _iso(BASE_DT - timedelta(minutes=2)), "rxBytesPerSec": 1000.0, "txBytesPerSec": 200.0},
            {"ts": _iso(BASE_DT - timedelta(minutes=1)), "rxBytesPerSec": 5000.0, "txBytesPerSec": 400.0},
            {"ts": _iso(BASE_DT), "rxBytesPerSec": 2000.0, "txBytesPerSec": 600.0},
        ]
        br_stats = byte_rate_stats(rates)
        self.assertIsNotNone(br_stats)
        self.assertEqual(br_stats["rx"]["median"], 2000.0)
        self.assertEqual(br_stats["rx"]["peak"], 5000.0)
        self.assertEqual(br_stats["tx"]["current"], 600.0)

    def test_export_snapshot_history_matches_v3_contract_and_preserves_full_stats(self) -> None:
        store = empty_history_v3(retention_hours=24)
        # 100 points for host:deba with one clear 11.8ms peak
        for i in range(100):
            ts = _iso(BASE_DT - timedelta(minutes=100 - i))
            ms = 11.8 if i == 37 else 0.3
            record_rtt(store, "host:deba", ms, ts=ts, auto_prune=False)
            record_byte_rate(store, "host:deba", 1000.0 + i * 10, 500.0 + i * 5, ts=ts, auto_prune=False)

        # Only 1 sample for host:new -> stats MUST be omitted
        record_rtt(store, "host:new", 0.9, ts=_iso(BASE_DT), auto_prune=False)
        record_dns_latency(store, "resolver:192.168.1.7", 1.2, ts=_iso(BASE_DT - timedelta(minutes=1)), auto_prune=False)
        record_dns_latency(store, "resolver:192.168.1.7", 1.6, ts=_iso(BASE_DT), auto_prune=False)
        record_http_ttfb(store, "route:git.lan", 12.0, code=200, ts=_iso(BASE_DT - timedelta(minutes=1)), auto_prune=False)
        record_http_ttfb(store, "route:git.lan", 45.0, code=502, ts=_iso(BASE_DT), auto_prune=False)

        exported = export_snapshot_history(
            store,
            ["host:deba", "host:new", "resolver:192.168.1.7", "route:git.lan"],
            max_points=48,
            now=_iso(BASE_DT),
        )

        self.assertEqual(exported["windowHours"], 24)
        self.assertEqual(len(exported["rttSeries"]["host:deba"]), 48)
        self.assertEqual(len(exported["byteRateSeries"]["host:deba"]), 48)
        self.assertIn("rttMs", exported["rttSeries"]["host:deba"][0])
        self.assertIn("ms", exported["rttSeries"]["host:deba"][0])
        self.assertEqual(exported["rttSeries"]["host:deba"][0]["kind"], "icmp")
        self.assertNotIn("rxBytesPerSec", exported["rttSeries"]["host:deba"][0])
        self.assertNotIn("rttMs", exported["byteRateSeries"]["host:deba"][0])

        # Peak spike preserved both in downsampled series and full stats
        self.assertEqual(max(p["ms"] for p in exported["rttSeries"]["host:deba"] if p["ms"] is not None), 11.8)
        self.assertEqual(exported["stats"]["rtt"]["host:deba"]["peak"], 11.8)
        self.assertEqual(exported["stats"]["rtt"]["host:deba"]["validCount"], 100)
        # host:new has only 1 sample -> omitted from stats!
        self.assertNotIn("host:new", exported["stats"]["rtt"])
        # DNS and HTTP TTFB stats populated separately
        self.assertEqual(exported["stats"]["dnsLatency"]["resolver:192.168.1.7"]["median"], 1.4)
        self.assertEqual(exported["stats"]["httpTtfb"]["route:git.lan"]["peak"], 45.0)

        # Exercise real host references and nested units on a populated snapshot.
        ts = _iso(BASE_DT)
        network = ObservationBatch(
            source_id="local:network", provider_kind="network", started_at=ts, finished_at=ts, status="ok",
            observations=(NeighborObservation(ip="192.168.1.7", mac="00:23:24:6d:cf:1c", interface="eth0",
                                              states=("REACHABLE",), source_id="local:network", observed_at=ts),),
        )
        dns = ObservationBatch(
            source_id="local:dns", provider_kind="dns", started_at=ts, finished_at=ts, status="ok",
            observations=(ResolverStatusObservation(resolver_id="resolver:192.168.1.7", address="192.168.1.7",
                                                    name="suji", source_id="local:dns", observed_at=ts, rtt_ms=1.2),),
        )
        snap = build_snapshot_v3([network, dns], collected_at=ts)
        hid = snap["hosts"][0]["id"]
        populated = empty_history_v3()
        ingest_snapshot_telemetry(populated, snap, host_rtts_ms={hid: 0.3})
        snap["history"] = export_snapshot_history(populated, now=snap["meta"]["collectedAt"])
        self.assertEqual(validate_snapshot_v3(snap), [])
        self.assertEqual(set(snap["history"]["rttSeries"]), {hid})
        self.assertEqual(snap["history"]["rttSeries"][hid][0]["rttMs"], 0.3)
        self.assertEqual(set(snap["history"]["dnsLatencySeries"]), {r["id"] for r in snap["resolvers"]})

    def test_ingest_snapshot_telemetry_routes_all_four_series_without_conflation(self) -> None:
        store = empty_history_v3()
        ts = _iso(BASE_DT)
        snap = {
            "meta": {"collectedAt": ts},
            "resolvers": [
                {"id": "resolver:192.168.1.7", "status": "ok", "rttMs": 1.4},
                {"id": "resolver:192.168.1.11", "status": "unreachable", "rttMs": 99.0},
            ],
            "interfaces": [
                {"id": "if:1", "hostId": "host:deba", "isVirtual": False, "rxBytesPerSec": 1000.0, "txBytesPerSec": 500.0},
                {"id": "if:2", "hostId": "host:deba", "isVirtual": False, "rxBytesPerSec": 250.0, "txBytesPerSec": 100.0},
                {"id": "if:docker0", "hostId": "host:deba", "isVirtual": True, "rxBytesPerSec": 99999.0, "txBytesPerSec": 99999.0},
            ],
        }
        ingest_snapshot_telemetry(
            store,
            snap,
            host_rtts_ms={"host:deba": 0.45},
            http_probes={"route:git.lan": {"ms": 19.5, "code": 200}},
        )

        self.assertEqual(store["rttSeries"]["host:deba"], [{"ts": ts, "ms": 0.45}])
        self.assertEqual(store["dnsLatencySeries"]["resolver:192.168.1.7"], [{"ts": ts, "ms": 1.4}])
        # Unreachable resolver records an explicit None gap instead of bogus latency
        self.assertEqual(store["dnsLatencySeries"]["resolver:192.168.1.11"], [{"ts": ts, "ms": None}])
        self.assertEqual(store["httpTtfbSeries"]["route:git.lan"], [{"ts": ts, "ms": 19.5, "code": 200}])
        # Virtual interface traffic excluded; physical interfaces summed cleanly
        self.assertEqual(
            store["byteRateSeries"]["host:deba"],
            [{"ts": ts, "rxBytesPerSec": 1250.0, "txBytesPerSec": 600.0}],
        )


if __name__ == "__main__":
    unittest.main()
