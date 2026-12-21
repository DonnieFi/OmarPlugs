"""Unit tests for collectors.snapshot (Snapshot v3 builder, validation, atomic write, demo fixture)."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import plugin_paths
from collectors.providers import (
    DnsRecordObservation,
    InterfaceObservation,
    NeighborObservation,
    ObservationBatch,
    ProxyRouteObservation,
    ProxyUpstream,
    ResolverStatusObservation,
)
from collectors.snapshot import (
    REQUIRED_TOP_LEVEL_KEYS,
    SCHEMA_VERSION,
    build_snapshot_v3,
    compute_summary,
    validate_snapshot_v3,
    write_snapshot_v3,
)

TS = "2026-12-21T15:00:00Z"
REPO_ROOT = Path(__file__).resolve().parent.parent


class TestSnapshotV3(unittest.TestCase):
    def test_snapshot_builder_dangling_records_proxy_routes_and_summary(self) -> None:
        net_batch = ObservationBatch(
            source_id="local:network",
            provider_kind="network",
            started_at=TS,
            finished_at=TS,
            status="ok",
            capabilities=("interfaces", "neighbors"),
            metadata={"hostname": "kiritsuke", "route": {"gateway": "192.168.1.1", "iface": "wlp2s0"}},
            observations=(
                InterfaceObservation(
                    name="wlp2s0",
                    host_name="kiritsuke",
                    source_id="local:network",
                    observed_at=TS,
                    mac="8c:3b:4a:5b:1a:04",
                    operstate="up",
                    link_speed_mbit=866.7,
                    rx_bytes_per_sec=1000.0,
                    tx_bytes_per_sec=500.0,
                    addresses=({"ip": "192.168.1.64", "family": "ipv4", "prefixLen": 24, "scope": "lan", "temporary": False},),
                    default_gateway="192.168.1.1",
                ),
                NeighborObservation(
                    ip="192.168.1.1", mac="d8:b3:70:18:b4:da", interface="wlp2s0",
                    states=("REACHABLE",), source_id="local:network", observed_at=TS,
                    is_gateway=True, hostname="redultra.lan",
                ),
                NeighborObservation(
                    ip="192.168.1.10", mac="bc:24:11:44:88:10", interface="wlp2s0",
                    states=("REACHABLE",), source_id="local:network", observed_at=TS,
                    hostname="yanagiba.lan",
                ),
            ),
        )
        dns_batch = ObservationBatch(
            source_id="pihole:suji",
            provider_kind="dns",
            started_at=TS,
            finished_at=TS,
            status="ok",
            capabilities=("dns_hosts",),
            observations=(
                ResolverStatusObservation(
                    resolver_id="resolver:192.168.1.7",
                    address="192.168.1.7",
                    name="suji",
                    source_id="pihole:suji",
                    observed_at=TS,
                    is_current=True,
                    status="ok",
                ),
                DnsRecordObservation(
                    owner="kiritsuke.lan", record_type="A", value="192.168.1.64",
                    source_id="pihole:suji", observed_at=TS,
                ),
                # Dangling A record: 192.168.1.250 has no host
                DnsRecordObservation(
                    owner="oldbox.lan", record_type="A", value="192.168.1.250",
                    source_id="pihole:suji", observed_at=TS,
                ),
            ),
        )
        proxy_batch = ObservationBatch(
            source_id="caddy:yanagiba",
            provider_kind="proxy",
            started_at=TS,
            finished_at=TS,
            status="ok",
            capabilities=("http_routes",),
            observations=(
                ProxyRouteObservation(
                    route_id="route:git.lan",
                    source_id="caddy:yanagiba",
                    observed_at=TS,
                    host_patterns=("git.lan",),
                    path_patterns=("/",),
                    upstreams=(ProxyUpstream(dial="192.168.1.64:3000", host="192.168.1.64", port=3000),),
                    proxy_host_ip="192.168.1.10",
                ),
            ),
        )

        snap = build_snapshot_v3([net_batch, dns_batch, proxy_batch], collected_at=TS)
        self.assertEqual(snap["schemaVersion"], SCHEMA_VERSION)
        for key in REQUIRED_TOP_LEVEL_KEYS:
            self.assertIn(key, snap)
        self.assertEqual(validate_snapshot_v3(snap), [])

        # Dangling record must exist with hostId=None
        dangling = next(r for r in snap["records"] if r["owner"] == "oldbox.lan")
        self.assertIsNone(dangling["hostId"])

        # Proxy route attaches to backend host (kiritsuke), NOT proxy host (yanagiba)
        kiritsuke = next(h for h in snap["hosts"] if h["displayName"] == "kiritsuke")
        yanagiba = next(h for h in snap["hosts"] if h["displayName"] == "yanagiba")
        self.assertIn("proxy-edge", yanagiba["badges"])
        self.assertTrue(any(s["name"] == "git.lan" for s in kiritsuke["services"]))
        self.assertFalse(any(s["name"] == "git.lan" for s in yanagiba["services"]))
        self.assertTrue(any(e["kind"] == "proxy_route" and e["fromId"] == yanagiba["id"] and e["toId"] == kiritsuke["id"] for e in snap["edges"]))
        self.assertTrue(any(e["kind"] == "default_route" for e in snap["edges"]))

        # Summary consistency
        self.assertEqual(snap["summary"]["hostsTotal"], 3)
        self.assertEqual(snap["summary"]["hostsOnline"], 3)
        self.assertEqual(snap["summary"]["dnsRecordsTotal"], 2)
        self.assertEqual(snap["summary"]["routesTotal"], 1)
        self.assertEqual(snap["summary"]["resolversHealthy"], 1)
        self.assertEqual(snap["summary"]["resolversTotal"], 1)

    def test_atomic_write_and_refusal_inside_plugin_tree(self) -> None:
        snap = build_snapshot_v3([], collected_at=TS)
        # Must refuse writing inside plugin dir
        with self.assertRaises(ValueError):
            write_snapshot_v3(snap, plugin_paths.plugin_config_dir() / "snapshot.json")

        # Must atomically write outside plugin dir
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "snapshot.json"
            written = write_snapshot_v3(snap, target)
            self.assertEqual(written, target)
            loaded = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(loaded["schemaVersion"], 3)
            self.assertEqual(validate_snapshot_v3(loaded), [])

    def test_demo_fixture_schema_and_homelab_contents(self) -> None:
        fixture_path = REPO_ROOT / "fixtures" / "snapshot_v3_demo.json"
        self.assertTrue(fixture_path.is_file(), "fixtures/snapshot_v3_demo.json must exist")
        snap = json.loads(fixture_path.read_text(encoding="utf-8"))

        errs = validate_snapshot_v3(snap)
        self.assertEqual(errs, [], f"demo fixture failed validation: {errs}")

        names = {h["displayName"] for h in snap["hosts"]}
        for expected in ("redUltra", "deba", "kiritsuke", "suji", "aka", "yanagiba", "homeassistant", "petty"):
            self.assertIn(expected, names)

        # Dual resolvers suji & aka
        resolver_names = {r["name"] for r in snap["resolvers"]}
        self.assertEqual(resolver_names, {"suji", "aka"})

        # 2 DNS drift diffs including 1 dangling IP
        self.assertEqual(len(snap["dnsDiffs"]), 2)
        self.assertEqual(snap["summary"]["dnsDiffCount"], 2)
        self.assertTrue(any(d["kind"] == "dangling_a" for d in snap["dnsDiffs"]))
        self.assertTrue(any(r["hostId"] is None for r in snap["records"]))

        self.assertEqual(snap["externalEndpoints"], [])
        for diff in snap["dnsDiffs"]:
            answers = {r["name"]: r for r in diff["resolvers"].values()}
            self.assertEqual(answers["aka"]["rcode"], "NOERROR")
            self.assertTrue(answers["aka"]["wildcardMatch"])
            self.assertEqual(answers["aka"]["answers"], ["192.168.1.10"])
            self.assertFalse(answers["suji"]["wildcardMatch"])

        # 3 Caddy routes pointing to correct backend hosts
        by_id = {h["id"]: h["displayName"] for h in snap["hosts"]}
        route_targets = {
            tuple(r["hostPatterns"]): [by_id[bid] for bid in r["backendHostIds"]]
            for r in snap["routes"]
        }
        self.assertEqual(route_targets[("git.lan",)], ["kiritsuke"])
        self.assertEqual(route_targets[("files.lan",)], ["deba"])
        self.assertEqual(route_targets[("ha.lan",)], ["homeassistant"])

        # Separated 24h RTT vs byte-rate history series
        self.assertEqual(snap["history"]["windowHours"], 24)
        self.assertGreaterEqual(len(snap["history"]["rttSeries"]), 5)
        self.assertGreaterEqual(len(snap["history"]["byteRateSeries"]), 2)
        for series in snap["history"]["rttSeries"].values():
            self.assertEqual(len(series), 24)
            self.assertIn("rttMs", series[0])
            self.assertNotIn("rxBytesPerSec", series[0])
        for series in snap["history"]["byteRateSeries"].values():
            self.assertEqual(len(series), 24)
            self.assertIn("rxBytesPerSec", series[0])
            self.assertNotIn("rttMs", series[0])

        # Randomized MAC device has vendor=None
        ipad = next(h for h in snap["hosts"] if h["displayName"] == "iPad (10)")
        self.assertTrue(ipad["randomizedMac"])
        self.assertIsNone(ipad["vendor"])

        # Summary matches recomputed summary identically
        self.assertEqual(
            snap["summary"],
            compute_summary(
                hosts=snap["hosts"],
                resolvers=snap["resolvers"],
                records=snap["records"],
                dns_diffs=snap["dnsDiffs"],
                routes=snap["routes"],
                incidents=snap["incidents"],
                coverage=snap["coverage"],
                external_endpoints=snap["externalEndpoints"],
            ),
        )

    def test_validate_snapshot_catches_invariant_violations(self) -> None:
        snap = build_snapshot_v3([], collected_at=TS)
        snap["hosts"].append(
            {
                "id": "host:bad",
                "displayName": "6629267fc2f647008399c0436301d814.local",
                "randomizedMac": True,
                "vendor": "Apple",
                "presence": "online",
                "provenance": "observed",
            }
        )
        snap["interfaces"].append(
            {
                "id": "if:docker0",
                "hostId": "host:bad",
                "name": "docker0",
                "isVirtual": True,
                "linkSpeedMbit": -1,
                "sourceId": "local:network",
                "observedAt": TS,
                "provenance": "observed",
            }
        )
        snap["addresses"].append(
            {
                "id": "addr:fe80::1",
                "hostId": "host:bad",
                "ip": "fe80::1",
                "sourceId": "local:network",
                "observedAt": TS,
                "provenance": "observed",
            }
        )
        errs = validate_snapshot_v3(snap)
        joined = "\n".join(errs)
        self.assertIn("junk displayName", joined)
        self.assertIn("guessed vendor", joined)
        self.assertIn("virtual interface", joined)
        self.assertIn("non-positive linkSpeedMbit", joined)
        self.assertIn("non-LAN address", joined)
        self.assertIn("summary.hostsTotal mismatch", joined)

    def test_cli_dry_run_outputs_valid_json_without_writing_state(self) -> None:
        from collectors import snapshot as snap_mod

        fake_snap = build_snapshot_v3([], collected_at=TS)
        buf = io.StringIO()
        with mock.patch.object(snap_mod, "collect_zero_config_snapshot", return_value=fake_snap), \
             mock.patch.object(snap_mod, "write_snapshot_v3") as mock_write, \
             redirect_stdout(buf):
            rc = snap_mod.main(["--dry-run"])
        self.assertEqual(rc, 0)
        mock_write.assert_not_called()
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["schemaVersion"], 3)
        self.assertEqual(validate_snapshot_v3(parsed), [])


if __name__ == "__main__":
    unittest.main()
