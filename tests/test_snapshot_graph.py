"""End-to-end normalization, graph integrity and publication regressions."""
import copy
import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from collectors import (ClientObservation, DhcpLeaseObservation, DnsRecord, ExternalEndpoint,
                        ProxyRoute, ProxyUpstream, ResolverStatus)
from collectors.snapshot import (MAX_CNAME_DEPTH, build_snapshot_v3, validate_snapshot_v3,
                                 write_snapshot_v3)
from tests.test_claims import AD, IP, MAC, NEIGH, OTHER, TS, batch

PROXY_IP = "10.0.0.2"
NET = batch(NEIGH, replace(NEIGH, ip=PROXY_IP, mac=OTHER))
RECORD = DnsRecord("api.lan", "A", IP, "dns", TS)
RESOLVER = ResolverStatus("r1", IP, "dns", TS, name="UNIX?")
ROUTE = ProxyRoute("one", "proxy", TS, ("public.example.org",), ("/",),
                   (ProxyUpstream("api.lan:80"),), PROXY_IP)


def snapshot(*batches, **kwargs):
    return build_snapshot_v3(batches, collected_at=TS, **kwargs)


def dns(*items, source="dns"):
    return batch(*items, source=source, kind="dns")


def proxy(*routes, source="proxy"):
    return batch(*routes, source=source, kind="proxy")


class SnapshotGraph(unittest.TestCase):
    def test_private_state_and_shared_exports(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, XDG_STATE_HOME=tmp):
            root = Path(tmp)
            state = root / "lanarchy"
            state.mkdir()
            legacy = state / "snapshot.json"
            legacy.write_text("legacy")
            state.chmod(0o755)
            snap = snapshot()
            self.assertEqual(write_snapshot_v3(snap), state / "snapshot-v3.json")
            self.assertEqual(state.stat().st_mode & 0o777, 0o700)
            with self.assertRaises(ValueError):
                write_snapshot_v3(snap, legacy)
            self.assertEqual(legacy.read_text(), "legacy")
            for parent in (root / "shared", state / "exports"):
                parent.mkdir()
                parent.chmod(0o755)
                dest = parent / "export.json"
                write_snapshot_v3(snap, dest)
                self.assertEqual(parent.stat().st_mode & 0o777, 0o755)
                with self.assertRaises(ValueError):
                    write_snapshot_v3(dict(snap, edges=[{}]), dest)
                self.assertEqual(json.loads(dest.read_text()), snap)

    def test_symlinked_state_directory_does_not_chmod_shared_parent(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, XDG_STATE_HOME=tmp):
            shared = Path(tmp) / "shared"
            shared.mkdir()
            shared.chmod(0o755)
            (Path(tmp) / "lanarchy").symlink_to(shared, target_is_directory=True)
            write_snapshot_v3(snapshot(), shared / "export.json")
            self.assertEqual(shared.stat().st_mode & 0o777, 0o755)

    def test_resolver_scope_and_fresh_source_precedence(self):
        scoped = replace(RESOLVER, scope="vpn")
        stale = replace(RESOLVER, source_id="old", name="old resolver")
        old = batch(stale, source="old", kind="dns", status="stale")
        first = snapshot(old, dns(RESOLVER, scoped))
        second = snapshot(dns(scoped, RESOLVER), old)
        self.assertEqual(first["resolvers"], second["resolvers"])
        self.assertEqual({r["scope"] for r in first["resolvers"]}, {"link", "vpn"})
        self.assertEqual(first["summary"]["resolversHealthy"], 2)
        self.assertEqual(validate_snapshot_v3(first), [])

    def test_resolver_instance_and_scoped_record_identity(self):
        r2 = replace(RESOLVER, resolver_id="r2")
        first = replace(RECORD, record_id="1", resolver_id="r1")
        second = replace(first, source_id="other")
        other = dns(replace(RESOLVER, source_id="other", port=5353), second, source="other")
        original = dns(RESOLVER, r2, first, replace(first, view="vpn"), replace(first, scope="wan"),
                       RECORD, replace(RECORD, view="vpn"), replace(RECORD, origin="hosts_file", owner="dev"))
        snap = snapshot(NET, original, other)
        self.assertEqual(validate_snapshot_v3(snap), [])
        self.assertEqual(len(snap["resolvers"]), 3)
        self.assertEqual(len(snap["records"]), 7)
        ports = {r["id"]: r["port"] for r in snap["resolvers"]}
        for resolver in snap["resolvers"]:
            self.assertNotEqual(resolver["name"].lower(), "unix?")
        for rec in snap["records"]:
            if rec["nativeId"]:
                self.assertEqual(ports[rec["resolverId"]], 5353 if rec["sourceId"] == "other" else 53)
            else:
                self.assertIsNone(rec["resolverId"])
        self.assertEqual(snap["records"], snapshot(NET, other, original)["records"])

    def test_cnames_exact_names_ambiguity_cycles_and_limits(self):
        def alias(owner, target):
            return replace(RECORD, owner=owner, record_type="CNAME", value=target)
        records = [RECORD, alias("www.lan", "alias.lan"), alias("alias.lan", "API.LAN."),
                   alias("cycle.lan", "cycle.lan"), alias("bad.lan", "api.example.org"),
                   replace(RECORD, owner="split.lan"), replace(RECORD, owner="split.lan", value=PROXY_IP)]
        for i in range(MAX_CNAME_DEPTH + 1):
            records.append(alias(f"c{i}.lan", f"c{i+1}.lan" if i < MAX_CNAME_DEPTH else "api.lan"))
        targets = ("www.lan", "api.example.org", "split.lan", "cycle.lan", "c0.lan", "display")
        route = replace(ROUTE, upstreams=tuple(ProxyUpstream(t + ":80") for t in targets))
        snap = snapshot(NET, dns(*records), proxy(route), user_aliases={"mac:" + MAC: "display"})
        self.assertEqual(validate_snapshot_v3(snap), [])
        ups = {u["host"]: u["backendHostId"] for u in snap["routes"][0]["upstreams"]}
        self.assertIsNotNone(ups["www.lan"])
        self.assertTrue(all(ups[t] is None for t in targets[1:]))
        records = {r["owner"]: r for r in snap["records"]}
        self.assertEqual(records["www.lan"]["hostId"], ups["www.lan"])
        self.assertIsNone(records["bad.lan"]["hostId"])

    def test_routes_keep_source_matcher_and_upstream(self):
        routes = (ROUTE, ROUTE, replace(ROUTE, path_patterns=("/admin",)),
                  replace(ROUTE, route_id="two"), replace(ROUTE, upstreams=(ProxyUpstream("api.lan:81"),)))
        alt = proxy(replace(ROUTE, source_id="alt"), source="alt")
        snap = snapshot(NET, dns(RECORD), proxy(*routes), alt)
        self.assertEqual(validate_snapshot_v3(snap), [])
        ids = {r["id"] for r in snap["routes"]}
        self.assertEqual(len(ids), 5)
        self.assertEqual(len(snap["routes"]), 5)
        edges = [e for e in snap["edges"] if e["kind"] == "proxy_route"]
        self.assertEqual({e["routeId"] for e in edges}, ids)
        self.assertEqual({s["routeId"] for h in snap["hosts"] for s in h["services"]}, ids)
        reordered = snapshot(NET, dns(RECORD), alt, proxy(*reversed(routes)))
        self.assertEqual(ids, {r["id"] for r in reordered["routes"]})

    def test_external_ingress_and_invalid_origin(self):
        endpoint = ExternalEndpoint("one", "public", "cloud", TS, hostname="example.org",
                                    origin_ref="api.lan", upstreams=("api.lan:80",))
        snap = snapshot(NET, dns(RECORD), batch(endpoint, kind="external", source="public"))
        self.assertEqual(validate_snapshot_v3(snap), [])
        entity, = snap["externalEndpoints"]
        self.assertEqual(entity["originHostId"], snap["records"][0]["hostId"])
        self.assertTrue(any(e["fromId"] == entity["id"] and e["kind"] == "external_ingress"
                            for e in snap["edges"]))
        entity["originHostId"] = "missing"
        self.assertTrue(validate_snapshot_v3(snap))

    def test_conflict_attention_and_lifecycle(self):
        lease = DhcpLeaseObservation(IP, "dns", TS, OTHER, is_static=True)
        first = snapshot(batch(NEIGH), dns(lease, RECORD))
        self.assertEqual(validate_snapshot_v3(first), [])
        self.assertEqual(first["summary"]["hostsAttention"], 2)
        self.assertIsNone(first["records"][0]["hostId"])
        inc, = first["incidents"]
        self.assertEqual(set(inc["subjects"]), {h["id"] for h in first["hosts"]})
        later = "2026-12-21T15:02:00Z"
        second = snapshot(batch(NEIGH, replace(NEIGH, mac="00:11:22:33:44:55", observed_at=later)),
                          dns(replace(lease, observed_at=later)), previous_snapshot=first)
        updated, = second["incidents"]
        self.assertEqual((updated["firstSeen"], updated["lastSeen"]), (TS, later))
        self.assertEqual(second["summary"]["hostsAttention"], 3)
        self.assertEqual(validate_snapshot_v3(second), [])

    def test_previous_multi_nic_anchor_survives_loss_of_lower_mac(self):
        a = replace(AD, mac=MAC)
        b = replace(AD, mac="dc:a6:32:00:00:02", addresses=(PROXY_IP,))
        first = snapshot(batch(a, b))
        host, = first["hosts"]
        second = snapshot(batch(b), previous_snapshot=first, user_aliases={host["id"]: "Desk"})
        self.assertEqual(second["hosts"][0]["id"], host["id"])
        self.assertEqual(second["hosts"][0]["displayName"], "Desk")

    def test_unavailable_and_stale_coverage(self):
        for status in ("unreachable", "stale"):
            snap = snapshot(batch(NEIGH, ClientObservation("net", TS, ip=IP, connected=True), status=status))
            self.assertEqual(snap["summary"]["overallStatus"], "unavailable")
            self.assertEqual(snap["summary"]["hostsOnline"], 0)
            self.assertEqual(validate_snapshot_v3(snap), [])

    def test_malformed_graphs_fail_closed(self):
        fixture = Path(__file__).resolve().parents[1] / "fixtures/snapshot_v3_demo.json"
        valid = json.loads(fixture.read_text())
        for key, value in valid.items():
            if isinstance(value, list):
                for bad in ({}, [None], value + value if value else [1]):
                    with self.subTest(key=key):
                        self.assertTrue(validate_snapshot_v3(dict(valid, **{key: bad})))
        for collection, field, bad in [
            ("hosts", "addressIds", []), ("hosts", "interfaceIds", ["bad"]),
            ("interfaces", "addressIds", []), ("interfaces", "hostId", "bad"),
            ("addresses", "interfaceId", None), ("addresses", "hostId", "bad"),
            ("routes", "backendHostIds", []), ("resolvers", "hostId", {}),
            ("records", "resolverId", "bad"), ("records", "hostId", "bad"),
            ("edges", "fromId", "bad"), ("edges", "toId", []), ("edges", "routeId", "bad"),
            ("incidents", "subjects", ["bad"]), ("incidents", "subjects", 1),
            ("history", "windowHours", 48), ("history", "rttSeries", {"bad": []}),
        ]:
            with self.subTest(collection=collection, field=field):
                snap = copy.deepcopy(valid)
                row = snap[collection] if collection == "history" else snap[collection][0]
                row[field] = bad
                self.assertTrue(validate_snapshot_v3(snap))
        for change in ({"txBytesPerSec": 1}, {"rttMs": -1}, {"ts": "2020-01-01T00:00:00Z"}):
            snap = copy.deepcopy(valid)
            next(iter(snap["history"]["rttSeries"].values()))[0].update(change)
            self.assertTrue(validate_snapshot_v3(snap))
