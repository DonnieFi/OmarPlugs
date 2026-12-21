"""Unit tests for collectors.incidents (hysteresis incident engine & change memory)."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import plugin_paths
from collectors.history_v3 import empty_history_v3, load_history_v3, save_history_v3
from collectors.incidents import (
    IncidentPolicy,
    acknowledge_arrival,
    bar_alarm_incidents,
    default_incidents_state_path,
    dispatch_notifications,
    empty_incidents_state,
    evaluate_incidents,
    format_duration,
    load_incidents_state,
    mute_subject,
    save_incidents_state,
    snapshot_incident_kind,
    unmute_subject,
)
from collectors.providers import NeighborObservation, ObservationBatch
from collectors.snapshot import build_snapshot_v3, validate_snapshot_v3

T0 = datetime(2026, 12, 21, 15, 0, 0, tzinfo=timezone.utc)


def _ts(offset_sec: float = 0.0) -> str:
    return (T0 + timedelta(seconds=offset_sec)).isoformat(timespec="seconds").replace("+00:00", "Z")


def _make_host(
    hid: str,
    name: str,
    *,
    role: str = "server",
    presence: str = "online",
    ip: str = "192.168.1.20",
    mac: str = "18:c0:4d:69:2e:a6",
    randomized_mac: bool = False,
    badges: list[str] | None = None,
    evidence: list[dict] | None = None,
    source_ids: list[str] | None = None,
    always_on: bool = False,
) -> dict:
    host = {
        "id": hid,
        "displayName": name,
        "role": role,
        "presence": presence,
        "presenceEvidence": evidence if evidence is not None else [],
        "primaryIp": ip,
        "primaryMac": mac,
        "randomizedMac": randomized_mac,
        "badges": list(badges or ()),
        "sourceIds": list(source_ids if source_ids is not None else ("local:network",)),
        "provenance": "observed",
    }
    if always_on:
        host["alwaysOn"] = True
    return host


def _make_snapshot(
    *,
    ts: str,
    cadence_sec: int = 30,
    gateway_ip: str = "192.168.1.1",
    gateway_mac: str | None = "d8:b3:70:18:b4:da",
    subnets: list[str] | None = None,
    coverage: list[dict] | None = None,
    hosts: list[dict] | None = None,
    interfaces: list[dict] | None = None,
    resolvers: list[dict] | None = None,
    records: list[dict] | None = None,
    dns_diffs: list[dict] | None = None,
    routes: list[dict] | None = None,
) -> dict:
    return {
        "schemaVersion": 3,
        "meta": {
            "schemaVersion": 3,
            "revision": 1,
            "collectedAt": ts,
            "cadenceSec": cadence_sec,
            "networkScope": {
                "name": "lan",
                "gatewayIp": gateway_ip,
                "gatewayMac": gateway_mac,
                "subnets": subnets if subnets is not None else ["192.168.1.0/24"],
            },
        },
        "coverage": coverage if coverage is not None else [
            {"sourceId": "local:network", "providerKind": "network", "status": "ok", "observedAt": ts, "error": None},
            {"sourceId": "pihole:suji", "providerKind": "dns", "status": "ok", "observedAt": ts, "error": None},
            {"sourceId": "pihole:aka", "providerKind": "dns", "status": "ok", "observedAt": ts, "error": None},
            {"sourceId": "caddy:yanagiba", "providerKind": "proxy", "status": "ok", "observedAt": ts, "error": None},
        ],
        "hosts": hosts if hosts is not None else [],
        "interfaces": interfaces if interfaces is not None else [],
        "resolvers": resolvers if resolvers is not None else [],
        "records": records if records is not None else [],
        "dnsDiffs": dns_diffs if dns_diffs is not None else [],
        "routes": routes if routes is not None else [],
    }


class TestIncidentsEngine(unittest.TestCase):
    def test_silent_first_run_baseline_and_new_network_scope_rebaseline(self) -> None:
        state = empty_incidents_state()
        # Even if initial cold-start snapshot has an offline server, a DNS diff,
        # and a degraded source, cold start MUST establish baseline silently!
        cold_snap = _make_snapshot(
            ts=_ts(0),
            hosts=[
                _make_host("host:deba", "deba", presence="offline"),
                _make_host("host:suji", "suji", presence="online", ip="192.168.1.7", mac="00:23:24:6d:cf:1c"),
            ],
            dns_diffs=[
                {
                    "id": "diff:media.lan",
                    "owner": "media.lan",
                    "kind": "effective_drift",
                    "severity": "warn",
                    "summary": "suji answers 192.168.1.176 while aka has no record",
                }
            ],
        )
        res = evaluate_incidents(state, cold_snap, collector_pid=100, boot_id="boot-1")
        self.assertTrue(res["baselineEstablished"])
        self.assertEqual(res["incidents"], [])
        self.assertEqual(res["changes"], [])
        self.assertEqual(res["notifications"], [])

        # Missing gateway MAC briefly on the same gateway IP must NOT trigger re-baseline
        same_net_snap = _make_snapshot(
            ts=_ts(30),
            gateway_mac=None,
            hosts=[_make_host("host:suji", "suji", presence="online", ip="192.168.1.7", mac="00:23:24:6d:cf:1c")],
        )
        res2 = evaluate_incidents(state, same_net_snap, collector_pid=100, boot_id="boot-1")
        self.assertFalse(res2["baselineEstablished"])

        # Moving laptop to a genuinely different network/gateway scope re-baselines silently
        coffee_shop_snap = _make_snapshot(
            ts=_ts(60),
            gateway_ip="10.42.0.1",
            gateway_mac="aa:bb:cc:dd:ee:01",
            subnets=["10.42.0.0/24"],
            hosts=[_make_host("host:cafe-ap", "cafe-ap", ip="10.42.0.1", mac="aa:bb:cc:dd:ee:01")],
        )
        res3 = evaluate_incidents(state, coffee_shop_snap, collector_pid=100, boot_id="boot-1")
        self.assertTrue(res3["baselineEstablished"])
        self.assertEqual(res3["incidents"], [])
        self.assertEqual(res3["changes"], [])
        self.assertEqual(res3["notifications"], [])

    def test_collector_restart_boundary_prevents_unknown_to_up_flap_storm(self) -> None:
        state = empty_incidents_state()
        hosts_21 = [
            _make_host(
                f"host:box{i:02d}",
                f"box{i:02d}",
                ip=f"192.168.1.{20 + i}",
                mac=f"18:c0:4d:69:2e:{i:02x}",
                presence="online",
            )
            for i in range(21)
        ]

        # Baseline
        evaluate_incidents(state, _make_snapshot(ts=_ts(0), hosts=hosts_21), collector_pid=100, boot_id="boot-1")
        # Normal tick
        evaluate_incidents(state, _make_snapshot(ts=_ts(30), hosts=hosts_21), collector_pid=100, boot_id="boot-1")

        # 10-minute gap (> max(3*30, 120) = 120s) + new PID, with hosts momentarily unknown then online
        hosts_unknown = [dict(h, presence="unknown") for h in hosts_21]
        res_restart = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(630), hosts=hosts_unknown),
            collector_pid=200,
            boot_id="boot-1",
        )
        self.assertTrue(res_restart["restartDetected"])
        self.assertEqual(len(state["restarts"]), 1)
        self.assertEqual(state["restarts"][0]["reason"], "gap")
        self.assertEqual(res_restart["incidents"], [])
        self.assertEqual(res_restart["flappingSubjects"], {})
        self.assertEqual(res_restart["notifications"], [])

        # Next tick all 21 come back online -> ZERO unknown->up flap storm!
        res_after = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(660), hosts=hosts_21),
            collector_pid=200,
            boot_id="boot-1",
        )
        self.assertFalse(res_after["restartDetected"])
        self.assertEqual(res_after["incidents"], [])
        self.assertEqual(res_after["flappingSubjects"], {})
        self.assertEqual(state["transitions"], {})

        # Fast daemon restart (only 15s gap, but PID changes) also records a clean restart boundary
        res_pid = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(675), hosts=hosts_21),
            collector_pid=300,
            boot_id="boot-1",
        )
        self.assertTrue(res_pid["restartDetected"])
        self.assertEqual(state["restarts"][-1]["reason"], "pid_change")

        # Host reboot boundary (boot_id change) also detected cleanly
        res_boot = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(690), hosts=hosts_21),
            collector_pid=300,
            boot_id="boot-2",
        )
        self.assertTrue(res_boot["restartDetected"])
        self.assertEqual(state["restarts"][-1]["reason"], "boot_change")

    def test_correlated_source_outage_suppression_pihole_unifi_caddy(self) -> None:
        state = empty_incidents_state()
        suji_host = _make_host("host:suji", "suji", role="infra", ip="192.168.1.7", mac="00:23:24:6d:cf:1c")
        aka_host = _make_host("host:aka", "aka", role="infra", ip="192.168.1.11", mac="dc:a6:32:15:ee:ae")
        unifi_host = _make_host(
            "host:nas",
            "nas",
            role="server",
            ip="192.168.1.30",
            mac="00:11:32:aa:bb:cc",
            source_ids=["unifi"],
        )
        base_records = [
            {"id": "rec:1", "owner": "deba.lan", "type": "A", "value": "192.168.1.176", "enabled": True, "sourceId": "pihole:suji"},
            {"id": "rec:2", "owner": "deba.lan", "type": "A", "value": "192.168.1.176", "enabled": True, "sourceId": "pihole:aka"},
        ]
        base_cov = [
            {"sourceId": "local:network", "providerKind": "network", "status": "ok", "observedAt": _ts(0), "error": None},
            {"sourceId": "unifi", "providerKind": "network", "status": "ok", "observedAt": _ts(0), "error": None},
            {"sourceId": "pihole:suji", "providerKind": "dns", "status": "ok", "observedAt": _ts(0), "error": None},
            {"sourceId": "pihole:aka", "providerKind": "dns", "status": "ok", "observedAt": _ts(0), "error": None},
            {"sourceId": "caddy:yanagiba", "providerKind": "proxy", "status": "ok", "observedAt": _ts(0), "error": None},
        ]

        # Baseline pass
        evaluate_incidents(
            state,
            _make_snapshot(
                ts=_ts(0),
                coverage=base_cov,
                hosts=[suji_host, aka_host, unifi_host],
                records=base_records,
            ),
            collector_pid=100,
            boot_id="boot-1",
        )

        # Case 1: pihole:aka goes unreachable -> ONE source_degraded, ZERO cascading DNS alarms!
        for offset in (30, 60, 90):
            cov_aka_down = [
                dict(c, status="unreachable", error="connection refused", observedAt=_ts(offset))
                if c["sourceId"] == "pihole:aka"
                else dict(c, observedAt=_ts(offset))
                for c in base_cov
            ]
            res = evaluate_incidents(
                state,
                _make_snapshot(
                    ts=_ts(offset),
                    coverage=cov_aka_down,
                    hosts=[suji_host, aka_host, unifi_host],
                    resolvers=[
                        {"id": "resolver:192.168.1.7", "name": "suji", "address": "192.168.1.7", "status": "ok", "sourceId": "pihole:suji"},
                        {"id": "resolver:192.168.1.11", "name": "aka", "address": "192.168.1.11", "status": "unreachable", "sourceId": "pihole:aka"},
                    ],
                    records=[base_records[0]],
                    dns_diffs=[
                        {"id": "diff:deba.lan", "owner": "deba.lan", "kind": "effective_drift", "summary": "missing on aka"},
                        {"id": "diff:old.lan", "owner": "old.lan", "kind": "dangling_a", "summary": "dangling"},
                    ],
                ),
                collector_pid=100,
                boot_id="boot-1",
            )
            kinds = [i["kind"] for i in res["incidents"]]
            self.assertEqual(kinds, ["source_degraded"])
            self.assertEqual(res["incidents"][0]["subjects"], ["pihole:aka"])
            self.assertEqual(res["suppressedSources"], ["pihole:aka"])
            # Only notified once (at offset 30), never spammed on 60/90
            if offset == 30:
                self.assertEqual(len(res["notifications"]), 1)
            else:
                self.assertEqual(len(res["notifications"]), 0)

        # Recover pihole:aka at offset 210 (3 min after outage started at 30) -> concise recovery note
        res_rec = evaluate_incidents(
            state,
            _make_snapshot(
                ts=_ts(210),
                coverage=[dict(c, observedAt=_ts(210)) for c in base_cov],
                hosts=[suji_host, aka_host, unifi_host],
                records=base_records,
            ),
            collector_pid=100,
            boot_id="boot-1",
        )
        self.assertEqual(res_rec["incidents"], [])
        rec_changes = [c for c in res_rec["changes"] if c["kind"] == "recovered"]
        self.assertEqual(len(rec_changes), 1)
        self.assertIn("pihole:aka responding again", rec_changes[0]["summary"])
        self.assertIn("3 min", rec_changes[0]["summary"])

        # Case 2: unifi + caddy go unreachable -> suppressed host_unreachable and proxy alarms
        for offset in (240, 270, 300, 330):
            cov_down = [
                dict(c, status="unreachable", error="timeout", observedAt=_ts(offset))
                if c["sourceId"] in ("unifi", "caddy:yanagiba")
                else dict(c, observedAt=_ts(offset))
                for c in base_cov
            ]
            unifi_offline = dict(
                unifi_host,
                presence="offline",
                presenceEvidence=[{"signal": "capable_source_absent", "sourceId": "unifi", "observedAt": _ts(offset)}],
            )
            res2 = evaluate_incidents(
                state,
                _make_snapshot(
                    ts=_ts(offset),
                    coverage=cov_down,
                    hosts=[suji_host, aka_host, unifi_offline],
                    routes=[{"id": "route:git.lan", "hostPatterns": ["git.lan"], "sourceId": "caddy:yanagiba", "httpCode": 502}],
                ),
                proxy_anomalies=[{"kind": "proxy_no_route", "owner": "orphan.lan", "sourceId": "caddy:yanagiba"}],
                collector_pid=100,
                boot_id="boot-1",
            )
            kinds = sorted(i["kind"] for i in res2["incidents"])
            self.assertEqual(kinds, ["source_degraded", "source_degraded"])

    def test_three_check_host_hysteresis_and_unknown_or_icmp_silence_never_alarm(self) -> None:
        state = empty_incidents_state()
        deba_up = _make_host("host:deba", "deba", role="server", presence="online")
        deba_offline = _make_host(
            "host:deba",
            "deba",
            role="server",
            presence="offline",
            evidence=[{"signal": "arp_probe_failed_repeated", "strength": "strong", "sourceId": "local:network"}],
        )
        deba_icmp_only = _make_host(
            "host:deba",
            "deba",
            role="server",
            presence="offline",
            evidence=[{"signal": "icmp_timeout", "strength": "none", "sourceId": "local:network"}],
        )
        deba_unknown = _make_host("host:deba", "deba", role="server", presence="unknown")

        # Baseline
        evaluate_incidents(state, _make_snapshot(ts=_ts(0), hosts=[deba_up]), collector_pid=100, boot_id="b1")

        # Unknown and ICMP silence alone NEVER open host_unreachable even across 5 checks / 3 minutes
        for offset in (30, 60, 90, 120, 150):
            res_u = evaluate_incidents(state, _make_snapshot(ts=_ts(offset), hosts=[deba_unknown]), collector_pid=100, boot_id="b1")
            self.assertEqual(res_u["incidents"], [])
        for offset in (180, 210, 240, 270):
            res_i = evaluate_incidents(state, _make_snapshot(ts=_ts(offset), hosts=[deba_icmp_only]), collector_pid=100, boot_id="b1")
            self.assertEqual(res_i["incidents"], [])

        # 3 rapid checks over only 20s (< 60s min window) must NOT open yet
        evaluate_incidents(state, _make_snapshot(ts=_ts(300), hosts=[deba_offline]), collector_pid=100, boot_id="b1")
        evaluate_incidents(state, _make_snapshot(ts=_ts(310), hosts=[deba_offline]), collector_pid=100, boot_id="b1")
        res_fast = evaluate_incidents(state, _make_snapshot(ts=_ts(320), hosts=[deba_offline]), collector_pid=100, boot_id="b1")
        self.assertEqual(res_fast["incidents"], [])

        # Recovery before threshold clears pending silently (0 incidents, 0 recovery notes)
        res_clear = evaluate_incidents(state, _make_snapshot(ts=_ts(340), hosts=[deba_up]), collector_pid=100, boot_id="b1")
        self.assertEqual(res_clear["incidents"], [])
        self.assertEqual(res_clear["changes"], [])

        # Real outage: 3 consecutive confirmed checks over >= 60s (t=400, 430, 460)
        r1 = evaluate_incidents(state, _make_snapshot(ts=_ts(400), hosts=[deba_offline]), collector_pid=100, boot_id="b1")
        self.assertEqual(r1["incidents"], [])
        r2 = evaluate_incidents(state, _make_snapshot(ts=_ts(430), hosts=[deba_offline]), collector_pid=100, boot_id="b1")
        self.assertEqual(r2["incidents"], [])
        r3 = evaluate_incidents(state, _make_snapshot(ts=_ts(460), hosts=[deba_offline]), collector_pid=100, boot_id="b1")
        self.assertEqual(len(r3["incidents"]), 1)
        self.assertEqual(r3["incidents"][0]["kind"], "host_unreachable")
        self.assertEqual(r3["incidents"][0]["state"], "open")
        self.assertEqual(len(r3["notifications"]), 1)

        # Check 4 stays open with ZERO duplicate notifications
        r4 = evaluate_incidents(state, _make_snapshot(ts=_ts(490), hosts=[deba_offline]), collector_pid=100, boot_id="b1")
        self.assertEqual(len(r4["incidents"]), 1)
        self.assertEqual(r4["notifications"], [])

        # Recovery at t=580 (3 min after t=400) resolves and emits concise recovery note
        r5 = evaluate_incidents(state, _make_snapshot(ts=_ts(580), hosts=[deba_up]), collector_pid=100, boot_id="b1")
        self.assertEqual(r5["incidents"], [])
        self.assertEqual(len(r5["changes"]), 1)
        self.assertEqual(r5["changes"][0]["kind"], "recovered")
        self.assertEqual(r5["changes"][0]["summary"], "deba responding again · Interrupted for 3 min")

    def test_sleeping_personal_and_iot_devices_never_alarm(self) -> None:
        state = empty_incidents_state()
        ipad_up = _make_host(
            "host:ipad",
            "iPad (10)",
            role="personal",
            presence="online",
            ip="192.168.1.239",
            mac="0e:9e:a5:44:12:88",
            randomized_mac=True,
            badges=["randomized-mac"],
        )
        printer_up = _make_host(
            "host:printer",
            "HP DeskJet 3700 series",
            role="iot",
            presence="online",
            ip="192.168.1.57",
            mac="84:a9:3e:e9:9d:e7",
            badges=["iot"],
        )
        evaluate_incidents(state, _make_snapshot(ts=_ts(0), hosts=[ipad_up, printer_up]), collector_pid=100, boot_id="b1")

        ipad_sleep = dict(
            ipad_up,
            presence="offline",
            presenceEvidence=[{"signal": "capable_source_absent", "sourceId": "local:network"}],
        )
        printer_sleep = dict(
            printer_up,
            presence="offline",
            presenceEvidence=[{"signal": "capable_source_absent", "sourceId": "local:network"}],
        )
        # 5 checks over 5 minutes -> ZERO incidents, ZERO notifications, ZERO flapping
        for i in range(1, 6):
            res = evaluate_incidents(
                state,
                _make_snapshot(ts=_ts(i * 60), hosts=[ipad_sleep, printer_sleep]),
                collector_pid=100,
                boot_id="b1",
            )
            self.assertEqual(res["incidents"], [])
            self.assertEqual(res["notifications"], [])
            self.assertEqual(res["flappingSubjects"], {})

    def test_dns_anomalies_debounce_auto_resolve_and_resolver_recovery_duration(self) -> None:
        state = empty_incidents_state()
        resolvers_ok = [
            {"id": "resolver:192.168.1.7", "name": "suji", "address": "192.168.1.7", "hostId": "host:suji", "status": "ok", "sourceId": "local:dns"},
            {"id": "resolver:192.168.1.11", "name": "aka", "address": "192.168.1.11", "hostId": "host:aka", "status": "ok", "sourceId": "local:dns"},
        ]
        drift_diff = {
            "id": "diff:media.lan",
            "owner": "media.lan",
            "kind": "effective_drift",
            "severity": "warn",
            "summary": "suji answers 192.168.1.176 while aka returns NXDOMAIN",
            "resolvers": {
                "resolver:192.168.1.7": {"name": "suji", "answers": ["192.168.1.176"], "status": "ok"},
                "resolver:192.168.1.11": {"name": "aka", "answers": [], "status": "ok"},
            },
        }
        dangling_diff = {
            "id": "diff:oldbox.lan",
            "owner": "oldbox.lan",
            "kind": "dangling_a",
            "severity": "warn",
            "summary": "oldbox.lan points to 192.168.1.250 with no host owner",
        }
        cname_diff = {
            "id": "diff:bad.lan",
            "owner": "bad.lan",
            "kind": "cname_conflict",
            "severity": "error",
            "summary": "CNAME coexists with A record at bad.lan",
        }
        dangling_cname_diff = {
            "id": "diff:alias.lan",
            "owner": "alias.lan",
            "kind": "dangling_cname",
            "severity": "warn",
            "summary": "alias.lan points to missing target ghost.lan",
        }

        # Baseline
        evaluate_incidents(state, _make_snapshot(ts=_ts(0), resolvers=resolvers_ok), collector_pid=100, boot_id="b1")

        # Observation 1: pending -> NOT open yet
        r1 = evaluate_incidents(
            state,
            _make_snapshot(
                ts=_ts(30),
                resolvers=resolvers_ok,
                dns_diffs=[drift_diff, dangling_diff, cname_diff, dangling_cname_diff],
            ),
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(r1["incidents"], [])

        # Observation 2 (consistent, both resolvers healthy): ALL 4 open!
        r2 = evaluate_incidents(
            state,
            _make_snapshot(
                ts=_ts(60),
                resolvers=resolvers_ok,
                dns_diffs=[drift_diff, dangling_diff, cname_diff, dangling_cname_diff],
            ),
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(
            sorted(i["kind"] for i in r2["incidents"]),
            ["cname_conflict", "dns_dangling_a", "dns_dangling_cname", "dns_effective_drift"],
        )

        agreed = [dict(d, kind="agree", resolvers={
            rid: {"status": "ok", "answers": ["192.168.1.176"]} for rid in d.get("resolvers", {})
        }) for d in (drift_diff, dangling_diff, cname_diff, dangling_cname_diff)]
        # Clean check 1: still open (requires 2 consecutive clean checks to auto-resolve!)
        r3 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(90), resolvers=resolvers_ok, dns_diffs=agreed),
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(len(r3["incidents"]), 4)

        # Clean check 2: all 4 auto-resolve with recovery notes!
        r4 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(120), resolvers=resolvers_ok, dns_diffs=agreed),
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(r4["incidents"], [])
        self.assertEqual(len([c for c in r4["changes"] if c["kind"] == "recovered"]), 4)

        # Direct resolver timeout on aka (while backing coverage is ok) -> resolver_unreachable
        resolvers_aka_down = [
            resolvers_ok[0],
            dict(resolvers_ok[1], status="unreachable", accessible=False),
        ]
        # Check 1 (t=200): pending; also suppresses dns_effective_drift since aka is unhealthy!
        rr1 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(200), resolvers=resolvers_aka_down, dns_diffs=[drift_diff]),
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(rr1["incidents"], [])
        # Check 2 (t=230): resolver_unreachable opens, dns_effective_drift still suppressed!
        rr2 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(230), resolvers=resolvers_aka_down, dns_diffs=[drift_diff]),
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual([i["kind"] for i in rr2["incidents"]], ["resolver_unreachable"])
        self.assertEqual(rr2["incidents"][0]["title"], "aka did not respond")

        # aka responds again at t=350 (clean 1) and t=380 (clean 2 -> 3 min after t=200)
        rr3 = evaluate_incidents(state, _make_snapshot(ts=_ts(350), resolvers=resolvers_ok), collector_pid=100, boot_id="b1")
        self.assertEqual(len(rr3["incidents"]), 1)
        rr4 = evaluate_incidents(state, _make_snapshot(ts=_ts(380), resolvers=resolvers_ok), collector_pid=100, boot_id="b1")
        self.assertEqual(rr4["incidents"], [])
        aka_rec = next(c for c in rr4["changes"] if c["kind"] == "recovered" and c["displayName"] == "aka")
        self.assertEqual(aka_rec["summary"], "aka responding again · Interrupted for 3 min")

    def test_baseline_aware_link_degradation_native_100m_clean_and_1000m_to_100m_alerts(self) -> None:
        state = empty_incidents_state()
        hosts = [
            _make_host("host:iot100", "esp-sensor", role="iot", ip="192.168.1.90", mac="44:bd:8d:78:e1:88"),
            _make_host("host:deba", "deba", role="server", ip="192.168.1.176", mac="18:c0:4d:69:2e:a6"),
            _make_host("host:laptop", "kiritsuke", role="workstation", ip="192.168.1.64", mac="8c:3b:4a:5b:1a:04"),
        ]

        def _ifaces(deba_speed: float, wifi_speed: float = 866.7) -> list[dict]:
            return [
                {
                    "id": "if:iot100",
                    "hostId": "host:iot100",
                    "name": "eth0",
                    "operstate": "up",
                    "isVirtual": False,
                    "isWireless": False,
                    "linkSpeedMbit": 100.0,
                    "sourceId": "local:network",
                },
                {
                    "id": "if:deba",
                    "hostId": "host:deba",
                    "name": "enp3s0",
                    "operstate": "up",
                    "isVirtual": False,
                    "isWireless": False,
                    "linkSpeedMbit": deba_speed,
                    "sourceId": "local:network",
                },
                {
                    "id": "if:wifi",
                    "hostId": "host:laptop",
                    "name": "wlp2s0",
                    "operstate": "up",
                    "isVirtual": False,
                    "isWireless": True,
                    "linkSpeedMbit": wifi_speed,
                    "sourceId": "local:network",
                },
            ]

        # Learn baselines over 3 healthy passes (baseline pass 0 + passes 1 & 2)
        for i, wifi_spd in enumerate((866.7, 433.3, 144.4)):
            res = evaluate_incidents(
                state,
                _make_snapshot(ts=_ts(i * 30), hosts=hosts, interfaces=_ifaces(1000.0, wifi_spd)),
                collector_pid=100,
                boot_id="b1",
            )
            self.assertEqual(res["incidents"], [])

        self.assertEqual(state["linkBaselines"]["if:iot100"]["baselineMbit"], 100.0)
        self.assertEqual(state["linkBaselines"]["if:deba"]["baselineMbit"], 1000.0)

        # Native 100 Mbit/s IoT hardware stays 100% clean across more passes;
        # deba drops 1000 -> 100 (bad cable): check 1 pending, check 2 opens link_degraded!
        r_drop1 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(90), hosts=hosts, interfaces=_ifaces(100.0, 72.2)),
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(r_drop1["incidents"], [])

        r_drop2 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(120), hosts=hosts, interfaces=_ifaces(100.0, 54.0)),
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(len(r_drop2["incidents"]), 1)
        inc = r_drop2["incidents"][0]
        self.assertEqual(inc["kind"], "link_degraded")
        self.assertEqual(inc["subjects"], ["host:deba", "if:deba"])
        self.assertEqual(inc["detail"], "100 Mbit/s · normally 1 Gbit/s")
        # Confirm iot100 and wifi were NEVER flagged
        self.assertNotIn("host:iot100", inc["subjects"])
        self.assertNotIn("host:laptop", inc["subjects"])

        # Cable fixed -> 1000 Mbit/s for 2 consecutive checks resolves link_degraded
        evaluate_incidents(state, _make_snapshot(ts=_ts(150), hosts=hosts, interfaces=_ifaces(1000.0)), collector_pid=100, boot_id="b1")
        r_fixed = evaluate_incidents(state, _make_snapshot(ts=_ts(180), hosts=hosts, interfaces=_ifaces(1000.0)), collector_pid=100, boot_id="b1")
        self.assertEqual(r_fixed["incidents"], [])
        self.assertTrue(any(c["kind"] == "recovered" and "link restored" in c["summary"] for c in r_fixed["changes"]))

        # Hardware upgrade 1000 -> 2500 Mbit/s over 3 samples promotes baseline cleanly,
        # then dropping 2500 -> 1000 flags "1 Gbit/s · normally 2.5 Gbit/s"
        for t_off in (210, 240, 270):
            r_up = evaluate_incidents(state, _make_snapshot(ts=_ts(t_off), hosts=hosts, interfaces=_ifaces(2500.0)), collector_pid=100, boot_id="b1")
            self.assertEqual(r_up["incidents"], [])
        self.assertEqual(state["linkBaselines"]["if:deba"]["baselineMbit"], 2500.0)
        evaluate_incidents(state, _make_snapshot(ts=_ts(300), hosts=hosts, interfaces=_ifaces(1000.0)), collector_pid=100, boot_id="b1")
        r_2500_drop = evaluate_incidents(state, _make_snapshot(ts=_ts(330), hosts=hosts, interfaces=_ifaces(1000.0)), collector_pid=100, boot_id="b1")
        self.assertEqual(len(r_2500_drop["incidents"]), 1)
        self.assertEqual(r_2500_drop["incidents"][0]["detail"], "1 Gbit/s · normally 2.5 Gbit/s")

    def test_proxy_route_failed_and_proxy_no_route_debounce(self) -> None:
        state = empty_incidents_state()
        routes = [
            {
                "id": "route:git.lan",
                "hostPatterns": ["git.lan"],
                "backendHostIds": ["host:kiritsuke"],
                "sourceId": "caddy:yanagiba",
            }
        ]
        evaluate_incidents(state, _make_snapshot(ts=_ts(0), routes=routes), collector_pid=100, boot_id="b1")

        # Check 1: pending
        r1 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(30), routes=routes),
            proxy_probes={"route:git.lan": {"ms": 15.0, "code": 502}},
            proxy_anomalies=[{"kind": "proxy_no_route", "owner": "stale.lan", "sourceId": "caddy:yanagiba"}],
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(r1["incidents"], [])

        # Check 2: opens both debounced proxy incidents
        r2 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(60), routes=routes),
            proxy_probes={"route:git.lan": {"ms": 18.0, "code": 502}},
            proxy_anomalies=[{"kind": "proxy_no_route", "owner": "stale.lan", "sourceId": "caddy:yanagiba"}],
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(sorted(i["kind"] for i in r2["incidents"]), ["proxy_no_route", "proxy_route_failed"])
        failed_inc = next(i for i in r2["incidents"] if i["kind"] == "proxy_route_failed")
        self.assertIn("HTTPS 502", failed_inc["title"])

        # Successful probe and a matching observed route confirm both recoveries.
        routes.append({"id": "route:stale", "hostPatterns": ["stale.lan"], "sourceId": "caddy:yanagiba"})
        evaluate_incidents(state, _make_snapshot(ts=_ts(90), routes=routes), proxy_probes={"route:git.lan": {"ms": 8.0, "code": 200}}, collector_pid=100, boot_id="b1")
        r4 = evaluate_incidents(state, _make_snapshot(ts=_ts(120), routes=routes), proxy_probes={"route:git.lan": {"ms": 8.0, "code": 200}}, collector_pid=100, boot_id="b1")
        self.assertEqual(r4["incidents"], [])

    def test_flap_suppression_marks_flapping_and_stops_notification_spam(self) -> None:
        state = empty_incidents_state()
        policy = IncidentPolicy(flap_threshold=4, notification_cooldown_sec=60.0)
        up = _make_host("host:flaky", "flaky", role="server", presence="online")
        down = _make_host(
            "host:flaky",
            "flaky",
            role="server",
            presence="offline",
            evidence=[{"signal": "arp_probe_failed_repeated", "sourceId": "local:network"}],
        )

        # Baseline
        evaluate_incidents(state, _make_snapshot(ts=_ts(0), hosts=[up]), policy=policy, collector_pid=100, boot_id="b1")

        # 4 transitions within 1 hour: down(1) -> up(2) -> down(3) -> up(4)
        evaluate_incidents(state, _make_snapshot(ts=_ts(30), hosts=[down]), policy=policy, collector_pid=100, boot_id="b1")
        evaluate_incidents(state, _make_snapshot(ts=_ts(60), hosts=[up]), policy=policy, collector_pid=100, boot_id="b1")
        evaluate_incidents(state, _make_snapshot(ts=_ts(90), hosts=[down]), policy=policy, collector_pid=100, boot_id="b1")
        res_flap = evaluate_incidents(state, _make_snapshot(ts=_ts(120), hosts=[up]), policy=policy, collector_pid=100, boot_id="b1")

        self.assertIn("host:flaky", res_flap["flappingSubjects"])
        self.assertEqual(res_flap["flappingSubjects"]["host:flaky"]["flapCount"], 4)
        self.assertEqual([i["kind"] for i in res_flap["incidents"]], ["flapping"])
        self.assertEqual(res_flap["notifications"], [])

        # Subsequent full outage on this flapping host opens with flapping=True and ZERO notifications!
        evaluate_incidents(state, _make_snapshot(ts=_ts(200), hosts=[down]), policy=policy, collector_pid=100, boot_id="b1")
        evaluate_incidents(state, _make_snapshot(ts=_ts(230), hosts=[down]), policy=policy, collector_pid=100, boot_id="b1")
        res_down = evaluate_incidents(state, _make_snapshot(ts=_ts(260), hosts=[down]), policy=policy, collector_pid=100, boot_id="b1")
        self.assertEqual(len(res_down["incidents"]), 1)
        self.assertEqual(res_down["incidents"][0]["kind"], "host_unreachable")
        self.assertTrue(res_down["incidents"][0]["flapping"])
        self.assertEqual(res_down["notifications"], [])

        # Recover and stay stable past the 1-hour rolling window -> flapping clears cleanly
        evaluate_incidents(state, _make_snapshot(ts=_ts(290), hosts=[up]), policy=policy, collector_pid=100, boot_id="b1")
        res_calm = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(290 + 3700), hosts=[up]),
            policy=policy,
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(res_calm["flappingSubjects"], {})
        self.assertEqual(res_calm["incidents"], [])

    def test_muted_host_stays_visible_in_ui_excluded_from_bar_alarms_and_notifications(self) -> None:
        state = empty_incidents_state()
        mute_subject(state, "host:petty")
        petty_up = _make_host("host:petty", "petty", role="server", presence="online")
        petty_down = _make_host(
            "host:petty",
            "petty",
            role="server",
            presence="offline",
            evidence=[{"signal": "arp_probe_failed_repeated", "sourceId": "local:network"}],
        )

        evaluate_incidents(state, _make_snapshot(ts=_ts(0), hosts=[petty_up]), collector_pid=100, boot_id="b1")
        evaluate_incidents(state, _make_snapshot(ts=_ts(30), hosts=[petty_down]), collector_pid=100, boot_id="b1")
        evaluate_incidents(state, _make_snapshot(ts=_ts(60), hosts=[petty_down]), collector_pid=100, boot_id="b1")
        res = evaluate_incidents(state, _make_snapshot(ts=_ts(90), hosts=[petty_down]), collector_pid=100, boot_id="b1")

        # Stays visible in incidents[] with state="muted" & muted=True
        self.assertEqual(len(res["incidents"]), 1)
        self.assertEqual(res["incidents"][0]["state"], "muted")
        self.assertTrue(res["incidents"][0]["muted"])
        # Excluded from bar alarms & desktop notifications
        self.assertEqual(bar_alarm_incidents(res["incidents"]), [])
        self.assertEqual(res["notifications"], [])

        summary = res["summary"]
        self.assertEqual(summary["hostsOffline"], 1)
        self.assertEqual(summary["hostsAttention"], 0)
        self.assertEqual(summary["incidentsCount"], 0)
        self.assertEqual(summary["overallStatus"], "healthy")

        # Unmuting restores open alarm state on next pass
        unmute_subject(state, "host:petty")
        res_unmuted = evaluate_incidents(state, _make_snapshot(ts=_ts(120), hosts=[petty_down]), collector_pid=100, boot_id="b1")
        self.assertEqual(res_unmuted["incidents"][0]["state"], "open")
        self.assertEqual(len(bar_alarm_incidents(res_unmuted["incidents"])), 1)
        self.assertEqual(len(res_unmuted["notifications"]), 1)

    def test_change_memory_new_arrival_and_dns_record_changed_with_expiry_and_ack(self) -> None:
        state = empty_incidents_state()
        deba = _make_host("host:deba", "deba", ip="192.168.1.176", mac="18:c0:4d:69:2e:a6")
        speaker = _make_host(
            "host:speaker",
            "Living Room Speaker",
            role="iot",
            ip="192.168.1.161",
            mac="00:0e:58:c6:6a:c6",
        )
        rec_old = [
            {"id": "r1", "owner": "git.lan", "type": "A", "value": "192.168.1.20", "enabled": True, "sourceId": "pihole:suji"},
            {"id": "r2", "owner": "git.lan", "type": "A", "value": "192.168.1.20", "enabled": True, "sourceId": "pihole:aka"},
        ]
        rec_new = [
            {"id": "r1", "owner": "git.lan", "type": "A", "value": "192.168.1.24", "enabled": True, "sourceId": "pihole:suji"},
            {"id": "r2", "owner": "git.lan", "type": "A", "value": "192.168.1.24", "enabled": True, "sourceId": "pihole:aka"},
        ]

        # Baseline: deba + git.lan -> 192.168.1.20
        evaluate_incidents(state, _make_snapshot(ts=_ts(0), hosts=[deba], records=rec_old), collector_pid=100, boot_id="b1")

        # Pass 2 (t=30): speaker sighted #1 (not yet confirmed), git.lan mutates 192.168.1.20 -> 192.168.1.24
        r2 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(30), hosts=[deba, speaker], records=rec_new),
            collector_pid=100,
            boot_id="b1",
        )
        # Single sighting does not emit new_arrival yet
        self.assertFalse(any(c["kind"] == "new_arrival" for c in r2["changes"]))
        # DNS record change remembered & deduplicated across suji+aka!
        dns_changes = [c for c in r2["changes"] if c["kind"] == "dns_record_changed"]
        self.assertEqual(len(dns_changes), 1)
        self.assertEqual(dns_changes[0]["owner"], "git.lan")
        self.assertEqual(dns_changes[0]["previous"], "192.168.1.20")
        self.assertEqual(dns_changes[0]["current"], "192.168.1.24")
        self.assertEqual(dns_changes[0]["summary"], "git.lan: 192.168.1.20 -> 192.168.1.24")

        # Pass 3 (t=60): speaker sighted #2 -> new_arrival confirmed + 1 notification!
        r3 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(60), hosts=[deba, speaker], records=rec_new),
            collector_pid=100,
            boot_id="b1",
        )
        arrivals = [c for c in r3["changes"] if c["kind"] == "new_arrival"]
        self.assertEqual(len(arrivals), 1)
        self.assertEqual(arrivals[0]["displayName"], "Living Room Speaker")
        self.assertEqual(arrivals[0]["summary"], "Living Room Speaker · New")
        self.assertEqual(len(r3["notifications"]), 1)

        # Pass 4 (t=90): arrival & dns change persist without re-notifying
        r4 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(90), hosts=[deba, speaker], records=rec_new),
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(r4["notifications"], [])
        self.assertTrue(any(c["kind"] == "new_arrival" for c in r4["changes"]))
        self.assertTrue(any(c["kind"] == "dns_record_changed" for c in r4["changes"]))

        # Acknowledge / adopt clears new_arrival immediately and permanently
        self.assertTrue(acknowledge_arrival(state, "host:speaker"))
        r5 = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(120), hosts=[deba, speaker], records=rec_new),
            collector_pid=100,
            boot_id="b1",
        )
        self.assertFalse(any(c["kind"] == "new_arrival" for c in r5["changes"]))
        self.assertTrue(any(c["kind"] == "dns_record_changed" for c in r5["changes"]))

        # After 24h expiry window, dns_record_changed expires cleanly
        r_exp = evaluate_incidents(
            state,
            _make_snapshot(ts=_ts(25 * 3600), hosts=[deba, speaker], records=rec_new),
            collector_pid=100,
            boot_id="b1",
        )
        self.assertEqual(r_exp["changes"], [])

    def test_both_stores_reject_unsafe_paths_before_any_side_effect(self):
        with tempfile.TemporaryDirectory() as tmp:
            plugin = Path(tmp) / "watched"
            plugin.mkdir()
            outside = Path(tmp) / "external"
            outside.write_text("broken")
            link = plugin / "outgoing"
            link.symlink_to(outside)
            corrupt = plugin / "broken"
            corrupt.write_text("broken")
            incoming = Path(tmp) / "incoming"
            incoming.symlink_to(plugin)
            with mock.patch.object(plugin_paths, "plugin_config_dir", return_value=plugin), \
                    mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(plugin)}):
                for save, load, state in (
                    (save_incidents_state, load_incidents_state, empty_incidents_state()),
                    (save_history_v3, load_history_v3, empty_history_v3()),
                ):
                    for path in (None, link, corrupt, incoming / "broken"):
                        with self.subTest(writer=save.__name__, path=path):
                            with self.assertRaises(ValueError):
                                save(state, path)
                            with self.assertRaises(ValueError):
                                load(path)
                    self.assertTrue(link.is_symlink())
                    self.assertEqual(set(plugin.iterdir()), {link, corrupt})
                    self.assertEqual(outside.read_text(), "broken")
                    self.assertEqual(corrupt.read_text(), "broken")

    def test_invalid_persisted_incident_entries_are_discarded(self):
        state = empty_incidents_state()
        evaluate_incidents(state, _make_snapshot(ts=_ts()))
        state.update(lastPid="bad", lastCadenceSec={}, networkScope={"subnets": [[]]},
                     trackers={"bad": {"state": "open", "cleanStreak": "bad"}},
                     knownHosts={"host:a": {"sightings": []}}, knownDnsRecords={"a": [1]},
                     linkBaselines={"if:1": {"upgradeStreak": {}}})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state"
            path.write_text(json.dumps(state))
            clean = load_incidents_state(path)
        self.assertIsNone(clean["lastPid"])
        self.assertEqual(clean["lastCadenceSec"], 30)
        for field in ("trackers", "knownHosts", "knownDnsRecords", "linkBaselines"):
            self.assertEqual(clean[field], {})
        self.assertFalse(evaluate_incidents(clean, _make_snapshot(ts=_ts(30)))["restartDetected"])

    def test_state_atomic_persistence_plugin_refusal_dispatch_and_snapshot_v3_validation(self) -> None:
        state = empty_incidents_state()
        deba_up = _make_host("host:deba", "deba", role="server", presence="online")
        deba_down = _make_host(
            "host:deba",
            "deba",
            role="server",
            presence="offline",
            evidence=[{"signal": "arp_probe_failed_repeated", "sourceId": "local:network"}],
        )
        evaluate_incidents(state, _make_snapshot(ts=_ts(0), hosts=[deba_up]), collector_pid=100, boot_id="b1")
        evaluate_incidents(state, _make_snapshot(ts=_ts(30), hosts=[deba_down]), collector_pid=100, boot_id="b1")
        evaluate_incidents(state, _make_snapshot(ts=_ts(60), hosts=[deba_down]), collector_pid=100, boot_id="b1")
        res = evaluate_incidents(state, _make_snapshot(ts=_ts(90), hosts=[deba_down]), collector_pid=100, boot_id="b1")

        # Validate nested incident references against an actual canonical host.
        batch = ObservationBatch(
            source_id="local:network", provider_kind="network", started_at=_ts(), finished_at=_ts(), status="ok",
            observations=(NeighborObservation(ip="192.168.1.20", mac=deba_up["primaryMac"], interface="eth0",
                                              states=("REACHABLE",), source_id="local:network", observed_at=_ts()),),
        )
        canonical = build_snapshot_v3([batch], collected_at=_ts())
        hid = canonical["hosts"][0]["id"]
        canonical_state = empty_incidents_state()
        evaluate_incidents(canonical_state, canonical)
        for t in (30, 60, 90):
            result = evaluate_incidents(canonical_state, dict(canonical, hosts=[dict(deba_down, id=hid)]), now=_ts(t))
        snap = build_snapshot_v3([batch], collected_at=_ts(90), incidents=result["incidents"])
        self.assertEqual(validate_snapshot_v3(snap), [])
        self.assertEqual(snap["incidents"][0]["subjects"], [hid])
        self.assertEqual(snap["incidents"][0]["checksConfirmed"], 3)

        # Dispatch helper forwards cleanly to injected sender
        sent: list[tuple[str, str]] = []
        count = dispatch_notifications(res["notifications"], sender=lambda t, b: sent.append((t, b)))
        self.assertEqual(count, 1)
        self.assertIn("deba unreachable", sent[0][0])

        # Refuse writing inside plugin directory
        with self.assertRaises(ValueError):
            save_incidents_state(state, plugin_paths.plugin_config_dir() / "incidents-v3.json")

        # Atomic persistence & reload + XDG_STATE_HOME path verification
        with tempfile.TemporaryDirectory() as tmpdir:
            with mock.patch.dict(os.environ, {"XDG_STATE_HOME": tmpdir}):
                self.assertEqual(default_incidents_state_path(), Path(tmpdir) / "lanarchy" / "incidents-v3.json")

            path = Path(tmpdir) / "incidents-v3.json"
            save_incidents_state(state, path)
            reloaded = load_incidents_state(path)
            self.assertEqual(reloaded["baselinedAt"], _ts(0))
            self.assertIn("inc:host_unreachable:host:deba", reloaded["trackers"])

            # Corrupt file recovers safely
            path.write_text("not-json", encoding="utf-8")
            clean = load_incidents_state(path)
            self.assertIsNone(clean["baselinedAt"])

        # Duration formatting sanity
        self.assertEqual(format_duration(45), "45 sec")
        self.assertEqual(format_duration(180), "3 min")
        self.assertEqual(format_duration(3600), "1 hr")
        self.assertEqual(format_duration(4320), "1 hr 12 min")
        self.assertEqual(format_duration(90000), "1 d 1 hr")


class TestReviewRegressions(unittest.TestCase):
    def setUp(self):
        self.state = empty_incidents_state()
        self.host = _make_host("host:123456789abc", "edge")
        self.link = {"id": "if:1", "hostId": self.host["id"], "sourceId": "local:network",
                     "linkSpeedMbit": 1000, "expectedSpeedMbit": 1000}
        self.route = {"id": "route:1", "proxyHostId": self.host["id"], "sourceId": "caddy:yanagiba",
                      "backendHostIds": ["host:abcdef123456"]}
        self.resolver = {"id": "resolver:a", "hostId": self.host["id"], "sourceId": "pihole:suji", "status": "ok"}
        self.drift = {"id": "diff:x", "kind": "effective_drift", "owner": "x.lan",
                      "resolvers": {"resolver:a": {"status": "ok", "answers": ["1.2.3.4"]},
                                    "resolver:b": {"status": "ok", "answers": []}}}
        self.agree = dict(self.drift, kind="agree", resolvers={
            key: {"status": "ok", "answers": []} for key in self.drift["resolvers"]
        })
        self.tick(0, hosts=[self.host], interfaces=[self.link])

    def tick(self, seconds, *, policy=IncidentPolicy(), down=(), **kwargs):
        snap = _make_snapshot(ts=_ts(seconds))
        for coverage in snap["coverage"]:
            if coverage["sourceId"] in down:
                coverage["status"] = "unreachable"
        for field in list(kwargs):
            if field in snap or field == "incidents":
                snap[field] = kwargs.pop(field)
        return evaluate_incidents(self.state, snap, policy=policy, **kwargs)

    def test_missing_or_incomplete_checks_cannot_resolve_or_bridge_clean_streaks(self):
        for t in (30, 60):
            self.tick(t, routes=[dict(self.route, httpCode=502)], dnsDiffs=[self.drift])
        timeout = dict(self.agree, resolvers=dict(self.agree["resolvers"], **{"resolver:b": {"status": "timeout"}}))
        partial = dict(self.agree, resolvers={"resolver:a": {"status": "ok"}})
        for i, diffs in enumerate(([timeout], [timeout], [], [], [partial], [partial], [self.agree], [], [self.agree])):
            code = 200 if i in (6, 8) else None
            result = self.tick(90 + i * 30, routes=[dict(self.route, httpCode=code)], dnsDiffs=diffs)
            self.assertEqual(len(result["incidents"]), 2)
            self.assertEqual(result["changes"], [])
        recovered = self.tick(360, routes=[dict(self.route, httpCode=200)], dnsDiffs=[self.agree])
        self.assertEqual(recovered["incidents"], [])
        self.assertEqual(len(recovered["changes"]), 2)

    def test_outages_only_gate_dependent_providers_and_hide_open_trackers(self):
        bad = dict(self.route, httpCode=502)
        other = dict(bad, id="route:other", sourceId="caddy:other")
        for t in (30, 60):
            snap = _make_snapshot(ts=_ts(t), routes=[bad, other])
            snap["coverage"].append({"providerKind": "proxy", "sourceId": "caddy:other", "status": "unreachable"})
            result = evaluate_incidents(self.state, snap)
        self.assertEqual({i["id"] for i in result["incidents"]},
                         {"inc:source_degraded:caddy:other", "inc:proxy_route_failed:route:1"})
        for t in (90, 120):
            result = self.tick(t, down={"caddy:yanagiba"}, routes=[dict(self.route, httpCode=200)])
            # Missing coverage for the other provider cannot resolve its outage.
            self.assertEqual([i["kind"] for i in result["incidents"]], ["source_degraded"] * 2)
            self.assertEqual(result["changes"], [])
        result = self.tick(150, routes=[bad])
        route = next(i for i in result["incidents"] if i["kind"] == "proxy_route_failed")
        self.assertEqual(route["firstSeen"], _ts(30))
        self.assertEqual(result["notifications"], [])

    def test_network_outage_breaks_pending_streaks_and_suppresses_link_and_host(self):
        down = dict(self.host, presence="offline")
        slow = dict(self.link, linkSpeedMbit=100)
        for t in (30, 60):
            self.tick(t, hosts=[down])
        for t in (90, 120):
            result = self.tick(t, hosts=[down], interfaces=[slow], down={"local:network"})
            self.assertEqual([i["kind"] for i in result["incidents"]], ["source_degraded"])
        self.assertEqual(self.tick(150, hosts=[down], interfaces=[slow])["incidents"], [])
        self.tick(180, hosts=[down], interfaces=[slow])
        result = self.tick(210, hosts=[down], interfaces=[slow])
        self.assertEqual({i["kind"] for i in result["incidents"]}, {"host_unreachable", "link_degraded"})
        result = self.tick(240, down={"local:network"})
        self.assertEqual([i["kind"] for i in result["incidents"]], ["source_degraded"])

    def test_outage_hides_open_resolver_and_drift_without_recovering_them(self):
        for t in (30, 60):
            self.tick(t, resolvers=[self.resolver], dnsDiffs=[self.drift])
        for t in (90, 120):
            self.tick(t, resolvers=[dict(self.resolver, status="timeout")])
        self.assertEqual(len(self.state["trackers"]), 2)
        for t in (150, 180):
            result = self.tick(t, down={"pihole:suji"}, resolvers=[self.resolver], dnsDiffs=[self.agree])
            self.assertEqual([i["kind"] for i in result["incidents"]], ["source_degraded"])
            self.assertEqual(result["changes"], [])

    def test_restart_breaks_recovery_learning_and_upgrade_streaks(self):
        learning = {"id": "if:new", "linkSpeedMbit": 100}
        upgrade = dict(self.link, linkSpeedMbit=2500)
        for t in (30, 60):
            self.tick(t, routes=[dict(self.route, httpCode=502)])
        for t in (75, 90):
            self.tick(t, routes=[dict(self.route, httpCode=502 if t == 75 else 200)], interfaces=[learning, upgrade])
        result = self.tick(600, routes=[dict(self.route, httpCode=200)], interfaces=[learning, upgrade])
        self.assertTrue(result["restartDetected"])
        self.assertEqual(result["incidents"][0]["kind"], "proxy_route_failed")
        self.assertEqual(result["changes"], [])
        self.assertEqual(self.state["transitions"]["route:1"], [_ts(60)])
        self.assertIsNone(self.state["linkBaselines"]["if:new"]["baselineMbit"])
        self.assertEqual(self.state["linkBaselines"]["if:1"]["baselineMbit"], 1000)

    def test_boundary_pass_never_records_open_or_resolve_transitions(self):
        policy = IncidentPolicy(proxy_fail_checks=1, proxy_resolve_checks=1, dns_fail_checks=1,
                                dns_resolve_checks=1, link_degraded_checks=1, link_resolve_checks=1)
        result = self.tick(30, restarted=True, policy=policy, routes=[dict(self.route, httpCode=502)],
                           interfaces=[dict(self.link, linkSpeedMbit=100)], dnsDiffs=[self.drift],
                           resolvers=[dict(self.resolver, id="resolver:c", status="timeout")])
        self.assertEqual(len(result["incidents"]), 4)
        self.assertEqual(self.state["transitions"], {})
        result = self.tick(60, restarted=True, policy=policy, routes=[dict(self.route, httpCode=200)],
                           interfaces=[self.link], dnsDiffs=[self.agree], resolvers=[dict(self.resolver, id="resolver:c")])
        self.assertEqual(result["incidents"], [])
        self.assertEqual(self.state["transitions"], {})

    def test_duplicates_advance_each_tracker_only_once_and_zero_disables_time_shortcut(self):
        policy = IncidentPolicy(dns_fail_checks=4, dns_fail_min_sec=0, proxy_fail_checks=4, proxy_fail_min_sec=0)
        for i in range(1, 5):
            result = self.tick(i * 30, policy=policy, dnsDiffs=[self.drift] * 4,
                               routes=[dict(self.route, httpCode=502)] * 4,
                               proxy_anomalies=[{"kind": "proxy_route_failed", "routeId": "route:1", "code": 502}])
            self.assertEqual(len(result["incidents"]), 2 if i == 4 else 0)
        result = self.tick(150, policy=policy, dnsDiffs=[self.agree] * 2, routes=[dict(self.route, httpCode=200)] * 2)
        self.assertEqual(len(result["incidents"]), 2)

    def test_flap_markers_keep_canonical_muted_host_after_recovery_and_reload(self):
        policy = IncidentPolicy(flap_threshold=2)
        mute_subject(self.state, self.host["id"])
        for t in (30, 60):
            result = self.tick(t, policy=policy, routes=[dict(self.route, httpCode=502)],
                               interfaces=[dict(self.link, linkSpeedMbit=100)],
                               resolvers=[dict(self.resolver, status="timeout")])
        self.assertEqual(result["notifications"], [])
        self.assertEqual(len(result["incidents"]), 3)
        for incident in result["incidents"]:
            self.assertEqual(incident["state"], "muted")
            self.assertIn(self.host["id"], incident["subjects"])
        with tempfile.TemporaryDirectory() as tmp:
            self.state = load_incidents_state(save_incidents_state(self.state, Path(tmp) / "state"))
        for t in (90, 120):
            result = self.tick(t, policy=policy, routes=[dict(self.route, httpCode=200)],
                               interfaces=[self.link], resolvers=[self.resolver])
        self.assertEqual(len(result["incidents"]), 3)
        for marker in result["incidents"]:
            self.assertEqual((marker["kind"], marker["state"]), ("flapping", "muted"))
            self.assertIn(self.host["id"], marker["subjects"])
        route = next(i for i in result["incidents"] if "route:1" in i["subjects"])
        self.assertIn("host:abcdef123456", route["subjects"])
        self.assertEqual(result["summary"]["overallStatus"], "healthy")

    def test_preference_mutes_offline_summary_even_before_opening(self):
        result = self.tick(30, hosts=[dict(self.host, presence="offline")],
                           host_preferences={self.host["id"]: {"muted": True}})
        self.assertEqual(result["summary"]["hostsOffline"], 1)
        self.assertEqual(result["summary"]["hostsAttention"], 0)
        self.assertEqual(result["summary"]["overallStatus"], "healthy")
        self.assertEqual(self.tick(60, hosts=[dict(self.host, presence="offline")])["summary"]["overallStatus"],
                         "degraded")

    def test_unknown_evidence_and_initial_icmp_silence_never_seed_flaps(self):
        self.state = empty_incidents_state()
        for i, signal in enumerate(("icmp_timeout", "unsupported", "unsupported", "unsupported")):
            result = self.tick(30 * i, hosts=[dict(self.host, presence="offline", presenceEvidence=[{"signal": signal}])])
            self.assertEqual(result["incidents"], [])
        self.tick(120, hosts=[self.host])
        self.assertEqual(self.state["transitions"], {})

    def test_full_hour_flap_count_is_not_truncated_at_64(self):
        for i in range(1, 71):
            result = self.tick(30 * i, hosts=[dict(self.host, presence="offline" if i % 2 else "online")])
        self.assertEqual(result["flappingSubjects"][self.host["id"]]["flapCount"], 70)

    def test_arrival_confirmation_is_stable_and_changes_expire_at_boundary(self):
        guest = _make_host("host:new", "guest", mac="00:11:22:33:44:55")
        for t in (30, 60, 90):
            result = self.tick(t, hosts=[guest])
        self.assertEqual(result["changes"][0]["ts"], _ts(60))
        self.assertEqual(self.tick(86430, hosts=[guest])["changes"], [])

    def test_distinct_dns_mutations_keep_each_sources_values(self):
        rows = [{"owner": "x.lan", "type": "A", "value": "1.2.3.4", "sourceId": s}
                for s in ("pihole:suji", "pihole:aka")]
        self.tick(30, records=rows)
        result = self.tick(60, records=[dict(rows[0], value="1.2.3.5"), dict(rows[1], value="1.2.3.6")])
        self.assertEqual({tuple(c["sourceIds"]): c["current"] for c in result["changes"]},
                         {("pihole:suji",): "1.2.3.5", ("pihole:aka",): "1.2.3.6"})
        self.assertEqual(self.tick(86460)["changes"], [])

    def test_snapshot_three_claimants_keep_phase_one_conflict_id_and_hosts(self):
        ts = _ts(30)
        batch = ObservationBatch(
            source_id="local:network", provider_kind="network", started_at=ts, finished_at=ts, status="ok",
            observations=tuple(
                NeighborObservation(ip="192.168.1.99", mac=f"00:11:22:33:44:0{i}", interface="eth0",
                                    states=("REACHABLE",), source_id="local:network", observed_at=ts)
                for i in range(3)
            ),
        )
        snapshot = build_snapshot_v3([batch], collected_at=ts)
        result = evaluate_incidents(self.state, snapshot)
        self.assertEqual(len(result["incidents"]), 1)
        conflict = result["incidents"][0]
        self.assertEqual(conflict["id"], snapshot["incidents"][0]["id"])
        self.assertEqual(conflict["subjects"], sorted(h["id"] for h in snapshot["hosts"]))
        self.assertEqual(result["summary"]["hostsAttention"], 3)
        self.assertEqual(result["summary"]["incidentsCount"], 1)

    def test_stale_resolver_and_partial_coverage_are_indeterminate(self):
        for t in (30, 60):
            self.tick(t, resolvers=[dict(self.resolver, status="timeout")])
        for t in (90, 120):
            result = self.tick(t, resolvers=[dict(self.resolver, fresh=False)])
            self.assertEqual(result["changes"], [])
        for t in (150, 180):
            snapshot = _make_snapshot(ts=_ts(t), resolvers=[self.resolver])
            for source in snapshot["coverage"]:
                if source["sourceId"] == self.resolver["sourceId"]:
                    source["status"] = "partial"
            result = evaluate_incidents(self.state, snapshot)
            self.assertEqual(result["changes"], [])
        self.assertIn("inc:resolver_unreachable:resolver:a", self.state["trackers"])

    def test_fixture_vocabulary_and_single_conflict_per_normalized_ip(self):
        self.assertEqual(snapshot_incident_kind("dns_effective_drift"), "SOURCE_DRIFT")
        self.assertEqual(snapshot_incident_kind("dns_dangling_a"), "DNS_DANGLING_A_AAAA")
        self.assertEqual(snapshot_incident_kind("proxy_route_failed"), "PROXY_ROUTE_FAILED")
        hosts = [_make_host(f"host:{i:012x}", "box", ip="fd00::1", mac=f"00:11:22:33:44:0{i}") for i in range(3)]
        rows = [{"id": "inc:conflict", "kind": "IP_CONFLICT", "severity": "error", "state": "open",
                 "subjects": ["ip:fd00:0::1", hosts[i]["id"]]} for i in range(2)]
        result = self.tick(30, hosts=hosts, incidents=rows)
        self.assertEqual(result["summary"]["incidentsCount"], 1)
        self.assertEqual(result["summary"]["hostsAttention"], 3)
        self.assertEqual(set(result["incidents"][0]["subjects"]), {h["id"] for h in hosts})
        self.assertEqual(len(result["incidents"][0]["macs"]), 3)
        canonical = dict(rows[0], subjects=[h["id"] for h in hosts])
        again = self.tick(60, hosts=hosts, incidents=[canonical, canonical])
        self.assertEqual(len(again["incidents"]), 1)
        self.assertEqual(again["incidents"][0]["subjects"], canonical["subjects"])
        self.assertEqual(again["incidents"][0]["id"], canonical["id"])


if __name__ == "__main__":
    unittest.main()
