"""Unit & regression tests for QML JS libraries:
- model/Format.js (honest byte-rate vs link-speed vs RTT formatting)
- model/Normalize.js (real Phase 1 Snapshot v3 demo fixture, offline/incident
  verdicts, invalid payload rejection, DNS agreement honesty, legacy v2)
- model/Search.js (canonical v3 aliases, wireless/wired, services, DNS diffs,
  discriminated ledger items including dangling oldbox.lan)
- ui/Contrast.js (programmatic WCAG 2.1 contrast verification across all 24
  installed Omarchy 4.6.1 themes)
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PHASE1_FIXTURE = REPO_ROOT.parent / "phase1/fixtures/snapshot_v3_demo.json"
if not PHASE1_FIXTURE.exists():
    PHASE1_FIXTURE = REPO_ROOT / "fixtures/snapshot_v3_demo.json"
OMARCHY_THEMES_DIR = Path("/usr/share/omarchy/themes")


def _run_js(script: str) -> dict:
    runtime = shutil.which("qjs") or shutil.which("node")
    if not runtime:
        raise unittest.SkipTest("Neither qjs nor node available to run JS unit tests")
    # The real fixture and imported libraries exceed Linux's per-argument limit.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "driver.js"
        path.write_text(script, encoding="utf-8")
        proc = subprocess.run([runtime, str(path)], capture_output=True, text=True)
        if proc.returncode:
            raise AssertionError(proc.stderr)
    return json.loads(proc.stdout.strip())


def _load_qml_js(rel_path: str) -> str:
    src = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
    return "\n".join(line for line in src.splitlines() if not line.strip().startswith(".pragma"))


def _print_result_js() -> str:
    return 'if (typeof console !== "undefined") console.log(JSON.stringify(result)); else print(JSON.stringify(result));\n'


def _parse_colors_toml(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r'^\s*([A-Za-z0-9_-]+)\s*=\s*["\']?(#[0-9A-Fa-f]{6})["\']?', line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


class TestModelJs(unittest.TestCase):
    def test_ledger_details(self) -> None:
        driver = _load_qml_js("inspector/Details.js") + """
const mac = "aa:bb:cc:dd:ee:ff"
const result = {
    gates: [{allowWake:true}, {primaryMac:mac}, {primaryMac:mac, supportsWol:true},
        {primaryMac:mac, allowWake:true, supportsWol:false},
        {primaryMac:mac, interfaces:[{mac, wolEnabled:true}]}].map(wakeAllowed),
    names: names({dnsNames:["Git.LAN"]}, [{owner:"git.lan"}, {owner:"lab.lan"}]),
    label: join(["UNIX?", "a".repeat(32), "server"]),
    proxy: route({hostPatterns:["git.lan"], tls:true, upstreams:[{dial:"host:3000"}]})
}
""" + _print_result_js()
        result = _run_js(driver)
        self.assertEqual(result["gates"], [False, False, False, False, True])
        self.assertEqual(result["names"], ["git.lan", "lab.lan"])
        self.assertEqual(result["label"], "server")
        self.assertIn("TLS", result["proxy"])
        self.assertIn("host:3000", result["proxy"])

    def test_format_units_and_stats(self) -> None:
        driver = _load_qml_js("model/Format.js") + """
const result = {
    bpsSmall: formatBytesPerSec(512),
    bpsKbDec: formatBytesPerSec(4320),
    bpsKb: formatBytesPerSec(24500),
    bpsMb: formatBytesPerSec(12500000),
    bpsNull: formatBytesPerSec(null),
    bpsNeg: formatBytesPerSec(-5),
    link100: formatLinkSpeed(100),
    link1g: formatLinkSpeed(1000),
    link25g: formatLinkSpeed(2500),
    linkZero: formatLinkSpeed(0),
    rttTiny: formatRtt(0.039),
    rttNorm: formatRtt(1.24),
    rttHigh: formatRtt(132.7),
    ageNow: formatRelativeAge(2),
    ageSec: formatRelativeAge(28),
    ageMin: formatRelativeAge(720),
    compactMin: formatCompactAge(720),
    medOdd: median([10, null, 2, 6]),
    medEven: median([1, 2, 4, 8]),
    minV: minValue([null, 3.5, 1.2, 8]),
    maxV: maxValue([null, 3.5, 1.2, 8]),
    ceilRtt: niceCeiling(6.2, 2),
    metricRate: formatMetric(14200, "rate"),
    metricRtt: formatMetric(1.2, "rtt")
};
""" + _print_result_js()
        out = _run_js(driver)
        self.assertEqual(out["bpsSmall"], "512 B/s")
        self.assertEqual(out["bpsKbDec"], "4.3 kB/s")
        self.assertEqual(out["bpsKb"], "25 kB/s")
        self.assertEqual(out["bpsMb"], "12.5 MB/s")
        self.assertEqual(out["bpsNull"], "")
        self.assertEqual(out["bpsNeg"], "")
        self.assertEqual(out["link100"], "100 Mbit/s")
        self.assertEqual(out["link1g"], "1 Gbit/s")
        self.assertEqual(out["link25g"], "2.5 Gbit/s")
        self.assertEqual(out["linkZero"], "")
        self.assertEqual(out["rttTiny"], "0.04 ms")
        self.assertEqual(out["rttNorm"], "1.2 ms")
        self.assertEqual(out["rttHigh"], "133 ms")
        self.assertEqual(out["ageNow"], "just now")
        self.assertEqual(out["ageSec"], "28s ago")
        self.assertEqual(out["ageMin"], "12m ago")
        self.assertEqual(out["compactMin"], "12m")
        self.assertEqual(out["medOdd"], 6)
        self.assertEqual(out["medEven"], 3)
        self.assertEqual(out["minV"], 1.2)
        self.assertEqual(out["maxV"], 8)
        self.assertEqual(out["ceilRtt"], 10)
        self.assertEqual(out["metricRate"], "14 kB/s")
        self.assertEqual(out["metricRtt"], "1.2 ms")

    def test_normalize_phase1_v3_demo_fixture(self) -> None:
        if not PHASE1_FIXTURE.is_file():
            self.skipTest(f"Phase 1 demo fixture not present at {PHASE1_FIXTURE}")
        fixture_json = json.dumps(PHASE1_FIXTURE.read_text(encoding="utf-8"))
        driver = (
            _load_qml_js("model/Normalize.js")
            + "\n"
            + _load_qml_js("model/Search.js")
            + f"""
const raw = {fixture_json};
const parsed = parseRawSnapshot(raw);
if (!parsed.ok) throw new Error("parseRawSnapshot failed: " + parsed.error);
const norm = parsed.normalized;

let joinedInterfaces = 0;
let joinedAddresses = 0;
let hostsWithRates = 0;
let hostsWithRtt = 0;
let objectObjectFound = false;

for (let i = 0; i < norm.hosts.length; i++) {{
    const h = norm.hosts[i];
    joinedInterfaces += h.interfaces.length;
    joinedAddresses += h.addresses.length;
    if (h.rxBytesPerSec !== null && h.txBytesPerSec !== null) hostsWithRates++;
    if (h.rttMs !== null) hostsWithRtt++;
    const strs = collectHostStrings(h, norm.recordsByHostId[h.id], norm.routesByHostId[h.id]);
    if (strs.join("\\n").indexOf("[object object]") !== -1) objectObjectFound = true;
}}
if (String(norm.meta.networkScopeLabel).indexOf("[object Object]") !== -1) objectObjectFound = true;

let rttSeriesCount = 0;
let byteRateSeriesCount = 0;
let timestampsPreserved = true;
for (const key in norm.history) {{
    const hs = norm.history[key];
    if (hs.rtt.length > 0) {{
        rttSeriesCount++;
        if (hs.rttTimestamps.length !== hs.rtt.length || !hs.rttTimestamps[0]) timestampsPreserved = false;
    }}
    if (hs.rxBytesPerSec.length > 0) {{
        byteRateSeriesCount++;
        if (hs.rateTimestamps.length !== hs.rxBytesPerSec.length || !hs.rateTimestamps[0]) timestampsPreserved = false;
    }}
}}

const attentionRows = buildLedgerEntries(
    norm.hosts, norm.records, norm.dnsDiffs, norm.routes,
    "", "attention",
    norm.recordsByHostId, norm.routesByHostId, norm.incidentsBySubjectId, norm.diffsByOwner
);
const oldboxSearch = buildLedgerEntries(
    norm.hosts, norm.records, norm.dnsDiffs, norm.routes,
    "oldbox.lan", "all",
    norm.recordsByHostId, norm.routesByHostId, norm.incidentsBySubjectId, norm.diffsByOwner
);
const wirelessSearch = filterHosts(norm.hosts, "wireless", "all", norm.recordsByHostId, norm.routesByHostId, norm.incidentsBySubjectId);
const mdnsSearch = filterHosts(norm.hosts, "_home-assistant._tcp", "all", norm.recordsByHostId, norm.routesByHostId, norm.incidentsBySubjectId);

const result = {{
    schemaVersion: norm.schemaVersion,
    hostCount: norm.hosts.length,
    summary: norm.summary,
    statuses: norm.hosts.map(h => h.status),
    allFields: JSON.stringify(norm).includes("[object Object]"),
    joinedInterfaces: joinedInterfaces,
    joinedAddresses: joinedAddresses,
    hostsWithRates: hostsWithRates,
    hostsWithRtt: hostsWithRtt,
    rttSeriesCount: rttSeriesCount,
    byteRateSeriesCount: byteRateSeriesCount,
    timestampsPreserved: timestampsPreserved,
    gatewayLabel: norm.gateway ? norm.gateway.label : null,
    gatewayIp: norm.gateway ? norm.gateway.ip : null,
    networkScopeLabel: norm.meta.networkScopeLabel,
    coverageKinds: norm.coverageList.map(c => c.providerKind),
    objectObjectFound: objectObjectFound,
    attentionRowIds: attentionRows.map(r => r.id),
    oldboxSearchIds: oldboxSearch.map(r => r.id),
    wirelessHostNames: wirelessSearch.map(h => h.displayName),
    mdnsHostNames: mdnsSearch.map(h => h.displayName)
}};
"""
            + _print_result_js()
        )
        out = _run_js(driver)
        self.assertFalse(out["allFields"])
        self.assertEqual(out["statuses"].count("reachable"), 7)
        self.assertEqual(out["statuses"].count("observed"), 6)
        for key, value in json.loads(PHASE1_FIXTURE.read_text())["summary"].items():
            self.assertEqual(out["summary"][key], value, key)
        self.assertEqual(out["summary"]["attentionCount"], 2)
        self.assertEqual(out["summary"]["status"], "attention")
        self.assertEqual(out["schemaVersion"], 3)
        self.assertEqual(out["hostCount"], 13)
        self.assertEqual(out["summary"]["hostCount"], 13)
        self.assertEqual(out["summary"]["reachableCount"], 7)
        self.assertEqual(out["summary"]["observedCount"], 6)
        self.assertEqual(out["summary"]["unknownCount"], 0)
        self.assertEqual(out["summary"]["downCount"], 0)
        self.assertEqual(out["summary"]["hostsAttention"], 2)
        self.assertEqual(out["summary"]["dnsRecordCount"], 20)
        self.assertEqual(out["summary"]["dnsDistinctOwners"], 11)
        self.assertEqual(out["summary"]["dnsDiffCount"], 2)
        self.assertEqual(out["summary"]["routeCount"], 3)
        self.assertEqual(out["summary"]["incidentCount"], 2)
        self.assertEqual(out["summary"]["resolverCount"], 2)
        self.assertEqual(out["summary"]["resolversHealthy"], 2)
        self.assertEqual(out["summary"]["overallStatus"], "attention")
        self.assertEqual(out["joinedInterfaces"], 14)
        self.assertEqual(out["joinedAddresses"], 15)
        self.assertEqual(out["hostsWithRates"], 3)
        self.assertEqual(out["hostsWithRtt"], 7)
        self.assertEqual(out["rttSeriesCount"], 7)
        self.assertEqual(out["byteRateSeriesCount"], 3)
        self.assertTrue(out["timestampsPreserved"])
        self.assertEqual(out["gatewayLabel"], "redUltra")
        self.assertEqual(out["gatewayIp"], "192.168.1.1")
        self.assertIn("192.168.1.0/24", out["networkScopeLabel"])
        self.assertEqual(out["coverageKinds"], ["network", "dns", "dns", "proxy"])
        self.assertFalse(out["objectObjectFound"])
        # Dangling oldbox.lan and drifted media.lan MUST be reachable in Attention & search!
        self.assertIn("diff:oldbox.lan", out["attentionRowIds"])
        self.assertIn("diff:media.lan", out["attentionRowIds"])
        self.assertIn("diff:oldbox.lan", out["oldboxSearchIds"])
        self.assertIn("kiritsuke", out["wirelessHostNames"])
        self.assertIn("homeassistant", out["mdnsHostNames"])

    def test_verdicts_and_invalid_payload_rejection(self) -> None:
        driver = _load_qml_js("model/Normalize.js") + """
const emptyObj = parseRawSnapshot("{}");
const futureVer = parseRawSnapshot(JSON.stringify({ schemaVersion: 99, meta: { schemaVersion: 99 }, hosts: [], summary: {} }));
const offlineSnap = parseRawSnapshot(JSON.stringify({
    schemaVersion: 3,
    meta: { schemaVersion: 3, revision: 1, collectedAt: "2026-12-21T15:00:00Z", cadenceSec: 30, networkScope: { name: "lan" } },
    coverage: [],
    hosts: [{ id: "host:down1", displayName: "nas", role: "server", presence: "offline", primaryIp: "192.168.1.50" }],
    interfaces: [],
    addresses: [],
    resolvers: [
        { id: "r1", name: "suji", address: "192.168.1.7", status: "ok", rttMs: 1.2, recordCount: 10 },
        { id: "r2", name: "aka", address: "192.168.1.11", status: "ok", rttMs: 1.5, recordCount: 10 }
    ],
    records: [{ id: "rec:1", owner: "nas.lan", type: "A", value: "192.168.1.50", hostId: "host:down1", enabled: true }],
    dnsDiffs: [],
    routes: [],
    edges: [],
    incidents: [],
    history: { windowHours: 24, rttSeries: {}, byteRateSeries: {} },
    summary: {
        hostsTotal: 1, hostsOnline: 0, hostsSeenRecently: 0, hostsUnknown: 0, hostsOffline: 1,
        hostsAttention: 1, dnsRecordsTotal: 1, dnsDiffCount: 0, routesTotal: 0, incidentsCount: 0,
        resolversHealthy: 2, resolversTotal: 2, overallStatus: "degraded"
    }
}));
const errorIncidentSnap = parseRawSnapshot(JSON.stringify({
    schemaVersion: 3,
    meta: { schemaVersion: 3, revision: 2, collectedAt: "2026-12-21T15:00:00Z", cadenceSec: 30, networkScope: { name: "lan" } },
    coverage: [],
    hosts: [{ id: "host:up1", displayName: "deba", role: "server", presence: "online", primaryIp: "192.168.1.176" }],
    interfaces: [],
    addresses: [],
    resolvers: [],
    records: [],
    dnsDiffs: [],
    routes: [],
    edges: [],
    incidents: [{
        id: "inc:1", kind: "IP_CONFLICT", severity: "error", state: "open",
        title: "IP conflict", subjects: ["host:up1"]
    }],
    history: { windowHours: 24, rttSeries: {}, byteRateSeries: {} },
    summary: {
        hostsTotal: 1, hostsOnline: 1, hostsSeenRecently: 0, hostsUnknown: 0, hostsOffline: 0,
        hostsAttention: 1, dnsRecordsTotal: 0, dnsDiffCount: 0, routesTotal: 0, incidentsCount: 1,
        resolversHealthy: 0, resolversTotal: 0, overallStatus: "degraded"
    }
}));

const result = {
    emptyOk: emptyObj.ok,
    futureOk: futureVer.ok,
    offlineStatus: offlineSnap.normalized.summary.overallStatus,
    offlineDownCount: offlineSnap.normalized.summary.downCount,
    offlineHasComparison: offlineSnap.normalized.summary.hasDnsComparison,
    incidentStatus: errorIncidentSnap.normalized.summary.overallStatus,
    incidentHostFlag: errorIncidentSnap.normalized.hosts[0].hasOpenIncident
};
""" + _print_result_js()
        out = _run_js(driver)
        self.assertFalse(out["emptyOk"], "Empty {} snapshot must be rejected")
        self.assertFalse(out["futureOk"], "Unknown future schemaVersion must be rejected")
        self.assertEqual(out["offlineStatus"], "degraded")
        self.assertEqual(out["offlineDownCount"], 1)
        self.assertFalse(out["offlineHasComparison"], "Empty dnsDiffs with no comparison source must not claim agreement")
        self.assertEqual(out["incidentStatus"], "degraded")
        self.assertTrue(out["incidentHostFlag"])

    def test_gaps_joins_and_comparison_evidence(self) -> None:
        driver = _load_qml_js("model/Normalize.js") + _load_qml_js("model/Search.js") + """
const snap = {
    schemaVersion: 3, meta: {schemaVersion: 3, collectedAt: "2026-12-21T15:00:00Z"},
    hosts: [{id: "h", presence: "online", lastSeen: "yesterday", presenceEvidence: [{signal:"arp"}],
             aliases: [{value:"printer"}], interfaceIds: ["i"], addressIds: ["a"]}],
    interfaces: [{id:"i", mac:"02:00:00:00:00:01", randomizedMac:true, isWireless:false,
                  vendor:"hidden", linkSpeedMbit:1000, rxBytesPerSec:0}],
    addresses: [{id:"a", ip:"fd00::2"}],
    coverage: [{sourceId:"dns:diff", providerKind:"dns", status:"ok", observationCount:0}],
    resolvers: [{id:"r", status:"ok", recordCount:null}],
    records: [{id:"one", owner:"printer.lan", hostId:null, value:"fd00::2"}],
    routes: [{id:"route", unresolved:"missing backend"}],
    externalEndpoints: [{id:"ext", originHostId:"h"}],
    history: {windowHours:6, rttSeries:{h:[{ts:"a",rttMs:4},{ts:"b",rttMs:null}]},
              byteRateSeries:{h:[{ts:"c",rxBytesPerSec:null,txBytesPerSec:0}]}},
    summary: {overallStatus:"degraded", hostsAttention:0, incidentsCount:3, dnsDiffCount:2}
};
const n = parseRawSnapshot(JSON.stringify(snap)).normalized;
const h = n.hosts[0];
const result = {
    history:n.history.h, last:h.rttMs, seen:h.lastSeen, signal:h.presenceEvidence[0].signal,
    matches:matchesHost(h,"printer wired fd00::2"), vendor:h.interfaces[0].vendor,
    speed:h.linkSpeedMbit, rx:h.rxBytesPerSec, count:n.resolvers[0].recordCount,
    recordHost:n.records[0].hostId, comparison:n.summary.hasDnsComparison,
    attention:n.summary.attentionCount, status:n.summary.status, route:n.routes[0].unresolved,
    endpoint:n.externalEndpoints[0].originHostId,
    answer:matchesDnsDiff({resolvers:{r:{answers:["fd00::3"]}}}, "fd00::3")
};
""" + _print_result_js()
        out = _run_js(driver)
        history = out.pop("history")
        self.assertEqual(history["windowHours"], 6)
        self.assertEqual(history["rtt"], [4, None])
        self.assertEqual(history["rttTimestamps"], ["a", "b"])
        self.assertEqual(history["rateTimestamps"], ["c"])
        self.assertEqual(history["rxBytesPerSec"], [None])
        self.assertEqual(history["txBytesPerSec"], [0])
        self.assertEqual(out, dict(last=4, seen="yesterday", signal="arp", matches=True, vendor="",
                                   speed=1000, rx=0, count=None, recordHost=None, comparison=False,
                                   attention=0, status="degraded", route="missing backend",
                                   endpoint="h", answer=True))

    def test_legacy_shape_and_version_rejection(self) -> None:
        driver = _load_qml_js("model/Normalize.js") + """
const legacy = {as_of:"2026-12-21T15:00:00Z", machines:[{id:"nas",status:"up"}]};
const result = {
    host:parseRawSnapshot(JSON.stringify(legacy)).normalized.hosts[0].status,
    explicit:parseRawSnapshot(JSON.stringify({...legacy,schemaVersion:2})).ok,
    rejected:[0,1,-1,4,"future",null].every(v => !parseRawSnapshot(JSON.stringify({...legacy,schemaVersion:v})).ok),
    conflict:parseRawSnapshot(JSON.stringify({...legacy,schemaVersion:4,meta:{schemaVersion:2}})).ok
};
""" + _print_result_js()
        self.assertEqual(_run_js(driver), dict(host="reachable", explicit=True, rejected=True, conflict=False))

    def test_wcag_contrast_across_all_24_omarchy_themes(self) -> None:
        if not OMARCHY_THEMES_DIR.is_dir():
            self.skipTest(f"Omarchy themes directory not present at {OMARCHY_THEMES_DIR}")
        themes = []
        for toml_path in sorted(OMARCHY_THEMES_DIR.glob("*/colors.toml")):
            palette = _parse_colors_toml(toml_path)
            if "background" in palette and "foreground" in palette:
                themes.append({
                    "name": toml_path.parent.name,
                    "paper": palette["background"],
                    "ink": palette["foreground"],
                    "accent": palette.get("accent", palette["foreground"]),
                })
        self.assertGreaterEqual(len(themes), 24, "Expected all 24 installed Omarchy 4.6.1 themes")

        driver = _load_qml_js("ui/Contrast.js") + f"""
const themes = {json.dumps(themes)};
const failures = [];
for (let i = 0; i < themes.length; i++) {{
    const t = themes[i];
    const selectedFill = withAlpha(t.ink, 0.18);
    const selectedSurface = compositeOver(selectedFill, t.paper);
    const p = buildPalette(t.paper, t.ink, t.accent, selectedFill);
    const checks = [
        ["secondary", p.secondary, t.paper, 4.5],
        ["subtle", p.subtle, t.paper, 4.5],
        ["statusCaution", p.statusCaution, t.paper, 4.5],
        ["statusDown", p.statusDown, t.paper, 4.5],
        ["accentText", p.accentText, t.paper, 4.5],
        ["accentOnSelected", p.accentOnSelected, selectedSurface, 4.5],
        ["secondaryOnSelected", p.secondaryOnSelected, selectedSurface, 4.5],
        ["cautionOnSelected", p.cautionOnSelected, selectedSurface, 4.5],
        ["downOnSelected", p.downOnSelected, selectedSurface, 4.5],
        ["statusUp", t.ink, selectedSurface, 3.0],
        ["statusUnknownMark", p.statusUnknownMark, t.paper, 3.0]
    ];
    for (let j = 0; j < checks.length; j++) {{
        const c = checks[j];
        const ratio = contrastRatio(c[1], c[2]);
        if (ratio + 1e-6 < c[3]) {{
            failures.push({{ theme: t.name, token: c[0], color: c[1], ratio: Number(ratio.toFixed(2)), min: c[3] }});
        }}
    }}
}}
const result = {{ themeCount: themes.length, failures: failures }};
""" + _print_result_js()
        out = _run_js(driver)
        self.assertGreaterEqual(out["themeCount"], 24)
        self.assertEqual(out["failures"], [], f"WCAG contrast failures: {out['failures']}")


if __name__ == "__main__":
    unittest.main()
