"""Unit tests for QML JavaScript libraries (model/Format.js & model/Search.js)."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_js(script: str) -> dict:
    runtime = shutil.which("qjs") or shutil.which("node")
    if not runtime:
        raise unittest.SkipTest("Neither qjs nor node available to run JS unit tests")
    if Path(runtime).name == "qjs":
        proc = subprocess.run([runtime, "--std", "-e", script], capture_output=True, text=True, check=True)
    else:
        proc = subprocess.run([runtime, "-e", script], capture_output=True, text=True, check=True)
    return json.loads(proc.stdout.strip())


def _load_qml_js(rel_path: str) -> str:
    src = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
    # Strip Qt's `.pragma library` directive before evaluating in standard JS engine.
    return "\n".join(line for line in src.splitlines() if not line.strip().startswith(".pragma"))


class TestModelJs(unittest.TestCase):
    def test_format_units_and_stats(self) -> None:
        format_src = _load_qml_js("model/Format.js")
        driver = format_src + """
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
if (typeof console !== "undefined") console.log(JSON.stringify(result));
else print(JSON.stringify(result));
"""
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

    def test_search_across_hosts_dns_and_routes(self) -> None:
        search_src = _load_qml_js("model/Search.js")
        driver = search_src + """
const hosts = [
    {
        id: "suji",
        displayName: "suji",
        primaryIp: "192.168.1.7",
        primaryMac: "00:23:24:6d:cf:1c",
        vendor: "G-PRO Computer",
        status: "reachable",
        isNew: false,
        hasDrift: true,
        dnsNames: ["suji.lan", "dns1.lan"],
        interfaces: [{ name: "eno1", mac: "00:23:24:6d:cf:1c", vendor: "G-PRO Computer" }],
        addresses: [{ ip: "192.168.1.7" }]
    },
    {
        id: "kiritsuke",
        displayName: "kiritsuke",
        primaryIp: "192.168.1.12",
        primaryMac: "aa:bb:cc:dd:ee:ff",
        vendor: "Framework",
        status: "reachable",
        isNew: true,
        hasDrift: false,
        dnsNames: ["kiritsuke.lan"],
        interfaces: [{ name: "wlp2s0", mac: "aa:bb:cc:dd:ee:ff", vendor: "Framework" }],
        addresses: [{ ip: "192.168.1.12" }]
    }
];
const recordsByHost = {
    suji: [{ owner: "pihole1.lan", type: "CNAME", value: "suji.lan" }],
    kiritsuke: [{ owner: "git.lan", type: "A", value: "192.168.1.20" }]
};
const routesByHost = {
    kiritsuke: [{ id: "rt-git", label: "git.lan", hostPatterns: ["git.lan"], upstreams: [{ dial: "kiritsuke:3000" }] }]
};
const result = {
    byIp: filterHosts(hosts, "192.168.1.7", "all", recordsByHost, routesByHost).map(h => h.id),
    byMac: filterHosts(hosts, "6d:cf:1c", "all", recordsByHost, routesByHost).map(h => h.id),
    byVendor: filterHosts(hosts, "framework", "all", recordsByHost, routesByHost).map(h => h.id),
    byCname: filterHosts(hosts, "pihole1.lan", "all", recordsByHost, routesByHost).map(h => h.id),
    byRoutePort: filterHosts(hosts, "3000", "all", recordsByHost, routesByHost).map(h => h.id),
    modeAttention: filterHosts(hosts, "", "attention", recordsByHost, routesByHost).map(h => h.id),
    modeNew: filterHosts(hosts, "", "new", recordsByHost, routesByHost).map(h => h.id),
    modeRoutes: filterHosts(hosts, "", "routes", recordsByHost, routesByHost).map(h => h.id)
};
if (typeof console !== "undefined") console.log(JSON.stringify(result));
else print(JSON.stringify(result));
"""
        out = _run_js(driver)
        self.assertEqual(out["byIp"], ["suji"])
        self.assertEqual(out["byMac"], ["suji"])
        self.assertEqual(out["byVendor"], ["kiritsuke"])
        self.assertEqual(out["byCname"], ["suji"])
        self.assertEqual(out["byRoutePort"], ["kiritsuke"])
        self.assertEqual(out["modeAttention"], ["suji"])
        self.assertEqual(out["modeNew"], ["kiritsuke"])
        self.assertEqual(out["modeRoutes"], ["kiritsuke"])


if __name__ == "__main__":
    unittest.main()
