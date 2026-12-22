"""Exercise the pure routing engine and real Qt delegates with inert shell IO."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_qml_shell import ROOT, RUNNER, UI, write_modules

DEMO = (ROOT / "fixtures/snapshot_v3_demo.json").read_text()


class TestAtlas(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Requires Node")
    def test_geometry_and_service_branches(self):
        source = "\n".join((ROOT / "atlas" / name).read_text()
                           for name in ("Layout.js", "Routing.js"))
        subprocess.run(["node", "--input-type=commonjs", "-e", source + r"""
const assert = require("node:assert/strict")
const s = JSON.parse(require("node:fs").readFileSync(0,"utf8"))
const proxy = s.routes[0].proxyHostId
s.externalEndpoints = [{id:"edge",hostname:"site.example",originHostId:proxy}]
const plan = layout(s)
assert.deepEqual(plan, layout(s))
assert.deepEqual([...new Set(plan.nodes.map(n=>n.band))],[0,1,3,4])
assert.deepEqual(plan.nodes.filter(n=>!n.band).map(n=>n.id),["edge"])
// Verify dedicated Network Gear tier (band 2) separates APs/switches from Hosts (band 3)
const withGear = JSON.parse(JSON.stringify(s))
withGear.hosts.push({id:"host:u6pro",displayName:"U6 Pro",role:"infra",vendor:"Ubiquiti",primaryIp:"192.168.1.44",status:"reachable"})
const gearPlan = layout(withGear)
assert.deepEqual([...new Set(gearPlan.nodes.map(n=>n.band))],[0,1,2,3,4])
assert.deepEqual(gearPlan.nodes.filter(n=>n.band===2).map(n=>n.id),["host:u6pro"])
assert(gearPlan.tiers.some(t=>t.band===2 && t.label==="NETWORK"))
for (const a of plan.nodes) for (const b of plan.nodes)
    if (a !== b) assert(a.x+a.width <= b.x || b.x+b.width <= a.x ||
                        a.y+a.height <= b.y || b.y+b.height <= a.y)
const lines = routes(s,plan.nodes)
assert(lines.length > 3)
for (const l of lines) assert.match(l.path,/^M-?\d+ -?\d+( (?:[HLV]-?\d+(?: -?\d+)?|Q-?\d+ -?\d+ -?\d+ -?\d+|C-?\d+ -?\d+ -?\d+ -?\d+ -?\d+ -?\d+))+$/)
const backend = s.routes[0].backendHostIds[0]
assert(trace(lines,"edge").active[backend])
assert(trace(lines,backend).active.edge)
assert(!trace(lines,backend).active[s.routes[1].backendHostIds[0]])
assert.equal(trace(lines,"").path,"")
"""], input=DEMO, text=True, check=True)

    @unittest.skipUnless(UI.is_dir() and RUNNER.exists(), "Requires Omarchy and Qt")
    def test_view(self):
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            write_modules(tmp)
            for pattern in ("*/*.qml", "*/*.js"):
                for source in ROOT.glob(pattern):
                    dest = tmp / "plugin" / source.relative_to(ROOT)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(source, dest)
            case = tmp / "tst_atlas.qml"
            case.write_text('''import QtQuick
import QtTest
import qs.Commons as Commons
import "plugin/model" as Model
import "plugin/atlas" as Atlas
Item {
    width: 1100
    height: 580
    Model.SnapshotStore { id: snapshot }
    Model.NavigationState { id: nav }
    Model.CollectorBridge { id: collector; pluginDir: "/fake"; stateDir: "" }
    Commons.Translations { id: catalog }
    Atlas.AtlasView {
        id: view
        anchors.fill: parent
        store: snapshot
        navigation: nav
        bridge: collector
        strings: catalog
        panelOpen: true
    }
    TestCase {
        when: windowShown
        function test_trace() {
            verify(snapshot.applyRaw(FIXTURE, true))
            view.stepSelection(1)
            compare(nav.selectedId,snapshot.gateway.id)
            verify(view.inspecting)
            verify(view.trace.path.length > 0)
            view.stepSelection(1)
            compare(nav.selectedKind,"resolver")
            verify(view.current.title.includes("suji"))
            verify(view.current.title.includes("aka"))
            compare(view.diffs.length,2)
            view.hoveredId = snapshot.routes[0].backendHostIds[0]
            verify(view.trace.active[snapshot.routes[0].proxyHostId])
            keyClick(Qt.Key_Escape)
            compare(view.trace.path,"")
            keyClick(Qt.Key_Minus)
            verify(view.zoom < 1)
            keyClick(Qt.Key_0)
            compare(view.autoFit, true)
            compare(view.zoom, view.fitZoom)
            keyClick(Qt.Key_Tab)
            keyClick(Qt.Key_Return)
            verify(view.zoom < 1)
            view.choose(view.plan.nodes.find(n => n.id === snapshot.gateway.id))
            compare(nav.selectedId,snapshot.gateway.id)
            keyClick(Qt.Key_J)
            compare(nav.selectedKind,"resolver")
            keyClick(Qt.Key_Up)
            compare(nav.selectedId,snapshot.gateway.id)
            wait(20)
        }
    }
}'''.replace("FIXTURE", json.dumps(DEMO)))
            run = subprocess.run([RUNNER, "-input", case, "-import", tmp],
                                 env=dict(os.environ, QT_QPA_PLATFORM="offscreen",
                                          QT_QUICK_BACKEND="software"),
                                 capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertNotIn("QWARN", run.stdout, run.stdout)
