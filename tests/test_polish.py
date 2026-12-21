"""Phase 9 polish regressions: KeymapSheet, diamond arrivals, DNS drift
summaries, cross-view selection memory, bar honesty, 24-theme WCAG contrast,
and 60fps animation-loop hygiene."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
FIXTURE = ROOT / "fixtures/snapshot_v3_demo.json"
UI = Path("/usr/share/omarchy/shell/Ui")
RUNNER = Path("/usr/lib/qt6/bin/qmltestrunner")
THEMES_DIR = Path("/usr/share/omarchy/themes")

LIGHT_THEMES = (
    "white", "lupine", "rose-pine", "catppuccin-latte", "flexoki-light",
)
DARK_AUDIT_THEMES = ("hackerman", "lumon", "vantablack")


def _run_js(script: str) -> dict:
    runtime = shutil.which("qjs") or shutil.which("node")
    if not runtime:
        raise unittest.SkipTest("Neither qjs nor node available to run JS unit tests")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "driver.js"
        path.write_text(script, encoding="utf-8")
        proc = subprocess.run([runtime, str(path)], capture_output=True, text=True)
        if proc.returncode:
            raise AssertionError(proc.stderr)
    return json.loads(proc.stdout.strip())


def _load_js(rel_path: str) -> str:
    src = (ROOT / rel_path).read_text(encoding="utf-8")
    return "\n".join(line for line in src.splitlines() if not line.strip().startswith(".pragma"))


def _print_result_js() -> str:
    return (
        'if (typeof console !== "undefined") console.log(JSON.stringify(result)); '
        'else print(JSON.stringify(result));\n'
    )


def _parse_theme(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r'^\s*([A-Za-z0-9_-]+)\s*=\s*["\']?([^"\'\s#]+|#[0-9A-Fa-f]{6})["\']?\s*$', line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


class TestPolishStatic(unittest.TestCase):
    def test_keymap_sheet_component_and_panel_wiring(self) -> None:
        sheet_path = ROOT / "ui/KeymapSheet.qml"
        self.assertTrue(sheet_path.is_file())
        sheet = sheet_path.read_text(encoding="utf-8")
        for text in ('"1"', '"2"', '"3"', '"/"', "j / k / h / l", '"Enter"', '"Esc"', '"r"', '"?"'):
            self.assertIn(text, sheet)
        self.assertIn("Keys.onEscapePressed", sheet)
        self.assertIn("root.closeRequested()", sheet)
        self.assertIn("focus: root.open", sheet)
        self.assertIn("onClicked: root.closeRequested()", sheet)
        self.assertIn("mouse.accepted = true", sheet)

        panel = (ROOT / "LanarchyPanel.qml").read_text(encoding="utf-8")
        self.assertIn("LanarchyUi.KeymapSheet", panel)
        self.assertIn("onCloseRequested: root.closeHelp()", panel)
        self.assertIn("filterFocused", panel)
        self.assertIn("root.navigation.inputCaptured", panel)
        self.assertIn("keyText === \"?\"", panel)

        catalog = json.loads((ROOT / "i18n/en.json").read_text(encoding="utf-8"))
        for key in ("help.title", "help.close", "help.atlas", "help.ledger",
                    "help.sources", "help.help", "help.filter", "help.move",
                    "help.activate", "help.escape", "help.refresh"):
            self.assertIn(key, catalog)

    def test_statusmark_new_arrival_diamond_and_theme_tokens(self) -> None:
        mark = (ROOT / "ui/StatusMark.qml").read_text(encoding="utf-8")
        self.assertIn("◇", mark)
        self.assertIn("new_arrival", mark)
        self.assertIn("semanticGlyph", mark)
        self.assertIn("M32 6 L58 32 L32 58 L6 32 Z", mark)
        self.assertIn("filledShape: normalizedStatus === \"reachable\"", mark)
        self.assertNotIn("|| normalizedStatus === \"new\"", mark.split("filledShape:", 1)[1].split("\n\n", 1)[0])
        theme = (ROOT / "ui/Theme.qml").read_text(encoding="utf-8")
        self.assertIn("readonly property color statusNew: accentText", theme)
        self.assertIn("new_arrival", theme)

    def test_navigation_state_tracks_host_and_diff_selection(self) -> None:
        nav = (ROOT / "model/NavigationState.qml").read_text(encoding="utf-8")
        self.assertIn("property string selectedHostId", nav)
        self.assertIn("property string selectedDiffId", nav)
        self.assertIn("function selectHost", nav)
        self.assertIn("function selectDiff", nav)
        self.assertIn("function setView", nav)

    def test_bar_polish_has_no_pill_and_honest_tooltip_counts(self) -> None:
        widget = (ROOT / "LanarchyWidget.qml").read_text(encoding="utf-8")
        readout = (ROOT / "ui/LanarchyReadout.qml").read_text(encoding="utf-8")
        self.assertIn("barApi.barForeground", widget)
        self.assertIn("foreground: root.barForeground", widget)
        self.assertNotIn("Rectangle", widget)
        self.assertNotIn("BorderSurface", widget)
        self.assertNotIn("Rectangle", readout)
        self.assertNotIn("BorderSurface", readout)
        self.assertIn("bar.tooltip.healthy", widget)
        self.assertIn("bar.tooltip.differs", widget)
        self.assertIn("bar.tooltip.incidents", widget)
        self.assertIn("if (!snapshotStore.loaded)", widget)
        self.assertIn("bar.tooltip.waiting", widget)
        self.assertIn("hasDnsComparison", widget)
        self.assertNotIn("wrangler", widget.lower())

        catalog = json.loads((ROOT / "i18n/en.json").read_text(encoding="utf-8"))
        self.assertIn("bar.tooltip.healthy", catalog)
        self.assertIn("bar.tooltip.differs", catalog)
        self.assertIn("bar.tooltip.incidents", catalog)

    def test_zero_infinite_or_looping_animations_and_no_glow(self) -> None:
        qml_files = [
            p for p in sorted(ROOT.rglob("*.qml"))
            if ".git" not in p.parts and ".refs" not in p.parts and "tests" not in p.parts
        ]
        self.assertTrue(qml_files)
        for path in qml_files:
            src = path.read_text(encoding="utf-8")
            self.assertNotIn("Animation.Infinite", src, str(path))
            self.assertNotRegex(src, r"\bloops\s*:", f"looping animation in {path}")
            self.assertNotRegex(src, r"while\s*\(\s*true\s*\)", f"infinite loop in {path}")
        allowed = [ROOT / "ui" / p.name for p in (ROOT / "ui").glob("*.qml")]
        allowed += [ROOT / "LanarchyPanel.qml", ROOT / "LanarchyWidget.qml", ROOT / "LanarchyIcon.qml"]
        allowed += list((ROOT / "model").glob("*.qml"))
        for path in allowed:
            src = path.read_text(encoding="utf-8").lower()
            for forbidden in ("glow", "halo", "dropshadow", "drop shadow"):
                self.assertNotIn(forbidden, src, f"{forbidden} found in {path}")


class TestPolishModelJs(unittest.TestCase):
    def test_dns_previous_to_current_drift_formatter_is_honest(self) -> None:
        driver = _load_js("model/Format.js") + """
const result = {
    simple: formatDnsChangeSummary({
        owner: "media.lan", recordType: "A",
        previous: "192.168.1.10", current: "192.168.1.20"
    }),
    values: formatDnsChangeSummary({
        owner: "git.lan", recordType: "AAAA",
        previousValues: ["fd00::1", "fd00::1", undefined, "rec:74c8c385f7ab"],
        currentValues: ["fd00::2", null, {}]
    }),
    missing: formatDnsChangeSummary({
        owner: "oldbox.lan", recordType: "A",
        previous: "192.168.1.250", current: undefined
    }),
    helper: formatDnsPreviousCurrent("10.0.0.1", "10.0.0.2", "printer.lan", "A"),
    diff: formatDnsDriftSummary({
        owner: "media.lan", kind: "effective_drift", recordType: "A",
        resolvers: {
            "resolver:192.168.1.7": {
                name: "suji", answers: ["192.168.1.176"],
                recordIds: ["rec:74c8c385f7ab"]
            },
            "resolver:192.168.1.11": {
                name: "aka", answers: ["192.168.1.10"],
                recordIds: ["rec:6f6ef41ba21a"]
            }
        }
    }),
    empty: formatDnsChangeSummary(null)
};
""" + _print_result_js()
        out = _run_js(driver)
        self.assertEqual(out["simple"], "media.lan A: 192.168.1.10 → 192.168.1.20")
        self.assertEqual(out["values"], "git.lan AAAA: fd00::1 → fd00::2")
        self.assertEqual(out["missing"], "oldbox.lan A: 192.168.1.250 → none")
        self.assertEqual(out["helper"], "printer.lan A: 10.0.0.1 → 10.0.0.2")
        self.assertEqual(out["empty"], "")
        self.assertIn("suji: 192.168.1.176", out["diff"])
        self.assertIn("aka: 192.168.1.10", out["diff"])
        for value in out.values():
            if not isinstance(value, str):
                continue
            self.assertNotIn("undefined", value)
            self.assertNotIn("null", value)
            self.assertNotIn("[object Object]", value)
            self.assertNotIn("resolver:", value)
            self.assertNotIn("rec:", value)

    def test_24_theme_wcag_contrast_audit_including_light_themes(self) -> None:
        if not THEMES_DIR.is_dir():
            self.skipTest(f"Omarchy themes directory not present at {THEMES_DIR}")
        themes = []
        for toml_path in sorted(THEMES_DIR.glob("*/colors.toml")):
            palette = _parse_theme(toml_path)
            if "background" in palette and "foreground" in palette:
                themes.append({
                    "name": toml_path.parent.name,
                    "mode": palette.get("mode", ""),
                    "paper": palette["background"],
                    "ink": palette["foreground"],
                    "accent": palette.get("accent", palette["foreground"]),
                })
        self.assertGreaterEqual(len(themes), 24)
        names = {t["name"] for t in themes}
        for required in LIGHT_THEMES + DARK_AUDIT_THEMES:
            self.assertIn(required, names)

        driver = _load_js("ui/Contrast.js") + f"""
const themes = {json.dumps(themes)};
const failures = [];
const lightResults = {{}};
for (let i = 0; i < themes.length; i++) {{
    const t = themes[i];
    const selectedFill = withAlpha(t.ink, 0.18);
    const selectedSurface = compositeOver(selectedFill, t.paper);
    const p = buildPalette(t.paper, t.ink, t.accent, selectedFill);
    if ({json.dumps(list(LIGHT_THEMES))}.indexOf(t.name) !== -1) {{
        lightResults[t.name] = p.isLight;
    }}
    const checks = [
        ["secondary", p.secondary, t.paper, 4.5],
        ["subtle", p.subtle, t.paper, 4.5],
        ["statusCaution", p.statusCaution, t.paper, 4.5],
        ["statusDown", p.statusDown, t.paper, 4.5],
        ["accentText", p.accentText, t.paper, 4.5],
        ["statusNew", p.accentText, t.paper, 4.5],
        ["accentOnSelected", p.accentOnSelected, selectedSurface, 4.5],
        ["newOnSelected", p.accentOnSelected, selectedSurface, 4.5],
        ["secondaryOnSelected", p.secondaryOnSelected, selectedSurface, 4.5],
        ["cautionOnSelected", p.cautionOnSelected, selectedSurface, 4.5],
        ["downOnSelected", p.downOnSelected, selectedSurface, 4.5],
        ["statusUpOnPaper", t.ink, t.paper, 4.5],
        ["statusObserved", p.secondary, t.paper, 4.5],
        ["statusMuted", p.subtle, t.paper, 4.5],
        ["statusUpOnSelected", t.ink, selectedSurface, 3.0],
        ["statusUnknownMark", p.statusUnknownMark, t.paper, 3.0],
        ["hairline", p.hairline, t.paper, 1.35]
    ];
    for (let j = 0; j < checks.length; j++) {{
        const c = checks[j];
        const ratio = contrastRatio(c[1], c[2]);
        if (ratio + 1e-6 < c[3]) {{
            failures.push({{ theme: t.name, token: c[0], color: c[1], ratio: Number(ratio.toFixed(2)), min: c[3] }});
        }}
    }}
}}
const result = {{ themeCount: themes.length, failures: failures, lightResults: lightResults }};
""" + _print_result_js()
        out = _run_js(driver)
        self.assertGreaterEqual(out["themeCount"], 24)
        self.assertEqual(out["failures"], [], f"WCAG contrast failures: {out['failures']}")
        for name in LIGHT_THEMES:
            self.assertTrue(out["lightResults"].get(name), f"{name} must be detected as light")


class TestPolishQmlRuntime(unittest.TestCase):
    @unittest.skipUnless(UI.is_dir() and RUNNER.exists(), "Requires Omarchy and QtTest")
    def test_keymap_selection_diamond_and_readout_offscreen(self) -> None:
        if not FIXTURE.is_file():
            self.skipTest("demo fixture unavailable")
        try:
            from tests.test_qml_shell import write_modules
        except ImportError:
            from test_qml_shell import write_modules  # type: ignore

        case_qml = POLISH_CASE_QML
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            write_modules(tmp)
            for pattern in ("*.qml", "*/*.qml", "*/*.js"):
                for source in ROOT.glob(pattern):
                    dest = tmp / "plugin" / source.relative_to(ROOT)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(source, dest)
            case = tmp / "tst_polish.qml"
            case.write_text(
                case_qml.replace('"FIXTURE"', json.dumps(FIXTURE.read_text(encoding="utf-8"))),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [str(RUNNER), "-input", str(case), "-import", str(tmp)],
                env=dict(os.environ, QT_QPA_PLATFORM="offscreen",
                         QT_QPA_BACKEND="software", QT_QUICK_BACKEND="software"),
                capture_output=True, text=True, timeout=30,
            )
            self.assertNotIn("QWARN", proc.stdout, proc.stdout + proc.stderr)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


POLISH_CASE_QML = r"""
import QtQuick
import QtTest
import qs.Ui as Ui
import qs.Commons as Commons
import "plugin" as Plugin
import "plugin/ui" as Kit
import "plugin/model" as Model

Item {
    id: host
    width: 640
    height: 640
    property int closes: 0
    property int refreshes: 0
    property bool probeOpen: false
    property int probeCloses: 0
    readonly property string demo: "FIXTURE"

    Model.SnapshotStore { id: store }
    Model.NavigationState {
        id: nav
        onClosePanelRequested: host.closes++
    }
    Model.CollectorBridge {
        id: bridge
        pluginDir: "/fake"
        stateDir: ""
        onRefreshRequested: host.refreshes++
    }
    Commons.Translations { id: catalog }
    Ui.PluginBarApi {
        id: api
        moduleName: "test"
        pluginId: "test"
        fontFamily: "sans-serif"
    }
    Kit.Theme { id: theme }
    Plugin.LanarchyPanel {
        id: panel
        open: true
        anchorItem: host
        bar: api
        hostWidget: host
        navigation: nav
        store: store
        strings: catalog
        bridge: bridge
    }
    Kit.KeymapSheet {
        id: probeSheet
        x: 0
        y: 0
        width: 300
        height: 300
        open: host.probeOpen
        strings: catalog
        onCloseRequested: host.probeCloses++
    }
    Kit.StatusMark {
        id: newMark
        status: "new"
        size: 10
    }
    Kit.LanarchyReadout {
        id: readout
        vertical: true
        barSize: 28
        summary: ({})
    }

    TestCase {
        name: "Polish"
        when: windowShown

        function test_01_keymap_sheet_toggle_focus_and_search_guard() {
            verify(store.applyRaw(host.demo, true))
            panel.navigation.restorePanelFocusRequested()
            wait(40)
            keyClick("?")
            verify(nav.helpOpen)
            verify(probeSheet !== null)
            const sheet = findChild(panel, "keymapSheet")
            verify(sheet !== null)
            verify(sheet.visible)
            keyClick(Qt.Key_3)
            compare(nav.activeView, "atlas")
            keyClick(Qt.Key_Escape)
            verify(!nav.helpOpen)
            verify(!sheet.visible)

            keyClick("?")
            verify(nav.helpOpen)
            keyClick("?")
            verify(!nav.helpOpen)

            nav.setView("ledger")
            keyClick(Qt.Key_Slash)
            tryCompare(nav, "filterFocused", true, 500)
            keyClick("?")
            compare(nav.filterText, "?")
            verify(!nav.helpOpen)
            keyClick(Qt.Key_Escape)
            compare(nav.filterText, "")
            keyClick(Qt.Key_Escape)
            compare(nav.filterFocused, false)
        }

        function test_02_keymap_sheet_click_outside_and_focus_trap() {
            host.probeCloses = 0
            host.probeOpen = false
            host.probeOpen = true
            wait(30)
            verify(probeSheet.activeFocus)
            mouseClick(probeSheet, Math.round(probeSheet.width / 2), Math.round(probeSheet.height / 2))
            compare(host.probeCloses, 0)
            mouseClick(probeSheet, 4, 4)
            compare(host.probeCloses, 1)
            host.probeOpen = false
            host.probeOpen = true
            wait(30)
            keyClick(Qt.Key_Escape)
            compare(host.probeCloses, 2)
            host.probeOpen = false
        }

        function test_03_cross_view_selection_preserved() {
            verify(store.applyRaw(host.demo, true))
            const hostId = String(store.hosts[0].id)
            const diffId = String(store.dnsDiffs[0].id)
            nav.setView("atlas")
            nav.select(hostId, "host", true)
            compare(nav.selectedHostId, hostId)
            compare(nav.selectedId, hostId)
            compare(nav.selectedKind, "host")

            nav.setView("ledger")
            compare(nav.activeView, "ledger")
            compare(nav.selectedHostId, hostId)
            compare(nav.selectedId, hostId)
            compare(nav.selectedKind, "host")

            nav.restorePanelFocusRequested()
            wait(30)
            keyClick(Qt.Key_1)
            compare(nav.activeView, "atlas")
            compare(nav.selectedHostId, hostId)
            keyClick(Qt.Key_2)
            compare(nav.activeView, "ledger")
            compare(nav.selectedHostId, hostId)
            keyClick(Qt.Key_3)
            compare(nav.activeView, "sources")
            compare(nav.selectedHostId, hostId)

            nav.select(diffId, "diff", true)
            compare(nav.selectedDiffId, diffId)
            nav.setView("atlas")
            nav.setView("ledger")
            nav.setView("sources")
            nav.setView("atlas")
            compare(nav.selectedDiffId, diffId)
            compare(nav.selectedHostId, hostId)

            nav.selectHost(hostId, true)
            compare(nav.selectedKind, "host")
            compare(nav.selectedId, hostId)
            nav.selectedDiffId = "diff:fresh"
            compare(nav.selectedKind, "diff")
            compare(nav.selectedId, "diff:fresh")
            compare(nav.selectedHostId, hostId)
        }

        function test_04_statusmark_quiet_diamond_semantics() {
            compare(newMark.normalizedStatus, "new")
            compare(newMark.semanticGlyph, "◇")
            verify(!newMark.filledShape)
            verify(newMark.shapePath.indexOf("L58 32") !== -1)
            verify(newMark.activeColor.a > 0)
            compare(newMark.activeColor.toString(), theme.statusNew.toString())
            newMark.status = "new_arrival"
            compare(newMark.normalizedStatus, "new")
            newMark.status = "◇"
            compare(newMark.normalizedStatus, "new")
            newMark.status = "reachable"
            verify(newMark.filledShape)
            compare(newMark.semanticGlyph, "")
        }

        function test_05_readout_is_honest_when_waiting_stale_or_healthy() {
            readout.mode = "hosts"
            readout.summary = ({})
            compare(readout.rawReadoutText, "")
            readout.summary = ({
                hostCount: 5,
                reachableCount: 5,
                attentionCount: 0,
                dnsDiffCount: 0,
                healthStatus: "healthy",
                hasDnsComparison: true
            })
            compare(readout.rawReadoutText, "5")
            readout.mode = "attention"
            compare(readout.rawReadoutText, "")
            readout.summary = ({
                hostCount: 5,
                attentionCount: 2,
                dnsDiffCount: 0,
                healthStatus: "attention"
            })
            compare(readout.rawReadoutText, "2!")
            readout.mode = "dns"
            readout.summary = ({
                hostCount: 5,
                dnsDiffCount: 1,
                healthStatus: "attention",
                hasDnsComparison: true
            })
            compare(readout.rawReadoutText, "DNS")
            readout.isStale = true
            readout.compactStaleAge = "12m"
            compare(readout.rawReadoutText, "12m")
            readout.isStale = false
            readout.compactStaleAge = ""
            readout.mode = "hosts"
            readout.summary = ({
                hostCount: 5,
                reachableCount: 5,
                attentionCount: 0,
                dnsDiffCount: 0,
                healthStatus: "healthy",
                hasDnsComparison: true
            })
            compare(readout.rawReadoutText, "5")
        }
    }
}
"""


if __name__ == "__main__":
    unittest.main()
