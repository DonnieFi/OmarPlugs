"""Exercise real panel keys offscreen, without a compositor or collector."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
UI = Path("/usr/share/omarchy/shell/Ui")
RUNNER = Path("/usr/lib/qt6/bin/qmltestrunner")
NATIVE_CONTROLS = (
    "PanelKeyCatcher", "ConfirmDialog", "FilterInput", "PanelSeparator",
    "PluginBarApi", "PanelSectionHeader", "PopupMenuRow", "ButtonGroup",
)


def write_modules(tmp):
    # Supply inert replacements for IO, window surfaces and shell services.
    stubs = (TESTS / "shell_stubs.qml.in").read_text()
    for block in re.split(r"^// module ", stubs, flags=re.M)[1:]:
        header, body = block.split("\n", 1)
        module, name = header.split()
        directory = tmp.joinpath(*module.split("."))
        directory.mkdir(parents=True, exist_ok=True)
        manifest = directory / "qmldir"
        if not manifest.exists():
            manifest.write_text(f"module {module}\n")
        (directory / f"{name}.qml").write_text(body)
        prefix = "singleton " if "pragma Singleton" in body else ""
        with manifest.open("a") as out:
            out.write(f"{prefix}{name} 1.0 {name}.qml\n")

    directory = tmp / "qs/Ui"
    with (directory / "qmldir").open("a") as out:
        for name in NATIVE_CONTROLS:
            shutil.copy(UI / f"{name}.qml", directory)
            out.write(f"{name} 1.0 {name}.qml\n")


class TestShell(unittest.TestCase):
    @unittest.skipUnless(UI.is_dir() and RUNNER.exists(), "Requires Omarchy and QtTest")
    def test_panel_and_supervisor(self):
        fixture = ROOT / "fixtures/snapshot_v3_demo.json"
        if not fixture.exists():
            fixture = ROOT.parent / "phase1/fixtures/snapshot_v3_demo.json"
        if not fixture.exists():
            self.skipTest("Phase 1 demo fixture unavailable")
        with tempfile.TemporaryDirectory() as temp:
            tmp = Path(temp)
            write_modules(tmp)
            for pattern in ("*.qml", "*/*.qml", "*/*.js"):
                for source in ROOT.glob(pattern):
                    dest = tmp / "plugin" / source.relative_to(ROOT)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(source, dest)
            case = tmp / "tst_panel.qml"
            template = (TESTS / "tst_panel.qml.in").read_text()
            case.write_text(template.replace('"FIXTURE"', json.dumps(fixture.read_text())))
            proc = subprocess.run(
                [RUNNER, "-input", case, "-import", tmp],
                env=dict(os.environ, QT_QPA_PLATFORM="offscreen", QT_QUICK_BACKEND="software"),
                capture_output=True, text=True, timeout=15,
            )
            self.assertNotIn("QWARN", proc.stdout, proc.stdout + proc.stderr)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
