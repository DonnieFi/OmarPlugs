#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

OMARCHY_SHELL_DIR="${OMARCHY_SHELL_DIR:-/usr/share/omarchy/shell}"
QMLLINT_BIN="${QMLLINT_BIN:-/usr/lib/qt6/bin/qmllint}"

mapfile -t QML_FILES < <(find . -maxdepth 4 -name '*.qml' ! -path './.git/*' ! -path './.refs/*' | sort)

if [[ ${#QML_FILES[@]} -eq 0 ]]; then
    echo "ERROR: no .qml files found in $REPO_ROOT" >&2
    exit 1
fi

echo "==> [1/4] Static Qt 6.12 & Omarchy 4.6.1 compliance checks (${#QML_FILES[@]} QML files)"
FAIL=0

for f in "${QML_FILES[@]}"; do
    # Check Color qualification and Text.PlainText with one source scan.
    if ! python3 - "$f" <<'PY'
import re, sys

path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    src = fh.read()

# Keep offsets stable while masking quoted text and comments for both checks.
tokens = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*.*?\*/', re.S)
cleaned = tokens.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), src)
bad = []
for lineno, line in enumerate(cleaned.splitlines(), 1):
    if re.search(r"(?<![A-Za-z0-9_.])Color\.", line):
        bad.append(lineno)
if bad:
    for ln in bad:
        print(f"ERROR: unqualified Color.* in {path}:{ln}", file=sys.stderr)
    sys.exit(1)
bad = []
for m in re.finditer(r"\bText\s*\{", cleaned):
    depth = 0
    end = m.start()
    for pos in range(m.start(), len(cleaned)):
        if cleaned[pos] == "{":
            depth += 1
        elif cleaned[pos] == "}":
            depth -= 1
            if depth == 0:
                end = pos + 1
                break
    block = cleaned[m.start():end]
    if not re.search(r"\btextFormat\s*:\s*Text\.PlainText\b", block):
        bad.append(src[:m.start()].count("\n") + 1)

if bad:
    for ln in bad:
        print(f"ERROR: Text item without textFormat: Text.PlainText in {path}:{ln}", file=sys.stderr)
    sys.exit(1)
PY
    then
        FAIL=1
    fi

    # 1b. Disallow bare `import qs.Commons` or `import qs.Ui` without namespace alias
    if grep -En '^\s*import\s+qs\.(Commons|Ui)\s*$' "$f" >/dev/null; then
        echo "ERROR: unqualified qs.Commons/qs.Ui import in $f (must use 'as Commons' / 'as Ui')" >&2
        FAIL=1
    fi

    # 1c. Disallow manual colors.toml parsing or infinite decorative loops
    if grep -En 'colors\.toml|Animation\.Infinite' "$f" >/dev/null; then
        echo "ERROR: disallowed colors.toml parser or Animation.Infinite found in $f" >&2
        FAIL=1
    fi
done

# Verify manifest entryPoint exists and disallow symlinks inside plugin tree
python3 - <<'PY'
import json, pathlib, sys
m = json.loads(pathlib.Path("manifest.json").read_text(encoding="utf-8"))
ep = m.get("entryPoints", {}).get("barWidget", "")
if not ep or not pathlib.Path(ep).is_file():
    print(f"ERROR: manifest entryPoints.barWidget missing or not found: {ep!r}", file=sys.stderr)
    sys.exit(1)
PY

if find . -maxdepth 4 -type l ! -path './.git/*' | grep -q .; then
    echo "ERROR: symlinks are not allowed inside the plugin repository" >&2
    FAIL=1
fi

if [[ $FAIL -ne 0 ]]; then
    exit 1
fi
echo "    PASS: zero unqualified Color.*, zero bare qs imports, zero colors.toml parsers, zero infinite animations, 100% Text.PlainText, valid entryPoint, zero symlinks."

echo "==> [2/4] Validating i18n JSON catalogs"
python3 - <<'PY'
import glob, json, sys
for path in sorted(glob.glob("i18n/*.json")):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not data:
        print(f"ERROR: {path} must be a non-empty JSON object", file=sys.stderr)
        sys.exit(1)
print("    PASS: i18n catalogs valid JSON.")
PY

echo "==> [3/4] Running omarchy plugin validate ."
omarchy plugin validate .
echo "    PASS: omarchy plugin validate ."

echo "==> [4/4] Running single-pass strict qmllint across all ${#QML_FILES[@]} QML files"
if [[ ! -d "$OMARCHY_SHELL_DIR" ]]; then
    echo "ERROR: Omarchy shell directory not found at $OMARCHY_SHELL_DIR" >&2
    exit 1
fi
if [[ ! -x "$QMLLINT_BIN" ]]; then
    echo "ERROR: qmllint binary not found at $QMLLINT_BIN" >&2
    exit 1
fi

TMP_IMPORT="$(mktemp -d)"
trap 'rm -rf "$TMP_IMPORT"' EXIT
ln -s "$OMARCHY_SHELL_DIR" "$TMP_IMPORT/qs"

"$QMLLINT_BIN" -W 0 -I "$TMP_IMPORT" -I "$REPO_ROOT" "${QML_FILES[@]}"
echo "    PASS: strict qmllint, zero warnings."
