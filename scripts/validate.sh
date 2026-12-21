#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

OMARCHY_SHELL_DIR="${OMARCHY_SHELL_DIR:-/usr/share/omarchy/shell}"
QMLLINT_BIN="${QMLLINT_BIN:-/usr/lib/qt6/bin/qmllint}"

mapfile -t QML_FILES < <(find . -maxdepth 4 -name '*.qml' ! -path './.git/*' | sort)

if [[ ${#QML_FILES[@]} -eq 0 ]]; then
    echo "ERROR: no .qml files found in $REPO_ROOT" >&2
    exit 1
fi

echo "==> [1/4] Static Qt 6.12 & Omarchy 4.6.1 compliance checks (${#QML_FILES[@]} QML files)"
FAIL=0

for f in "${QML_FILES[@]}"; do
    # 1a. Guarantee ZERO unqualified Color.* references across all .qml files
    if ! python3 - "$f" <<'PY'
import re, sys
path = sys.argv[1]
bad = []
with open(path, encoding="utf-8") as fh:
    for lineno, line in enumerate(fh, 1):
        code = re.sub(r"//.*$", "", line)
        for _ in re.finditer(r"(?<![A-Za-z0-9_.])Color\.", code):
            bad.append((lineno, line.rstrip()))
if bad:
    for lineno, text in bad:
        print(f"ERROR: unqualified Color.* in {path}:{lineno}: {text}", file=sys.stderr)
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

    # 1d. Guarantee every Text item sets textFormat: Text.PlainText
    if ! python3 - "$f" <<'PY'
import re, sys
path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    text = fh.read()
bad = []
for m in re.finditer(r"\bText\s*\{", text):
    depth = 0
    end = m.start()
    for i in range(m.start(), len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    block = text[m.start():end]
    if "Text.PlainText" not in block:
        lineno = text[:m.start()].count("\n") + 1
        bad.append(lineno)
if bad:
    for ln in bad:
        print(f"ERROR: Text item without textFormat: Text.PlainText in {path}:{ln}", file=sys.stderr)
    sys.exit(1)
PY
    then
        FAIL=1
    fi
done

# 1e. Disallow symlinks inside plugin tree (Omarchy Marketplace requirement)
if find . -maxdepth 4 -type l ! -path './.git/*' | grep -q .; then
    echo "ERROR: symlinks are not allowed inside the plugin repository" >&2
    FAIL=1
fi

if [[ $FAIL -ne 0 ]]; then
    exit 1
fi
echo "    PASS: zero unqualified Color.*, zero bare qs imports, zero colors.toml parsers, zero infinite animations, zero symlinks."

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

echo "==> [4/4] Running strict qmllint across all ${#QML_FILES[@]} QML files"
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

# Pass 4a: Zero-warning strict lint across all checks except upstream Omarchy
# QObject-typed nested singletons (Commons.Style.font/spacing/bar, Commons.Color.popups, BarWidget.bar).
"$QMLLINT_BIN" \
    -W 0 \
    --missing-property disable \
    -I "$TMP_IMPORT" \
    -I "$REPO_ROOT" \
    "${QML_FILES[@]}"

# Pass 4b: Verify ZERO missing-property warnings exist on any of Lanarchy's own types.
LINT_FULL="$("$QMLLINT_BIN" -I "$TMP_IMPORT" -I "$REPO_ROOT" "${QML_FILES[@]}" 2>&1 || true)"
python3 - "$LINT_FULL" <<'PY'
import re, sys
lines = sys.argv[1].splitlines()
allowed_tokens = ("Commons.Style.", "Commons.Color.", "root.bar")
bad = []
for idx, line in enumerate(lines):
    m = re.match(r"^(Warning|Error): ([^:]+:\d+:\d+): (.*) \[([^\]]+)\]$", line.strip())
    if not m:
        continue
    sev, loc, msg, cat = m.groups()
    src = lines[idx + 1].strip() if idx + 1 < len(lines) else ""
    if sev == "Error":
        bad.append((line, src))
    elif cat == "missing-property" and any(tok in src for tok in allowed_tokens):
        continue
    else:
        bad.append((line, src))

if bad:
    for line, src in bad:
        print(f"FAIL: {line}\n      {src}", file=sys.stderr)
    sys.exit(1)
PY

echo "    PASS: strict qmllint passed with 0 errors and 0 preventable warnings across all ${#QML_FILES[@]} QML files!"
