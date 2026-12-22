import QtQuick
import qs.Commons as Commons
import "Contrast.js" as Contrast

// Pure token adapter over Omarchy's Commons.Color and Commons.Style singletons
// plus WCAG 2.1 contrast-guaranteed semantic tokens (4.5:1 normal text, 3.0:1
// UI marks) across all 24 Omarchy 4.6.1 themes.
QtObject {
    id: root

    readonly property color paper: Commons.Color.popups.background // qmllint disable missing-property
    readonly property color ink: Commons.Color.popups.text // qmllint disable missing-property
    readonly property color accent: Commons.Color.accent
    readonly property color themeWarning: Commons.Color.warning
    readonly property color themeUrgent: Commons.Color.urgent
    readonly property color themeMuted: Commons.Color.muted
    readonly property color selectedFill: Commons.Style.selectedFillFor(ink, accent, Commons.Color.urgent)
    readonly property color hoverFill: Commons.Style.hoverFillFor(ink, accent, Commons.Color.urgent)

    readonly property var _palette: Contrast.themePalette(
        paper, ink, accent, selectedFill, themeWarning, themeUrgent, themeMuted
    )

    readonly property real paperLuminance: Number(_palette.paperLuminance)
    readonly property bool isLight: Boolean(_palette.isLight)

    // WCAG >= 4.5:1 against paper across all 24 themes.
    readonly property color secondary: _palette.secondary
    readonly property color secondaryOnSelected: _palette.secondaryOnSelected
    readonly property color upOnSelected: _palette.upOnSelected
    readonly property color cautionOnSelected: _palette.cautionOnSelected
    readonly property color downOnSelected: _palette.downOnSelected
    readonly property color subtle: _palette.subtle
    readonly property color accentText: _palette.accentText
    readonly property color accentOnSelected: _palette.accentOnSelected

    // Structural hairlines (>= 1.35:1 across all 24 themes) and quiet subtle fill.
    readonly property color rule: _palette.hairline
    readonly property color subtleSurface: Commons.Util.alpha(ink, isLight ? 0.04 : 0.05)

    // Luminance-adapted fixed semantic palette: calm emerald-mint for healthy
    // online hosts, warm amber for caution/drift, coral-red for down — all
    // guaranteed >= 4.5:1 contrast across all 24 Omarchy dark & light themes.
    readonly property color statusUp: _palette.statusUp
    readonly property color statusObserved: secondary
    readonly property color statusNew: accentText
    readonly property color statusCaution: _palette.statusCaution
    readonly property color statusDown: _palette.statusDown
    readonly property color statusMuted: subtle
    readonly property color statusUnknownMark: _palette.statusUnknownMark

    // Omarchy declares these nested singleton objects as QtObject. Keep each
    // exception on the one upstream access, leaving consumers fully typed.
    readonly property real barIconSlot: Commons.Style.bar.iconSlot // qmllint disable missing-property
    readonly property real barSizeHorizontal: Commons.Style.bar.sizeHorizontal // qmllint disable missing-property
    readonly property real fontBody: Commons.Style.font.body // qmllint disable missing-property
    readonly property real fontBodySmall: Commons.Style.font.bodySmall // qmllint disable missing-property
    readonly property real fontCaption: Commons.Style.font.caption // qmllint disable missing-property
    readonly property string fontFamily: Commons.Style.font.family // qmllint disable missing-property
    readonly property real fontSubtitle: Commons.Style.font.subtitle // qmllint disable missing-property
    readonly property real fontTitle: Commons.Style.font.title // qmllint disable missing-property
    readonly property real spacingControlPaddingX: Commons.Style.spacing.controlPaddingX // qmllint disable missing-property
    readonly property real spacingLg: Commons.Style.spacing.lg // qmllint disable missing-property
    readonly property real spacingMd: Commons.Style.spacing.md // qmllint disable missing-property
    readonly property real spacingRowPaddingX: Commons.Style.spacing.rowPaddingX // qmllint disable missing-property
    readonly property real spacingSm: Commons.Style.spacing.sm // qmllint disable missing-property
    readonly property real spacingXl: Commons.Style.spacing.xl // qmllint disable missing-property
    readonly property real spacingXs: Commons.Style.spacing.xs // qmllint disable missing-property
    readonly property real spacingXxs: Commons.Style.spacing.xxs // qmllint disable missing-property

    function colorForStatus(status) {
        const s = String(status || "").toLowerCase()
        if (s === "reachable" || s === "up" || s === "ok") return root.statusUp
        if (s === "observed" || s === "seen" || s === "seen_recently") return root.statusObserved
        if (s === "new" || s === "new_arrival" || s === "new_device" || s === "arrival" || s === "◇") {
            return root.statusNew
        }
        if (s === "degraded" || s === "drift" || s === "caution" || s === "attention"
                || s === "partial" || s === "stale" || s === "rate_limited") {
            return root.statusCaution
        }
        if (s === "down" || s === "offline" || s === "failure" || s === "unreachable" || s === "auth_failed") {
            return root.statusDown
        }
        return root.statusMuted
    }

    // Luminance-adapted semantic tones for transparent/opaque bar surfaces,
    // derived from the bar's own wallpaper-aware foreground color.
    function barCautionFor(barFg) {
        const darkTextOnLightBg = Contrast.relativeLuminance(barFg) < 0.42
        return darkTextOnLightBg ? "#855600" : "#e3b341"
    }

    function barDownFor(barFg) {
        const darkTextOnLightBg = Contrast.relativeLuminance(barFg) < 0.42
        return darkTextOnLightBg ? "#b31d28" : "#ff6b6b"
    }
}
