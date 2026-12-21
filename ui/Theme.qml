import QtQuick
import qs.Commons as Commons

// Pure token adapter over Omarchy's Commons.Color and Commons.Style singletons
// plus a luminance-adapted fixed semantic triad so all 24 Omarchy 4.6.1 themes
// (including Hackerman, Lumon, Rosé Pine, Lupine, White, and Vantablack) pass
// WCAG contrast without relying on theme ANSI red/yellow/green.
QtObject {
    id: root

    readonly property color paper: Commons.Color.popups.background
    readonly property color ink: Commons.Color.popups.text
    readonly property real paperLuminance: Commons.Util.luminance(paper)
    readonly property bool isLight: paperLuminance > 0.42

    readonly property color secondary: Commons.Util.alpha(ink, isLight ? 0.68 : 0.74)
    readonly property color subtle: Commons.Util.alpha(ink, isLight ? 0.48 : 0.52)
    readonly property color rule: Commons.Util.alpha(ink, isLight ? 0.16 : 0.14)
    readonly property color subtleSurface: Commons.Util.alpha(ink, isLight ? 0.04 : 0.05)

    readonly property color accent: Commons.Color.accent
    readonly property color selectedFill: Commons.Style.selectedFillFor(ink, accent, statusDown)
    readonly property color hoverFill: Commons.Style.hoverFillFor(ink, accent, statusDown)

    // Fixed semantic palette: healthy recedes to neutral ink; caution and down
    // keep distinct amber/red hues adapted strictly to background luminance.
    readonly property color statusUp: ink
    readonly property color statusObserved: secondary
    readonly property color statusNew: accent
    readonly property color statusCaution: isLight ? "#9a6700" : "#d29922"
    readonly property color statusDown: isLight ? "#c62828" : "#f05252"
    readonly property color statusMuted: subtle

    readonly property string fontFamily: Commons.Style.font.family

    function colorForStatus(status) {
        var s = String(status || "").toLowerCase()
        if (s === "reachable" || s === "up" || s === "ok") return root.statusUp
        if (s === "observed" || s === "seen") return root.statusObserved
        if (s === "new") return root.statusNew
        if (s === "degraded" || s === "drift" || s === "caution" || s === "partial" || s === "stale" || s === "rate_limited")
            return root.statusCaution
        if (s === "down" || s === "failure" || s === "unreachable" || s === "auth_failed")
            return root.statusDown
        return root.statusMuted
    }

    // Luminance-adapted semantic tones for transparent/opaque bar surfaces,
    // derived from the bar's own wallpaper-aware foreground color.
    function barCautionFor(barFg) {
        var darkTextOnLightBg = Commons.Util.luminance(barFg) < 0.42
        return darkTextOnLightBg ? "#9a6700" : "#d29922"
    }

    function barDownFor(barFg) {
        var darkTextOnLightBg = Commons.Util.luminance(barFg) < 0.42
        return darkTextOnLightBg ? "#c62828" : "#f05252"
    }
}
