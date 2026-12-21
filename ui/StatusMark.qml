import QtQuick
import QtQuick.Shapes
import qs.Commons as Commons

// Shape-first status indicator so color is never the sole channel:
//   reachable -> solid circle
//   observed  -> outline circle
//   new       -> quiet hollow diamond (◇) for new arrivals
//   degraded / drift -> warning triangle
//   down      -> urgent square
//   muted / unknown  -> subtle ring (>= 3:1 contrast)
// Reuses Theme tokens directly with zero duplicate palette definitions.
Item {
    id: root

    property bool selected: false
    property string status: "reachable"
    property real size: Commons.Style.space(8)
    property string accessibleLabel: ""
    property Commons.Translations strings: null

    Theme { id: theme }

    readonly property string normalizedStatus: {
        const s = String(root.status || "").trim().toLowerCase()
        if (s === "up" || s === "online" || s === "ok") return "reachable"
        if (s === "seen" || s === "seen_recently") return "observed"
        if (s === "new" || s === "new_arrival" || s === "new_device"
                || s === "arrival" || s === "diamond" || s === "◇") return "new"
        if (s === "warning" || s === "caution" || s === "partial" || s === "stale" || s === "attention") return "degraded"
        if (s === "offline" || s === "unreachable" || s === "failure") return "down"
        if (s === "reachable" || s === "observed" || s === "degraded"
                || s === "drift" || s === "down" || s === "muted") {
            return s
        }
        return "unknown"
    }

    // Semantic shape glyph: '◇' names the quiet new-arrival diamond without
    // breaking the shape-first rendering or relying on color alone.
    readonly property string semanticGlyph: root.normalizedStatus === "new" ? "◇" : ""

    readonly property color activeColor: {
        if (root.selected) {
            if (normalizedStatus === "reachable") return theme.upOnSelected
            if (normalizedStatus === "down") return theme.downOnSelected
            if (normalizedStatus === "degraded" || normalizedStatus === "drift") return theme.cautionOnSelected
            if (normalizedStatus === "new") return theme.accentOnSelected
            return theme.secondaryOnSelected
        }
        if (normalizedStatus === "reachable") return theme.statusUp
        if (normalizedStatus === "observed") return theme.statusObserved
        if (normalizedStatus === "new") return theme.statusNew
        // theme.statusNew is accentText: >= 4.5:1 against paper on all 24 themes.
        if (normalizedStatus === "degraded" || normalizedStatus === "drift") return theme.statusCaution
        if (normalizedStatus === "down") return theme.statusDown
        return theme.statusUnknownMark
    }

    readonly property bool filledShape: normalizedStatus === "reachable"
        || normalizedStatus === "degraded"
        || normalizedStatus === "drift"
        || normalizedStatus === "down"

    readonly property string shapePath: {
        if (normalizedStatus === "new") {
            return "M32 6 L58 32 L32 58 L6 32 Z"
        }
        if (normalizedStatus === "degraded" || normalizedStatus === "drift") {
            return "M32 7 L58 55 L6 55 Z"
        }
        if (normalizedStatus === "down") {
            return "M11 11 H53 V53 H11 Z"
        }
        return "M32 10 A22 22 0 1 1 31.99 10 Z"
    }

    readonly property string defaultAccessibleName: {
        const key = "status." + normalizedStatus
        if (root.strings) return root.strings.t(key, normalizedStatus)
        if (normalizedStatus === "reachable") return "Reachable"
        if (normalizedStatus === "observed") return "Observed"
        if (normalizedStatus === "new") return "New arrival"
        if (normalizedStatus === "degraded") return "Degraded"
        if (normalizedStatus === "drift") return "DNS drift"
        if (normalizedStatus === "down") return "Unreachable"
        if (normalizedStatus === "muted") return "Muted"
        return "Unknown"
    }

    implicitWidth: Math.max(6, Math.round(root.size))
    implicitHeight: Math.max(6, Math.round(root.size))
    width: implicitWidth
    height: implicitHeight

    Accessible.role: Accessible.Indicator
    Accessible.name: root.accessibleLabel !== "" ? root.accessibleLabel : root.defaultAccessibleName

    Shape {
        width: 64
        height: 64
        anchors.centerIn: parent
        antialiasing: true
        preferredRendererType: Shape.CurveRenderer
        transform: Scale {
            origin.x: 32
            origin.y: 32
            xScale: root.width / 64
            yScale: root.height / 64
        }

        ShapePath {
            fillColor: root.filledShape ? root.activeColor : "transparent"
            strokeColor: root.filledShape ? "transparent" : root.activeColor
            strokeWidth: root.filledShape
                ? 0
                : (root.normalizedStatus === "new" ? 8 : (root.normalizedStatus === "observed" ? 7 : 6))
            joinStyle: ShapePath.MiterJoin
            capStyle: ShapePath.RoundCap
            PathSvg {
                path: root.shapePath
            }
        }
    }
}
