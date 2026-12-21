import QtQuick
import QtQuick.Shapes
import qs.Commons as Commons

// Shape-first status indicator so color is never the sole channel:
//   reachable -> solid circle
//   observed  -> outline circle
//   new       -> accent diamond
//   degraded / drift -> warning triangle
//   down      -> urgent square
//   muted / unknown  -> subtle ring
Item {
    id: root

    property string status: "reachable"
    property real size: Commons.Style.space(8)
    property color paperColor: Commons.Color.popups.background
    property color inkColor: Commons.Color.popups.text
    property color accentColor: Commons.Color.accent
    property string accessibleLabel: ""

    readonly property string normalizedStatus: {
        var s = String(root.status || "").toLowerCase()
        if (s === "up" || s === "online" || s === "ok") return "reachable"
        if (s === "seen") return "observed"
        if (s === "warning" || s === "caution" || s === "partial" || s === "stale") return "degraded"
        if (s === "offline" || s === "unreachable" || s === "failure") return "down"
        if (s === "reachable" || s === "observed" || s === "new" || s === "degraded" || s === "drift" || s === "down" || s === "muted")
            return s
        return "unknown"
    }

    readonly property bool isLightPaper: Commons.Util.luminance(root.paperColor) > 0.42
    readonly property color secondaryColor: Commons.Util.alpha(root.inkColor, isLightPaper ? 0.68 : 0.74)
    readonly property color subtleColor: Commons.Util.alpha(root.inkColor, isLightPaper ? 0.46 : 0.50)
    readonly property color cautionColor: isLightPaper ? "#9a6700" : "#d29922"
    readonly property color downColor: isLightPaper ? "#c62828" : "#f05252"

    readonly property color activeColor: {
        if (normalizedStatus === "reachable") return root.inkColor
        if (normalizedStatus === "observed") return root.secondaryColor
        if (normalizedStatus === "new") return root.accentColor
        if (normalizedStatus === "degraded" || normalizedStatus === "drift") return root.cautionColor
        if (normalizedStatus === "down") return root.downColor
        return root.subtleColor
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
        // Circle (64x64 viewBox) for reachable (solid), observed (outline), muted/unknown (subtle ring)
        return "M32 10 A22 22 0 1 1 31.99 10 Z"
    }

    readonly property string defaultAccessibleName: {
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
            strokeWidth: root.filledShape ? 0 : (root.normalizedStatus === "new" ? 8 : (root.normalizedStatus === "observed" ? 7 : 5))
            joinStyle: ShapePath.MiterJoin
            capStyle: ShapePath.RoundCap
            PathSvg {
                path: root.shapePath
            }
        }
    }
}
