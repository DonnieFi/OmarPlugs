import QtQuick
import qs.Commons as Commons
import ".." as Root

// Bar mark + verdict readout for horizontal, vertical, and transparent bars.
// Never paints a permanent background pill and never animates foreground
// independently of Omarchy's bar theme transition.
Item {
    id: root

    property bool vertical: false
    property string fixedEdge: "center"
    property int barSize: theme.barSizeHorizontal
    property color foreground: Commons.Color.foreground
    property string fontFamily: theme.fontFamily
    // "hosts" | "attention" | "dns" | "minimal"
    property string mode: "hosts"
    property var summary: ({})
    property bool isStale: false
    property string compactStaleAge: ""
    property bool active: false

    Theme { id: theme }

    readonly property int hostCount: Number(root.summary && root.summary.hostCount) || 0
    readonly property int dnsRecordCount: Number(root.summary && root.summary.dnsRecordCount) || 0
    readonly property int dnsDistinctOwners: Number(root.summary && root.summary.dnsDistinctOwners) || 0
    readonly property int dnsDiffCount: Number(root.summary && root.summary.dnsDiffCount) || 0
    readonly property int downCount: Number(root.summary && root.summary.downCount) || 0
    readonly property int resolverDownCount: Number(root.summary && root.summary.resolverDownCount) || 0
    readonly property int attentionCount: Number(root.summary && root.summary.attentionCount) || 0
    readonly property string healthStatus: String((root.summary && (root.summary.healthStatus || root.summary.overallStatus)) || "waiting")

    readonly property bool hasDown: root.downCount > 0 || root.resolverDownCount > 0 || root.healthStatus === "degraded" || root.healthStatus === "down" || root.healthStatus === "unavailable"
    readonly property bool hasDnsIssue: root.dnsDiffCount > 0 || root.resolverDownCount > 0
    readonly property bool hasAttention: root.attentionCount > 0 || root.hasDown || root.healthStatus === "attention"

    readonly property color alertTone: theme.barDownFor(root.foreground)
    readonly property color cautionTone: theme.barCautionFor(root.foreground)

    readonly property string rawReadoutText: {
        if (root.mode === "minimal") return ""
        if (root.isStale && root.compactStaleAge !== "") return root.compactStaleAge
        if (root.hasDnsIssue && (root.mode === "dns" || (root.downCount === 0 && root.healthStatus !== "degraded"))) {
            return "DNS"
        }
        if (root.hasAttention) {
            return root.attentionCount > 0 ? (String(root.attentionCount) + "!") : "!"
        }
        if (root.mode === "attention") return ""
        if (root.mode === "dns") {
            const count = root.dnsDistinctOwners > 0 ? root.dnsDistinctOwners : root.dnsRecordCount
            return count > 0 ? String(count) : ""
        }
        return root.hostCount > 0 ? String(root.hostCount) : ""
    }

    readonly property real iconPx: Math.max(
        Commons.Style.space(12),
        Math.min(Commons.Style.space(16), root.barSize - Commons.Style.space(8))
    )
    readonly property real itemGap: Commons.Style.space(4)
    readonly property real textPixelSize: root.vertical
        ? theme.fontCaption
        : theme.fontBodySmall

    FontMetrics {
        id: readoutMetrics
        font.family: root.fontFamily
        font.pixelSize: root.textPixelSize
        font.bold: root.hasAttention
    }

    readonly property real measuredRawWidth: root.rawReadoutText !== ""
        ? Math.ceil(readoutMetrics.advanceWidth(root.rawReadoutText))
        : 0

    // On vertical bars, measure readout width against actual cross-axis barSize
    // (minus optical margins) so wide counts never overflow narrow vertical bars.
    readonly property real verticalMaxTextWidth: Math.max(0, root.barSize - Commons.Style.space(4))
    readonly property bool verticalTextFits: !root.vertical
        || (root.barSize >= Commons.Style.space(26) && root.measuredRawWidth <= root.verticalMaxTextWidth)
    readonly property bool showText: root.rawReadoutText !== "" && root.verticalTextFits

    readonly property real reservedTextWidth: root.showText
        ? (root.vertical
            ? Math.min(root.verticalMaxTextWidth, root.measuredRawWidth)
            : Math.max(root.measuredRawWidth, Math.ceil(readoutMetrics.advanceWidth("88"))))
        : 0

    readonly property real reservedTextHeight: root.showText
        ? Math.ceil(readoutMetrics.height)
        : 0

    readonly property bool markAtTrailingEdge: root.fixedEdge === "end"

    readonly property color labelColor: {
        if (root.hasDown) return root.alertTone
        if (root.hasAttention || root.hasDnsIssue) return root.cautionTone
        if (root.isStale) return Commons.Util.alpha(root.foreground, 0.72)
        return root.foreground
    }

    implicitWidth: root.vertical
        ? Math.max(root.iconPx, root.reservedTextWidth)
        : (root.iconPx + (root.showText ? (root.itemGap + root.reservedTextWidth) : 0))

    implicitHeight: root.vertical
        ? (root.iconPx + (root.showText ? (root.itemGap + root.reservedTextHeight) : 0))
        : Math.max(root.iconPx, root.reservedTextHeight)

    Root.LanarchyIcon {
        id: castleMark
        iconSize: root.iconPx
        color: root.foreground
        accent: Commons.Color.accent
        alert: root.alertTone
        alarmed: root.hasDown
        active: false

        x: root.vertical
            ? Math.round((root.width - width) / 2)
            : (root.markAtTrailingEdge && root.showText
                ? Math.round(root.width - width)
                : 0)
        y: root.vertical
            ? (root.markAtTrailingEdge && root.showText
                ? Math.round(root.height - height)
                : 0)
            : Math.round((root.height - height) / 2)
    }

    Text {
        id: readoutLabel
        visible: root.showText
        text: root.rawReadoutText
        textFormat: Text.PlainText
        color: root.labelColor
        font.family: root.fontFamily
        font.pixelSize: root.textPixelSize
        font.bold: root.hasAttention
        font.features: ({ "tnum": 1 })
        renderType: Text.NativeRendering
        width: root.reservedTextWidth
        horizontalAlignment: root.vertical
            ? Text.AlignHCenter
            : (root.markAtTrailingEdge ? Text.AlignRight : Text.AlignLeft)
        verticalAlignment: Text.AlignVCenter

        x: root.vertical
            ? Math.round((root.width - width) / 2)
            : (root.markAtTrailingEdge
                ? 0
                : Math.round(castleMark.width + root.itemGap))
        y: root.vertical
            ? (root.markAtTrailingEdge
                ? 0
                : Math.round(castleMark.height + root.itemGap))
            : Math.round((root.height - height) / 2)
    }
}
