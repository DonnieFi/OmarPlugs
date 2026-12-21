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
    property int barSize: Commons.Style.bar.sizeHorizontal
    property color foreground: Commons.Color.foreground
    property string fontFamily: Commons.Style.font.family
    // "hosts" | "attention" | "dns" | "minimal"
    property string mode: "hosts"
    property var summary: ({})
    property bool isStale: false
    property string compactStaleAge: ""
    property bool active: false

    Theme { id: theme }

    readonly property int hostCount: Number(root.summary && root.summary.hostCount) || 0
    readonly property int dnsRecordCount: Number(root.summary && root.summary.dnsRecordCount) || 0
    readonly property int dnsDiffCount: Number(root.summary && root.summary.dnsDiffCount) || 0
    readonly property int downCount: Number(root.summary && root.summary.downCount) || 0
    readonly property int degradedCount: Number(root.summary && root.summary.degradedCount) || 0
    readonly property int resolverDownCount: Number(root.summary && root.summary.resolverDownCount) || 0
    readonly property int attentionCount: Number(root.summary && root.summary.attentionCount) || 0

    readonly property bool hasDown: root.downCount > 0 || root.resolverDownCount > 0
    readonly property bool hasDnsIssue: root.dnsDiffCount > 0 || root.resolverDownCount > 0
    readonly property bool hasAttention: root.attentionCount > 0

    readonly property color alertTone: theme.barDownFor(root.foreground)
    readonly property color cautionTone: theme.barCautionFor(root.foreground)

    readonly property string rawReadoutText: {
        if (root.mode === "minimal") return ""
        if (root.isStale && root.compactStaleAge !== "") return root.compactStaleAge
        if (root.hasDnsIssue && (root.mode === "dns" || (root.downCount === 0 && root.degradedCount === 0)))
            return "DNS"
        if (root.hasAttention) return String(root.attentionCount) + "!"
        if (root.mode === "attention") return ""
        if (root.mode === "dns") return root.dnsRecordCount > 0 ? String(root.dnsRecordCount) : ""
        return root.hostCount > 0 ? String(root.hostCount) : ""
    }

    // Suppress text on narrow vertical bars so the Castle Socket stays crisp.
    readonly property bool compactVertical: root.vertical && root.barSize < Commons.Style.space(26)
    readonly property bool showText: !root.compactVertical && root.rawReadoutText !== ""

    readonly property real iconPx: Math.max(
        Commons.Style.space(12),
        Math.min(Commons.Style.space(16), root.barSize - Commons.Style.space(8))
    )
    readonly property real itemGap: Commons.Style.space(4)
    readonly property real textPixelSize: root.vertical
        ? Commons.Style.font.caption
        : Commons.Style.font.bodySmall

    FontMetrics {
        id: readoutMetrics
        font.family: root.fontFamily
        font.pixelSize: root.textPixelSize
        font.bold: root.hasAttention
    }

    readonly property real reservedTextWidth: root.showText
        ? Math.max(
            Math.ceil(readoutMetrics.advanceWidth(root.rawReadoutText)),
            Math.ceil(readoutMetrics.advanceWidth(root.vertical ? "99" : "88"))
        )
        : 0

    readonly property real reservedTextHeight: root.showText
        ? Math.ceil(readoutMetrics.height)
        : 0

    readonly property bool markAtTrailingEdge: root.fixedEdge === "end"

    readonly property color labelColor: {
        if (root.hasDown) return root.alertTone
        if (root.hasAttention || root.hasDnsIssue) return root.cautionTone
        if (root.isStale) return Commons.Util.alpha(root.foreground, 0.65)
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
