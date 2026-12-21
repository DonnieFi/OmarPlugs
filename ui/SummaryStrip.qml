import QtQuick
import qs.Commons as Commons

// First line of the two-line header strip: global inventory counts on the left,
// honest freshness timestamp on the right. Drops freshness onto a clean second
// line on narrow viewports so nothing ever clips.
Item {
    id: root

    required property var summary
    required property Commons.Translations strings
    property bool loaded: false
    property bool isStale: false
    property string freshnessText: ""
    property string fontFamily: Commons.Style.font.family

    signal attentionClicked()

    Theme { id: theme }

    readonly property int hostCount: Number(root.summary && root.summary.hostCount) || 0
    readonly property int dnsRecordCount: Number(root.summary && root.summary.dnsRecordCount) || 0
    readonly property int routeCount: Number(root.summary && root.summary.routeCount) || 0
    readonly property int attentionCount: Number(root.summary && root.summary.attentionCount) || 0
    readonly property int downCount: Number(root.summary && root.summary.downCount) || 0

    readonly property string freshnessLabel: {
        if (!root.loaded) return root.strings.t("summary.waiting", "Waiting for collector…")
        if (!root.freshnessText) return ""
        if (root.isStale) return root.strings.t("summary.stale", "Stale · %1").arg(root.freshnessText)
        return root.strings.t("summary.updated", "Updated %1").arg(root.freshnessText)
    }

    readonly property bool wrapFreshness: root.width > 0
        && (metricsFlow.implicitWidth + freshnessItem.implicitWidth + Commons.Style.space(16)) > root.width

    implicitHeight: wrapFreshness
        ? (metricsFlow.implicitHeight + Commons.Style.spacing.sm + freshnessItem.implicitHeight)
        : Math.max(Commons.Style.space(24), metricsFlow.implicitHeight, freshnessItem.implicitHeight)

    Flow {
        id: metricsFlow
        anchors.left: parent.left
        anchors.top: root.wrapFreshness ? parent.top : undefined
        anchors.verticalCenter: root.wrapFreshness ? undefined : parent.verticalCenter
        width: root.wrapFreshness
            ? parent.width
            : Math.max(0, parent.width - freshnessItem.implicitWidth - Commons.Style.space(16))
        spacing: Commons.Style.space(16)

        Text {
            text: root.strings.tn("summary.hosts", root.hostCount, "%1 hosts")
                .arg(Commons.I18n.formatNumber(root.hostCount))
            textFormat: Text.PlainText
            color: theme.ink
            font.family: root.fontFamily
            font.pixelSize: Commons.Style.font.body
            font.features: ({ "tnum": 1 })
        }

        Text {
            visible: root.dnsRecordCount > 0 || (Number(root.summary && root.summary.resolverCount) || 0) > 0
            text: root.strings.tn("summary.names", root.dnsRecordCount, "%1 names")
                .arg(Commons.I18n.formatNumber(root.dnsRecordCount))
            textFormat: Text.PlainText
            color: theme.secondary
            font.family: root.fontFamily
            font.pixelSize: Commons.Style.font.body
            font.features: ({ "tnum": 1 })
        }

        Text {
            visible: root.routeCount > 0
            text: root.strings.tn("summary.routes", root.routeCount, "%1 routes")
                .arg(Commons.I18n.formatNumber(root.routeCount))
            textFormat: Text.PlainText
            color: theme.secondary
            font.family: root.fontFamily
            font.pixelSize: Commons.Style.font.body
            font.features: ({ "tnum": 1 })
        }

        Item {
            visible: root.attentionCount > 0
            width: visible ? attentionRow.implicitWidth : 0
            height: visible ? attentionRow.implicitHeight : 0

            Row {
                id: attentionRow
                spacing: Commons.Style.spacing.sm

                StatusMark {
                    anchors.verticalCenter: parent.verticalCenter
                    status: root.downCount > 0 ? "down" : "degraded"
                    size: Commons.Style.space(8)
                    paperColor: theme.paper
                    inkColor: theme.ink
                    accentColor: theme.accent
                }

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    text: root.strings.tn("summary.attention", root.attentionCount, "%1 need attention")
                        .arg(Commons.I18n.formatNumber(root.attentionCount))
                    textFormat: Text.PlainText
                    color: root.downCount > 0 ? theme.statusDown : theme.statusCaution
                    font.family: root.fontFamily
                    font.pixelSize: Commons.Style.font.body
                    font.bold: attentionMouse.containsMouse
                    font.features: ({ "tnum": 1 })
                }
            }

            MouseArea {
                id: attentionMouse
                anchors.fill: parent
                hoverEnabled: true
                cursorShape: Qt.PointingHandCursor
                onClicked: root.attentionClicked()
            }
        }
    }

    Text {
        id: freshnessItem
        anchors.right: root.wrapFreshness ? undefined : parent.right
        anchors.left: root.wrapFreshness ? parent.left : undefined
        anchors.top: root.wrapFreshness ? metricsFlow.bottom : undefined
        anchors.topMargin: root.wrapFreshness ? Commons.Style.spacing.sm : 0
        anchors.verticalCenter: root.wrapFreshness ? undefined : parent.verticalCenter
        text: root.freshnessLabel
        textFormat: Text.PlainText
        color: root.isStale ? theme.statusCaution : theme.secondary
        font.family: root.fontFamily
        font.pixelSize: Commons.Style.font.bodySmall
        font.features: ({ "tnum": 1 })
    }
}
