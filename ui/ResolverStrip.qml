pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import "../model/Format.js" as Format

// Second line of the two-line header strip: independent DNS resolver latencies
// and comparison status (agree / drift / comparison paused).
Item {
    id: root

    required property var resolvers
    required property Commons.Translations strings
    property int recordCount: 0
    property int dnsDiffCount: 0
    property string selectedResolverId: ""
    property string fontFamily: Commons.Style.font.family

    signal resolverSelected(string resolverId)
    signal discrepanciesSelected()

    Theme { id: theme }

    readonly property var resolverList: Array.isArray(root.resolvers) ? root.resolvers : []
    readonly property bool hasResolvers: root.resolverList.length > 0
    readonly property bool anyResolverDown: {
        for (let i = 0; i < root.resolverList.length; i++) {
            const r = root.resolverList[i]
            if (r && r.status === "down") return true
        }
        return false
    }

    readonly property bool comparisonPaused: root.resolverList.length >= 2 && root.anyResolverDown
    readonly property bool hasDrift: !root.comparisonPaused && root.dnsDiffCount > 0

    readonly property string verdictText: {
        if (root.comparisonPaused) return root.strings.t("resolver.comparisonPaused", "Comparison paused")
        if (root.hasDrift) {
            return root.strings.tn("resolver.differs", root.dnsDiffCount, "%1 differences")
                .arg(Commons.I18n.formatNumber(root.dnsDiffCount))
        }
        if (root.resolverList.length >= 2 && root.recordCount > 0) {
            return root.strings.tn("resolver.agree", root.recordCount, "%1 names agree")
                .arg(Commons.I18n.formatNumber(root.recordCount))
        }
        if (root.recordCount > 0) {
            return root.strings.tn("resolver.localNames", root.recordCount, "%1 local names")
                .arg(Commons.I18n.formatNumber(root.recordCount))
        }
        return ""
    }

    readonly property bool wrapVerdict: root.width > 0
        && (resolversFlow.implicitWidth + verdictBox.implicitWidth + Commons.Style.space(16)) > root.width

    visible: root.hasResolvers || root.dnsDiffCount > 0
    implicitHeight: visible
        ? (wrapVerdict
            ? (resolversFlow.implicitHeight + Commons.Style.spacing.sm + verdictBox.implicitHeight)
            : Math.max(Commons.Style.space(24), resolversFlow.implicitHeight, verdictBox.implicitHeight))
        : 0

    Flow {
        id: resolversFlow
        anchors.left: parent.left
        anchors.top: root.wrapVerdict ? parent.top : undefined
        anchors.verticalCenter: root.wrapVerdict ? undefined : parent.verticalCenter
        width: root.wrapVerdict
            ? parent.width
            : Math.max(0, parent.width - verdictBox.implicitWidth - Commons.Style.space(16))
        spacing: Commons.Style.space(14)

        Text {
            text: root.strings.t("resolver.heading", "DNS")
            textFormat: Text.PlainText
            color: theme.subtle
            font.family: root.fontFamily
            font.pixelSize: Commons.Style.font.bodySmall
            font.bold: true
            height: Commons.Style.space(22)
            verticalAlignment: Text.AlignVCenter
        }

        Repeater {
            model: root.resolverList

            delegate: Rectangle {
                id: resolverChip
                required property var modelData

                readonly property string resId: String(modelData.id || "")
                readonly property string resName: String(modelData.name || modelData.address || "DNS")
                readonly property string resStatus: String(modelData.status || "unknown")
                readonly property bool isDown: resStatus === "down"
                readonly property bool isSelected: root.selectedResolverId !== "" && root.selectedResolverId === resId
                readonly property string rttLabel: isDown
                    ? root.strings.t("resolver.noResponse", "No response")
                    : Format.formatRtt(modelData.rttMs)

                width: chipRow.implicitWidth + Commons.Style.spacing.lg * 2
                height: Commons.Style.space(22)
                radius: Commons.Style.cornerRadius
                color: chipMouse.containsMouse
                    ? theme.hoverFill
                    : (isSelected ? theme.selectedFill : "transparent")

                Behavior on color {
                    ColorAnimation {
                        duration: Commons.Style.duration(120)
                        easing.type: Easing.Bezier
                        easing.bezierCurve: Commons.Style.easeOut
                    }
                }

                Row {
                    id: chipRow
                    anchors.centerIn: parent
                    spacing: Commons.Style.spacing.md

                    StatusMark {
                        anchors.verticalCenter: parent.verticalCenter
                        status: resolverChip.resStatus
                        size: Commons.Style.space(7)
                        paperColor: theme.paper
                        inkColor: theme.ink
                        accentColor: theme.accent
                    }

                    Text {
                        anchors.verticalCenter: parent.verticalCenter
                        text: resolverChip.resName
                        textFormat: Text.PlainText
                        color: resolverChip.isSelected ? theme.accent : theme.ink
                        font.family: root.fontFamily
                        font.pixelSize: Commons.Style.font.bodySmall
                        font.bold: resolverChip.isSelected
                    }

                    Text {
                        visible: resolverChip.rttLabel !== ""
                        anchors.verticalCenter: parent.verticalCenter
                        text: resolverChip.rttLabel
                        textFormat: Text.PlainText
                        color: resolverChip.isDown ? theme.statusDown : theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: Commons.Style.font.bodySmall
                        font.features: ({ "tnum": 1 })
                    }
                }

                MouseArea {
                    id: chipMouse
                    anchors.fill: parent
                    hoverEnabled: true
                    cursorShape: Qt.PointingHandCursor
                    onClicked: root.resolverSelected(resolverChip.resId)
                }
            }
        }
    }

    Item {
        id: verdictBox
        visible: root.verdictText !== ""
        anchors.right: root.wrapVerdict ? undefined : parent.right
        anchors.left: root.wrapVerdict ? parent.left : undefined
        anchors.top: root.wrapVerdict ? resolversFlow.bottom : undefined
        anchors.topMargin: root.wrapVerdict ? Commons.Style.spacing.sm : 0
        anchors.verticalCenter: root.wrapVerdict ? undefined : parent.verticalCenter
        implicitWidth: verdictRow.implicitWidth
        implicitHeight: Commons.Style.space(22)
        width: implicitWidth
        height: implicitHeight

        Row {
            id: verdictRow
            anchors.verticalCenter: parent.verticalCenter
            spacing: Commons.Style.spacing.sm

            StatusMark {
                visible: root.hasDrift || root.comparisonPaused
                anchors.verticalCenter: parent.verticalCenter
                status: root.hasDrift ? "drift" : "degraded"
                size: Commons.Style.space(8)
                paperColor: theme.paper
                inkColor: theme.ink
                accentColor: theme.accent
            }

            Text {
                anchors.verticalCenter: parent.verticalCenter
                text: root.verdictText
                textFormat: Text.PlainText
                color: (root.hasDrift || root.comparisonPaused) ? theme.statusCaution : theme.secondary
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.bodySmall
                font.bold: root.hasDrift && verdictMouse.containsMouse
                font.features: ({ "tnum": 1 })
            }
        }

        MouseArea {
            id: verdictMouse
            anchors.fill: parent
            enabled: root.hasDrift
            hoverEnabled: enabled
            cursorShape: enabled ? Qt.PointingHandCursor : Qt.ArrowCursor
            onClicked: root.discrepanciesSelected()
        }
    }
}
