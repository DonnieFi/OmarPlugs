pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import "../model/Format.js" as Format

// Second line of the two-line header strip: independent DNS resolver latencies
// and honest comparison status (never claims "names agree" without comparison
// evidence). Constrains chip widths so long resolver names never clip.
Item {
    id: root

    required property var resolvers
    required property Commons.Translations strings
    property int recordCount: 0
    property int agreedOwnerCount: 0
    property int dnsDiffCount: 0
    property bool hasDnsComparison: false
    property string selectedResolverId: ""
    property string fontFamily: theme.fontFamily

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
        if (root.hasDnsComparison && root.resolverList.length >= 2) {
            const nameCount = root.agreedOwnerCount
            if (nameCount > 0) {
                return root.strings.tn("resolver.agree", nameCount, "%1 names agree")
                    .arg(Commons.I18n.formatNumber(nameCount))
            }
        }
        if (root.resolverList.length >= 2 && root.recordCount > 0 && !root.hasDnsComparison) {
            return root.strings.t("resolver.notCompared", "Not yet compared")
        }
        if (root.recordCount > 0) {
            return root.strings.tn("resolver.records", root.recordCount, "%1 records")
                .arg(Commons.I18n.formatNumber(root.recordCount))
        }
        return ""
    }

    readonly property bool wrapVerdict: root.width > 0
        && (resolversFlow.implicitWidth + verdictBox.implicitWidth + Commons.Style.space(16)) > root.width

    visible: root.hasResolvers || root.dnsDiffCount > 0
    implicitHeight: visible
        ? (wrapVerdict
            ? (resolversFlow.implicitHeight + theme.spacingSm + verdictBox.implicitHeight)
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
        spacing: Commons.Style.space(12)

        Text {
            text: root.strings.t("resolver.heading", "DNS")
            textFormat: Text.PlainText
            color: theme.subtle
            font.family: root.fontFamily
            font.pixelSize: theme.fontBodySmall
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

                readonly property real maxChipWidth: Math.max(0, Math.min(Commons.Style.space(300), resolversFlow.width))
                readonly property real desiredWidth: chipMark.width + nameLabel.implicitWidth
                    + (rttLabel !== "" ? (rttText.implicitWidth + theme.spacingMd) : 0)
                    + theme.spacingMd + theme.spacingLg * 2

                width: Math.min(maxChipWidth, desiredWidth)
                height: Commons.Style.space(22)
                radius: Commons.Style.cornerRadius
                color: chipMouse.containsMouse
                    ? theme.hoverFill
                    : (isSelected ? theme.selectedFill : "transparent")
                border.width: isSelected ? 1 : 0
                border.color: isSelected ? theme.statusUp : "transparent"

                Behavior on color {
                    ColorAnimation {
                        duration: Commons.Style.duration(120)
                        easing.type: Easing.Bezier
                        easing.bezierCurve: Commons.Style.easeOut
                    }
                }

                Row {
                    id: chipRow
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: theme.spacingLg
                    anchors.rightMargin: theme.spacingLg
                    spacing: theme.spacingMd

                    StatusMark {
                        id: chipMark
                        selected: resolverChip.isSelected
                        anchors.verticalCenter: parent.verticalCenter
                        status: resolverChip.resStatus
                        size: Commons.Style.space(7)
                        strings: root.strings
                    }

                    Text {
                        id: nameLabel
                        anchors.verticalCenter: parent.verticalCenter
                        width: Math.min(
                            implicitWidth,
                            Math.max(
                                0,
                                chipRow.width - chipMark.width - theme.spacingMd
                                    - (rttText.visible ? (rttText.implicitWidth + theme.spacingMd) : 0)
                            )
                        )
                        elide: Text.ElideRight
                        text: resolverChip.resName
                        textFormat: Text.PlainText
                        color: resolverChip.isSelected ? theme.accentOnSelected : theme.ink
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBodySmall
                        font.bold: resolverChip.isSelected
                    }

                    Text {
                        id: rttText
                        visible: resolverChip.rttLabel !== "" && chipRow.width >= implicitWidth + Commons.Style.space(60)
                        anchors.verticalCenter: parent.verticalCenter
                        text: resolverChip.rttLabel
                        textFormat: Text.PlainText
                        color: resolverChip.isSelected ? theme.secondaryOnSelected
                            : resolverChip.isDown ? theme.statusDown : theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBodySmall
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
        anchors.topMargin: root.wrapVerdict ? theme.spacingSm : 0
        anchors.verticalCenter: root.wrapVerdict ? undefined : parent.verticalCenter
        implicitWidth: verdictRow.implicitWidth
        implicitHeight: Commons.Style.space(22)
        width: implicitWidth
        height: implicitHeight

        Row {
            id: verdictRow
            anchors.verticalCenter: parent.verticalCenter
            spacing: theme.spacingSm

            StatusMark {
                visible: root.hasDrift || root.comparisonPaused
                anchors.verticalCenter: parent.verticalCenter
                status: root.hasDrift ? "drift" : "degraded"
                size: Commons.Style.space(8)
                strings: root.strings
            }

            Text {
                anchors.verticalCenter: parent.verticalCenter
                text: root.verdictText
                textFormat: Text.PlainText
                color: (root.hasDrift || root.comparisonPaused) ? theme.statusCaution : theme.secondary
                font.family: root.fontFamily
                font.pixelSize: theme.fontBodySmall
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
