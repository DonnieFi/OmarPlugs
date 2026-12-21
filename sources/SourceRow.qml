pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi
import "../model/Format.js" as Format

// Calm tectonic row for one pluggable read-only observation connector.
// Inline expansion stays bound to the shared keyboard cursor and Escape
// hierarchy (Enter/Space toggles, Escape collapses).
Rectangle {
    id: root

    property var row: ({})
    property bool selected: false
    property bool expanded: false
    property Commons.Translations strings: null
    property string fontFamily: theme.fontFamily

    signal activated()
    signal setupRequested()

    LanarchyUi.Theme { id: theme }

    readonly property string statusKey: "sources.status." + String(root.row.status || "unknown")
    readonly property string statusLabel: root.strings
        ? root.strings.t(root.statusKey, String(root.row.status || "unknown"))
        : String(root.row.status || "unknown")
    readonly property string observedText: {
        const raw = String(root.row.observedAt || "")
        if (raw === "") return ""
        const clock = Format.formatClockTime(raw)
        if (clock !== "") return "Observed " + clock
        return raw.length > 28 ? raw.slice(0, 28) : raw
    }
    readonly property string latencyText: {
        const n = root.row.latencyMs
        if (n === null || n === undefined || n === "") return ""
        const formatted = Format.formatRtt(n)
        return formatted === "" ? "" : "RTT " + formatted
    }
    readonly property string metaText: {
        const parts = []
        if (root.observedText !== "") parts.push(root.observedText)
        if (root.latencyText !== "") parts.push(root.latencyText)
        return parts.join("  ·  ")
    }
    readonly property string setupHint: {
        const key = String(root.row.setupHintKey || "sources.hint.generic")
        const fallback = "Read-only observation. Configure optional connectors from the setup guide."
        return root.strings ? root.strings.t(key, fallback) : fallback
    }
    readonly property string errorCode: String(root.row.safeError || "")

    implicitHeight: body.implicitHeight + Commons.Style.space(18)
    height: implicitHeight
    radius: Commons.Style.cornerRadius
    color: root.selected
        ? theme.selectedFill
        : (rowMouse.containsMouse ? theme.hoverFill : "transparent")

    Rectangle {
        visible: root.selected
        anchors.left: parent.left
        anchors.top: parent.top
        anchors.bottom: parent.bottom
        anchors.topMargin: theme.spacingSm
        anchors.bottomMargin: theme.spacingSm
        width: Commons.Style.space(2)
        color: theme.accentOnSelected
    }

    MouseArea {
        id: rowMouse
        anchors.fill: parent
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor
        onClicked: root.activated()
    }

    Column {
        id: body
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.leftMargin: Commons.Style.space(16)
        anchors.rightMargin: theme.spacingLg
        anchors.topMargin: Commons.Style.space(9)
        spacing: theme.spacingXs

        Item {
            width: parent.width
            height: Math.max(nameText.implicitHeight, statusText.implicitHeight, kindText.implicitHeight)

            LanarchyUi.StatusMark {
                id: statusMark
                anchors.left: parent.left
                anchors.verticalCenter: parent.verticalCenter
                status: String(root.row.statusMark || "unknown")
                selected: root.selected
                size: Commons.Style.space(8)
                strings: root.strings
            }

            Text {
                id: statusText
                width: Math.min(implicitWidth, parent.width * 0.34)
                elide: Text.ElideRight
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                text: root.statusLabel
                textFormat: Text.PlainText
                color: root.selected ? theme.secondaryOnSelected : theme.colorForStatus(root.row.status)
                font.family: root.fontFamily
                font.pixelSize: theme.fontBodySmall
            }

            Text {
                id: kindText
                anchors.right: statusText.left
                anchors.rightMargin: theme.spacingMd
                anchors.verticalCenter: parent.verticalCenter
                text: String(root.row.kindLabel || "").toUpperCase()
                textFormat: Text.PlainText
                color: root.selected ? theme.secondaryOnSelected : theme.subtle
                font.family: root.fontFamily
                font.pixelSize: theme.fontCaption
                font.bold: true
                font.letterSpacing: 0.6
            }

            Text {
                id: nameText
                anchors.left: statusMark.right
                anchors.leftMargin: theme.spacingMd
                anchors.right: kindText.left
                anchors.rightMargin: theme.spacingMd
                anchors.verticalCenter: parent.verticalCenter
                elide: Text.ElideRight
                text: String(root.row.name || root.row.sourceId || "")
                textFormat: Text.PlainText
                color: root.selected ? theme.accentOnSelected : theme.ink
                font.family: root.fontFamily
                font.pixelSize: theme.fontBody
                font.bold: true
            }
        }

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            text: String(root.row.countSummary || "")
            textFormat: Text.PlainText
            color: root.selected ? theme.secondaryOnSelected : theme.secondary
            font.family: root.fontFamily
            font.pixelSize: theme.fontBodySmall
        }

        Text {
            visible: String(root.row.capabilitiesText || "") !== ""
            width: parent.width
            wrapMode: Text.WordWrap
            text: {
                const prefix = root.strings
                    ? root.strings.t("sources.readOnly", "Read-only")
                    : "Read-only"
                return prefix + "  ·  " + String(root.row.capabilitiesText || "")
            }
            textFormat: Text.PlainText
            color: root.selected ? theme.secondaryOnSelected : theme.subtle
            font.family: root.fontFamily
            font.pixelSize: theme.fontCaption
        }

        Text {
            visible: root.metaText !== ""
            width: parent.width
            wrapMode: Text.WordWrap
            text: root.metaText
            textFormat: Text.PlainText
            color: root.selected ? theme.secondaryOnSelected : theme.subtle
            font.family: root.fontFamily
            font.pixelSize: theme.fontCaption
            font.features: ({ "tnum": 1 })
        }

        Text {
            visible: root.errorCode !== ""
            width: parent.width
            wrapMode: Text.WordWrap
            text: {
                const prefix = root.strings
                    ? root.strings.t("sources.errorCode", "Error code")
                    : "Error code"
                return prefix + "  ·  " + root.errorCode
            }
            textFormat: Text.PlainText
            color: root.selected ? theme.downOnSelected : theme.statusDown
            font.family: root.fontFamily
            font.pixelSize: theme.fontCaption
        }

        Column {
            visible: root.expanded
            width: parent.width
            topPadding: theme.spacingSm
            spacing: theme.spacingXs

            Rectangle {
                width: parent.width
                height: 1
                color: theme.rule
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                text: String(root.row.kindLabel || "") + "  ·  " + String(root.row.sourceId || "")
                textFormat: Text.PlainText
                color: root.selected ? theme.secondaryOnSelected : theme.secondary
                font.family: root.fontFamily
                font.pixelSize: theme.fontBodySmall
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                text: String(root.row.countsDetail || "")
                textFormat: Text.PlainText
                color: root.selected ? theme.secondaryOnSelected : theme.secondary
                font.family: root.fontFamily
                font.pixelSize: theme.fontBodySmall
                font.features: ({ "tnum": 1 })
            }

            Text {
                visible: String(root.row.observedAt || "") !== ""
                width: parent.width
                wrapMode: Text.WordWrap
                text: (root.strings ? root.strings.t("sources.observedExact", "Last observed") : "Last observed")
                    + "  ·  " + String(root.row.observedAt || "")
                textFormat: Text.PlainText
                color: root.selected ? theme.secondaryOnSelected : theme.subtle
                font.family: root.fontFamily
                font.pixelSize: theme.fontCaption
                font.features: ({ "tnum": 1 })
            }

            Text {
                width: parent.width
                wrapMode: Text.WordWrap
                text: root.setupHint
                textFormat: Text.PlainText
                color: root.selected ? theme.secondaryOnSelected : theme.secondary
                font.family: root.fontFamily
                font.pixelSize: theme.fontBodySmall
            }

            Item {
                width: parent.width
                height: setupButton.implicitHeight + theme.spacingXs

                Ui.Button {
                    id: setupButton
                    anchors.left: parent.left
                    text: root.strings
                        ? root.strings.t("sources.setupConnector", "Setup reference")
                        : "Setup reference"
                    bordered: true
                    foreground: root.selected ? theme.accentOnSelected : theme.ink
                    accent: root.selected ? theme.accentOnSelected : theme.accentText
                    fontFamily: root.fontFamily
                    fontSize: theme.fontBodySmall
                    onClicked: root.setupRequested()
                }
            }
        }
    }
}
