import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui

// Calm quiet-first-minute / empty-state block with generous ma spacing.
Item {
    id: root

    Theme { id: theme }

    property string title: ""
    property string detail: ""
    property string actionLabel: ""
    property color foreground: theme.ink
    property color secondary: theme.secondary
    property color accent: Commons.Color.accent
    property string fontFamily: theme.fontFamily

    signal actionTriggered()

    implicitWidth: Math.min(Commons.Style.space(420), emptyCol.implicitWidth + Commons.Style.space(32))
    implicitHeight: emptyCol.implicitHeight + Commons.Style.space(48)

    Column {
        id: emptyCol
        anchors.centerIn: parent
        width: Math.min(parent.width - Commons.Style.space(32), Commons.Style.space(420))
        spacing: theme.spacingLg

        Text {
            visible: root.title !== ""
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            text: root.title
            textFormat: Text.PlainText
            color: root.foreground
            font.family: root.fontFamily
            font.pixelSize: theme.fontSubtitle
            font.bold: true
        }

        Text {
            visible: root.detail !== ""
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            text: root.detail
            textFormat: Text.PlainText
            color: root.secondary
            font.family: root.fontFamily
            font.pixelSize: theme.fontBody
        }

        Item {
            visible: root.actionLabel !== ""
            width: parent.width
            height: visible ? (actionBtn.implicitHeight + theme.spacingSm) : 0

            Ui.Button {
                id: actionBtn
                anchors.horizontalCenter: parent.horizontalCenter
                anchors.bottom: parent.bottom
                text: root.actionLabel
                bordered: true
                foreground: root.foreground
                accent: root.accent
                fontFamily: root.fontFamily
                onClicked: root.actionTriggered()
            }
        }
    }
}
