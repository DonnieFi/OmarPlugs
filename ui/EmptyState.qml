import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui

// Calm quiet-first-minute / empty-state block with generous ma spacing.
Item {
    id: root

    property string title: ""
    property string detail: ""
    property string actionLabel: ""
    property color foreground: Commons.Color.popups.text
    property color secondary: Commons.Util.alpha(Commons.Color.popups.text, 0.72)
    property color accent: Commons.Color.accent
    property string fontFamily: Commons.Style.font.family

    signal actionTriggered()

    implicitWidth: Math.min(Commons.Style.space(420), emptyCol.implicitWidth + Commons.Style.space(32))
    implicitHeight: emptyCol.implicitHeight + Commons.Style.space(48)

    Column {
        id: emptyCol
        anchors.centerIn: parent
        width: Math.min(parent.width - Commons.Style.space(32), Commons.Style.space(420))
        spacing: Commons.Style.spacing.lg

        Text {
            visible: root.title !== ""
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            text: root.title
            textFormat: Text.PlainText
            color: root.foreground
            font.family: root.fontFamily
            font.pixelSize: Commons.Style.font.subtitle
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
            font.pixelSize: Commons.Style.font.body
        }

        Item {
            visible: root.actionLabel !== ""
            width: parent.width
            height: visible ? (actionBtn.implicitHeight + Commons.Style.spacing.sm) : 0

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
