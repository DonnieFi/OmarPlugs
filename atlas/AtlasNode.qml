pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import "../ui" as Kit

Rectangle {
    id: card
    required property var node
    required property Kit.Theme theme
    required property Commons.Translations strings
    required property string family
    required property bool selected
    required property bool dimmed
    required property string status
    signal invoked()
    readonly property bool hovered: hover.hovered
    x: node.x
    y: node.y
    width: node.width
    height: node.height
    radius: node.band === 3 ? height / 2 : Commons.Style.cornerRadius
    activeFocusOnTab: true
    Accessible.role: Accessible.Button
    Accessible.name: node.title + " " + node.detail
    Accessible.onPressAction: invoked()
    Keys.onEnterPressed: invoked()
    Keys.onReturnPressed: invoked()
    Keys.onSpacePressed: invoked()
    color: selected ? theme.selectedFill : hovered ? theme.hoverFill : dimmed ? "transparent" : theme.subtleSurface
    border.width: activeFocus ? 2 : 1
    border.color: activeFocus || selected ? theme.accentOnSelected : dimmed ? "transparent" : theme.rule
    HoverHandler { id: hover }
    TapHandler { onTapped: card.invoked() }
    Kit.StatusMark {
        visible: card.node.band !== 3
        anchors.left: parent.left
        anchors.leftMargin: 12
        anchors.verticalCenter: parent.verticalCenter
        selected: card.selected
        strings: card.strings
        status: card.status
    }
    Column {
        x: 30
        anchors.verticalCenter: parent.verticalCenter
        spacing: 4
        Text {
            textFormat: Text.PlainText
            text: card.node.title
            font.family: card.family
            font.pixelSize: card.theme.fontBody
            font.bold: true
            color: card.dimmed ? card.theme.secondary : card.theme.ink
        }
        Text {
            textFormat: Text.PlainText
            text: card.node.detail
            visible: text.length > 0
            font.family: card.family
            font.pixelSize: card.theme.fontCaption
            color: card.selected ? card.theme.secondaryOnSelected : card.theme.secondary
        }
    }
}
