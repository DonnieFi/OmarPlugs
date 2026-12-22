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
    required property bool traced
    required property string status
    signal invoked()
    readonly property bool hovered: hover.hovered
    readonly property bool isCore: node.band === 1
    readonly property bool isGear: node.band === 2
    readonly property bool isSlot: node.kind === "external-slot"
    readonly property bool isTail: node.band === 4
    readonly property bool isHealthy: status === "reachable" || status === "up" || status === "ok"

    x: node.x
    y: node.y
    width: node.width
    height: node.height
    radius: isTail ? height / 2 : Commons.Style.cornerRadius + 2
    activeFocusOnTab: true
    Accessible.role: Accessible.Button
    Accessible.name: node.title + " " + node.detail
    Accessible.onPressAction: invoked()
    Keys.onEnterPressed: invoked()
    Keys.onReturnPressed: invoked()
    Keys.onSpacePressed: invoked()

    color: selected ? theme.selectedFill
        : hovered ? theme.hoverFill
        : traced ? Qt.tint(Commons.Util.alpha(theme.paper, 0.95), Commons.Util.alpha(theme.accentText, 0.18))
        : isSlot ? Commons.Util.alpha(theme.paper, 0.78)
        : dimmed ? Commons.Util.alpha(theme.paper, 0.62)
        : Qt.tint(
            Commons.Util.alpha(theme.paper, 0.94),
            Commons.Util.alpha(theme.ink, theme.isLight ? 0.04 : 0.09)
        )
    border.width: activeFocus ? 2 : (selected || hovered || traced ? 1.8 : 1.2)
    border.color: activeFocus || selected ? theme.accentOnSelected
        : hovered || traced ? theme.accentText
        : isSlot ? Commons.Util.alpha(theme.secondary, 0.62)
        : dimmed ? Commons.Util.alpha(theme.rule, 0.45)
        : isGear ? Commons.Util.alpha(theme.accentText, 0.62)
        : isHealthy ? Commons.Util.alpha(theme.statusUp, 0.58)
        : isCore ? Commons.Util.alpha(theme.ink, 0.44)
        : Commons.Util.alpha(theme.ink, theme.isLight ? 0.30 : 0.28)

    Behavior on opacity {
        NumberAnimation { duration: 160; easing.type: Easing.OutCubic }
    }
    Behavior on color {
        ColorAnimation { duration: 150; easing.type: Easing.OutCubic }
    }
    Behavior on border.color {
        ColorAnimation { duration: 150; easing.type: Easing.OutCubic }
    }
    Behavior on scale {
        NumberAnimation { duration: 140; easing.type: Easing.OutCubic }
    }
    scale: hovered && !isTail ? 1.015 : 1.0
    opacity: dimmed && !selected && !hovered ? 0.32 : 1.0

    // Quiet emerald/semantic tectonic accent edge on core, network gear, healthy, and traced nodes.
    Rectangle {
        visible: !card.isTail && !card.isSlot && !card.dimmed && (card.isCore || card.isGear || card.node.kind === "external" || card.isHealthy || card.traced)
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.leftMargin: 3
        anchors.rightMargin: 3
        height: 2
        radius: 1
        color: card.selected || card.traced ? card.theme.accentText
            : card.status === "down" ? card.theme.statusDown
            : card.status === "drift" || card.status === "degraded" ? card.theme.statusCaution
            : card.isGear ? Commons.Util.alpha(card.theme.accentText, 0.86)
            : card.isHealthy ? Commons.Util.alpha(card.theme.statusUp, 0.86)
            : card.node.kind === "external" ? card.theme.accentText
            : Commons.Util.alpha(card.theme.ink, 0.42)
    }

    HoverHandler { id: hover }
    TapHandler { onTapped: card.invoked() }

    Kit.StatusMark {
        id: mark
        visible: !card.isTail && !card.isSlot
        anchors.left: parent.left
        anchors.leftMargin: 12
        anchors.verticalCenter: parent.verticalCenter
        selected: card.selected
        size: card.isCore ? 9 : 8
        strings: card.strings
        status: card.status
    }

    Column {
        anchors.left: parent.left
        anchors.leftMargin: card.isTail ? 18 : card.isSlot ? 16 : 32
        anchors.right: metricText.visible ? metricText.left : parent.right
        anchors.rightMargin: 12
        anchors.verticalCenter: parent.verticalCenter
        spacing: 3

        Text {
            width: parent.width
            textFormat: Text.PlainText
            text: card.node.title
            elide: Text.ElideRight
            font.family: card.family
            font.pixelSize: card.isCore ? card.theme.fontBody + 1 : card.theme.fontBody
            font.bold: true
            color: card.isSlot ? card.theme.secondary
                : card.dimmed ? card.theme.secondary
                : card.theme.ink
        }

        Text {
            width: parent.width
            textFormat: Text.PlainText
            text: card.node.detail
            visible: text.length > 0
            elide: Text.ElideRight
            font.family: card.family
            font.pixelSize: card.theme.fontCaption
            color: card.selected ? card.theme.secondaryOnSelected : card.theme.secondary
        }
    }

    Text {
        id: metricText
        visible: text.length > 0
        anchors.right: parent.right
        anchors.rightMargin: card.isTail ? 18 : 12
        anchors.verticalCenter: parent.verticalCenter
        textFormat: Text.PlainText
        text: card.node.metric || ""
        font.family: card.family
        font.pixelSize: card.isTail ? card.theme.fontBody : card.theme.fontCaption
        font.bold: card.isTail || card.isSlot
        color: card.isSlot ? card.theme.accentText
            : card.selected ? card.theme.secondaryOnSelected
            : card.isHealthy ? card.theme.statusUp
            : card.theme.secondary
    }
}
