pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui

// Calm modal keymap overlay toggled by '?'. Focus is trapped while open,
// shortcuts never leak to the views underneath, and Esc, '?', or a click
// outside the card closes it cleanly.
Item {
    id: root

    objectName: "keymapSheet"

    property bool open: false
    property Commons.Translations strings: null
    property string fontFamily: theme.fontFamily

    signal closeRequested()

    visible: root.open
    enabled: root.open
    focus: root.open
    activeFocusOnTab: false
    z: 100

    Theme { id: theme }

    function label(key, fallback) {
        return root.strings ? root.strings.t(key, fallback) : fallback
    }

    readonly property var shortcuts: [
        { key: "1", desc: root.label("help.atlas", "Atlas") },
        { key: "2", desc: root.label("help.ledger", "Hosts & DNS") },
        { key: "3", desc: root.label("help.sources", "Sources") },
        { key: "/", desc: root.label("help.filter", "Filter hosts, IPs, DNS, routes") },
        { key: "j / k / h / l · Arrows", desc: root.label("help.move", "Move selection") },
        { key: "Enter", desc: root.label("help.activate", "Inspect or toggle details") },
        { key: "Esc", desc: root.label("help.escape", "Dismiss help · filter · inspector · panel") },
        { key: "r", desc: root.label("help.refresh", "Refresh observations") },
        { key: "?", desc: root.label("help.help", "Show this keymap") },
        { key: "Tab", desc: root.label("help.tab", "Switch Omarchy bar panel") }
    ]

    onOpenChanged: {
        if (root.open && root.visible) root.forceActiveFocus()
    }
    Component.onCompleted: {
        if (root.open) root.forceActiveFocus()
    }

    Keys.onEscapePressed: function(event) {
        event.accepted = true
        root.closeRequested()
    }
    Keys.onPressed: function(event) {
        if (event.key === Qt.Key_Question || event.text === "?") {
            event.accepted = true
            root.closeRequested()
            return
        }
        // Trap keyboard focus: unrelated keys are consumed by the modal.
        event.accepted = true
    }

    Rectangle {
        id: backdrop
        objectName: "keymapBackdrop"
        anchors.fill: parent
        color: Commons.Util.alpha(theme.paper, 0.94)
        radius: Commons.Style.cornerRadius

        MouseArea {
            anchors.fill: parent
            acceptedButtons: Qt.AllButtons
            onClicked: root.closeRequested()
        }
    }

    Ui.BorderSurface {
        id: card
        objectName: "keymapCard"
        width: Math.max(
            Commons.Style.space(260),
            Math.min(root.width - Commons.Style.space(32), Commons.Style.space(460))
        )
        height: helpCol.implicitHeight + Commons.Style.space(32)
        anchors.centerIn: parent
        color: theme.paper
        borderSpec: Commons.Border.flat(theme.rule, Commons.Style.normalBorderWidth)
        radius: Commons.Style.cornerRadius

        Column {
            id: helpCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.margins: Commons.Style.space(16)
            spacing: theme.spacingMd

            Text {
                text: root.label("help.title", "Keyboard shortcuts")
                textFormat: Text.PlainText
                color: theme.ink
                font.family: root.fontFamily
                font.pixelSize: theme.fontSubtitle
                font.bold: true
            }

            Ui.PanelSeparator {
                width: parent.width
                foreground: theme.ink
            }

            Repeater {
                model: root.shortcuts

                delegate: Item {
                    id: shortcutRow
                    required property var modelData
                    width: helpCol.width
                    height: Math.max(keyText.implicitHeight, descText.implicitHeight, Commons.Style.space(22))

                    Text {
                        id: keyText
                        anchors.left: parent.left
                        anchors.top: parent.top
                        width: Math.min(Commons.Style.space(148), Math.round(parent.width * 0.42))
                        wrapMode: Text.Wrap
                        text: String(shortcutRow.modelData.key)
                        textFormat: Text.PlainText
                        color: theme.accentText
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBodySmall
                        font.bold: true
                    }

                    Text {
                        id: descText
                        anchors.left: keyText.right
                        anchors.leftMargin: theme.spacingMd
                        anchors.right: parent.right
                        anchors.top: parent.top
                        wrapMode: Text.WordWrap
                        horizontalAlignment: Text.AlignRight
                        text: String(shortcutRow.modelData.desc)
                        textFormat: Text.PlainText
                        color: theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBodySmall
                    }
                }
            }

            Text {
                topPadding: theme.spacingSm
                text: root.label("help.close", "Press Esc or ? to close")
                textFormat: Text.PlainText
                color: theme.subtle
                font.family: root.fontFamily
                font.pixelSize: theme.fontCaption
            }
        }

        MouseArea {
            anchors.fill: parent
            acceptedButtons: Qt.AllButtons
            onClicked: function(mouse) {
                mouse.accepted = true
            }
            onWheel: function(wheel) {
                wheel.accepted = true
            }
        }
    }
}
