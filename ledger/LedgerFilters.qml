pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi
import "../model" as LanarchyModel

Column {
    id: root
    required property LanarchyModel.NavigationState navigation
    required property Commons.Translations strings
    required property string fontFamily
    required property var groups
    required property bool panelOpen
    signal stepSelection(int delta)
    spacing: theme.spacingSm
    LanarchyUi.Theme {
        id: theme
    }
    readonly property var filterOptions: ["all", "attention", "drift", "proxied", "external", "online", "offline"].map((key, i) => ({
                value: key,
                label: root.strings.t("ledger.filter." + key, ["All", "Attention", "DNS drift", "Proxied", "External", "Online", "Offline"][i]) + " " + root.groups[key].length
            }))
    Binding {
        target: root.navigation
        property: "filterFocused"
        value: filterInput.activeFocus
    }

    function focusFilter() {
        if (root.visible && root.panelOpen)
            filterInput.forceActiveFocus();
    }

    Connections {
        target: root.navigation
        function onFocusFilterRequested() {
            if (root.navigation.activeView === "ledger") {
                Qt.callLater(root.focusFilter);
            }
        }
    }

    // Filter bar: native Ui.FilterInput inside subtle BorderSurface.
    Ui.BorderSurface {
        width: parent.width
        height: Commons.Style.space(34)
        color: theme.subtleSurface
        borderSpec: Commons.Border.controlSpec(filterInput.activeFocus ? "focus" : "normal", theme.ink, theme.accent, theme.statusDown)
        radius: Commons.Style.cornerRadius

        Item {
            id: filterKeyHandler
            Keys.onPressed: function (event) {
                if (event.key === Qt.Key_Escape) {
                    root.navigation.back();
                    event.accepted = true;
                } else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                    root.navigation.restorePanelFocusRequested();
                    event.accepted = true;
                } else if (event.key === Qt.Key_Down) {
                    root.stepSelection(1);
                    event.accepted = true;
                } else if (event.key === Qt.Key_Up) {
                    root.stepSelection(-1);
                    event.accepted = true;
                }
            }
        }

        Text {
            id: slashPrefix
            anchors.left: parent.left
            anchors.leftMargin: theme.spacingRowPaddingX
            anchors.verticalCenter: parent.verticalCenter
            text: "/"
            textFormat: Text.PlainText
            color: filterInput.activeFocus ? theme.accentText : theme.subtle
            font.family: root.fontFamily
            font.pixelSize: theme.fontBody
            font.bold: true
        }

        Text {
            visible: filterInput.text === ""
            anchors.left: slashPrefix.right
            anchors.leftMargin: theme.spacingLg
            anchors.right: parent.right
            anchors.rightMargin: theme.spacingRowPaddingX
            anchors.verticalCenter: parent.verticalCenter
            text: root.strings.t("ledger.search", "Search hosts, DNS and routes")
            textFormat: Text.PlainText
            color: theme.subtle
            font.family: root.fontFamily
            font.pixelSize: theme.fontBody
        }

        Ui.FilterInput {
            id: filterInput
            focus: false
            anchors.left: slashPrefix.right
            anchors.leftMargin: theme.spacingLg
            anchors.right: parent.right
            anchors.rightMargin: theme.spacingRowPaddingX
            anchors.verticalCenter: parent.verticalCenter
            keyHandler: filterKeyHandler
            text: root.navigation.filterText
            color: theme.ink
            font.family: root.fontFamily
            font.pixelSize: theme.fontBody
            onTextEdited: root.navigation.filterText = text
        }
    }

    Flow {
        width: root.width
        spacing: theme.spacingXs
        Repeater {
            model: root.filterOptions
            delegate: Ui.ButtonGroup {
                required property var modelData
                options: [modelData]
                value: root.navigation.filterMode
                foreground: theme.ink
                accent: theme.accent
                background: "transparent"
                fontFamily: root.fontFamily
                fontSize: theme.fontBodySmall
                focusable: false
                onChanged: mode => root.navigation.filterMode = mode
            }
        }
    }
}
