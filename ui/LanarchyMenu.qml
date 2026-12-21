import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui

// Compact native right-click menu built strictly on Omarchy's PopupCard and
// PopupMenuRow primitives.
Item {
    id: root

    required property Item anchorItem
    required property QtObject bar
    required property Commons.Translations strings
    property bool open: false
    property string activeView: "atlas"
    property string readoutMode: "hosts"

    signal viewSelected(string viewName)
    signal readoutModeSelected(string mode)
    signal refreshSelected()
    signal closed()

    function close() {
        if (!root.open) return
        root.open = false
        root.closed()
    }

    readonly property real widestRowWidth: Math.max(
        Commons.Style.space(180),
        atlasRow.contentWidth,
        ledgerRow.contentWidth,
        sourcesRow.contentWidth,
        modeHostsRow.contentWidth,
        modeAttentionRow.contentWidth,
        modeDnsRow.contentWidth,
        modeMinimalRow.contentWidth,
        refreshRow.contentWidth
    )

    Ui.PopupCard {
        id: card
        anchorItem: root.anchorItem
        bar: root.bar
        owner: root
        open: root.open
        contentWidth: card.fittedContentWidth(Math.ceil(root.widestRowWidth + card.padding * 2 + Commons.Style.space(8)))
        contentHeight: card.fittedContentHeight(menuColumn.implicitHeight)

        Column {
            id: menuColumn
            width: parent.width
            spacing: Commons.Style.spacing.xxs

            Ui.PopupMenuRow {
                id: atlasRow
                text: root.strings.t("bar.menu.atlas", "Atlas")
                checked: root.activeView === "atlas"
                onTriggered: {
                    root.close()
                    root.viewSelected("atlas")
                }
            }

            Ui.PopupMenuRow {
                id: ledgerRow
                text: root.strings.t("bar.menu.ledger", "Hosts & DNS")
                checked: root.activeView === "ledger"
                onTriggered: {
                    root.close()
                    root.viewSelected("ledger")
                }
            }

            Ui.PopupMenuRow {
                id: sourcesRow
                text: root.strings.t("bar.menu.sources", "Sources")
                checked: root.activeView === "sources"
                onTriggered: {
                    root.close()
                    root.viewSelected("sources")
                }
            }

            Item {
                width: parent.width
                height: Commons.Style.spacing.sm
                Ui.PanelSeparator {
                    anchors.verticalCenter: parent.verticalCenter
                    width: parent.width
                    foreground: Commons.Color.popups.text
                }
            }

            Ui.PanelSectionHeader {
                width: parent.width
                leftPadding: Commons.Style.spacing.controlPaddingX
                bottomPadding: Commons.Style.spacing.xxs
                text: root.strings.t("bar.menu.readout", "READOUT")
                foreground: Commons.Color.popups.text
            }

            Ui.PopupMenuRow {
                id: modeHostsRow
                text: root.strings.t("bar.menu.mode.hosts", "Hosts")
                checked: root.readoutMode === "hosts"
                onTriggered: {
                    root.close()
                    root.readoutModeSelected("hosts")
                }
            }

            Ui.PopupMenuRow {
                id: modeAttentionRow
                text: root.strings.t("bar.menu.mode.attention", "Attention")
                checked: root.readoutMode === "attention"
                onTriggered: {
                    root.close()
                    root.readoutModeSelected("attention")
                }
            }

            Ui.PopupMenuRow {
                id: modeDnsRow
                text: root.strings.t("bar.menu.mode.dns", "DNS")
                checked: root.readoutMode === "dns"
                onTriggered: {
                    root.close()
                    root.readoutModeSelected("dns")
                }
            }

            Ui.PopupMenuRow {
                id: modeMinimalRow
                text: root.strings.t("bar.menu.mode.minimal", "Icon only")
                checked: root.readoutMode === "minimal"
                onTriggered: {
                    root.close()
                    root.readoutModeSelected("minimal")
                }
            }

            Item {
                width: parent.width
                height: Commons.Style.spacing.sm
                Ui.PanelSeparator {
                    anchors.verticalCenter: parent.verticalCenter
                    width: parent.width
                    foreground: Commons.Color.popups.text
                }
            }

            Ui.PopupMenuRow {
                id: refreshRow
                text: root.strings.t("bar.menu.refresh", "Refresh")
                onTriggered: {
                    root.close()
                    root.refreshSelected()
                }
            }
        }
    }
}
