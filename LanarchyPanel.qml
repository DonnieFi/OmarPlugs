pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "ui" as LanarchyUi
import "model" as LanarchyModel
import "atlas" as LanarchyAtlas
import "ledger" as LanarchyLedger
import "sources" as LanarchySources

// Lazy Omarchy 4.6.1 KeyboardPanel host.
// None of the inner UI tree is instantiated until the panel is opened for the
// first time, keeping shell startup and panel-closed resource usage near zero.
Item {
    id: root

    required property Item anchorItem
    required property QtObject bar
    required property QtObject hostWidget
    required property LanarchyModel.SnapshotStore store
    required property LanarchyModel.NavigationState navigation
    required property LanarchyModel.CollectorBridge bridge
    required property Commons.Translations strings
    property bool open: false

    // Optional confirmation dialog state (default Cancel = selectedIndex 0).
    property string confirmMessage: ""
    property string confirmActionLabel: ""
    property var confirmCallback: null

    signal closeRequested()

    function requestConfirm(message, actionLabel, callback) {
        root.confirmMessage = String(message || "")
        root.confirmActionLabel = String(actionLabel || "")
        root.confirmCallback = callback || null
        root.navigation.confirmOpen = true
    }

    function cancelConfirm() {
        root.navigation.confirmOpen = false
        root.confirmCallback = null
    }

    function acceptConfirm() {
        var cb = root.confirmCallback
        root.navigation.confirmOpen = false
        root.confirmCallback = null
        if (typeof cb === "function") cb()
    }

    Connections {
        target: root.navigation
        function onRestorePanelFocusRequested() {
            Qt.callLater(function() {
                if (root.open && panel.loadedContent) {
                    panel.loadedContent.forceActiveFocus()
                }
            })
        }
        function onCancelConfirmRequested() {
            root.confirmCallback = null
        }
    }

    Ui.KeyboardPanel {
        id: panel
        anchorItem: root.anchorItem
        owner: root.hostWidget
        bar: root.bar
        open: root.open
        focusTarget: panel.loadedContent
        contentWidth: panel.fittedContentWidth(Commons.Style.space(1120))
        contentHeight: panel.fittedContentHeight(panel.loadedContentHeight, Commons.Style.space(720))

        content: Component {
            Ui.PanelKeyCatcher {
                id: keyCatcher
                anchors.fill: parent
                implicitHeight: bodyColumn.implicitHeight
                blocked: root.navigation.confirmOpen || root.navigation.editing || root.navigation.filterFocused

                onCloseRequested: root.navigation.back()

                onTabRequested: function(direction) {
                    if (root.bar && typeof root.bar.switchPanelFrom === "function") {
                        root.bar.switchPanelFrom(root.hostWidget, direction)
                    }
                }

                // Native h/j/k/l and arrow keys flow cleanly through PanelKeyCatcher.
                onMoveRequested: function(dx, dy) {
                    if (dy !== 0) {
                        if (root.navigation.activeView === "atlas") atlasView.stepSelection(dy)
                        else if (root.navigation.activeView === "ledger") ledgerView.stepSelection(dy)
                    } else if (dx !== 0) {
                        if (root.navigation.activeView === "atlas" && dx > 0) {
                            root.navigation.inspectorOpen = true
                        }
                    }
                }

                // Enter/Space handled exclusively through onActivateRequested (never
                // double-bound to onReturnRequested). Enter inspects; never mutes.
                onActivateRequested: function(modifiers) {
                    var _unused = modifiers
                    if (root.navigation.activeView === "atlas") atlasView.activateSelection()
                    else if (root.navigation.activeView === "ledger") ledgerView.activateSelection()
                }

                onTextKey: function(keyText, modifiers) {
                    if (modifiers & (Qt.ControlModifier | Qt.AltModifier | Qt.MetaModifier)) return
                    if (keyText === "1") root.navigation.setView("atlas")
                    else if (keyText === "2") root.navigation.setView("ledger")
                    else if (keyText === "3") root.navigation.setView("sources")
                    else if (keyText === "/") root.navigation.openFilter()
                    else if (keyText === "r" || keyText === "R") root.bridge.requestRefresh()
                    else if (keyText === "?") root.navigation.helpOpen = !root.navigation.helpOpen
                }

                LanarchyUi.Theme { id: theme }

                readonly property string contentFontFamily: root.bar && root.bar.fontFamily
                    ? root.bar.fontFamily
                    : Commons.Style.font.family

                Column {
                    id: bodyColumn
                    width: parent.width
                    spacing: Commons.Style.spacing.lg

                    LanarchyUi.AppNavigation {
                        width: parent.width
                        activeView: root.navigation.activeView
                        strings: root.strings
                        refreshing: root.bridge.refreshing
                        alarmed: root.store.summary.downCount > 0 || root.store.summary.resolverDownCount > 0
                        foreground: theme.ink
                        accent: theme.accent
                        alertColor: theme.statusDown
                        fontFamily: keyCatcher.contentFontFamily
                        onViewSelected: function(viewName) { root.navigation.setView(viewName) }
                        onRefreshRequested: root.bridge.requestRefresh()
                    }

                    Ui.PanelSeparator {
                        width: parent.width
                        foreground: theme.ink
                    }

                    Column {
                        width: parent.width
                        spacing: Commons.Style.spacing.sm

                        LanarchyUi.SummaryStrip {
                            width: parent.width
                            summary: root.store.summary
                            strings: root.strings
                            loaded: root.store.loaded
                            isStale: root.store.isStale
                            freshnessText: root.store.freshnessText
                            fontFamily: keyCatcher.contentFontFamily
                            onAttentionClicked: root.navigation.openDiscrepancies()
                        }

                        LanarchyUi.ResolverStrip {
                            width: parent.width
                            resolvers: root.store.resolvers
                            strings: root.strings
                            recordCount: root.store.summary.dnsRecordCount
                            dnsDiffCount: root.store.summary.dnsDiffCount
                            selectedResolverId: root.navigation.selectedKind === "resolver" ? root.navigation.selectedId : ""
                            fontFamily: keyCatcher.contentFontFamily
                            onResolverSelected: function(resolverId) {
                                root.navigation.select(resolverId, "resolver", true)
                            }
                            onDiscrepanciesSelected: root.navigation.openDiscrepancies()
                        }
                    }

                    Ui.PanelSeparator {
                        width: parent.width
                        foreground: theme.ink
                    }

                    // Destination stack (Atlas / Hosts & DNS / Sources).
                    Item {
                        id: viewStack
                        width: parent.width
                        implicitHeight: root.navigation.activeView === "atlas"
                            ? atlasView.implicitHeight
                            : (root.navigation.activeView === "ledger"
                                ? ledgerView.implicitHeight
                                : sourcesView.implicitHeight)
                        height: implicitHeight

                        LanarchyAtlas.AtlasView {
                            id: atlasView
                            anchors.fill: parent
                            visible: root.navigation.activeView === "atlas"
                            store: root.store
                            navigation: root.navigation
                            bridge: root.bridge
                            strings: root.strings
                            panelOpen: root.open
                            fontFamily: keyCatcher.contentFontFamily
                        }

                        LanarchyLedger.LedgerView {
                            id: ledgerView
                            anchors.fill: parent
                            visible: root.navigation.activeView === "ledger"
                            store: root.store
                            navigation: root.navigation
                            bridge: root.bridge
                            strings: root.strings
                            panelOpen: root.open
                            fontFamily: keyCatcher.contentFontFamily
                        }

                        LanarchySources.SourcesView {
                            id: sourcesView
                            anchors.fill: parent
                            visible: root.navigation.activeView === "sources"
                            store: root.store
                            navigation: root.navigation
                            bridge: root.bridge
                            strings: root.strings
                            fontFamily: keyCatcher.contentFontFamily
                        }
                    }
                }

                // Keyboard cheat-sheet overlay toggled by '?'.
                Rectangle {
                    visible: root.navigation.helpOpen
                    anchors.fill: parent
                    color: Commons.Util.alpha(theme.paper, 0.92)
                    radius: Commons.Style.cornerRadius

                    MouseArea {
                        anchors.fill: parent
                        onClicked: root.navigation.helpOpen = false
                    }

                    Ui.BorderSurface {
                        width: Math.min(parent.width - Commons.Style.space(32), Commons.Style.space(400))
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
                            spacing: Commons.Style.spacing.md

                            Text {
                                text: root.strings.t("help.title", "Keyboard shortcuts")
                                textFormat: Text.PlainText
                                color: theme.ink
                                font.family: keyCatcher.contentFontFamily
                                font.pixelSize: Commons.Style.font.subtitle
                                font.bold: true
                            }

                            Ui.PanelSeparator {
                                width: parent.width
                                foreground: theme.ink
                            }

                            Repeater {
                                model: [
                                    { key: "1 / 2 / 3", desc: "Atlas · Hosts & DNS · Sources" },
                                    { key: "j / k  ·  ↑ / ↓", desc: "Move selection" },
                                    { key: "h / l  ·  ← / →", desc: "Navigate lanes" },
                                    { key: "Enter", desc: "Inspect selected item" },
                                    { key: "/", desc: "Filter hosts, IPs, DNS, routes" },
                                    { key: "r", desc: "Refresh observations" },
                                    { key: "Tab", desc: "Switch Omarchy bar panel" },
                                    { key: "Esc", desc: "Dismiss dialog · filter · inspector · panel" }
                                ]

                                delegate: Item {
                                    id: shortcutRow
                                    required property var modelData
                                    width: helpCol.width
                                    height: Commons.Style.space(22)

                                    Text {
                                        anchors.left: parent.left
                                        anchors.verticalCenter: parent.verticalCenter
                                        text: String(shortcutRow.modelData.key)
                                        textFormat: Text.PlainText
                                        color: theme.accent
                                        font.family: keyCatcher.contentFontFamily
                                        font.pixelSize: Commons.Style.font.bodySmall
                                        font.bold: true
                                    }

                                    Text {
                                        anchors.right: parent.right
                                        anchors.verticalCenter: parent.verticalCenter
                                        text: String(shortcutRow.modelData.desc)
                                        textFormat: Text.PlainText
                                        color: theme.secondary
                                        font.family: keyCatcher.contentFontFamily
                                        font.pixelSize: Commons.Style.font.bodySmall
                                    }
                                }
                            }

                            Text {
                                topPadding: Commons.Style.spacing.sm
                                text: root.strings.t("help.close", "Press Esc or ? to close")
                                textFormat: Text.PlainText
                                color: theme.subtle
                                font.family: keyCatcher.contentFontFamily
                                font.pixelSize: Commons.Style.font.caption
                            }
                        }
                    }
                }

                // Native ConfirmDialog modal (defaults to Cancel = index 0).
                Ui.ConfirmDialog {
                    id: confirmDialog
                    anchors.fill: parent
                    opened: root.navigation.confirmOpen
                    message: root.confirmMessage
                    confirmText: root.confirmActionLabel !== "" ? root.confirmActionLabel : Commons.I18n.t("common.confirm")
                    selectedIndex: 0
                    background: theme.paper
                    foreground: theme.ink
                    selectedText: theme.accent
                    fontFamily: keyCatcher.contentFontFamily
                    onOpenedChanged: {
                        if (opened) {
                            selectedIndex = 0
                            forceActiveFocus()
                        }
                    }
                    onCanceled: root.cancelConfirm()
                    onConfirmed: root.acceptConfirm()
                    Keys.onPressed: function(event) {
                        if (confirmDialog.handleKey(event)) event.accepted = true
                    }
                }
            }
        }
    }
}
