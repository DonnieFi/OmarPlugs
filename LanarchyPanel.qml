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
// None of the inner UI tree is instantiated until first open. Header height is
// intrinsic and remaining available height flows cleanly to viewStack so narrow
// or 600px-capped viewports never overflow.
Item {
    id: root

    required property Item anchorItem
    required property Ui.PluginBarApi bar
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
        root.navigation.restorePanelFocusRequested()
    }

    function acceptConfirm() {
        const cb = root.confirmCallback
        root.navigation.confirmOpen = false
        root.confirmCallback = null
        root.navigation.restorePanelFocusRequested()
        if (typeof cb === "function") cb()
    }

    Connections {
        target: root.navigation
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
                blocked: root.navigation.confirmOpen || root.navigation.editing || root.navigation.filterFocused

                implicitHeight: headerColumn.implicitHeight + headerColumn.spacing
                    + (root.navigation.activeView === "atlas" ? atlasView.implicitHeight
                        : root.navigation.activeView === "ledger" ? ledgerView.implicitHeight
                        : sourcesView.implicitHeight)

                Connections {
                    target: root.navigation
                    function onRestorePanelFocusRequested() {
                        if (root.open && !root.navigation.confirmOpen) keyCatcher.forceActiveFocus()
                    }
                }

                onCloseRequested: root.navigation.back()

                onTabRequested: function(direction) {
                    if (root.navigation.helpOpen) return
                    if (root.bar && typeof root.bar.switchPanelFrom === "function") {
                        root.bar.switchPanelFrom(root.hostWidget, direction)
                    }
                }

                // Native h/j/k/l and arrow keys flow cleanly through PanelKeyCatcher.
                onMoveRequested: function(dx, dy) {
                    if (root.navigation.helpOpen) return
                    const delta = dy || dx
                    if (root.navigation.activeView === "atlas") atlasView.stepSelection(delta)
                    else if (root.navigation.activeView === "ledger") ledgerView.stepSelection(delta)
                    else sourcesView.stepSelection(delta)
                }

                // Enter/Space handled exclusively through onActivateRequested (never
                // double-bound to onReturnRequested). Enter inspects; never mutes.
                onActivateRequested: function(modifiers) {
                    const _unused = modifiers
                    if (root.navigation.helpOpen) return
                    if (root.navigation.activeView === "atlas") atlasView.activateSelection()
                    else if (root.navigation.activeView === "ledger") ledgerView.activateSelection()
                    else if (root.navigation.activeView === "sources") sourcesView.activateSelection()
                }

                // Help overlay is strictly modal: only '?' (or Esc via onCloseRequested)
                // acts while helpOpen is true so shortcuts never fire underneath.
                onTextKey: function(keyText, modifiers) {
                    if (modifiers & (Qt.ControlModifier | Qt.AltModifier | Qt.MetaModifier)) return
                    if (root.navigation.helpOpen) {
                        if (keyText === "?") root.navigation.helpOpen = false
                        return
                    }
                    if (keyText === "1") root.navigation.setView("atlas")
                    else if (keyText === "2") root.navigation.setView("ledger")
                    else if (keyText === "3") root.navigation.setView("sources")
                    else if (keyText === "/") root.navigation.openFilter()
                    else if (keyText === "r" || keyText === "R") root.bridge.requestRefresh()
                    else if (keyText === "?") root.navigation.helpOpen = true
                }

                LanarchyUi.Theme { id: theme }

                readonly property string contentFontFamily: root.bar && root.bar.fontFamily
                    ? root.bar.fontFamily
                    : theme.fontFamily

                // Header stays intrinsic; viewStack occupies remaining height so
                // capped panels never overflow.
                Column {
                    id: headerColumn
                    enabled: !root.navigation.helpOpen && !root.navigation.confirmOpen
                    anchors.top: parent.top
                    anchors.left: parent.left
                    anchors.right: parent.right
                    spacing: theme.spacingLg

                    LanarchyUi.AppNavigation {
                        id: navHeader
                        width: parent.width
                        activeView: root.navigation.activeView
                        strings: root.strings
                        alarmed: root.bridge.daemonFailed || root.store.summary.healthStatus === "unavailable"
                            || root.store.summary.downCount > 0
                            || root.store.summary.resolverDownCount > 0
                            || root.store.summary.healthStatus === "degraded"
                        foreground: theme.ink
                        accent: theme.accent
                        alertColor: theme.statusDown
                        fontFamily: keyCatcher.contentFontFamily
                        onViewSelected: function(viewName) { root.navigation.setView(viewName) }
                        onRefreshRequested: root.bridge.requestRefresh()
                    }

                    Ui.PanelSeparator {
                        id: sep1
                        width: parent.width
                        foreground: theme.ink
                    }

                    Column {
                        id: stripCol
                        width: parent.width
                        spacing: theme.spacingSm

                        Text {
                            visible: root.bridge.daemonFailed
                            width: parent.width
                            wrapMode: Text.WordWrap
                            text: root.strings.t("collector.failed", "Collector stopped. Refresh to retry.")
                            textFormat: Text.PlainText
                            color: theme.statusDown
                            font.family: keyCatcher.contentFontFamily
                            font.pixelSize: theme.fontBody
                        }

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
                            agreedOwnerCount: root.store.summary.agreedOwnerCount
                            dnsDiffCount: root.store.summary.dnsDiffCount
                            hasDnsComparison: root.store.summary.hasDnsComparison
                            selectedResolverId: root.navigation.selectedKind === "resolver" ? root.navigation.selectedId : ""
                            fontFamily: keyCatcher.contentFontFamily
                            onResolverSelected: function(resolverId) {
                                root.navigation.inspectInAtlas(resolverId, "resolver")
                            }
                            onDiscrepanciesSelected: root.navigation.openDiscrepancies()
                        }
                    }

                    Ui.PanelSeparator {
                        id: sep2
                        width: parent.width
                        foreground: theme.ink
                    }
                }

                // Destination stack dynamically fills remaining panel height.
                Item {
                    id: viewStack
                    enabled: headerColumn.enabled
                    clip: true
                    anchors.top: headerColumn.bottom
                    anchors.topMargin: theme.spacingLg
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom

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

                // Modal keyboard cheat-sheet overlay toggled by '?'.
                Rectangle {
                    visible: root.navigation.helpOpen
                    anchors.fill: parent
                    color: Commons.Util.alpha(theme.paper, 0.94)
                    radius: Commons.Style.cornerRadius

                    MouseArea {
                        anchors.fill: parent
                        acceptedButtons: Qt.AllButtons
                        onClicked: root.navigation.helpOpen = false
                    }

                    Ui.BorderSurface {
                        width: Math.min(parent.width - Commons.Style.space(32), Commons.Style.space(440))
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
                                text: root.strings.t("help.title", "Keyboard shortcuts")
                                textFormat: Text.PlainText
                                color: theme.ink
                                font.family: keyCatcher.contentFontFamily
                                font.pixelSize: theme.fontSubtitle
                                font.bold: true
                            }

                            Ui.PanelSeparator {
                                width: parent.width
                                foreground: theme.ink
                            }

                            Repeater {
                                model: [
                                    { key: "1 / 2 / 3", desc: root.strings.t("help.views", "Atlas · Hosts & DNS · Sources") },
                                    { key: "h j k l · Arrows", desc: root.strings.t("help.move", "Move selection") },
                                    { key: "Enter", desc: root.strings.t("help.activate", "Inspect or toggle details") },
                                    { key: "/", desc: root.strings.t("help.filter", "Filter hosts, IPs, DNS, routes") },
                                    { key: "r", desc: root.strings.t("help.refresh", "Refresh observations") },
                                    { key: "Tab", desc: root.strings.t("help.tab", "Switch Omarchy bar panel") },
                                    { key: "Esc", desc: root.strings.t("help.escape", "Dismiss help · filter · inspector · panel") }
                                ]

                                delegate: Item {
                                    id: shortcutRow
                                    required property var modelData
                                    width: helpCol.width
                                    height: Math.max(keyText.implicitHeight, descText.implicitHeight, Commons.Style.space(22))

                                    Text {
                                        id: keyText
                                        anchors.left: parent.left
                                        anchors.top: parent.top
                                        width: Math.min(Commons.Style.space(136), Math.round(parent.width * 0.42))
                                        wrapMode: Text.Wrap
                                        text: String(shortcutRow.modelData.key)
                                        textFormat: Text.PlainText
                                        color: theme.accentText
                                        font.family: keyCatcher.contentFontFamily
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
                                        font.family: keyCatcher.contentFontFamily
                                        font.pixelSize: theme.fontBodySmall
                                    }
                                }
                            }

                            Text {
                                topPadding: theme.spacingSm
                                text: root.strings.t("help.close", "Press Esc or ? to close")
                                textFormat: Text.PlainText
                                color: theme.subtle
                                font.family: keyCatcher.contentFontFamily
                                font.pixelSize: theme.fontCaption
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
                    selectedText: theme.accentOnSelected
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
