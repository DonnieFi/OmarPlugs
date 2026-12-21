import QtQuick
import Quickshell
import Quickshell.Hyprland
import qs.Commons as Commons
import qs.Ui as Ui
import "ui" as LanarchyUi
import "model" as LanarchyModel
import "model/Format.js" as Format

// Omarchy 4.6.1 BarWidget root entry point for Lanarchy (donnie.homelab-mesh).
// Hosts SnapshotStore, CollectorBridge, NavigationState, and Commons.ShellIpc
// outside lazy panel content so the bar stays honest and lightweight before first open.
Ui.BarWidget {
    id: root

    LanarchyUi.Theme { id: theme }

    moduleName: "donnie.homelab-mesh"
    readonly property bool acceptsUnderFullscreen: true

    readonly property Ui.PluginBarApi barApi: root.bar as Ui.PluginBarApi
    // Always follow the host bar's wallpaper-aware foreground (mirrored as
    // PluginBarApi.barForeground in transparent mode) so horizontal, vertical,
    // and transparent bars stay legible without a background pill.
    readonly property color barForeground: root.barApi && root.barApi.barForeground !== undefined
        ? root.barApi.barForeground
        : Commons.Color.foreground
    readonly property string fontFamily: root.barApi && root.barApi.fontFamily
        ? root.barApi.fontFamily
        : theme.fontFamily

    // ShellIpc elects one live handler and hands leadership to the next
    // monitor on removal. Use the same election for daemon supervision.
    readonly property bool isPrimaryInstance: ipc.enabled
    readonly property string screenName: root.Screen.name

    function peers() {
        const widgets = root.barApi ? root.barApi.moduleWidgets(root.moduleName) : []
        return widgets.length ? widgets : [root]
    }

    function focusedWidget() {
        const monitor = Hyprland.focusedMonitor
        if (monitor) {
            for (const widget of root.peers()) {
                if (widget.screenName === monitor.name) return widget
            }
        }
        return root
    }

    readonly property string pluginDir: {
        let u = String(Qt.resolvedUrl("manifest.json"))
        if (u.indexOf("file://") === 0) {
            u = u.replace(/^file:\/\/(localhost)?/, "")
            try { u = decodeURIComponent(u) } catch (e) {}
        }
        const cut = u.lastIndexOf("/")
        return cut >= 0 ? u.substring(0, cut) : u
    }

    readonly property string stateDir: {
        const xdg = String(Quickshell.env("XDG_STATE_HOME") || "")
        const base = xdg !== "" ? xdg : (String(Quickshell.env("HOME") || "") + "/.local/state")
        return base + "/lanarchy"
    }

    // ---- Popup lifecycle contract expected by Omarchy Bar.qml ----
    property bool opened: false
    property bool popoutSwitchClosing: false
    property bool menuOpen: false

    readonly property real openPanelIndicatorWidth: Math.max(Commons.Style.space(12), readout.implicitWidth)
    readonly property real openPanelIndicatorHeight: Math.max(
        Commons.Style.space(10),
        Math.round(theme.barIconSlot * 0.55)
    )

    function open() {
        if (root.menuOpen) root.menuOpen = false
        if (!root.opened) root.opened = true
        snapshotStore.touchNow()
        collectorBridge.ensureDaemon()
        snapshotStore.reload()
    }

    function close() {
        root.menuOpen = false
        if (root.opened) root.opened = false
        navState.resetTransient()
    }

    function toggle() {
        if (root.opened) root.close()
        else root.open()
    }

    function closeForPopoutSwitch() {
        root.popoutSwitchClosing = true
        root.close()
        Qt.callLater(function() { root.popoutSwitchClosing = false })
    }

    function reloadSnapshot() {
        snapshotStore.reload()
    }

    function refresh() {
        collectorBridge.requestRefresh()
    }

    function refreshOwner() {
        if (root.isPrimaryInstance) root.refresh()
    }

    function openDestination(viewName) {
        navState.setView(viewName)
        root.open()
    }

    // ---- Readout mode (authoritative shell.json setting, matching clock/BarWidget) ----
    readonly property string readoutMode: {
        const m = String(root.setting("barReadout", "hosts"))
        if (m === "hosts" || m === "attention" || m === "dns" || m === "minimal") return m
        return "hosts"
    }

    function setReadoutMode(mode) {
        const m = String(mode || "hosts")
        if (m !== "hosts" && m !== "attention" && m !== "dns" && m !== "minimal") return
        if (m === root.readoutMode) return
        const entry = { id: root.moduleName }
        for (const key in root.settings) {
            if (key !== "id") entry[key] = root.settings[key]
        }
        entry.barReadout = m
        root.settings = entry
        if (root.barApi && root.barApi.shell && typeof root.barApi.shell.updateEntryInline === "function") {
            root.barApi.shell.updateEntryInline(root.moduleName, entry)
        }
    }

    // Honest multi-line tooltip: summarizes healthy, attention, and DNS drift
    // counts without inventing zeros while waiting/loading, distinguishes DNS
    // names from total records, and omits drift when no comparison exists.
    readonly property string tooltipText: {
        const lines = [i18nStrings.t("bar.tooltip.title", "Lanarchy")]
        if (collectorBridge.daemonFailed) lines.push(i18nStrings.t("collector.failed", "Collector stopped. Refresh to retry."))
        if (!snapshotStore.loaded) {
            lines.push(i18nStrings.t("bar.tooltip.waiting", "Observing local network…"))
            return lines.join("\n")
        }
        const s = snapshotStore.summary || ({})
        const hosts = Number(s.hostCount) || 0
        const healthy = Format.isValidNumber(s.reachableCount)
            ? Number(s.reachableCount)
            : (Format.isValidNumber(s.hostsOnline) ? Number(s.hostsOnline) : -1)
        lines.push(i18nStrings.tn("bar.tooltip.hosts", hosts, "%1 hosts observed")
            .arg(Commons.I18n.formatNumber(hosts)))
        if (healthy >= 0) {
            lines.push(i18nStrings.tn("bar.tooltip.healthy", healthy, "%1 healthy")
                .arg(Commons.I18n.formatNumber(healthy)))
        }
        if (s.dnsRecordCount > 0) {
            if (s.dnsDistinctOwners > 0 && s.dnsDistinctOwners !== s.dnsRecordCount) {
                lines.push(
                    i18nStrings.tn("bar.tooltip.dnsOwners", s.dnsDistinctOwners, "%1 distinct DNS names")
                        .arg(Commons.I18n.formatNumber(s.dnsDistinctOwners))
                    + " (" + Commons.I18n.formatNumber(s.dnsRecordCount) + " records)"
                )
            } else {
                lines.push(i18nStrings.tn("bar.tooltip.dnsRecords", s.dnsRecordCount, "%1 local DNS records")
                    .arg(Commons.I18n.formatNumber(s.dnsRecordCount)))
            }
        }
        if (snapshotStore.resolvers.length > 0) {
            const resBits = []
            for (let i = 0; i < snapshotStore.resolvers.length; i++) {
                const r = snapshotStore.resolvers[i]
                if (!r) continue
                const label = String(r.name || r.address || "DNS").replace(/</g, "‹").replace(/>/g, "›")
                if (r.status === "down") resBits.push(label + " " + i18nStrings.t("resolver.noResponse", "No response"))
                else if (Format.isValidNumber(r.rttMs)) resBits.push(label + " " + Format.formatRtt(r.rttMs))
                else resBits.push(label)
            }
            if (resBits.length > 0) lines.push(resBits.join(" · "))
        }
        const attention = Math.max(
            Number(s.attentionCount) || 0,
            Number(s.downCount) || 0,
            Number(s.resolverDownCount) || 0
        )
        if (attention > 0) {
            lines.push(i18nStrings.tn("bar.tooltip.incidents", attention, "%1 items need attention")
                .arg(Commons.I18n.formatNumber(attention)))
        }
        if (s.hasDnsComparison || Number(s.dnsDiffCount) > 0) {
            const diffs = Number(s.dnsDiffCount) || 0
            lines.push(i18nStrings.tn("bar.tooltip.differs", diffs, "%1 DNS differences")
                .arg(Commons.I18n.formatNumber(diffs)))
        }
        if (snapshotStore.freshnessText !== "") {
            lines.push(snapshotStore.isStale
                ? i18nStrings.t("bar.tooltip.stale", "Last observed %1 (stale)").arg(snapshotStore.freshnessText)
                : i18nStrings.t("bar.tooltip.updated", "Updated %1").arg(snapshotStore.freshnessText))
        }
        return lines.join("\n")
    }

    implicitWidth: button.implicitWidth
    implicitHeight: button.implicitHeight

    // ---- Always-resident lightweight services (outside lazy panel content) ----
    Commons.Translations {
        id: i18nStrings
        directory: Qt.resolvedUrl("i18n")
    }

    LanarchyModel.SnapshotStore {
        id: snapshotStore
        stateDir: root.stateDir
        active: root.opened
    }

    LanarchyModel.NavigationState {
        id: navState
        onClosePanelRequested: root.close()
    }

    LanarchyModel.CollectorBridge {
        id: collectorBridge
        pluginDir: root.pluginDir
        stateDir: root.stateDir
        panelOpen: root.opened
        isPrimaryInstance: root.isPrimaryInstance
        onRefreshRequested: {
            for (const widget of root.peers()) {
                if (root.isPrimaryInstance) widget.reloadSnapshot()
                else widget.refreshOwner()
            }
        }
    }

    // Native multi-monitor deduplicated IPC (matches clock/BarWidget.qml).
    Commons.ShellIpc {
        id: ipc
        target: "lanarchy"

        function open(): void { root.focusedWidget().open() }
        function close(): void { root.broadcast("close") }
        function toggle(): void { root.focusedWidget().toggle() }
        function refresh(): void { root.refresh() }
        function atlas(): void { root.focusedWidget().openDestination("atlas") }
        function ledger(): void { root.focusedWidget().openDestination("ledger") }
        function sources(): void { root.focusedWidget().openDestination("sources") }
        function setReadout(mode: string): void { root.setReadoutMode(mode) }
        function status(): string {
            return JSON.stringify({
                loaded: snapshotStore.loaded,
                daemonFailed: collectorBridge.daemonFailed,
                schemaVersion: snapshotStore.schemaVersion,
                activeView: navState.activeView,
                readoutMode: root.readoutMode,
                summary: snapshotStore.summary
            })
        }
    }

    // ---- Native bar hit target (zero permanent pill background) ----
    Ui.WidgetButton {
        id: button
        anchors.fill: parent
        bar: root.bar
        labelVisible: false
        hasVisualContent: true
        fixedWidth: root.vertical
            ? -1
            : (readout.implicitWidth + Commons.Style.space(10))
        fixedHeight: root.vertical
            ? (readout.implicitHeight + Commons.Style.space(8))
            : -1
        tooltipText: root.tooltipText

        onPressed: function(mouseButton) {
            if (mouseButton === Qt.RightButton) {
                if (root.opened) root.close()
                root.menuOpen = !root.menuOpen
            } else if (mouseButton === Qt.MiddleButton) {
                root.refresh()
            } else {
                root.toggle()
            }
        }

        LanarchyUi.LanarchyReadout {
            id: readout
            anchors.centerIn: parent
            vertical: root.vertical
            fixedEdge: root.fixedEdge
            barSize: root.barSize
            foreground: root.barForeground
            fontFamily: root.fontFamily
            mode: root.readoutMode
            summary: snapshotStore.summary
            isStale: snapshotStore.isStale
            compactStaleAge: snapshotStore.compactStaleAge
            active: root.opened
        }
    }

    // ---- Lazy KeyboardPanel popup ----
    LanarchyPanel {
        id: panelHost
        anchorItem: button
        bar: root.barApi
        hostWidget: root
        store: snapshotStore
        navigation: navState
        bridge: collectorBridge
        strings: i18nStrings
        open: root.opened
        onCloseRequested: root.close()
    }

    // ---- Compact native right-click menu ----
    LanarchyUi.LanarchyMenu {
        id: contextMenu
        anchorItem: button
        bar: root.bar
        strings: i18nStrings
        open: root.menuOpen
        activeView: navState.activeView
        readoutMode: root.readoutMode
        onViewSelected: function(viewName) { root.openDestination(viewName) }
        onReadoutModeSelected: function(mode) { root.setReadoutMode(mode) }
        onRefreshSelected: root.refresh()
        onClosed: root.menuOpen = false
    }
}
