import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons as Commons
import qs.Ui as Ui
import "ui" as LanarchyUi
import "model" as LanarchyModel
import "model/Format.js" as Format

// Omarchy 4.6.1 BarWidget root entry point for Lanarchy (donnie.homelab-mesh).
// Hosts SnapshotStore, CollectorBridge, NavigationState, and IpcHandler outside
// lazy panel content so the bar stays honest and lightweight before first open.
Ui.BarWidget {
    id: root

    moduleName: "donnie.homelab-mesh"
    readonly property bool acceptsUnderFullscreen: true

    readonly property color barForeground: root.bar ? root.bar.barForeground : Commons.Color.foreground
    readonly property string fontFamily: root.bar && root.bar.fontFamily
        ? root.bar.fontFamily
        : Commons.Style.font.family

    readonly property string pluginDir: {
        var u = String(Qt.resolvedUrl("manifest.json"))
        if (u.indexOf("file://") === 0) u = u.replace(/^file:\/\/(localhost)?/, "")
        var cut = u.lastIndexOf("/")
        return cut >= 0 ? u.substring(0, cut) : u
    }

    readonly property string stateDir: {
        var xdg = String(Quickshell.env("XDG_STATE_HOME") || "")
        var base = xdg !== "" ? xdg : (String(Quickshell.env("HOME") || "") + "/.local/state")
        return base + "/lanarchy"
    }

    // ---- Popup lifecycle contract expected by Omarchy Bar.qml ----
    property bool opened: false
    property bool popoutSwitchClosing: false
    property bool menuOpen: false

    readonly property real openPanelIndicatorWidth: Math.max(Commons.Style.space(12), readout.implicitWidth)
    readonly property real openPanelIndicatorHeight: Math.max(
        Commons.Style.space(10),
        Math.round(Commons.Style.bar.iconSlot * 0.55)
    )

    function open() {
        if (root.menuOpen) root.menuOpen = false
        if (!root.opened) root.opened = true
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

    function refresh() {
        collectorBridge.requestRefresh()
        snapshotStore.reload()
    }

    function openDestination(viewName) {
        navState.setView(viewName)
        root.open()
    }

    // ---- Readout mode (persists inline to shell.json when supported) ----
    property string localReadoutOverride: ""
    readonly property string readoutMode: {
        var m = root.localReadoutOverride !== ""
            ? root.localReadoutOverride
            : String(root.setting("barReadout", "hosts"))
        if (m === "hosts" || m === "attention" || m === "dns" || m === "minimal") return m
        return "hosts"
    }

    function setReadoutMode(mode) {
        const m = String(mode || "hosts")
        if (m !== "hosts" && m !== "attention" && m !== "dns" && m !== "minimal") return
        root.localReadoutOverride = m
        const entry = { id: root.moduleName }
        for (const key in root.settings) {
            if (key !== "id") entry[key] = root.settings[key]
        }
        entry.barReadout = m
        root.settings = entry
        if (root.bar && root.bar.shell && typeof root.bar.shell.updateEntryInline === "function") {
            root.bar.shell.updateEntryInline(root.moduleName, entry)
        }
    }

    // Honest multi-line tooltip: omits DNS lines when no DNS source exists and
    // never claims "all up" on incomplete data.
    readonly property string tooltipText: {
        const lines = [i18nStrings.t("bar.tooltip.title", "Lanarchy")]
        if (!snapshotStore.loaded) {
            lines.push(i18nStrings.t("bar.tooltip.waiting", "Observing local network…"))
            return lines.join("\n")
        }
        const s = snapshotStore.summary
        lines.push(i18nStrings.tn("bar.tooltip.hosts", s.hostCount, "%1 hosts observed")
            .arg(Commons.I18n.formatNumber(s.hostCount)))
        if (s.dnsRecordCount > 0) {
            lines.push(i18nStrings.tn("bar.tooltip.dnsNames", s.dnsRecordCount, "%1 local DNS names")
                .arg(Commons.I18n.formatNumber(s.dnsRecordCount)))
        }
        if (snapshotStore.resolvers.length > 0) {
            const resBits = []
            for (let i = 0; i < snapshotStore.resolvers.length; i++) {
                const r = snapshotStore.resolvers[i]
                if (!r) continue
                const label = String(r.name || r.address || "DNS")
                if (r.status === "down") resBits.push(label + " " + i18nStrings.t("resolver.noResponse", "No response"))
                else if (Format.isValidNumber(r.rttMs)) resBits.push(label + " " + Format.formatRtt(r.rttMs))
                else resBits.push(label)
            }
            if (resBits.length > 0) lines.push(resBits.join(" · "))
        }
        if (s.dnsDiffCount > 0) {
            lines.push(i18nStrings.tn("bar.tooltip.differs", s.dnsDiffCount, "%1 DNS records differ")
                .arg(Commons.I18n.formatNumber(s.dnsDiffCount)))
        } else if (s.attentionCount > 0) {
            lines.push(i18nStrings.tn("bar.tooltip.incidents", s.attentionCount, "%1 items need attention")
                .arg(Commons.I18n.formatNumber(s.attentionCount)))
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
        onRefreshRequested: snapshotStore.reload()
    }

    IpcHandler {
        target: "lanarchy"

        function open(): void { root.open() }
        function close(): void { root.close() }
        function toggle(): void { root.toggle() }
        function refresh(): void { root.broadcast("refresh") }
        function atlas(): void { root.openDestination("atlas") }
        function ledger(): void { root.openDestination("ledger") }
        function sources(): void { root.openDestination("sources") }
        function setReadout(mode: string): void { root.setReadoutMode(mode) }
        function status(): string {
            return JSON.stringify({
                loaded: snapshotStore.loaded,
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
                root.broadcast("refresh")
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
        bar: root.bar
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
        onRefreshSelected: root.broadcast("refresh")
        onClosed: root.menuOpen = false
    }
}
