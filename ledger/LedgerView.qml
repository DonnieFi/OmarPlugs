pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi
import "../model" as LanarchyModel
import "../model/Search.js" as Search

import "../inspector" as Inspector
import "../inspector/Details.js" as D

Item {
    id: root

    required property LanarchyModel.SnapshotStore store
    required property LanarchyModel.NavigationState navigation
    required property LanarchyModel.CollectorBridge bridge
    required property Commons.Translations strings
    property bool panelOpen: false
    property string fontFamily: theme.fontFamily

    LanarchyUi.Theme {
        id: theme
    }

    objectName: "ledger"
    implicitHeight: Commons.Style.space(480)
    property bool devicesOpen: false
    function search(mode) {
        return Search.buildLedgerEntries(store.hosts, store.records, store.dnsDiffs, store.routes, navigation.filterText, mode, store.recordsByHostId, store.routesByHostId, store.incidentsBySubjectId, store.diffsByOwner, store.resolvers);
    }
    readonly property var groups: {
        const rows = search("all");
        const tokens = Search.normalizeQuery(navigation.filterText);
        const external = store.externalEndpoints.filter(e => Search.matchesTokens(D.join([e.platform, e.provider, e.kind, e.hostname, e.url, e.origin_ref, e.originRef, D.upstreams(e.upstreams), e.status]).toLowerCase().split(" "), tokens));
        return {
            all: rows.concat(external),
            attention: search("attention"),
            drift: rows.filter(r => r.diff),
            proxied: search("routes"),
            external: external,
            online: rows.filter(r => r.host && r.host.status === "reachable"),
            offline: rows.filter(r => r.host && r.host.status === "down"),
            local: rows
        };
    }
    readonly property var edges: ["all", "external"].includes(navigation.filterMode) ? groups.external : []
    readonly property var rows: navigation.filterMode === "all" ? groups.local : navigation.filterMode === "external" ? [] : groups[navigation.filterMode] || search(navigation.filterMode)
    function quiet(r) {
        return !!r.host && (r.host.randomizedMac || ["iot", "host", "unknown", "unclassified"].includes(r.host.role));
    }
    readonly property var devices: rows.filter(quiet)
    readonly property var ledgerEntries: {
        const main = rows.filter(r => !quiet(r));
        if (devices.length)
            main.push({
                id: "group:devices",
                rowKind: "group",
                group: (devicesOpen ? "▾ " : "▸ ") + "IoT / Unclassified   " + devices.length
            });
        return devicesOpen ? main.concat(devices) : main;
    }
    function reveal() {
        if (!visible || !panelOpen)
            return;
        if (navigation.inspectorOpen && devices.some(r => r.id === navigation.selectedId))
            devicesOpen = true;
        const i = ledgerEntries.findIndex(r => r.id === navigation.selectedId);
        if (i >= 0)
            list.positionViewAtIndex(i, navigation.inspectorOpen ? ListView.Beginning : ListView.Contain);
    }
    Keys.onEscapePressed: event => {
        event.accepted = navigation.inspectorOpen && !navigation.helpOpen;
        if (event.accepted) {
            navigation.inspectorOpen = false;
            navigation.restorePanelFocusRequested();
        }
    }
    onVisibleChanged: Qt.callLater(reveal)
    onPanelOpenChanged: Qt.callLater(reveal)
    onLedgerEntriesChanged: Qt.callLater(reveal)
    Connections {
        target: root.navigation
        function onSelectedIdChanged() {
            Qt.callLater(root.reveal);
        }
        function onInspectorOpenChanged() {
            if (root.visible && root.navigation.inspectorOpen && !root.navigation.filterFocused)
                root.forceActiveFocus();
            Qt.callLater(root.reveal);
        }
    }
    function stepSelection(delta) {
        if (!ledgerEntries.length)
            return;
        const i = ledgerEntries.findIndex(r => r.id === navigation.selectedId);
        const r = ledgerEntries[Math.max(0, Math.min(ledgerEntries.length - 1, i < 0 ? 0 : i + delta))];
        navigation.select(r.id, r.rowKind, !r.group && navigation.inspectorOpen);
    }
    function activateSelection() {
        const r = ledgerEntries.find(row => row.id === navigation.selectedId) || ledgerEntries[0];
        if (r)
            activate(r);
    }
    function activate(r) {
        navigation.select(r.id, r.rowKind, !r.group && (navigation.selectedId !== r.id || !navigation.inspectorOpen));
        if (r.group)
            devicesOpen = !devicesOpen;
        if (navigation.inspectorOpen)
            forceActiveFocus();
        else
            navigation.restorePanelFocusRequested();
    }
    LedgerFilters {
        id: filters
        width: root.width
        navigation: root.navigation
        strings: root.strings
        fontFamily: root.fontFamily
        groups: root.groups
        panelOpen: root.panelOpen
        onStepSelection: delta => root.stepSelection(delta)
    }
    ListView {
        id: list
        anchors.top: filters.bottom
        anchors.topMargin: theme.spacingSm
        anchors.bottom: parent.bottom
        width: root.width
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        model: root.ledgerEntries
        header: Column {
            width: list.width
            LanarchyUi.EmptyState {
                width: list.width
                readonly property bool empty: !root.rows.length && !root.edges.length
                readonly property bool paused: root.store.meta.paused === true || root.bridge.daemonFailed
                visible: empty || paused || root.store.isStale || root.store.loading
                title: root.store.loading ? "Loading network memory" : paused ? "Collection paused" : empty ? (root.navigation.filterText || root.navigation.filterMode !== "all" ? "No matching records" : "No hosts observed yet") : "Snapshot is stale"
                detail: root.store.freshnessText
                actionLabel: root.store.loading ? "" : empty && (root.navigation.filterText || root.navigation.filterMode !== "all") ? "Clear filter" : "Refresh now"
                onActionTriggered: {
                    if (actionLabel === "Clear filter") {
                        root.navigation.filterMode = "all";
                        root.navigation.clearFilter();
                    } else
                        root.bridge.requestRefresh();
                }
            }
            LedgerRow {
                width: list.width
                visible: !compact && root.rows.length > 0
                heading: true
                entry: ({})
                store: root.store
            }
        }
        footer: ExternalEndpointsSection {
            width: list.width
            endpoints: root.edges
        }
        delegate: Column {
            id: row
            required property var modelData
            width: list.width
            LedgerRow {
                id: line
                width: row.width
                store: root.store
                entry: row.modelData
                selected: root.navigation.selectedId === entry.id
                onActivated: root.activate(entry)
            }
            Loader {
                width: row.width
                active: line.selected && root.navigation.inspectorOpen && !row.modelData.group
                sourceComponent: Rectangle {
                    color: theme.subtleSurface
                    implicitHeight: drawer.height + theme.spacingLg * 2
                    Column {
                        id: drawer
                        x: theme.spacingLg
                        y: theme.spacingLg
                        width: Math.max(0, row.width - x * 2)
                        spacing: theme.spacingMd
                        Loader {
                            width: drawer.width
                            active: !!row.modelData.host
                            sourceComponent: Inspector.HostInspectorCard {
                                host: row.modelData.host
                                store: root.store
                                strings: root.strings
                                bridge: root.bridge
                                active: root.panelOpen && root.visible
                                dialogParent: root
                                onRestoreFocus: root.forceActiveFocus()
                                onShowAtlas: root.navigation.inspectInAtlas(host.id, "host")
                            }
                        }
                        Repeater {
                            model: row.modelData.diff ? [row.modelData.diff] : row.modelData.record ? root.store.dnsDiffs.filter(d => d.owner === line.item.owner) : []
                            delegate: Inspector.DnsDiffCard {
                                required property var modelData
                                width: drawer.width
                                diff: modelData
                            }
                        }
                        Inspector.DetailLine {
                            width: drawer.width
                            text: row.modelData.route ? D.route(line.item) : row.modelData.resolver ? D.join([line.item.address, line.item.sourceId, line.item.rawStatus]) : row.modelData.record ? D.join([line.item.owner, line.item.type, line.item.value, line.item.sourceId]) : ""
                        }
                        Ui.Button {
                            visible: !!line.item.owner || !!row.modelData.route && !!line.item.httpsUrl
                            text: line.item.owner ? root.strings.t("action.copyDns", "Copy DNS") : root.strings.t("action.openHttps", "Open HTTPS")
                            foreground: theme.ink
                            accent: theme.accent
                            onClicked: line.item.owner ? root.bridge.copyText(line.item.owner, "DNS") : root.bridge.openHttps(line.item.httpsUrl)
                        }
                    }
                }
            }
        }
    }
}
