import QtQuick
import Quickshell
import Quickshell.Io
import "Format.js" as Format
import "Normalize.js" as Normalize

// Single canonical store for Lanarchy's snapshot.
// Reads $XDG_STATE_HOME/lanarchy/snapshot-v3.json first (falling back cleanly
// to snapshot.json, which supports both v3 and legacy v2 formats).
// Zero running timers while closed; freshness updates on open() and snapshot load.
QtObject {
    id: root

    property string stateDir: {
        const xdg = String(Quickshell.env("XDG_STATE_HOME") || "")
        const base = xdg !== "" ? xdg : (String(Quickshell.env("HOME") || "") + "/.local/state")
        return base + "/lanarchy"
    }
    readonly property string v3SnapshotPath: root.stateDir + "/snapshot-v3.json"
    readonly property string snapshotPath: root.stateDir + "/snapshot.json"

    // Bound to panel open state: freshness timer runs ONLY while open.
    property bool active: false

    property bool loaded: false
    property bool loading: true
    property string parseError: ""
    property int schemaVersion: 0
    property bool _usingDedicatedV3File: false
    property bool _allowFallback: false

    property var meta: ({
        schemaVersion: 0,
        revision: 0,
        collectedAt: "",
        durationMs: 0,
        cadenceSec: 30,
        networkScope: ({}),
        networkScopeLabel: ""
    })
    property var coverage: ({})
    property var coverageList: []
    property var hosts: []
    property var interfaces: []
    property var addresses: []
    property var resolvers: []
    property var records: []
    property var dnsDiffs: []
    property var routes: []
    property var externalEndpoints: []
    property var edges: []
    property var incidents: []
    property var history: ({})
    property var gateway: null
    property var wan: null

    // Pre-indexed O(1) lookup tables rebuilt once per valid snapshot.
    property var hostsById: ({})
    property var interfacesById: ({})
    property var addressesById: ({})
    property var recordsByHostId: ({})
    property var routesByHostId: ({})
    property var resolversById: ({})
    property var diffsByOwner: ({})
    property var incidentsBySubjectId: ({})

    property var _baseSummary: ({
        hostsTotal: 0,
        hostsOnline: 0,
        hostsSeenRecently: 0,
        hostsUnknown: 0,
        hostsOffline: 0,
        hostsAttention: 0,
        dnsRecordsTotal: 0,
        dnsDiffCount: 0,
        routesTotal: 0,
        incidentsCount: 0,
        resolversHealthy: 0,
        resolversTotal: 0,
        overallStatus: "waiting",
        hostCount: 0,
        reachableCount: 0,
        observedCount: 0,
        unknownCount: 0,
        downCount: 0,
        degradedCount: 0,
        newCount: 0,
        dnsRecordCount: 0,
        dnsDistinctOwners: 0,
        hasDnsComparison: false,
        agreedOwnerCount: 0,
        resolverCount: 0,
        resolverDownCount: 0,
        routeCount: 0,
        incidentCount: 0,
        attentionCount: 0,
        healthStatus: "waiting"
    })

    property double nowMs: Date.now()

    readonly property int snapshotAgeSec: root.loaded
        ? Format.ageSeconds(root.meta ? root.meta.collectedAt : "", root.nowMs)
        : -1

    readonly property int effectiveCadenceSec: {
        const c = Number(root.meta ? root.meta.cadenceSec : 0)
        if (isFinite(c) && c > 0) return c
        return 15
    }
    readonly property int staleThresholdSec: Math.max(90, root.effectiveCadenceSec * 4)
    readonly property bool isStale: root.loaded && root.snapshotAgeSec >= root.staleThresholdSec
    readonly property string freshnessText: root.loaded ? Format.formatRelativeAge(root.snapshotAgeSec) : ""
    readonly property string compactStaleAge: root.isStale ? Format.formatCompactAge(root.snapshotAgeSec) : ""

    // Freshness never replaces a collector warning or failure.
    readonly property var summary: Object.assign({}, root._baseSummary, {
        stale: root.isStale,
        ageSeconds: root.snapshotAgeSec,
        status: root.isStale && root._baseSummary.overallStatus === "healthy"
            ? "stale" : root._baseSummary.overallStatus
    })

    function touchNow() {
        root.nowMs = Date.now()
    }

    function reload() {
        root.touchNow()
        v3SnapshotFile.reload()
    }

    function loadFallback() {
        if (root._usingDedicatedV3File) return
        if (root._allowFallback) defaultSnapshotFile.reload()
        else root._allowFallback = true  // Setting the path starts the first read.
    }

    function hostById(id) {
        if (!id) return null
        return root.hostsById[String(id)] || null
    }

    function recordsForHost(hostId) {
        if (!hostId) return []
        return root.recordsByHostId[String(hostId)] || []
    }

    function routesForHost(hostId) {
        if (!hostId) return []
        return root.routesByHostId[String(hostId)] || []
    }

    function resolverById(id) {
        if (!id) return null
        return root.resolversById[String(id)] || null
    }

    function historyFor(entityId) {
        if (!entityId || !root.history) return null
        return root.history[String(entityId)] || null
    }

    function applyRaw(raw, fromDedicatedV3) {
        if (!fromDedicatedV3 && root._usingDedicatedV3File) return false
        const res = Normalize.parseRawSnapshot(raw)
        if (!res.ok || (fromDedicatedV3 && res.normalized.schemaVersion !== 3)) {
            root.parseError = res.error || "Expected Snapshot v3"
            root.loading = false
            return false
        }

        const norm = res.normalized
        if (root.schemaVersion === 3 && norm.schemaVersion !== 3) return false
        if (fromDedicatedV3) root._usingDedicatedV3File = true
        root.schemaVersion = norm.schemaVersion
        root.meta = norm.meta
        root.coverage = norm.coverage
        root.coverageList = norm.coverageList
        root.hosts = norm.hosts
        root.interfaces = norm.interfaces
        root.addresses = norm.addresses
        root.resolvers = norm.resolvers
        root.records = norm.records
        root.dnsDiffs = norm.dnsDiffs
        root.routes = norm.routes
        root.externalEndpoints = norm.externalEndpoints
        root.edges = norm.edges
        root.incidents = norm.incidents
        root.history = norm.history
        root.gateway = norm.gateway
        root.wan = norm.wan
        root.hostsById = norm.hostsById
        root.interfacesById = norm.interfacesById
        root.addressesById = norm.addressesById
        root.recordsByHostId = norm.recordsByHostId
        root.routesByHostId = norm.routesByHostId
        root.resolversById = norm.resolversById
        root.diffsByOwner = norm.diffsByOwner
        root.incidentsBySubjectId = norm.incidentsBySubjectId
        root._baseSummary = norm.summary
        root.nowMs = Date.now()
        root.loaded = true
        root.loading = false
        root.parseError = ""
        return true
    }

    onActiveChanged: {
        if (root.active) root.touchNow()
    }

    // Priority v3 snapshot path ($XDG_STATE_HOME/lanarchy/snapshot-v3.json).
    property FileView _v3SnapshotView: FileView {
        id: v3SnapshotFile
        path: root.v3SnapshotPath
        preload: true
        watchChanges: true
        printErrors: false
        onFileChanged: reload()
        onLoaded: {
            if (!root.applyRaw(text(), true)) root.loadFallback()
        }
        onLoadFailed: root.loadFallback()
    }

    // Default snapshot path ($XDG_STATE_HOME/lanarchy/snapshot.json — supports v3 and v2).
    property FileView _defaultSnapshotView: FileView {
        id: defaultSnapshotFile
        path: root._allowFallback && !root._usingDedicatedV3File ? root.snapshotPath : ""
        preload: true
        watchChanges: true
        printErrors: false
        onFileChanged: {
            if (!root._usingDedicatedV3File) reload()
        }
        onLoaded: {
            if (!root._usingDedicatedV3File) root.applyRaw(text(), false)
        }
        onLoadFailed: {
            if (root._allowFallback && !root.loaded) root.loading = false
        }
    }

    // Freshness ticker runs ONLY while panel is open (zero panel-closed wakeups).
    property Timer _freshnessTimer: Timer {
        interval: 30000
        repeat: true
        running: root.loaded && root.active
        onTriggered: root.touchNow()
    }
}
