import QtQuick
import Quickshell
import Quickshell.Io
import "Format.js" as Format

// Single canonical store for Lanarchy's snapshot.json.
// Natively parses Snapshot v3 and gracefully adapts legacy v2 snapshots so
// existing collectors keep working during the transition.
QtObject {
    id: root

    property string stateDir: {
        var xdg = String(Quickshell.env("XDG_STATE_HOME") || "")
        var base = xdg !== "" ? xdg : (String(Quickshell.env("HOME") || "") + "/.local/state")
        return base + "/lanarchy"
    }
    readonly property string snapshotPath: root.stateDir + "/snapshot.json"

    // True while the panel is open (controls freshness clock cadence).
    property bool active: false

    property bool loaded: false
    property bool loading: true
    property string parseError: ""
    property int schemaVersion: 0

    property var meta: ({
        schemaVersion: 0,
        revision: 0,
        collectedAt: "",
        cadenceSec: 15,
        networkScope: ""
    })
    property var coverage: ({})
    property var coverageList: []
    property var hosts: []
    property var resolvers: []
    property var records: []
    property var dnsDiffs: []
    property var routes: []
    property var edges: []
    property var incidents: []
    property var history: ({})
    property var gateway: null
    property var wan: null

    // Pre-indexed maps rebuilt once per snapshot payload for O(1) UI lookup.
    property var hostsById: ({})
    property var recordsByHostId: ({})
    property var routesByHostId: ({})
    property var resolversById: ({})
    property var diffOwnerMap: ({})

    property var _baseSummary: ({
        hostCount: 0,
        reachableCount: 0,
        observedCount: 0,
        downCount: 0,
        degradedCount: 0,
        newCount: 0,
        dnsRecordCount: 0,
        dnsDiffCount: 0,
        resolverCount: 0,
        resolverDownCount: 0,
        routeCount: 0,
        incidentCount: 0,
        attentionCount: 0
    })

    property double nowMs: Date.now()

    readonly property int snapshotAgeSec: root.loaded
        ? Format.ageSeconds(root.meta ? root.meta.collectedAt : "", root.nowMs)
        : -1

    readonly property int staleThresholdSec: Math.max(90, (Number(root.meta ? root.meta.cadenceSec : 15) || 15) * 4)
    readonly property bool isStale: root.loaded && root.snapshotAgeSec >= root.staleThresholdSec
    readonly property string freshnessText: root.loaded ? Format.formatRelativeAge(root.snapshotAgeSec) : ""
    readonly property string compactStaleAge: root.isStale ? Format.formatCompactAge(root.snapshotAgeSec) : ""

    // Single deduplicated health model shared identically across Bar, Atlas,
    // Hosts & DNS, Tooltip, and IPC.
    readonly property var summary: {
        var b = root._baseSummary || {}
        var downCount = Number(b.downCount) || 0
        var degradedCount = Number(b.degradedCount) || 0
        var dnsDiffCount = Number(b.dnsDiffCount) || 0
        var resolverDownCount = Number(b.resolverDownCount) || 0
        var status = "waiting"
        if (!root.loaded) status = "waiting"
        else if (root.isStale) status = "stale"
        else if (downCount > 0 || resolverDownCount > 0) status = "down"
        else if (dnsDiffCount > 0) status = "drift"
        else if (degradedCount > 0) status = "degraded"
        else status = "healthy"

        return {
            hostCount: Number(b.hostCount) || 0,
            reachableCount: Number(b.reachableCount) || 0,
            observedCount: Number(b.observedCount) || 0,
            downCount: downCount,
            degradedCount: degradedCount,
            newCount: Number(b.newCount) || 0,
            dnsRecordCount: Number(b.dnsRecordCount) || 0,
            dnsDiffCount: dnsDiffCount,
            resolverCount: Number(b.resolverCount) || 0,
            resolverDownCount: resolverDownCount,
            routeCount: Number(b.routeCount) || 0,
            incidentCount: Number(b.incidentCount) || 0,
            attentionCount: Number(b.attentionCount) || 0,
            stale: root.isStale,
            ageSeconds: root.snapshotAgeSec,
            status: status
        }
    }

    function reload() {
        snapshotFile.reload()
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

    function _cleanStatus(raw) {
        var s = String(raw || "").toLowerCase().trim()
        if (s === "up" || s === "online" || s === "reachable" || s === "ok") return "reachable"
        if (s === "seen" || s === "seen_recently" || s === "observed" || s === "active") return "observed"
        if (s === "down" || s === "offline" || s === "unreachable" || s === "error") return "down"
        if (s === "degraded" || s === "partial" || s === "warn" || s === "warning") return "degraded"
        if (s === "drift") return "drift"
        if (s === "muted") return "muted"
        return "unknown"
    }

    function _isHexUuid(name) {
        var clean = String(name || "").replace(/\.local\.?$/i, "").trim()
        return /^[0-9a-f]{24,}$/i.test(clean)
    }

    function _cleanDisplayName(rawName, fallbackIp, fallbackMac) {
        var s = String(rawName || "").trim()
        if (!s || s === "—" || s === "-" || s.toLowerCase() === "unknown" || s.toLowerCase() === "unknown device" || s === "UNIX?" || _isHexUuid(s)) {
            if (fallbackIp) return String(fallbackIp)
            if (fallbackMac) return String(fallbackMac)
            return s || "unnamed"
        }
        return s
    }

    function _normalizeV3(data) {
        var rawMeta = data.meta && typeof data.meta === "object" ? data.meta : {}
        var metaOut = {
            schemaVersion: Number(rawMeta.schemaVersion || rawMeta.schema_version || data.schemaVersion || 3),
            revision: Number(rawMeta.revision || 0),
            collectedAt: String(rawMeta.collectedAt || rawMeta.collected_at || data.as_of || ""),
            cadenceSec: Number(rawMeta.cadenceSec || rawMeta.cadence_sec || 15),
            networkScope: String(rawMeta.networkScope || rawMeta.network_scope || "")
        }

        const rawHosts = Array.isArray(data.hosts) ? data.hosts : []
        const hostsOut = []
        for (let i = 0; i < rawHosts.length; i++) {
            const h = rawHosts[i]
            if (!h || typeof h !== "object") continue
            const addrs = Array.isArray(h.addresses) ? h.addresses : []
            let primaryIp = String(h.primaryIp || h.primary_ip || h.ip || "")
            if (!primaryIp && addrs.length > 0) {
                primaryIp = typeof addrs[0] === "string" ? addrs[0] : String(addrs[0].ip || addrs[0].address || "")
            }
            const ifaces = Array.isArray(h.interfaces) ? h.interfaces : []
            let primaryMac = String(h.primaryMac || h.primary_mac || h.mac || "")
            let rxRate = null
            let txRate = null
            let linkMbit = null
            let linkKind = ""
            let vendor = String(h.vendor || "")
            for (let j = 0; j < ifaces.length; j++) {
                const ifc = ifaces[j]
                if (!ifc) continue
                if (!primaryMac && ifc.mac) primaryMac = String(ifc.mac)
                if (!vendor && ifc.vendor && !ifc.randomizedMac && !ifc.locallyAdministered) vendor = String(ifc.vendor)
                if (rxRate === null && Format.isValidNumber(ifc.rxBytesPerSec !== undefined ? ifc.rxBytesPerSec : ifc.rx_bytes_per_sec)) {
                    rxRate = Number(ifc.rxBytesPerSec !== undefined ? ifc.rxBytesPerSec : ifc.rx_bytes_per_sec)
                }
                if (txRate === null && Format.isValidNumber(ifc.txBytesPerSec !== undefined ? ifc.txBytesPerSec : ifc.tx_bytes_per_sec)) {
                    txRate = Number(ifc.txBytesPerSec !== undefined ? ifc.txBytesPerSec : ifc.tx_bytes_per_sec)
                }
                if (linkMbit === null && Format.isValidNumber(ifc.linkSpeedMbit !== undefined ? ifc.linkSpeedMbit : ifc.speed_mbit)) {
                    linkMbit = Number(ifc.linkSpeedMbit !== undefined ? ifc.linkSpeedMbit : ifc.speed_mbit)
                    linkKind = String(ifc.kind || "")
                }
            }
            if (rxRate === null && Format.isValidNumber(h.rxBytesPerSec)) rxRate = Number(h.rxBytesPerSec)
            if (txRate === null && Format.isValidNumber(h.txBytesPerSec)) txRate = Number(h.txBytesPerSec)
            const presence = h.presence && typeof h.presence === "object" ? h.presence : {}
            const status = _cleanStatus(h.status || presence.state)
            const isNew = Boolean(h.isNew || h.is_new || status === "new")
            hostsOut.push({
                id: String(h.id || primaryMac || primaryIp || ("host-" + i)),
                displayName: _cleanDisplayName(h.displayName || h.display_name || h.label, primaryIp, primaryMac),
                aliases: Array.isArray(h.aliases) ? h.aliases : [],
                role: String(h.role || "host"),
                status: status,
                isNew: isNew,
                muted: Boolean(h.muted),
                rttMs: Format.isValidNumber(h.rttMs !== undefined ? h.rttMs : h.rtt_ms)
                    ? Number(h.rttMs !== undefined ? h.rttMs : h.rtt_ms) : null,
                rxBytesPerSec: rxRate,
                txBytesPerSec: txRate,
                linkSpeedMbit: linkMbit,
                linkKind: linkKind,
                primaryIp: primaryIp,
                primaryMac: primaryMac,
                vendor: vendor,
                addresses: addrs,
                interfaces: ifaces,
                dnsNames: Array.isArray(h.dnsNames || h.dns_names) ? (h.dnsNames || h.dns_names) : [],
                services: Array.isArray(h.services) ? h.services : [],
                sshTarget: String(h.sshTarget || h.ssh_target || primaryIp || ""),
                httpsUrl: String(h.httpsUrl || h.https_url || ""),
                lastSeenAt: String(h.lastSeenAt || h.last_seen_at || presence.observedAt || metaOut.collectedAt),
                evidence: String(presence.evidence || h.evidence || ""),
                hasDrift: Boolean(h.hasDrift || h.has_drift)
            })
        }

        const rawResolvers = Array.isArray(data.resolvers) ? data.resolvers : []
        const resolversOut = []
        for (let r = 0; r < rawResolvers.length; r++) {
            const res = rawResolvers[r]
            if (!res || typeof res !== "object") continue
            resolversOut.push({
                id: String(res.id || res.name || res.address || ("resolver-" + r)),
                name: String(res.name || res.label || res.address || "Resolver"),
                address: String(res.address || res.ip || ""),
                status: _cleanStatus(res.status),
                rttMs: Format.isValidNumber(res.rttMs !== undefined ? res.rttMs : res.rtt_ms)
                    ? Number(res.rttMs !== undefined ? res.rttMs : res.rtt_ms) : null,
                recordCount: Number(res.recordCount !== undefined ? res.recordCount : (res.record_count || 0)),
                blocking: res.blocking !== undefined ? res.blocking : null,
                hostId: String(res.hostId || res.host_id || "")
            })
        }

        const rawRecords = Array.isArray(data.records) ? data.records : []
        const recordsOut = []
        for (let d = 0; d < rawRecords.length; d++) {
            const rec = rawRecords[d]
            if (!rec || typeof rec !== "object") continue
            recordsOut.push({
                id: String(rec.id || (String(rec.owner || "") + ":" + String(rec.type || "A") + ":" + String(rec.value || ""))),
                owner: String(rec.owner || ""),
                type: String(rec.type || "A").toUpperCase(),
                value: String(rec.value || ""),
                ttl: Format.isValidNumber(rec.ttl) ? Number(rec.ttl) : null,
                enabled: rec.enabled !== false,
                sourceId: String(rec.sourceId || rec.source_id || ""),
                origin: String(rec.origin || "configured"),
                hostId: String(rec.hostId || rec.host_id || ""),
                dangling: Boolean(rec.dangling)
            })
        }

        const rawDiffs = Array.isArray(data.dnsDiffs || data.dns_diffs) ? (data.dnsDiffs || data.dns_diffs) : []
        const rawRoutes = Array.isArray(data.routes) ? data.routes : []
        const routesOut = []
        for (let rt = 0; rt < rawRoutes.length; rt++) {
            const item = rawRoutes[rt]
            if (!item || typeof item !== "object") continue
            const patterns = Array.isArray(item.hostPatterns || item.host_patterns)
                ? (item.hostPatterns || item.host_patterns)
                : (item.host ? [String(item.host)] : [])
            routesOut.push({
                id: String(item.id || ("route-" + rt)),
                label: String(item.label || (patterns.length > 0 ? patterns[0] : "route")),
                hostPatterns: patterns,
                pathPatterns: Array.isArray(item.pathPatterns || item.path_patterns) ? (item.pathPatterns || item.path_patterns) : [],
                upstreams: Array.isArray(item.upstreams) ? item.upstreams : [],
                proxyHostId: String(item.proxyHostId || item.proxy_host_id || ""),
                backendHostIds: Array.isArray(item.backendHostIds || item.backend_host_ids) ? (item.backendHostIds || item.backend_host_ids) : [],
                status: _cleanStatus(item.status || "reachable"),
                httpsUrl: String(item.httpsUrl || item.https_url || (patterns.length > 0 ? ("https://" + patterns[0]) : ""))
            })
        }

        const covMap = {}
        const covList = []
        if (Array.isArray(data.coverage)) {
            for (let c = 0; c < data.coverage.length; c++) {
                const ce = data.coverage[c]
                if (!ce || typeof ce !== "object") continue
                const cid = String(ce.id || ce.sourceId || ("source-" + c))
                const normCov = {
                    id: cid,
                    name: String(ce.name || ce.label || cid),
                    kind: String(ce.kind || "collector"),
                    status: String(ce.status || "ok"),
                    observedAt: String(ce.observedAt || ce.observed_at || metaOut.collectedAt),
                    capabilities: Array.isArray(ce.capabilities) ? ce.capabilities : [],
                    detail: String(ce.detail || ce.summary || "")
                }
                covMap[cid] = normCov
                covList.push(normCov)
            }
        } else if (data.coverage && typeof data.coverage === "object") {
            for (const ck in data.coverage) {
                const cv = data.coverage[ck]
                if (!cv || typeof cv !== "object") continue
                const entry = {
                    id: String(cv.id || ck),
                    name: String(cv.name || cv.label || ck),
                    kind: String(cv.kind || ck),
                    status: String(cv.status || "ok"),
                    observedAt: String(cv.observedAt || cv.observed_at || metaOut.collectedAt),
                    capabilities: Array.isArray(cv.capabilities) ? cv.capabilities : [],
                    detail: String(cv.detail || cv.summary || "")
                }
                covMap[ck] = entry
                covList.push(entry)
            }
        }

        const rawHist = data.history && typeof data.history === "object" ? data.history : {}
        const histOut = {}
        for (const hk in rawHist) {
            const hs = rawHist[hk]
            if (!hs || typeof hs !== "object") continue
            histOut[hk] = {
                rtt: Array.isArray(hs.rtt || hs.values) ? (hs.rtt || hs.values) : [],
                rxBytesPerSec: Array.isArray(hs.rxBytesPerSec || hs.rx_bytes_per_sec || hs.rx_bps)
                    ? (hs.rxBytesPerSec || hs.rx_bytes_per_sec || hs.rx_bps) : [],
                txBytesPerSec: Array.isArray(hs.txBytesPerSec || hs.tx_bytes_per_sec || hs.tx_bps)
                    ? (hs.txBytesPerSec || hs.tx_bytes_per_sec || hs.tx_bps) : [],
                timestamps: Array.isArray(hs.timestamps) ? hs.timestamps : []
            }
        }

        return {
            meta: metaOut,
            coverage: covMap,
            coverageList: covList,
            hosts: hostsOut,
            resolvers: resolversOut,
            records: recordsOut,
            dnsDiffs: rawDiffs,
            routes: routesOut,
            edges: Array.isArray(data.edges) ? data.edges : [],
            incidents: Array.isArray(data.incidents) ? data.incidents : [],
            history: histOut,
            gateway: data.gateway && typeof data.gateway === "object" ? data.gateway : null,
            wan: data.wan && typeof data.wan === "object" ? data.wan : null,
            providedSummary: data.summary && typeof data.summary === "object" ? data.summary : null
        }
    }

    function _normalizeV2(data) {
        var asOf = String(data.as_of || "")
        var metaOut = {
            schemaVersion: 2,
            revision: 0,
            collectedAt: asOf,
            cadenceSec: 15,
            networkScope: data.gateway && data.gateway.label ? String(data.gateway.label) : "local"
        }

        var hostsOut = []
        var seenMac = {}
        var seenIp = {}
        var newMacs = {}
        const newArr = Array.isArray(data.new_devices) ? data.new_devices : []
        for (let n = 0; n < newArr.length; n++) {
            const nm = String((newArr[n] && newArr[n].mac) || "").toLowerCase()
            if (nm) newMacs[nm] = true
        }

        // Index UniFi clients by MAC to enrich IP/wireless info on machines without IP fields.
        const unifiIpByMac = {}
        const unifiClients = data.unifi && Array.isArray(data.unifi.clients) ? data.unifi.clients : []
        for (let uc = 0; uc < unifiClients.length; uc++) {
            const client = unifiClients[uc]
            if (!client || !client.mac) continue
            unifiIpByMac[String(client.mac).toLowerCase()] = client
        }

        function addHostRow(row, role, fallbackStatus) {
            if (!row || typeof row !== "object") return
            const mac = String(row.mac || "").toLowerCase()
            const uClient = mac ? unifiIpByMac[mac] : null
            let ip = String(row.ip || (uClient && uClient.ip) || "")
            if (!ip && row.host && /^\d+\.\d+\.\d+\.\d+$/.test(String(row.host))) ip = String(row.host)
            if (mac && seenMac[mac]) return
            if (!mac && ip && seenIp[ip]) return
            if (mac) seenMac[mac] = true
            if (ip) seenIp[ip] = true

            const hostId = String(row.id || (mac ? ("mac:" + mac) : ip))
            const dnsNames = []
            if (row.host && !/^\d+\.\d+\.\d+\.\d+$/.test(String(row.host))) {
                dnsNames.push(String(row.host))
            }
            const link = row.link && typeof row.link === "object" ? row.link : null
            const rates = row.rates && typeof row.rates === "object" ? row.rates : null
            const status = _cleanStatus(row.status || fallbackStatus)
            const isNew = Boolean(mac && newMacs[mac])

            hostsOut.push({
                id: hostId,
                displayName: _cleanDisplayName(row.label || row.name, ip, mac),
                aliases: [],
                role: role,
                status: status,
                isNew: isNew,
                muted: false,
                rttMs: Format.isValidNumber(row.rtt_ms) ? Number(row.rtt_ms) : null,
                rxBytesPerSec: rates && Format.isValidNumber(rates.rx_bps) ? Number(rates.rx_bps) : null,
                txBytesPerSec: rates && Format.isValidNumber(rates.tx_bps) ? Number(rates.tx_bps) : null,
                linkSpeedMbit: link && Format.isValidNumber(link.speed_mbit) ? Number(link.speed_mbit) : null,
                linkKind: link ? String(link.kind || "") : (uClient ? (uClient.wireless ? "wifi" : "eth") : ""),
                primaryIp: ip,
                primaryMac: mac,
                vendor: "",
                addresses: ip ? [{ ip: ip, scope: "lan" }] : [],
                interfaces: mac ? [{
                    name: link ? String(link.iface || "") : "",
                    mac: mac,
                    kind: link ? String(link.kind || "") : "",
                    linkSpeedMbit: link && Format.isValidNumber(link.speed_mbit) ? Number(link.speed_mbit) : null
                }] : [],
                dnsNames: dnsNames,
                services: [],
                sshTarget: String(row.host || ip || ""),
                httpsUrl: "",
                lastSeenAt: asOf,
                evidence: String(row.source || (role === "server" ? "inventory" : "local")),
                hasDrift: false
            })
        }

        const machines = Array.isArray(data.machines) ? data.machines : []
        for (let m = 0; m < machines.length; m++) addHostRow(machines[m], "server", "unknown")

        const autoRows = Array.isArray(data.auto) ? data.auto : []
        for (let a = 0; a < autoRows.length; a++) addHostRow(autoRows[a], "workstation", "observed")

        const deviceRows = Array.isArray(data.devices) ? data.devices : []
        for (let dv = 0; dv < deviceRows.length; dv++) addHostRow(deviceRows[dv], "iot", "observed")

        // Adapt v2 DNS names and proxy routes from quiet_lan / groups.
        const recordsOut = []
        const routesOut = []
        const resolversOut = []
        const seenRecordOwner = {}

        const lanRows = Array.isArray(data.lan) ? data.lan : []
        for (let l = 0; l < lanRows.length; l++) {
            const lr = lanRows[l]
            if (!lr || !lr.host) continue
            const owner = String(lr.host).toLowerCase()
            if (seenRecordOwner[owner]) continue
            seenRecordOwner[owner] = true
            recordsOut.push({
                id: "v2:" + owner,
                owner: owner,
                type: "A",
                value: String(lr.ip || ""),
                ttl: null,
                enabled: true,
                sourceId: "local",
                origin: "observed",
                hostId: "",
                dangling: _cleanStatus(lr.status) === "down"
            })
        }

        const groups = Array.isArray(data.groups) ? data.groups : []
        for (let g = 0; g < groups.length; g++) {
            const grp = groups[g]
            if (!grp || typeof grp !== "object") continue
            const members = Array.isArray(grp.members) ? grp.members : []
            let hostMember = null
            let hasProxyRole = false
            for (let gm = 0; gm < members.length; gm++) {
                const mem = members[gm]
                if (!mem) continue
                if (mem.role === "443" || mem.role === "http") hasProxyRole = true
                if (mem.role === "host" && !hostMember) hostMember = mem
                if (grp.key === "pihole" && mem.role === "host") {
                    resolversOut.push({
                        id: String(mem.id || ("pihole-" + gm)),
                        name: String(mem.label || mem.id || "Pi-hole"),
                        address: String(mem.id || ""),
                        status: _cleanStatus(mem.status),
                        rttMs: Format.isValidNumber(mem.rtt_ms) ? Number(mem.rtt_ms) : null,
                        recordCount: 0,
                        blocking: null,
                        hostId: ""
                    })
                }
                if (mem.role === "host" && mem.id && String(mem.id).indexOf(".") !== -1) {
                    const recOwner = String(mem.id).toLowerCase()
                    if (!seenRecordOwner[recOwner]) {
                        seenRecordOwner[recOwner] = true
                        recordsOut.push({
                            id: "v2:" + recOwner,
                            owner: recOwner,
                            type: "A",
                            value: "",
                            ttl: null,
                            enabled: true,
                            sourceId: "inventory",
                            origin: "observed",
                            hostId: "",
                            dangling: _cleanStatus(mem.status) === "down"
                        })
                    }
                }
            }
            if (hasProxyRole) {
                const pattern = hostMember && hostMember.id ? String(hostMember.id) : String(grp.label || grp.id)
                routesOut.push({
                    id: String(grp.id || ("route-" + g)),
                    label: String(grp.label || pattern),
                    hostPatterns: [pattern],
                    pathPatterns: [],
                    upstreams: [],
                    proxyHostId: "",
                    backendHostIds: [],
                    status: _cleanStatus(grp.status),
                    httpsUrl: pattern.indexOf(".") !== -1 ? ("https://" + pattern) : ""
                })
            }
        }

        if (resolversOut.length === 0 && data.lan_meta && Format.isValidNumber(data.lan_meta.dns_ms)) {
            resolversOut.push({
                id: "local-dns",
                name: "System DNS",
                address: String(data.lan_meta.dns_probe || ""),
                status: "reachable",
                rttMs: Number(data.lan_meta.dns_ms),
                recordCount: recordsOut.length,
                blocking: null,
                hostId: ""
            })
        }

        // Adapt v2 sparklines into clean single-metric series maps.
        const histOut = {}
        const sparks = data.sparks && typeof data.sparks === "object" ? data.sparks : {}
        for (const sk in sparks) {
            const sp = sparks[sk]
            if (!sp || typeof sp !== "object") continue
            histOut[sk] = {
                rtt: Array.isArray(sp.values) ? sp.values : [],
                rxBytesPerSec: Array.isArray(sp.rx_bps) ? sp.rx_bps : [],
                txBytesPerSec: [],
                timestamps: []
            }
        }

        const covMap = {}
        const covList = []
        covMap.local = {
            id: "local",
            name: "Local network",
            kind: "local",
            status: "ok",
            observedAt: asOf,
            capabilities: ["Neighbours", "ICMP RTT", "Local telemetry"],
            detail: String(hostsOut.length) + " hosts observed (v2 compatibility mode)"
        }
        covList.push(covMap.local)

        if (data.unifi && typeof data.unifi === "object" && (data.unifi.ok || data.unifi.error)) {
            const uEntry = {
                id: "unifi",
                name: data.unifi.name ? ("UniFi · " + String(data.unifi.name)) : "UniFi OS",
                kind: "unifi",
                status: data.unifi.ok ? "ok" : "unreachable",
                observedAt: asOf,
                capabilities: ["Clients", "Gateway", "Access points"],
                detail: data.unifi.ok
                    ? (String(unifiClients.length) + " clients observed")
                    : String(data.unifi.error || "Connection unavailable")
            }
            covMap.unifi = uEntry
            covList.push(uEntry)
        }

        return {
            meta: metaOut,
            coverage: covMap,
            coverageList: covList,
            hosts: hostsOut,
            resolvers: resolversOut,
            records: recordsOut,
            dnsDiffs: [],
            routes: routesOut,
            edges: [],
            incidents: [],
            history: histOut,
            gateway: data.gateway && typeof data.gateway === "object" ? data.gateway : null,
            wan: data.wan && typeof data.wan === "object" ? data.wan : null,
            providedSummary: null
        }
    }

    function _rebuildIndicesAndSummary(norm) {
        var hMap = {}
        var recByHost = {}
        var rtByHost = {}
        var resMap = {}
        var diffMap = {}
        var ipToHostId = {}

        let reachable = 0
        let observed = 0
        let down = 0
        let degraded = 0
        let newCount = 0

        for (let i = 0; i < norm.hosts.length; i++) {
            const h = norm.hosts[i]
            hMap[h.id] = h
            if (h.primaryIp) ipToHostId[h.primaryIp] = h.id
            if (h.status === "reachable") reachable++
            else if (h.status === "observed") observed++
            else if (h.status === "down") down++
            else if (h.status === "degraded" || h.status === "drift") degraded++
            if (h.isNew) newCount++
        }

        for (let d = 0; d < norm.dnsDiffs.length; d++) {
            const df = norm.dnsDiffs[d]
            if (!df) continue
            const kind = String(df.kind || "")
            if (kind && kind !== "agree") {
                diffMap[String(df.owner || "").toLowerCase()] = df
            }
        }

        for (let r = 0; r < norm.records.length; r++) {
            const rec = norm.records[r]
            const hid = rec.hostId || (rec.value ? ipToHostId[rec.value] : "") || ""
            if (hid) {
                if (!recByHost[hid]) recByHost[hid] = []
                recByHost[hid].push(rec)
                if (diffMap[String(rec.owner || "").toLowerCase()] && hMap[hid]) {
                    hMap[hid].hasDrift = true
                }
            }
        }

        for (let rt = 0; rt < norm.routes.length; rt++) {
            const route = norm.routes[rt]
            const targets = []
            if (route.proxyHostId) targets.push(route.proxyHostId)
            for (let b = 0; b < route.backendHostIds.length; b++) {
                targets.push(route.backendHostIds[b])
            }
            for (let t = 0; t < targets.length; t++) {
                const tid = String(targets[t] || "")
                if (!tid) continue
                if (!rtByHost[tid]) rtByHost[tid] = []
                rtByHost[tid].push(route)
            }
        }

        let resolverDown = 0
        for (let k = 0; k < norm.resolvers.length; k++) {
            const res = norm.resolvers[k]
            resMap[res.id] = res
            if (res.status === "down") resolverDown++
        }

        var diffCount = Object.keys(diffMap).length
        var incidentCount = norm.incidents.length
        var provided = norm.providedSummary

        var base = {
            hostCount: provided && Format.isValidNumber(provided.hostCount) ? Number(provided.hostCount) : norm.hosts.length,
            reachableCount: provided && Format.isValidNumber(provided.reachableCount) ? Number(provided.reachableCount) : reachable,
            observedCount: provided && Format.isValidNumber(provided.observedCount) ? Number(provided.observedCount) : observed,
            downCount: provided && Format.isValidNumber(provided.downCount) ? Number(provided.downCount) : down,
            degradedCount: provided && Format.isValidNumber(provided.degradedCount) ? Number(provided.degradedCount) : degraded,
            newCount: provided && Format.isValidNumber(provided.newCount) ? Number(provided.newCount) : newCount,
            dnsRecordCount: provided && Format.isValidNumber(provided.dnsRecordCount) ? Number(provided.dnsRecordCount) : norm.records.length,
            dnsDiffCount: provided && Format.isValidNumber(provided.dnsDiffCount) ? Number(provided.dnsDiffCount) : diffCount,
            resolverCount: provided && Format.isValidNumber(provided.resolverCount) ? Number(provided.resolverCount) : norm.resolvers.length,
            resolverDownCount: provided && Format.isValidNumber(provided.resolverDownCount) ? Number(provided.resolverDownCount) : resolverDown,
            routeCount: provided && Format.isValidNumber(provided.routeCount) ? Number(provided.routeCount) : norm.routes.length,
            incidentCount: provided && Format.isValidNumber(provided.incidentCount) ? Number(provided.incidentCount) : incidentCount,
            attentionCount: provided && Format.isValidNumber(provided.attentionCount)
                ? Number(provided.attentionCount)
                : (down + degraded + diffCount + resolverDown)
        }

        root.schemaVersion = norm.meta.schemaVersion
        root.meta = norm.meta
        root.coverage = norm.coverage
        root.coverageList = norm.coverageList
        root.hosts = norm.hosts
        root.resolvers = norm.resolvers
        root.records = norm.records
        root.dnsDiffs = norm.dnsDiffs
        root.routes = norm.routes
        root.edges = norm.edges
        root.incidents = norm.incidents
        root.history = norm.history
        root.gateway = norm.gateway
        root.wan = norm.wan
        root.hostsById = hMap
        root.recordsByHostId = recByHost
        root.routesByHostId = rtByHost
        root.resolversById = resMap
        root.diffOwnerMap = diffMap
        root._baseSummary = base
        root.nowMs = Date.now()
        root.loaded = true
        root.loading = false
        root.parseError = ""
    }

    function applyRaw(raw) {
        var text = String(raw || "").trim()
        if (!text) {
            root.loading = false
            return
        }
        var data = null
        try {
            data = JSON.parse(text)
        } catch (e) {
            root.parseError = "Invalid snapshot JSON"
            root.loading = false
            return
        }
        if (!data || typeof data !== "object") {
            root.parseError = "Empty snapshot payload"
            root.loading = false
            return
        }
        var version = (data.meta && Number(data.meta.schemaVersion || data.meta.schema_version))
            || Number(data.schemaVersion || data.schema_version || 0)
        var norm = version >= 3 ? _normalizeV3(data) : _normalizeV2(data)
        _rebuildIndicesAndSummary(norm)
    }

    property FileView _snapshotView: FileView {
        id: snapshotFile
        path: root.snapshotPath
        watchChanges: true
        printErrors: false
        onFileChanged: reload()
        onLoaded: root.applyRaw(text())
        onLoadFailed: {
            root.loading = false
        }
    }

    // Minimal freshness ticker: 5s while panel is open, 30s while closed so
    // stale-collector status updates cleanly without burning battery/CPU.
    property Timer _freshnessTimer: Timer {
        interval: root.active ? 5000 : 30000
        repeat: true
        running: root.loaded
        onTriggered: root.nowMs = Date.now()
    }
}
