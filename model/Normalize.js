.pragma library

// Canonical Snapshot v3 parser & legacy v2 adapter.
// Pure JS library imported by model/SnapshotStore.qml and executed directly
// against real Phase 1 fixtures in unit tests.

function isValidNumber(value) {
    if (value === null || value === undefined || value === "") return false
    const n = Number(value)
    return isFinite(n)
}

function cleanStatus(raw) {
    const s = String(raw || "").toLowerCase().trim()
    if (s === "up" || s === "online" || s === "reachable" || s === "ok") return "reachable"
    if (s === "seen" || s === "seen_recently" || s === "observed" || s === "active") return "observed"
    if (s === "down" || s === "offline" || s === "unreachable" || s === "error" || s === "timeout" || s === "refused") return "down"
    if (s === "degraded" || s === "partial" || s === "warn" || s === "warning" || s === "attention") return "degraded"
    if (s === "drift") return "drift"
    if (s === "muted") return "muted"
    return "unknown"
}

function isHexUuid(name) {
    const clean = String(name || "").replace(/\.local\.?$/i, "").trim()
    return /^[0-9a-f]{24,}$/i.test(clean)
}

function cleanDisplayName(rawName, fallbackIp, fallbackMac) {
    const s = String(rawName || "").trim()
    if (!s || s === "—" || s === "-" || s.toLowerCase() === "unknown"
            || s.toLowerCase() === "unknown device" || s === "UNIX?" || isHexUuid(s)) {
        if (fallbackIp) return String(fallbackIp)
        if (fallbackMac) return String(fallbackMac)
        return s || "unnamed"
    }
    return s
}

function humanizeSourceName(sourceId, providerKind) {
    const raw = String(sourceId || "").trim()
    if (!raw) return String(providerKind || "Source")
    const parts = raw.split(":")
    const prefix = parts[0].toLowerCase()
    const instance = parts.length > 1 ? parts.slice(1).join(":") : ""
    if (prefix === "local" && instance === "network") return "Local network"
    if (prefix === "local" && instance === "dns") return "Local DNS"
    if (prefix === "pihole") return instance ? ("Pi-hole · " + instance) : "Pi-hole"
    if (prefix === "caddy") return instance ? ("Caddy · " + instance) : "Caddy"
    if (prefix === "unifi") return instance ? ("UniFi · " + instance) : "UniFi OS"
    if (prefix === "adguard") return instance ? ("AdGuard · " + instance) : "AdGuard Home"
    if (prefix === "tailscale") return "Tailscale"
    return raw
}

function formatNetworkScopeLabel(scope) {
    if (!scope) return ""
    if (typeof scope === "string") return scope
    if (typeof scope !== "object") return ""
    const bits = []
    if (scope.name) bits.push(String(scope.name))
    if (Array.isArray(scope.subnets) && scope.subnets.length > 0) bits.push(String(scope.subnets[0]))
    else if (scope.gatewayIp) bits.push(String(scope.gatewayIp))
    return bits.join(" · ")
}

function isWildcardPattern(pattern) {
    const s = String(pattern || "").trim()
    return !s || s.indexOf("*") !== -1
}

function indexById(rows) {
    const index = Object.create(null)
    for (const row of rows) index[row.id] = row
    return index
}

function joinedRows(ids, index) {
    return (ids || []).map(function(id) { return index[id] }).filter(Boolean)
}

function finiteOrNull(value) {
    return Number.isFinite(value) ? value : null
}

// RTT and byte rates are sampled independently. Never zip their time axes.
function transposeHistory(history) {
    const out = Object.create(null)
    const rtts = history.rttSeries || {}
    const rates = history.byteRateSeries || {}
    for (const id of Object.keys(rtts).concat(Object.keys(rates))) {
        if (out[id]) continue
        const rttPoints = rtts[id] || []
        const ratePoints = rates[id] || []
        const rtt = rttPoints.map(function(p) { return finiteOrNull(p && p.rttMs) })
        const rttTimestamps = rttPoints.map(function(p) { return p && p.ts })
        const rateTimestamps = ratePoints.map(function(p) { return p && p.ts })
        let latest = null
        for (let i = rtt.length - 1; i >= 0; i--) {
            if (rtt[i] !== null) {
                latest = rtt[i]
                break
            }
        }
        out[id] = {
            windowHours: history.windowHours || 24,
            rtt: rtt,
            latestRttMs: latest,
            rttKinds: rttPoints.map(function(p) { return p && p.kind }),
            rttTimestamps: rttTimestamps,
            rateTimestamps: rateTimestamps,
            timestamps: rtt.length ? rttTimestamps : rateTimestamps,
            rxBytesPerSec: ratePoints.map(function(p) { return finiteOrNull(p && p.rxBytesPerSec) }),
            txBytesPerSec: ratePoints.map(function(p) { return finiteOrNull(p && p.txBytesPerSec) })
        }
    }
    return out
}

function normalizeV3(data) {
    const rawScope = data.meta.networkScope || {}
    const metaOut = Object.assign({}, data.meta, {
        networkScope: rawScope,
        networkScopeLabel: formatNetworkScopeLabel(rawScope)
    })
    const interfaces = (data.interfaces || []).map(function(iface) {
        return Object.assign({}, iface, {
            vendor: iface.randomizedMac ? "" : iface.vendor,
            linkSpeedMbit: finiteOrNull(iface.linkSpeedMbit),
            rxBytesPerSec: finiteOrNull(iface.rxBytesPerSec),
            txBytesPerSec: finiteOrNull(iface.txBytesPerSec)
        })
    })
    const addresses = data.addresses || []
    const interfacesById = indexById(interfaces)
    const addressesById = indexById(addresses)
    const histOut = transposeHistory(data.history || {})

    // Incidents and subject index (open non-resolved, non-muted incidents).
    const incidentsOut = []
    const incidentsBySubjectId = Object.create(null)
    const attentionSubjectIds = Object.create(null)
    const newArrivalSubjectIds = Object.create(null)
    const rawIncidents = Array.isArray(data.incidents) ? data.incidents : []
    for (let i = 0; i < rawIncidents.length; i++) {
        const inc = rawIncidents[i]
        if (!inc || typeof inc !== "object") continue
        const state = String(inc.state || "open").toLowerCase()
        const severity = String(inc.severity || "info").toLowerCase()
        const subjects = Array.isArray(inc.subjects) ? inc.subjects.map(function(s) { return String(s) }) : []
        const normInc = Object.assign({}, inc, { state: state, severity: severity, subjects: subjects })
        incidentsOut.push(normInc)
        const isOpen = state !== "resolved" && state !== "muted"
        if (isOpen) {
            for (let s = 0; s < subjects.length; s++) {
                const sid = subjects[s]
                if (!incidentsBySubjectId[sid]) incidentsBySubjectId[sid] = []
                incidentsBySubjectId[sid].push(normInc)
                if (severity === "warn" || severity === "warning" || severity === "error" || severity === "critical") {
                    attentionSubjectIds[sid] = true
                }
                if (normInc.kind === "NEW_ARRIVAL" || normInc.kind === "NEW_DEVICE") {
                    newArrivalSubjectIds[sid] = true
                }
            }
        }
    }

    // DNS diffs (preserve all comparisons per owner — never overwrite multiple diffs for same owner).
    const rawDiffs = Array.isArray(data.dnsDiffs) ? data.dnsDiffs : []
    const diffsOut = []
    const diffsByOwner = Object.create(null)
    const danglingOwners = Object.create(null)
    for (let i = 0; i < rawDiffs.length; i++) {
        const df = rawDiffs[i]
        if (!df || typeof df !== "object") continue
        const owner = String(df.owner || "").toLowerCase()
        const kind = String(df.kind || "")
        const normDiff = Object.assign({}, df, { owner: owner, kind: kind })
        diffsOut.push(normDiff)
        if (kind && kind !== "agree" && owner) {
            if (!diffsByOwner[owner]) diffsByOwner[owner] = []
            diffsByOwner[owner].push(normDiff)
            if (kind === "dangling_a" || kind === "dangling_cname") {
                danglingOwners[owner] = true
            }
        }
    }

    // Coverage
    const covMap = Object.create(null)
    const covList = []
    const comparedOwners = Object.create(null)
    const rawCoverage = Array.isArray(data.coverage) ? data.coverage : []
    for (let i = 0; i < rawCoverage.length; i++) {
        const ce = rawCoverage[i]
        if (!ce || typeof ce !== "object") continue
        const sourceId = String(ce.sourceId || ce.id || ("source:" + i))
        const providerKind = String(ce.providerKind || ce.kind || "collector")
        const obsCount = isValidNumber(ce.observationCount) ? Number(ce.observationCount) : null
        const errText = ce.error ? String(ce.error) : ""
        const caps = Array.isArray(ce.capabilities) ? ce.capabilities : []
        const detail = errText !== ""
            ? errText
            : (obsCount !== null
                ? (String(obsCount) + (obsCount === 1 ? " observation" : " observations"))
                : String(ce.detail || ""))
        const entry = {
            id: sourceId,
            sourceId: sourceId,
            name: String(ce.name || ce.label || humanizeSourceName(sourceId, providerKind)),
            providerKind: providerKind,
            kind: providerKind,
            status: String(ce.status || "ok"),
            startedAt: String(ce.startedAt || ""),
            finishedAt: String(ce.finishedAt || ""),
            observedAt: String(ce.observedAt || metaOut.collectedAt),
            capabilities: caps,
            observationCount: obsCount,
            error: errText,
            detail: detail
        }
        covMap[sourceId] = entry
        covList.push(entry)
    }

    // Keep nullable measurements, freshness and per-interface resolver details.
    const resolversOut = (data.resolvers || []).map(function(res) {
        return Object.assign({}, res, {
            rawStatus: res.status,
            status: res.fresh === false ? "stale" : cleanStatus(res.status),
            rttMs: finiteOrNull(res.rttMs),
            recordCount: finiteOrNull(res.recordCount)
        })
    })
    // Provider capabilities alone do not establish that a name was compared.
    for (const diff of diffsOut) {
        if (diff.owner && diff.kind === "agree") comparedOwners[diff.owner] = true
    }

    // DNS records (preserve nullable hostId — never fabricate host attachment!).
    const recordsOut = []
    const ownerSet = Object.create(null)
    const rawRecords = Array.isArray(data.records) ? data.records : []
    for (let i = 0; i < rawRecords.length; i++) {
        const rec = rawRecords[i]
        if (!rec || typeof rec !== "object") continue
        const owner = String(rec.owner || "").toLowerCase()
        if (owner) ownerSet[owner] = true
        const hostId = rec.hostId ? String(rec.hostId) : null
        const hasDanglingDiff = Boolean(owner && danglingOwners[owner])
        const hasDiff = Boolean(owner && diffsByOwner[owner] && diffsByOwner[owner].length > 0)
        recordsOut.push(Object.assign({}, rec, {
            owner: owner,
            hostId: hostId,
            dangling: hasDanglingDiff,
            hasDrift: hasDiff
        }))
    }
    const distinctDnsOwners = Object.keys(ownerSet).length

    // A host pattern alone does not establish reachability or TLS.
    const routesOut = (data.routes || []).map(function(route) {
        return Object.assign({}, route, {
            label: route.label || (route.hostPatterns || [])[0] || route.id,
            backendHostIds: route.backendHostIds || [],
            status: route.unresolved ? "degraded" : cleanStatus(route.status)
        })
    })

    // Hosts (join top-level interfaces & addresses, string presence, history RTT, alias values).
    const hostsOut = []
    const rawHosts = Array.isArray(data.hosts) ? data.hosts : []
    for (let i = 0; i < rawHosts.length; i++) {
        const h = rawHosts[i]
        if (!h || typeof h !== "object") continue
        const hostId = String(h.id || ("host:" + i))

        const ifIds = h.interfaceIds || []
        const addrIds = h.addressIds || []
        const hostIfaces = joinedRows(ifIds, interfacesById)
        const hostAddrs = joinedRows(addrIds, addressesById)

        // Aggregate live rates and link speed across attached interfaces.
        let rxSum = 0
        let hasRx = false
        let txSum = 0
        let hasTx = false
        let bestLinkMbit = null
        let bestLinkWireless = null
        let linkUp = false
        for (let j = 0; j < hostIfaces.length; j++) {
            const ifc = hostIfaces[j]
            if (ifc.rxBytesPerSec !== null) {
                rxSum += ifc.rxBytesPerSec
                hasRx = true
            }
            if (ifc.txBytesPerSec !== null) {
                txSum += ifc.txBytesPerSec
                hasTx = true
            }
            if (ifc.linkSpeedMbit !== null) {
                const up = ifc.operstate === "up"
                if (bestLinkMbit === null || (up && !linkUp) || (up === linkUp && ifc.linkSpeedMbit > bestLinkMbit)) {
                    linkUp = up
                    bestLinkMbit = ifc.linkSpeedMbit
                    bestLinkWireless = ifc.isWireless
                }
            } else if (bestLinkWireless === null && ifc.isWireless !== null) {
                bestLinkWireless = ifc.isWireless
            }
        }

        const rawPresence = h.presence
        const status = cleanStatus(rawPresence)
        const aliasObjects = h.aliases || []
        const aliasValues = aliasObjects.filter(function(a) { return a && a.value && !a.demoted })
            .map(function(a) { return a.value })

        const primaryIp = h.primaryIp
            ? String(h.primaryIp)
            : (hostAddrs.length > 0 ? hostAddrs[0].ip : "")
        const primaryMac = h.primaryMac
            ? String(h.primaryMac).toLowerCase()
            : (hostIfaces.length > 0 ? hostIfaces[0].mac : "")
        const randomizedMac = Boolean(h.randomizedMac || hostIfaces.some(function(iface) {
            return iface.mac === primaryMac && iface.randomizedMac
        }))
        const vendor = randomizedMac ? "" : String(h.vendor || "")
        const dnsNames = Array.isArray(h.dnsNames) ? h.dnsNames.map(function(n) { return String(n) }) : []
        const services = Array.isArray(h.services) ? h.services : []
        const badges = Array.isArray(h.badges) ? h.badges.map(function(b) { return String(b) }) : []
        const role = String(h.role || "host")

        const rttMs = histOut[hostId] ? histOut[hostId].latestRttMs : null
        const canSsh = (role === "server" || role === "workstation" || (role === "infra" && !h.isGateway))
            && Boolean(primaryIp || dnsNames.length > 0)
        const sshTarget = h.sshTarget
            ? String(h.sshTarget)
            : (canSsh ? (dnsNames.length > 0 ? dnsNames[0] : primaryIp) : "")

        const httpsUrl = h.httpsUrl || ""

        let hasDrift = Boolean(h.hasDrift)
        if (!hasDrift) {
            for (let d = 0; d < dnsNames.length; d++) {
                const lower = dnsNames[d].toLowerCase()
                if (diffsByOwner[lower] && diffsByOwner[lower].length > 0) {
                    hasDrift = true
                    break
                }
            }
        }

        const hostIncidents = incidentsBySubjectId[hostId] || []
        const hasOpenIncident = Boolean(attentionSubjectIds[hostId])
        const isNew = Boolean(h.isNew || badges.indexOf("new") !== -1 || newArrivalSubjectIds[hostId])

        hostsOut.push({
            id: hostId,
            displayName: cleanDisplayName(h.displayName || h.label, primaryIp, primaryMac),
            displayNameSource: String(h.displayNameSource || ""),
            aliases: aliasValues,
            aliasObjects: aliasObjects,
            role: role,
            isLocalHost: Boolean(h.isLocalHost),
            isGateway: Boolean(h.isGateway),
            presence: rawPresence,
            presenceEvidence: Array.isArray(h.presenceEvidence) ? h.presenceEvidence : [],
            status: status,
            isNew: isNew,
            muted: Boolean(h.muted),
            rttMs: rttMs,
            rxBytesPerSec: hasRx ? rxSum : null,
            txBytesPerSec: hasTx ? txSum : null,
            linkSpeedMbit: bestLinkMbit,
            isWireless: bestLinkWireless,
            linkKind: bestLinkWireless === true ? "wifi" : (bestLinkWireless === false ? "eth" : ""),
            primaryIp: primaryIp,
            primaryMac: primaryMac,
            randomizedMac: randomizedMac,
            vendor: vendor,
            interfaceIds: ifIds,
            addressIds: addrIds,
            interfaces: hostIfaces,
            addresses: hostAddrs,
            dnsNames: dnsNames,
            services: services,
            badges: badges,
            sshTarget: sshTarget,
            httpsUrl: httpsUrl,
            firstSeen: String(h.firstSeen || metaOut.collectedAt),
            lastSeen: h.lastSeen,
            lastSeenAt: h.lastSeen,
            sourceIds: Array.isArray(h.sourceIds) ? h.sourceIds : [],
            provenance: String(h.provenance || "observed"),
            hasDrift: hasDrift,
            hasOpenIncident: hasOpenIncident,
            incidents: hostIncidents
        })
    }

    // Resolve gateway from meta.networkScope.gatewayHostId / isGateway host.
    let gatewayOut = data.gateway && typeof data.gateway === "object" ? data.gateway : null
    if (!gatewayOut) {
        let gwHost = null
        const gwId = metaOut.networkScope.gatewayHostId
        const gwIp = metaOut.networkScope.gatewayIp
        for (let i = 0; i < hostsOut.length; i++) {
            const candidate = hostsOut[i]
            if (gwId ? candidate.id === gwId : candidate.isGateway || (gwIp && candidate.primaryIp === gwIp)) {
                gwHost = candidate
                break
            }
        }
        if (gwHost) {
            gatewayOut = {
                id: gwHost.id,
                label: gwHost.displayName,
                ip: gwIp || gwHost.primaryIp,
                mac: gwHost.primaryMac || metaOut.networkScope.gatewayMac,
                status: gwHost.status,
                rttMs: gwHost.rttMs
            }
        } else if (gwIp) {
            gatewayOut = {
                id: gwId || ("gateway:" + gwIp),
                label: gwIp,
                ip: gwIp,
                mac: metaOut.networkScope.gatewayMac,
                status: "unknown",
                rttMs: null
            }
        }
    }

    return {
        schemaVersion: 3,
        meta: metaOut,
        coverage: covMap,
        coverageList: covList,
        hosts: hostsOut,
        interfaces: interfaces,
        addresses: addresses,
        interfacesById: interfacesById,
        addressesById: addressesById,
        resolvers: resolversOut,
        records: recordsOut,
        distinctDnsOwners: distinctDnsOwners,
        dnsDiffs: diffsOut,
        diffsByOwner: diffsByOwner,
        hasDnsComparison: diffsOut.length > 0,
        agreedOwnerCount: Object.keys(comparedOwners).length,
        routes: routesOut,
        externalEndpoints: Array.isArray(data.externalEndpoints) ? data.externalEndpoints : [],
        edges: Array.isArray(data.edges) ? data.edges : [],
        incidents: incidentsOut,
        incidentsBySubjectId: incidentsBySubjectId,
        history: histOut,
        gateway: gatewayOut,
        wan: data.wan && typeof data.wan === "object" ? data.wan : null,
        providedSummary: data.summary && typeof data.summary === "object" ? data.summary : null
    }
}

function normalizeV2(data) {
    const asOf = String(data.as_of || "")
    const gwLabel = data.gateway && data.gateway.label ? String(data.gateway.label) : "local"
    const metaOut = {
        schemaVersion: 2,
        revision: 0,
        collectedAt: asOf,
        durationMs: 0,
        cadenceSec: 15,
        networkScope: {
            name: gwLabel,
            gatewayIp: data.gateway && data.gateway.ip ? String(data.gateway.ip) : "",
            gatewayMac: data.gateway && data.gateway.mac ? String(data.gateway.mac) : "",
            gatewayHostId: "",
            localHostId: "",
            localHostname: "",
            searchDomains: [],
            subnets: []
        },
        networkScopeLabel: gwLabel
    }

    const hostsOut = []
    const seenMac = Object.create(null)
    const seenIp = Object.create(null)
    const newMacs = Object.create(null)
    const newArr = Array.isArray(data.new_devices) ? data.new_devices : []
    for (let n = 0; n < newArr.length; n++) {
        const nm = String((newArr[n] && newArr[n].mac) || "").toLowerCase()
        if (nm) newMacs[nm] = true
    }

    const unifiIpByMac = Object.create(null)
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
        const status = cleanStatus(row.status || fallbackStatus)
        const isNew = Boolean(mac && newMacs[mac])
        const isWireless = link
            ? (link.kind === "wifi" ? true : (link.kind === "eth" ? false : null))
            : (uClient ? Boolean(uClient.wireless) : null)

        hostsOut.push({
            id: hostId,
            displayName: cleanDisplayName(row.label || row.name, ip, mac),
            displayNameSource: "legacy_v2",
            aliases: [],
            aliasObjects: [],
            role: role,
            isLocalHost: false,
            isGateway: false,
            presence: status === "reachable" ? "online" : (status === "observed" ? "seen_recently" : (status === "down" ? "offline" : "unknown")),
            presenceEvidence: [],
            status: status,
            isNew: isNew,
            muted: false,
            rttMs: isValidNumber(row.rtt_ms) ? Number(row.rtt_ms) : null,
            rxBytesPerSec: rates && isValidNumber(rates.rx_bps) ? Number(rates.rx_bps) : null,
            txBytesPerSec: rates && isValidNumber(rates.tx_bps) ? Number(rates.tx_bps) : null,
            linkSpeedMbit: link && isValidNumber(link.speed_mbit) ? Number(link.speed_mbit) : null,
            isWireless: isWireless,
            linkKind: isWireless === true ? "wifi" : (isWireless === false ? "eth" : ""),
            primaryIp: ip,
            primaryMac: mac,
            randomizedMac: Boolean(row.randomizedMac),
            vendor: "",
            interfaceIds: [],
            addressIds: [],
            addresses: ip ? [{ id: "addr:" + ip, ip: ip, family: ip.indexOf(":") !== -1 ? "ipv6" : "ipv4", scope: "lan" }] : [],
            interfaces: mac ? [{
                id: "if:" + mac,
                name: link ? String(link.iface || "") : "",
                mac: mac,
                randomizedMac: Boolean(row.randomizedMac),
                isWireless: isWireless,
                linkSpeedMbit: link && isValidNumber(link.speed_mbit) ? Number(link.speed_mbit) : null,
                rxBytesPerSec: rates && isValidNumber(rates.rx_bps) ? Number(rates.rx_bps) : null,
                txBytesPerSec: rates && isValidNumber(rates.tx_bps) ? Number(rates.tx_bps) : null
            }] : [],
            dnsNames: dnsNames,
            services: [],
            badges: [],
            sshTarget: (role === "server" || role === "workstation") ? String(row.host || ip || "") : "",
            httpsUrl: "",
            firstSeen: asOf,
            lastSeen: asOf,
            lastSeenAt: asOf,
            sourceIds: [String(row.source || "local")],
            provenance: "observed",
            hasDrift: false,
            hasOpenIncident: false,
            incidents: []
        })
    }

    const machines = Array.isArray(data.machines) ? data.machines : []
    for (let m = 0; m < machines.length; m++) addHostRow(machines[m], "server", "unknown")

    const autoRows = Array.isArray(data.auto) ? data.auto : []
    for (let a = 0; a < autoRows.length; a++) addHostRow(autoRows[a], "workstation", "observed")

    const deviceRows = Array.isArray(data.devices) ? data.devices : []
    for (let dv = 0; dv < deviceRows.length; dv++) addHostRow(deviceRows[dv], "iot", "observed")

    const recordsOut = []
    const routesOut = []
    const resolversOut = []
    const seenRecordOwner = Object.create(null)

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
            scope: "lan",
            hostId: null,
            dangling: cleanStatus(lr.status) === "down",
            hasDrift: false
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
                    port: 53,
                    hostId: null,
                    iface: "",
                    isCurrent: false,
                    accessible: null,
                    rawStatus: String(mem.status || "unknown"),
                    status: cleanStatus(mem.status),
                    rttMs: isValidNumber(mem.rtt_ms) ? Number(mem.rtt_ms) : null,
                    recordCount: null,
                    blocking: null,
                    searchDomains: [],
                    mdnsEnabled: null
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
                        scope: "lan",
                        hostId: null,
                        dangling: cleanStatus(mem.status) === "down",
                        hasDrift: false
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
                proxyHostId: null,
                backendHostIds: [],
                unresolved: null,
                status: cleanStatus(grp.status),
                httpsUrl: (!isWildcardPattern(pattern) && pattern.indexOf(".") !== -1) ? ("https://" + pattern) : ""
            })
        }
    }

    if (resolversOut.length === 0 && data.lan_meta && isValidNumber(data.lan_meta.dns_ms)) {
        resolversOut.push({
            id: "local-dns",
            name: "System DNS",
            address: String(data.lan_meta.dns_probe || ""),
            port: 53,
            hostId: null,
            iface: "",
            isCurrent: true,
            accessible: true,
            rawStatus: "ok",
            status: "reachable",
            rttMs: Number(data.lan_meta.dns_ms),
            recordCount: null,
            blocking: null,
            searchDomains: [],
            mdnsEnabled: null
        })
    }

    const histOut = Object.create(null)
    const sparks = data.sparks && typeof data.sparks === "object" ? data.sparks : {}
    for (const sk in sparks) {
        const sp = sparks[sk]
        if (!sp || typeof sp !== "object") continue
        const rttArr = Array.isArray(sp.values) ? sp.values : []
        let latest = null
        for (let idx = rttArr.length - 1; idx >= 0; idx--) {
            if (isValidNumber(rttArr[idx])) {
                latest = Number(rttArr[idx])
                break
            }
        }
        histOut[sk] = {
            windowHours: 24,
            rtt: rttArr,
            rttTimestamps: [],
            rttKinds: [],
            rxBytesPerSec: Array.isArray(sp.rx_bps) ? sp.rx_bps : [],
            txBytesPerSec: [],
            rateTimestamps: [],
            timestamps: [],
            latestRttMs: latest
        }
    }

    const covMap = Object.create(null)
    const covList = []
    covMap.local = {
        id: "local",
        sourceId: "local",
        name: "Local network",
        providerKind: "network",
        kind: "network",
        status: "ok",
        observedAt: asOf,
        capabilities: ["Neighbours", "ICMP RTT", "Local telemetry"],
        observationCount: hostsOut.length,
        error: "",
        detail: String(hostsOut.length) + " hosts observed (v2 compatibility mode)"
    }
    covList.push(covMap.local)

    if (data.unifi && typeof data.unifi === "object" && (data.unifi.ok || data.unifi.error)) {
        const uEntry = {
            id: "unifi",
            sourceId: "unifi",
            name: data.unifi.name ? ("UniFi · " + String(data.unifi.name)) : "UniFi OS",
            providerKind: "network",
            kind: "network",
            status: data.unifi.ok ? "ok" : "unreachable",
            observedAt: asOf,
            capabilities: ["Clients", "Gateway", "Access points"],
            observationCount: unifiClients.length,
            error: data.unifi.ok ? "" : String(data.unifi.error || "Connection unavailable"),
            detail: data.unifi.ok
                ? (String(unifiClients.length) + " clients observed")
                : String(data.unifi.error || "Connection unavailable")
        }
        covMap.unifi = uEntry
        covList.push(uEntry)
    }

    return {
        schemaVersion: 2,
        meta: metaOut,
        coverage: covMap,
        coverageList: covList,
        hosts: hostsOut,
        interfaces: [],
        addresses: [],
        interfacesById: {},
        addressesById: {},
        resolvers: resolversOut,
        records: recordsOut,
        distinctDnsOwners: Object.keys(seenRecordOwner).length,
        dnsDiffs: [],
        diffsByOwner: {},
        hasDnsComparison: false,
        routes: routesOut,
        externalEndpoints: [],
        edges: [],
        incidents: [],
        incidentsBySubjectId: {},
        history: histOut,
        gateway: data.gateway && typeof data.gateway === "object" ? {
            id: String(data.gateway.id || "__gateway__"),
            label: String(data.gateway.label || data.gateway.ip || "Gateway"),
            ip: String(data.gateway.ip || ""),
            mac: String(data.gateway.mac || ""),
            status: cleanStatus(data.gateway.status),
            rttMs: isValidNumber(data.gateway.rtt_ms) ? Number(data.gateway.rtt_ms) : null
        } : null,
        wan: data.wan && typeof data.wan === "object" ? {
            id: String(data.wan.id || "__wan__"),
            label: String(data.wan.label || "Internet"),
            status: cleanStatus(data.wan.status),
            rttMs: isValidNumber(data.wan.rtt_ms) ? Number(data.wan.rtt_ms) : null
        } : null,
        providedSummary: null
    }
}

function finalizeNormalized(norm) {
    const hostsById = Object.create(null)
    const recordsByHostId = Object.create(null)
    const routesByHostId = Object.create(null)
    const resolversById = Object.create(null)

    let reachable = 0
    let observed = 0
    let unknown = 0
    let down = 0
    let degraded = 0
    let newCount = 0
    let hostsAttentionFallback = 0

    for (let i = 0; i < norm.hosts.length; i++) {
        const h = norm.hosts[i]
        hostsById[h.id] = h
        if (h.status === "reachable") reachable++
        else if (h.status === "observed") observed++
        else if (h.status === "down") down++
        else if (h.status === "degraded" || h.status === "drift") degraded++
        else unknown++
        if (h.isNew) newCount++
        if (h.status === "down" || h.status === "degraded" || h.hasOpenIncident) {
            hostsAttentionFallback++
        }
    }

    for (let r = 0; r < norm.records.length; r++) {
        const rec = norm.records[r]
        if (rec.hostId && hostsById[rec.hostId]) {
            if (!recordsByHostId[rec.hostId]) recordsByHostId[rec.hostId] = []
            recordsByHostId[rec.hostId].push(rec)
            if (rec.hasDrift) hostsById[rec.hostId].hasDrift = true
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
            if (!routesByHostId[tid]) routesByHostId[tid] = []
            routesByHostId[tid].push(route)
        }
    }

    let resolversHealthyFallback = 0
    let resolverDownFallback = 0
    for (let k = 0; k < norm.resolvers.length; k++) {
        const res = norm.resolvers[k]
        resolversById[res.id] = res
        if (res.status === "reachable") resolversHealthyFallback++
        else if (res.status === "down") resolverDownFallback++
    }

    let openIncidentCount = 0
    let hasErrorIncident = false
    for (let i = 0; i < norm.incidents.length; i++) {
        const inc = norm.incidents[i]
        if (inc.state === "resolved" || inc.state === "muted") continue
        openIncidentCount++
        if (inc.severity === "error" || inc.severity === "critical") hasErrorIncident = true
    }

    let diffCountFallback = 0
    for (let d = 0; d < norm.dnsDiffs.length; d++) {
        if (norm.dnsDiffs[d].kind !== "agree") diffCountFallback++
    }

    // Explicitly map ALL 13 canonical Phase 1 summary keys when provided!
    const p = norm.providedSummary
    const hostsTotal = p && isValidNumber(p.hostsTotal) ? Number(p.hostsTotal) : norm.hosts.length
    const hostsOnline = p && isValidNumber(p.hostsOnline) ? Number(p.hostsOnline) : reachable
    const hostsSeenRecently = p && isValidNumber(p.hostsSeenRecently) ? Number(p.hostsSeenRecently) : observed
    const hostsUnknown = p && isValidNumber(p.hostsUnknown) ? Number(p.hostsUnknown) : unknown
    const hostsOffline = p && isValidNumber(p.hostsOffline) ? Number(p.hostsOffline) : down
    const hostsAttention = p && isValidNumber(p.hostsAttention) ? Number(p.hostsAttention) : hostsAttentionFallback
    const dnsRecordsTotal = p && isValidNumber(p.dnsRecordsTotal) ? Number(p.dnsRecordsTotal) : norm.records.length
    const dnsDiffCount = p && isValidNumber(p.dnsDiffCount) ? Number(p.dnsDiffCount) : diffCountFallback
    const routesTotal = p && isValidNumber(p.routesTotal) ? Number(p.routesTotal) : norm.routes.length
    const incidentsCount = p && isValidNumber(p.incidentsCount) ? Number(p.incidentsCount) : openIncidentCount
    const resolversTotal = p && isValidNumber(p.resolversTotal) ? Number(p.resolversTotal) : norm.resolvers.length
    const resolversHealthy = p && isValidNumber(p.resolversHealthy) ? Number(p.resolversHealthy) : resolversHealthyFallback
    const resolverDownCount = resolverDownFallback

    let overallStatus = p && p.overallStatus
    if (!overallStatus) {
        if (hostsOffline || hasErrorIncident || (resolversTotal && !resolversHealthy)) overallStatus = "degraded"
        else if (hostsAttention || dnsDiffCount || incidentsCount || degraded || resolversHealthy < resolversTotal) overallStatus = "attention"
        else overallStatus = "healthy"
    }

    norm.hostsById = hostsById
    norm.recordsByHostId = recordsByHostId
    norm.routesByHostId = routesByHostId
    norm.resolversById = resolversById
    norm.summary = Object.assign({}, p || {}, {
        // Canonical Phase 1 v3 summary keys preserved verbatim:
        hostsTotal: hostsTotal,
        hostsOnline: hostsOnline,
        hostsSeenRecently: hostsSeenRecently,
        hostsUnknown: hostsUnknown,
        hostsOffline: hostsOffline,
        hostsAttention: hostsAttention,
        dnsRecordsTotal: dnsRecordsTotal,
        dnsDiffCount: dnsDiffCount,
        routesTotal: routesTotal,
        incidentsCount: incidentsCount,
        resolversHealthy: resolversHealthy,
        resolversTotal: resolversTotal,
        overallStatus: overallStatus,
        // Consistent presentation aliases:
        hostCount: hostsTotal,
        reachableCount: hostsOnline,
        observedCount: hostsSeenRecently,
        unknownCount: hostsUnknown,
        downCount: hostsOffline,
        degradedCount: degraded,
        newCount: newCount,
        dnsRecordCount: dnsRecordsTotal,
        dnsDistinctOwners: norm.distinctDnsOwners,
        hasDnsComparison: norm.hasDnsComparison,
        resolverCount: resolversTotal,
        resolverDownCount: resolverDownCount,
        routeCount: routesTotal,
        incidentCount: incidentsCount,
        agreedOwnerCount: norm.agreedOwnerCount || 0,
        attentionCount: hostsAttention,
        status: overallStatus,
        healthStatus: overallStatus
    })
    return norm
}

function parseRawSnapshot(raw) {
    const text = String(raw || "").trim()
    if (!text) return { ok: false, error: "Empty snapshot" }

    let data = null
    try {
        data = JSON.parse(text)
    } catch (e) {
        return { ok: false, error: "Invalid snapshot JSON" }
    }

    if (!data || typeof data !== "object" || Array.isArray(data)) {
        return { ok: false, error: "Snapshot must be a JSON object" }
    }

    const metaVersion = data.meta && data.meta.schemaVersion
    const version = data.schemaVersion === undefined ? metaVersion : data.schemaVersion
    if ((version !== undefined && version !== 2 && version !== 3)
            || (metaVersion !== undefined && metaVersion !== version)) {
        return { ok: false, error: "Unsupported or conflicting snapshot schemaVersion" }
    }

    if (version === 3) {
        if (!Array.isArray(data.hosts) || !data.meta || !data.meta.collectedAt
                || !data.summary || !data.summary.overallStatus) {
            return { ok: false, error: "Incomplete Snapshot v3 payload" }
        }
        try {
            return { ok: true, normalized: finalizeNormalized(normalizeV3(data)) }
        } catch (e) {
            return { ok: false, error: "Invalid Snapshot v3 entities" }
        }
    }

    // Legacy v2 validation: reject empty {} or arbitrary objects without v2 markers!
    const hasV2Shape = typeof data.as_of === "string" && data.as_of.length > 0 && (
        Array.isArray(data.machines)
        || Array.isArray(data.lan)
        || Array.isArray(data.groups)
        || Array.isArray(data.devices)
        || Array.isArray(data.auto)
    )
    if (!hasV2Shape) {
        return { ok: false, error: "Unrecognized snapshot payload" }
    }

    return { ok: true, normalized: finalizeNormalized(normalizeV2(data)) }
}
