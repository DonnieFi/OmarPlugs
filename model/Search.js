.pragma library

// Unified cross-entity search across canonical Snapshot v3 entities:
// hosts, aliases, interfaces (MAC/vendor/wired/wireless), IPv4/IPv6 addresses,
// DNS records, cross-resolver diffs, reverse-proxy routes, services, and resolvers.

function normalizeQuery(query) {
    if (Array.isArray(query)) return query
    const raw = String(query || "").trim().toLowerCase()
    if (!raw) return []
    return raw.split(/\s+/).filter(function(part) { return part.length > 0 })
}

function pushText(bucket, value) {
    if (value === null || value === undefined || typeof value === "object") return
    const s = String(value).trim().toLowerCase()
    if (s.length > 0) bucket.push(s)
}

function matchesTokens(haystack, tokens) {
    if (!tokens || tokens.length === 0) return true
    if (!haystack || haystack.length === 0) return false
    const joined = haystack.join("\n")
    for (let i = 0; i < tokens.length; i++) {
        if (joined.indexOf(tokens[i]) === -1) return false
    }
    return true
}

function collectHostStrings(host, relatedRecords, relatedRoutes) {
    const out = []
    if (!host) return out
    pushText(out, host.id)
    pushText(out, host.displayName)
    pushText(out, host.role)
    pushText(out, host.presence)
    pushText(out, host.status)
    pushText(out, host.primaryIp)
    pushText(out, host.primaryMac)
    pushText(out, host.vendor)

    const aliases = Array.isArray(host.aliasObjects) && host.aliasObjects.length > 0
        ? host.aliasObjects
        : (Array.isArray(host.aliases) ? host.aliases : [])
    for (let a = 0; a < aliases.length; a++) {
        const al = aliases[a]
        if (typeof al === "string") pushText(out, al)
        else if (al && typeof al === "object" && al.value) pushText(out, al.value)
    }

    const badges = host.badges || []
    for (let b = 0; b < badges.length; b++) pushText(out, badges[b])

    const addresses = host.addresses || []
    for (let i = 0; i < addresses.length; i++) {
        const addr = addresses[i]
        pushText(out, typeof addr === "string" ? addr : (addr && addr.ip))
    }

    const ifaces = host.interfaces || []
    for (let j = 0; j < ifaces.length; j++) {
        const iface = ifaces[j]
        if (!iface) continue
        pushText(out, iface.name)
        pushText(out, iface.mac)
        pushText(out, iface.vendor)
        pushText(out, iface.operstate)
        if (iface.isWireless === true) {
            pushText(out, "wifi")
            pushText(out, "wireless")
        } else if (iface.isWireless === false) {
            pushText(out, "wired")
            pushText(out, "ethernet")
        }
    }

    const dnsNames = host.dnsNames || []
    for (let d = 0; d < dnsNames.length; d++) pushText(out, dnsNames[d])

    const services = host.services || []
    for (let s = 0; s < services.length; s++) {
        const svc = services[s]
        if (!svc) continue
        pushText(out, svc.name)
        pushText(out, svc.serviceType)
        pushText(out, svc.port)
        pushText(out, svc.ingress)
        pushText(out, svc.dial)
        pushText(out, svc.label)
        pushText(out, svc.url)
    }

    if (relatedRecords) {
        for (let r = 0; r < relatedRecords.length; r++) {
            const rec = relatedRecords[r]
            if (!rec) continue
            pushText(out, rec.owner)
            pushText(out, rec.type)
            pushText(out, rec.value)
        }
    }

    if (relatedRoutes) {
        for (let k = 0; k < relatedRoutes.length; k++) {
            const rt = relatedRoutes[k]
            if (!rt) continue
            pushText(out, rt.label)
            const patterns = rt.hostPatterns || []
            for (let p = 0; p < patterns.length; p++) pushText(out, patterns[p])
            const upstreams = rt.upstreams || []
            for (let u = 0; u < upstreams.length; u++) {
                const up = upstreams[u]
                pushText(out, typeof up === "string" ? up : (up && up.dial))
            }
        }
    }
    return out
}

function matchesHost(host, query, relatedRecords, relatedRoutes) {
    const tokens = Array.isArray(query) ? query : normalizeQuery(query)
    if (tokens.length === 0) return true
    return matchesTokens(collectHostStrings(host, relatedRecords, relatedRoutes), tokens)
}

function matchesRecord(record, query) {
    const tokens = Array.isArray(query) ? query : normalizeQuery(query)
    if (tokens.length === 0) return true
    if (!record) return false
    const out = []
    pushText(out, record.owner)
    pushText(out, record.type)
    pushText(out, record.value)
    pushText(out, record.origin)
    pushText(out, record.scope)
    pushText(out, record.sourceId)
    pushText(out, record.hostId)
    return matchesTokens(out, tokens)
}

function matchesRoute(route, query) {
    const tokens = Array.isArray(query) ? query : normalizeQuery(query)
    if (tokens.length === 0) return true
    if (!route) return false
    const out = []
    pushText(out, route.id)
    pushText(out, route.label)
    pushText(out, route.unresolved)
    pushText(out, route.proxyHostId)
    const patterns = route.hostPatterns || []
    for (let i = 0; i < patterns.length; i++) pushText(out, patterns[i])
    const paths = route.pathPatterns || []
    for (let j = 0; j < paths.length; j++) pushText(out, paths[j])
    const upstreams = route.upstreams || []
    for (let u = 0; u < upstreams.length; u++) {
        const up = upstreams[u]
        pushText(out, typeof up === "string" ? up : (up && up.dial))
    }
    const backends = route.backendHostIds || []
    for (let b = 0; b < backends.length; b++) pushText(out, backends[b])
    return matchesTokens(out, tokens)
}

function matchesResolver(resolver, query) {
    const tokens = Array.isArray(query) ? query : normalizeQuery(query)
    if (tokens.length === 0) return true
    if (!resolver) return false
    const out = []
    pushText(out, resolver.id)
    pushText(out, resolver.name)
    pushText(out, resolver.address)
    pushText(out, resolver.status)
    return matchesTokens(out, tokens)
}

function matchesDnsDiff(diff, query) {
    const tokens = Array.isArray(query) ? query : normalizeQuery(query)
    if (tokens.length === 0) return true
    if (!diff) return false
    const out = []
    pushText(out, diff.id)
    pushText(out, diff.owner)
    pushText(out, diff.kind)
    pushText(out, diff.severity)
    pushText(out, diff.summary)

    // Phase 1 canonical shape: diff.resolvers[resolverId] = { name, answers[], status }
    const resolvers = diff.resolvers && typeof diff.resolvers === "object" ? diff.resolvers : {}
    for (const rid in resolvers) {
        pushText(out, rid)
        const entry = resolvers[rid]
        if (!entry || typeof entry !== "object") continue
        pushText(out, entry.name)
        pushText(out, entry.status)
        const answers = Array.isArray(entry.answers) ? entry.answers : []
        for (let i = 0; i < answers.length; i++) pushText(out, answers[i])
    }
    return matchesTokens(out, tokens)
}

function hostNeedsAttention(host, incidentsBySubjectId) {
    if (!host) return false
    const st = String(host.status || "")
    if (st === "down" || st === "degraded" || st === "drift" || host.hasDrift || host.hasOpenIncident) {
        return true
    }
    if (incidentsBySubjectId && host.id && Array.isArray(incidentsBySubjectId[host.id])) {
        const list = incidentsBySubjectId[host.id]
        for (let i = 0; i < list.length; i++) {
            const inc = list[i]
            if (!inc) continue
            const state = String(inc.state || "open").toLowerCase()
            const sev = String(inc.severity || "info").toLowerCase()
            if (state !== "resolved" && state !== "muted"
                    && (sev === "warn" || sev === "warning" || sev === "error" || sev === "critical")) {
                return true
            }
        }
    }
    return false
}

function filterHosts(hosts, query, filterMode, recordsByHost, routesByHost, incidentsBySubjectId) {
    const list = Array.isArray(hosts) ? hosts : []
    const tokens = normalizeQuery(query)
    const mode = String(filterMode || "all")
    const out = []

    for (let i = 0; i < list.length; i++) {
        const h = list[i]
        if (!h) continue
        const hRecords = recordsByHost ? (recordsByHost[h.id] || []) : []
        const hRoutes = routesByHost ? (routesByHost[h.id] || []) : []

        if (mode === "attention" && !hostNeedsAttention(h, incidentsBySubjectId)) continue
        if (mode === "new" && !h.isNew) continue
        if (mode === "dns" && hRecords.length === 0 && (!h.dnsNames || h.dnsNames.length === 0)) continue
        if (mode === "routes" && hRoutes.length === 0) continue

        if (!matchesHost(h, tokens, hRecords, hRoutes)) continue
        out.push(h)
    }
    return out
}

function filterRecords(records, query, filterMode, diffsByOwner) {
    const list = Array.isArray(records) ? records : []
    const tokens = normalizeQuery(query)
    const mode = String(filterMode || "all")
    if (mode === "hosts" || mode === "routes" || mode === "new") return []
    const out = []

    for (let i = 0; i < list.length; i++) {
        const rec = list[i]
        if (!rec) continue
        const ownerKey = String(rec.owner || "").toLowerCase()
        const isDiff = Boolean(diffsByOwner && diffsByOwner[ownerKey] && diffsByOwner[ownerKey].length > 0)
        if (mode === "attention" && !isDiff && !rec.dangling) continue
        if (!matchesRecord(rec, tokens)) continue
        out.push(rec)
    }
    return out
}

function filterRoutes(routes, query, filterMode) {
    const list = Array.isArray(routes) ? routes : []
    const tokens = normalizeQuery(query)
    const mode = String(filterMode || "all")
    if (mode === "hosts" || mode === "dns" || mode === "new") return []
    const out = []

    for (let i = 0; i < list.length; i++) {
        const rt = list[i]
        if (!rt) continue
        if (mode === "attention" && rt.status !== "down" && rt.status !== "degraded" && !rt.unresolved) continue
        if (!matchesRoute(rt, tokens)) continue
        out.push(rt)
    }
    return out
}

// Unified discriminated row list for LedgerView so dangling DNS records
// (e.g. oldbox.lan) and DNS discrepancies (e.g. media.lan) are always
// discoverable alongside hosts under All, Attention, and DNS filters.
function buildLedgerEntries(hosts, records, dnsDiffs, routes, query, filterMode, recordsByHost, routesByHost, incidentsBySubjectId, diffsByOwner) {
    const mode = String(filterMode || "all")
    const tokens = normalizeQuery(query)
    const rows = []

    const matchedHosts = filterHosts(hosts, tokens, mode, recordsByHost, routesByHost, incidentsBySubjectId)
    for (let i = 0; i < matchedHosts.length; i++) {
        const h = matchedHosts[i]
        rows.push({
            rowKind: "host",
            id: h.id,
            host: h,
            diff: null,
            record: null,
            route: null
        })
    }

    // Surface DNS discrepancies (effective drift, dangling A/CNAME) directly when
    // viewing All, Attention, or DNS so dangling owners with no host are never hidden.
    if (mode === "all" || mode === "attention" || mode === "dns") {
        const diffList = Array.isArray(dnsDiffs) ? dnsDiffs : []
        const seenDiffOwner = Object.create(null)
        for (let i = 0; i < diffList.length; i++) {
            const df = diffList[i]
            if (!df || df.kind === "agree") continue
            if (!matchesDnsDiff(df, tokens)) continue
            seenDiffOwner[String(df.owner || "").toLowerCase()] = true
            rows.push({
                rowKind: "diff",
                id: df.id,
                host: null,
                diff: df,
                record: null,
                route: null
            })
        }

        // Also surface unattached dangling DNS records not already covered by a diff row.
        const recList = filterRecords(records, tokens, mode, diffsByOwner)
        for (let i = 0; i < recList.length; i++) {
            const rec = recList[i]
            if (rec.hostId && mode === "all" && !tokens.length) continue
            const ownerKey = String(rec.owner || "").toLowerCase()
            if (mode === "attention" && seenDiffOwner[ownerKey]) continue
            rows.push({
                rowKind: "record",
                id: rec.id,
                host: null,
                diff: null,
                record: rec,
                route: null
            })
        }
    }

    if (mode === "routes" || mode === "attention" || mode === "all") {
        const matchedRoutes = filterRoutes(routes, tokens, mode)
        for (let i = 0; i < matchedRoutes.length; i++) {
            const rt = matchedRoutes[i]
            rows.push({
                rowKind: "route",
                id: rt.id,
                host: null,
                diff: null,
                record: null,
                route: rt
            })
        }
    }

    return rows
}
