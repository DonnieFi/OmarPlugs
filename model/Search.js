.pragma library

// Unified cross-entity search across hosts, IPs, MACs, verified vendors,
// DNS names, CNAME targets, proxy routes, and resolvers.

function normalizeQuery(query) {
    var raw = String(query || "").trim().toLowerCase()
    if (!raw) return []
    return raw.split(/\s+/).filter(function(part) { return part.length > 0 })
}

function pushText(bucket, value) {
    if (value === null || value === undefined) return
    var s = String(value).trim().toLowerCase()
    if (s.length > 0) bucket.push(s)
}

function matchesTokens(haystack, tokens) {
    if (!tokens || tokens.length === 0) return true
    if (!haystack || haystack.length === 0) return false
    var joined = haystack.join("\n")
    for (var i = 0; i < tokens.length; i++) {
        if (joined.indexOf(tokens[i]) === -1) return false
    }
    return true
}

function collectHostStrings(host, relatedRecords, relatedRoutes) {
    var out = []
    if (!host) return out
    pushText(out, host.id)
    pushText(out, host.displayName)
    pushText(out, host.role)
    pushText(out, host.status)
    pushText(out, host.primaryIp)
    pushText(out, host.primaryMac)
    pushText(out, host.vendor)
    pushText(out, host.model)
    pushText(out, host.zone)

    var aliases = host.aliases || []
    for (var a = 0; a < aliases.length; a++) pushText(out, aliases[a])

    var addresses = host.addresses || []
    for (var i = 0; i < addresses.length; i++) {
        var addr = addresses[i]
        pushText(out, typeof addr === "string" ? addr : (addr && addr.ip))
    }

    var ifaces = host.interfaces || []
    for (var j = 0; j < ifaces.length; j++) {
        var iface = ifaces[j]
        if (!iface) continue
        pushText(out, iface.name)
        pushText(out, iface.mac)
        pushText(out, iface.vendor)
        pushText(out, iface.kind)
    }

    var dnsNames = host.dnsNames || []
    for (var d = 0; d < dnsNames.length; d++) pushText(out, dnsNames[d])

    var services = host.services || []
    for (var s = 0; s < services.length; s++) {
        var svc = services[s]
        if (!svc) continue
        pushText(out, svc.label)
        pushText(out, svc.name)
        pushText(out, svc.url)
    }

    if (relatedRecords) {
        for (var r = 0; r < relatedRecords.length; r++) {
            var rec = relatedRecords[r]
            if (!rec) continue
            pushText(out, rec.owner)
            pushText(out, rec.type)
            pushText(out, rec.value)
        }
    }

    if (relatedRoutes) {
        for (var k = 0; k < relatedRoutes.length; k++) {
            var rt = relatedRoutes[k]
            if (!rt) continue
            pushText(out, rt.label)
            var patterns = rt.hostPatterns || []
            for (var p = 0; p < patterns.length; p++) pushText(out, patterns[p])
            var upstreams = rt.upstreams || []
            for (var u = 0; u < upstreams.length; u++) {
                var up = upstreams[u]
                pushText(out, typeof up === "string" ? up : (up && up.dial))
            }
        }
    }
    return out
}

function matchesHost(host, query, relatedRecords, relatedRoutes) {
    var tokens = Array.isArray(query) ? query : normalizeQuery(query)
    if (tokens.length === 0) return true
    return matchesTokens(collectHostStrings(host, relatedRecords, relatedRoutes), tokens)
}

function matchesRecord(record, query) {
    var tokens = Array.isArray(query) ? query : normalizeQuery(query)
    if (tokens.length === 0) return true
    if (!record) return false
    var out = []
    pushText(out, record.owner)
    pushText(out, record.type)
    pushText(out, record.value)
    pushText(out, record.origin)
    pushText(out, record.sourceId)
    pushText(out, record.hostId)
    return matchesTokens(out, tokens)
}

function matchesRoute(route, query) {
    var tokens = Array.isArray(query) ? query : normalizeQuery(query)
    if (tokens.length === 0) return true
    if (!route) return false
    var out = []
    pushText(out, route.id)
    pushText(out, route.label)
    pushText(out, route.proxyHostId)
    var patterns = route.hostPatterns || []
    for (var i = 0; i < patterns.length; i++) pushText(out, patterns[i])
    var paths = route.pathPatterns || []
    for (var j = 0; j < paths.length; j++) pushText(out, paths[j])
    var upstreams = route.upstreams || []
    for (var u = 0; u < upstreams.length; u++) {
        var up = upstreams[u]
        pushText(out, typeof up === "string" ? up : (up && up.dial))
    }
    var backends = route.backendHostIds || []
    for (var b = 0; b < backends.length; b++) pushText(out, backends[b])
    return matchesTokens(out, tokens)
}

function matchesResolver(resolver, query) {
    var tokens = Array.isArray(query) ? query : normalizeQuery(query)
    if (tokens.length === 0) return true
    if (!resolver) return false
    var out = []
    pushText(out, resolver.id)
    pushText(out, resolver.name)
    pushText(out, resolver.address)
    pushText(out, resolver.status)
    return matchesTokens(out, tokens)
}

function matchesDnsDiff(diff, query) {
    var tokens = Array.isArray(query) ? query : normalizeQuery(query)
    if (tokens.length === 0) return true
    if (!diff) return false
    var out = []
    pushText(out, diff.owner)
    pushText(out, diff.type)
    pushText(out, diff.kind)
    var answers = diff.answers || {}
    for (var k in answers) {
        pushText(out, k)
        var val = answers[k]
        if (Array.isArray(val)) {
            for (var i = 0; i < val.length; i++) pushText(out, val[i])
        } else {
            pushText(out, val)
        }
    }
    return matchesTokens(out, tokens)
}

function hostNeedsAttention(host) {
    if (!host) return false
    var st = String(host.status || "")
    return st === "down" || st === "degraded" || st === "drift" || !!host.hasDrift
}

function filterHosts(hosts, query, filterMode, recordsByHost, routesByHost) {
    var list = Array.isArray(hosts) ? hosts : []
    var tokens = normalizeQuery(query)
    var mode = String(filterMode || "all")
    var out = []

    for (var i = 0; i < list.length; i++) {
        var h = list[i]
        if (!h) continue
        var hRecords = recordsByHost ? (recordsByHost[h.id] || []) : []
        var hRoutes = routesByHost ? (routesByHost[h.id] || []) : []

        if (mode === "attention" && !hostNeedsAttention(h)) continue
        if (mode === "new" && !h.isNew) continue
        if (mode === "dns" && hRecords.length === 0 && (!h.dnsNames || h.dnsNames.length === 0)) continue
        if (mode === "routes" && hRoutes.length === 0) continue

        if (!matchesHost(h, tokens, hRecords, hRoutes)) continue
        out.push(h)
    }
    return out
}

function filterRecords(records, query, filterMode, diffOwnerMap) {
    var list = Array.isArray(records) ? records : []
    var tokens = normalizeQuery(query)
    var mode = String(filterMode || "all")
    if (mode === "hosts" || mode === "routes" || mode === "new") return []
    var out = []

    for (var i = 0; i < list.length; i++) {
        var rec = list[i]
        if (!rec) continue
        var isDiff = !!(diffOwnerMap && diffOwnerMap[String(rec.owner || "").toLowerCase()])
        if (mode === "attention" && !isDiff && !rec.dangling) continue
        if (!matchesRecord(rec, tokens)) continue
        out.push(rec)
    }
    return out
}

function filterRoutes(routes, query, filterMode) {
    var list = Array.isArray(routes) ? routes : []
    var tokens = normalizeQuery(query)
    var mode = String(filterMode || "all")
    if (mode === "hosts" || mode === "dns" || mode === "new") return []
    var out = []

    for (var i = 0; i < list.length; i++) {
        var rt = list[i]
        if (!rt) continue
        if (mode === "attention" && rt.status !== "down" && rt.status !== "degraded") continue
        if (!matchesRoute(rt, tokens)) continue
        out.push(rt)
    }
    return out
}
