.pragma library

// Pure, read-only presentation model for Destination 3 (Sources).
// Keeps connector normalization, onboarding visibility, safe error-code
// redaction deterministic and testable.

var VALID_STATUSES = [
    "ok", "partial", "stale", "unreachable", "unconfigured", "disabled",
    "auth_failed", "rate_limited"
]

function asList(value) {
    return Array.isArray(value) ? value : []
}

function isValidNumber(value) {
    if (value === null || value === undefined || value === "") return false
    var n = Number(value)
    return isFinite(n)
}

function normalizeStatus(raw) {
    var s = String(raw || "").toLowerCase().trim()
    if (s === "connected" || s === "reachable" || s === "up") return "ok"
    if (s === "warning" || s === "degraded") return "partial"
    if (s === "down" || s === "offline") return "unreachable"
    if (s === "available" || s === "not_configured") return "unconfigured"
    if (VALID_STATUSES.indexOf(s) !== -1) return s
    return "unknown"
}

function statusMarkFor(raw) {
    var s = normalizeStatus(raw)
    if (s === "ok") return "reachable"
    if (s === "partial" || s === "stale" || s === "rate_limited") return "degraded"
    if (s === "unreachable" || s === "auth_failed") return "down"
    if (s === "disabled" || s === "unconfigured") return "muted"
    return "unknown"
}

function kindLabel(kind) {
    var k = String(kind || "collector").toLowerCase()
    if (k === "dns") return "DNS"
    if (k === "proxy") return "Proxy"
    if (k === "network") return "Network"
    if (k === "external") return "External"
    if (k === "collector") return "Collector"
    return k.charAt(0).toUpperCase() + k.slice(1)
}

function connectorPrefix(sourceId) {
    var raw = String(sourceId || "").trim().toLowerCase()
    if (raw === "") return ""
    var idx = raw.indexOf(":")
    return idx === -1 ? raw : raw.slice(0, idx)
}

function humanizeSourceName(sourceId, providerKind) {
    var raw = String(sourceId || "").trim()
    if (raw === "") return kindLabel(providerKind)
    var parts = raw.split(":")
    var prefix = String(parts[0] || "").toLowerCase()
    var instance = parts.length > 1 ? parts.slice(1).join(":") : ""
    if (prefix === "local" && instance === "network") return "Local network"
    if (prefix === "local" && instance === "dns") return "Local DNS"
    var names = {
        pihole: "Pi-hole",
        adguard: "AdGuard Home",
        technitium: "Technitium DNS",
        caddy: "Caddy",
        traefik: "Traefik",
        npm: "Nginx Proxy Manager",
        unifi: "UniFi",
        cloudflare: "Cloudflare",
        modal: "Modal",
        tailscale: "Tailscale"
    }
    var base = names[prefix] || ""
    if (base !== "") return instance ? (base + " · " + instance) : base
    return raw
}

// Never trust raw provider error text: it can carry stderr lines, URLs, paths,
// or credentials. Display only a short identifier-shaped code or a generic one.
function safeErrorCode(raw, status) {
    var text = String(raw || "").trim()
    if (text === "") return ""
    var generic = "ProviderError"
    var normalized = normalizeStatus(status)
    if (normalized === "auth_failed") generic = "ProviderAuthError"
    else if (normalized === "rate_limited") generic = "ProviderRateLimit"
    else if (normalized === "unreachable") generic = "ProviderUnreachable"
    else if (normalized === "disabled" || normalized === "unconfigured") generic = "ProviderDisabled"
    var safeShape = /^[A-Za-z][A-Za-z0-9_.-]{0,47}$/.test(text)
    var sensitive = /(secret|token|password|passwd|bearer|apikey|api_key|credential|cookie|session|authorization)/i.test(text)
    var longToken = /[A-Za-z0-9]{24,}/.test(text)
    if (!safeShape || sensitive || longToken) return generic
    return text
}

function capabilitiesText(capabilities) {
    var list = asList(capabilities)
    var out = []
    for (var i = 0; i < list.length; i++) {
        var s = String(list[i] || "").trim().replace(/_/g, " ")
        if (s !== "") out.push(s)
    }
    return out.length > 0 ? out.join("  ·  ") : "read only"
}

function setupHintKey(sourceId, providerKind) {
    var prefix = connectorPrefix(sourceId)
    var keys = {
        local: "sources.hint.local",
        pihole: "sources.hint.pihole",
        adguard: "sources.hint.adguard",
        technitium: "sources.hint.technitium",
        caddy: "sources.hint.caddy",
        traefik: "sources.hint.traefik",
        npm: "sources.hint.npm",
        unifi: "sources.hint.unifi",
        cloudflare: "sources.hint.cloudflare",
        modal: "sources.hint.modal",
        tailscale: "sources.hint.tailscale"
    }
    if (keys[prefix]) return keys[prefix]
    var kind = String(providerKind || "").toLowerCase()
    if (kind === "dns") return "sources.hint.dns"
    if (kind === "proxy") return "sources.hint.proxy"
    if (kind === "network") return "sources.hint.network"
    if (kind === "external") return "sources.hint.external"
    return "sources.hint.generic"
}

function plural(count, one, other) {
    return String(count) + " " + (count === 1 ? one : other)
}

function buildCountSummary(kind, counts, observations) {
    var parts = []
    var k = String(kind || "").toLowerCase()
    if (k === "dns") {
        parts.push(plural(counts.records, "record", "records"))
        if (counts.hosts > 0) parts.push(plural(counts.hosts, "host", "hosts"))
        if (counts.resolvers > 0) parts.push(plural(counts.resolvers, "resolver", "resolvers"))
    } else if (k === "proxy") {
        parts.push(plural(counts.routes, "route", "routes"))
        if (counts.hosts > 0) parts.push(plural(counts.hosts, "host", "hosts"))
    } else if (k === "external") {
        parts.push(plural(counts.endpoints, "endpoint", "endpoints"))
        if (counts.hosts > 0) parts.push(plural(counts.hosts, "host", "hosts"))
    } else if (k === "network") {
        parts.push(plural(counts.hosts, "host", "hosts"))
        if (counts.endpoints > 0) parts.push(plural(counts.endpoints, "endpoint", "endpoints"))
    } else {
        if (counts.hosts > 0) parts.push(plural(counts.hosts, "host", "hosts"))
        if (counts.records > 0) parts.push(plural(counts.records, "record", "records"))
        if (counts.routes > 0) parts.push(plural(counts.routes, "route", "routes"))
        if (counts.endpoints > 0) parts.push(plural(counts.endpoints, "endpoint", "endpoints"))
    }
    if (observations !== null) parts.push(plural(observations, "observation", "observations"))
    if (parts.length === 0) return "Read-only source"
    return parts.join("  ·  ")
}

function countOptionalConfigured(coverageList) {
    var list = asList(coverageList)
    var count = 0
    for (var i = 0; i < list.length; i++) {
        var entry = list[i]
        if (!entry || typeof entry !== "object") continue
        var sid = String(entry.sourceId || entry.id || "")
        var prefix = connectorPrefix(sid)
        if (prefix === "local" || sid === "local") continue
        var status = normalizeStatus(entry.status || "ok")
        if (status === "unconfigured" || status === "disabled") continue
        count++
    }
    return count
}

function shouldShowOnboarding(coverageList) {
    return countOptionalConfigured(coverageList) === 0
}

function buildSourceRows(coverageList, hosts, records, routes, endpoints, resolvers) {
    var coverage = asList(coverageList)
    var hostList = asList(hosts)
    var recordList = asList(records)
    var routeList = asList(routes)
    var endpointList = asList(endpoints)
    var resolverList = asList(resolvers)
    var rows = []
    for (var i = 0; i < coverage.length; i++) {
        var ce = coverage[i]
        if (!ce || typeof ce !== "object") continue
        var sid = String(ce.sourceId || ce.id || ("source:" + i))
        var kind = String(ce.providerKind || ce.kind || "collector")
        var status = normalizeStatus(ce.status || "ok")
        var hostCount = 0
        var j
        for (j = 0; j < hostList.length; j++) {
            var h = hostList[j]
            if (h && Array.isArray(h.sourceIds) && h.sourceIds.indexOf(sid) !== -1) hostCount++
        }
        var recordCount = 0
        for (j = 0; j < recordList.length; j++) {
            if (recordList[j] && String(recordList[j].sourceId || "") === sid) recordCount++
        }
        var routeCount = 0
        for (j = 0; j < routeList.length; j++) {
            if (routeList[j] && String(routeList[j].sourceId || "") === sid) routeCount++
        }
        var endpointCount = 0
        for (j = 0; j < endpointList.length; j++) {
            if (endpointList[j] && String(endpointList[j].sourceId || "") === sid) endpointCount++
        }
        var resolverCount = 0
        var latencyMs = null
        if (isValidNumber(ce.latencyMs)) latencyMs = Number(ce.latencyMs)
        else if (isValidNumber(ce.rttMs)) latencyMs = Number(ce.rttMs)
        for (j = 0; j < resolverList.length; j++) {
            var r = resolverList[j]
            if (!r) continue
            var contributing = Array.isArray(r.contributingSourceIds) ? r.contributingSourceIds : []
            if (String(r.sourceId || "") === sid || contributing.indexOf(sid) !== -1) {
                resolverCount++
                if (latencyMs === null && isValidNumber(r.rttMs)) latencyMs = Number(r.rttMs)
            }
        }
        if (isValidNumber(ce.observationCount)) {
            // handled below so null stays null
        }
        var observations = (ce.observationCount === null || ce.observationCount === undefined || ce.observationCount === "")
            ? null : (isValidNumber(ce.observationCount) ? Number(ce.observationCount) : null)
        var counts = {
            hosts: hostCount,
            records: recordCount,
            routes: routeCount,
            endpoints: endpointCount,
            resolvers: resolverCount,
            observations: observations
        }
        var capabilities = asList(ce.capabilities).map(function(cap) { return String(cap || "") })
        rows.push({
            id: sid,
            sourceId: sid,
            name: String(ce.name || ce.label || humanizeSourceName(sid, kind)),
            providerKind: kind,
            kindLabel: kindLabel(kind),
            status: status,
            statusMark: statusMarkFor(status),
            capabilities: capabilities,
            capabilitiesText: capabilitiesText(capabilities),
            counts: counts,
            countSummary: buildCountSummary(kind, counts, observations),
            countsDetail: "Hosts " + hostCount + "  ·  Records " + recordCount
                + "  ·  Routes " + routeCount + "  ·  Endpoints " + endpointCount
                + (observations !== null ? ("  ·  Observations " + observations) : ""),
            observedAt: String(ce.observedAt || ce.finishedAt || ce.startedAt || ""),
            latencyMs: latencyMs,
            safeError: safeErrorCode(ce.error, status),
            setupHintKey: setupHintKey(sid, kind)
        })
    }
    return rows
}
