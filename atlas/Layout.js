// Deterministic centered 4-band architectural layout (plus expandable Band 4
// for quiet IoT / personal / unclassified devices).
function clean(value) {
    const s = String(value || "").trim()
    return /[0-9a-f]{32}|^unix\?$|^\u2014$/i.test(s) ? "" : s
}

function cleanTitle(raw, fallback) {
    const s = clean(raw)
    if (!s) return fallback || ""
    // Collapse redundant "Home Assistant · Home" style suffixes.
    const parts = s.split(" · ").map(p => p.trim()).filter(Boolean)
    if (parts.length === 2 && parts[0].toLowerCase().indexOf(parts[1].toLowerCase()) === 0)
        return parts[0]
    return s
}

function formatRtt(ms) {
    if (typeof ms !== "number" || !isFinite(ms) || ms < 0) return ""
    if (ms < 1) return ms.toFixed(2) + " ms"
    if (ms < 10) return ms.toFixed(1) + " ms"
    return Math.round(ms) + " ms"
}

function layout(s, measure, words, expanded, targetWidth) {
    const bands = [[], [], [], [], []], hosts = s.hosts || [], routes = s.routes || []
    const rs = s.resolvers || [], records = s.records || []
    const scope = (s.meta || {}).networkScope || {}
    const gw = s.gateway || hosts.find(h => h.id === scope.gatewayHostId || h.isGateway)
    const proxies = routes.map(r => r.proxyHostId)
    const random = (s.interfaces || []).filter(i => i.randomizedMac).map(i => i.hostId)
    const hidden = {iot: 0, personal: 0, other: 0}
    const quietHosts = []
    const w = words || {}
    const size = measure || (t => t.length * 8.2)

    function add(band, kind, data, title, detail, ids, metric, roleTag) {
        const minW = kind === "resolver" ? 280 : kind === "group" ? 210 : band === 4 ? 156 : 172
        const h = band === 1 ? 78 : band === 3 ? 40 : band === 4 ? 58 : 68
        const metricW = metric ? size(metric) + 20 : 0
        const textW = Math.max(size(title) + metricW, size(detail))
        const maxW = kind === "resolver" ? 480 : kind === "external-slot" ? 480 : band === 4 ? 230 : 300
        const width = Math.min(maxW, Math.ceil(Math.max(minW, textW + 56)))
        bands[band].push({
            band, kind,
            id: data.id,
            ids: ids || [data.id],
            data,
            title,
            detail,
            metric: metric || "",
            roleTag: roleTag || "",
            width,
            height: h
        })
    }

    const externals = s.externalEndpoints || []
    if (externals.length) {
        for (const e of externals) {
            add(0, "external", e,
                cleanTitle(e.hostname) || cleanTitle(e.url) || clean(e.platform) || w.edge || "External",
                [clean(e.platform), clean(e.kind)].filter(Boolean).join(" · ") || (w.edge || "External edge"),
                [e.id],
                formatRtt(e.latencyMs || e.rttMs),
                w.edgeTag || "EDGE")
        }
    } else if (w.showExternalSlot !== false) {
        add(0, "external-slot", {id: "atlas-external-slot", status: "unknown"},
            w.externalTitle || "External edge · Not connected",
            w.externalDetail || "Connect Cloudflare cf CLI, Modal, or Tailscale in Sources",
            ["atlas-external-slot"],
            w.sourcesCta || "3 Sources →",
            w.edgeTag || "EDGE")
        const slot = bands[0][0]
        slot.width = Math.max(slot.width, 460)
        slot.height = 54
    }

    function host(h, role, bandOverride) {
        const dns = records.filter(r => r.hostId === h.id).length
        const count = routes.filter(r => r.proxyHostId === h.id || (r.backendHostIds || []).includes(h.id)).length
        const ip = clean(h.primaryIp || h.ip)
        const title = cleanTitle(h.displayName || h.label, ip || role || clean(h.role) || "Device")
        const parts = []
        if (role) parts.push(role)
        else if (ip && ip !== title) parts.push(ip)
        else if (clean(h.role)) parts.push(clean(h.role))
        if (dns) parts.push("DNS " + dns)
        if (count) parts.push((w.proxy || "Proxy") + " " + count)
        const rtt = formatRtt(h.rttMs || (h.presence && h.presence.rttMs))
        const tag = role === (w.gateway || "Gateway") ? "GW"
            : role === (w.proxy || "Proxy") ? "PROXY" : ""
        const targetBand = bandOverride !== undefined ? bandOverride : (role ? 1 : 2)
        add(targetBand, "host", h, title, parts.join(" · "), [h.id], rtt, tag)
    }

    if (gw) host(hosts.find(h => h.id === gw.id) || gw, w.gateway || "Gateway")
    if (rs.length) {
        const names = rs.map(r => clean(r.name) || clean(r.address) || "DNS")
        if (names.length > 1 && w.verdict) names.splice(1, 0, w.verdict)
        const sub = rs.length === 1
            ? clean(rs[0].address)
            : rs.map(r => clean(r.address)).filter(Boolean).join("  ·  ")
        add(1, "resolver", rs[0], names.join(" ── "), sub || "DNS",
            rs.map(r => r.id).concat(rs.map(r => r.hostId).filter(Boolean)),
            "", "DNS")
    }

    const seenKeys = Object.create(null)
    const seenQuietKeys = Object.create(null)
    for (const h of hosts) {
        if (gw && gw.id === h.id) continue
        if (proxies.includes(h.id) || h.role === "proxy") {
            host(h, w.proxy || "Proxy")
            continue
        }
        if (rs.some(r => r.hostId === h.id)) continue
        const isQuietRole = h.role === "iot" || h.role === "personal"
        const isUnclassified = h.randomizedMac || random.includes(h.id) || !h.role
            || /^(unknown|unclassified|other)$/.test(h.role)
            || !(clean(h.displayName) || h.primaryIp)
        if (isQuietRole || isUnclassified) {
            const qKey = (cleanTitle(h.displayName || h.label, "") + "|" + clean(h.primaryIp || h.ip) + "|" + String(h.primaryMac || "")).toLowerCase()
            if (qKey !== "||" && seenQuietKeys[qKey]) continue
            seenQuietKeys[qKey] = true
            if (isQuietRole) hidden[h.role]++
            else hidden.other++
            quietHosts.push(h)
            continue
        }
        const key = (cleanTitle(h.displayName || h.label, "") + "|" + clean(h.primaryIp || h.ip)).toLowerCase()
        if (key !== "|" && seenKeys[key]) continue
        seenKeys[key] = true
        host(h, "")
    }

    const total = hidden.iot + hidden.personal + hidden.other
    if (total) {
        const detail = expanded
            ? ["IoT " + hidden.iot, (w.personal || "Personal") + " " + hidden.personal,
               (w.other || "Other") + " " + hidden.other].join(" · ")
            : ""
        add(3, "group", {id: "atlas-tail"},
            (w.tail || "Quiet devices") + " · " + total,
            detail,
            ["atlas-tail"],
            expanded ? "−" : "+",
            "")
        if (expanded) {
            for (const qh of quietHosts) {
                host(qh, "", 4)
            }
        }
    }

    // Pack each band into wrapped rows, then center every row horizontally.
    const gapX = 16
    const padX = 20
    const maxRowW = Math.max(960, Math.min(1360, (targetWidth && targetWidth > 0 ? targetWidth : 1120) - padX * 2))

    const rows = []
    let widest = 0
    for (const band of bands) {
        if (!band.length) continue
        let row = []
        let rowW = 0
        for (const n of band) {
            const nextW = row.length ? rowW + gapX + n.width : n.width
            if (row.length && nextW > maxRowW) {
                rows.push({items: row, width: rowW, height: Math.max(...row.map(i => i.height)), band: n.band})
                widest = Math.max(widest, rowW)
                row = [n]
                rowW = n.width
            } else {
                row.push(n)
                rowW = nextW
            }
        }
        if (row.length) {
            rows.push({items: row, width: rowW, height: Math.max(...row.map(i => i.height)), band: row[0].band})
            widest = Math.max(widest, rowW)
        }
    }

    const canvasW = Math.max(widest + padX * 2, 320)
    const nodes = []
    let y = 16
    for (let rIdx = 0; rIdx < rows.length; rIdx++) {
        const r = rows[rIdx]
        let x = Math.round((canvasW - r.width) / 2)
        for (const n of r.items) {
            n.x = x
            n.y = y + Math.round((r.height - n.height) / 2)
            nodes.push(n)
            x += n.width + gapX
        }
        const gapY = r.band === 0 ? 34 : r.band === 1 ? 40 : r.band === 2 ? 28 : r.band === 3 ? 18 : 14
        y += r.height + (rIdx < rows.length - 1 ? gapY : 16)
    }

    return {nodes, width: canvasW, height: Math.max(y, 180)}
}
