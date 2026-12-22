// Deterministic centered 5-tier architectural layout:
//   Band 0: External Edge (Cloudflare cf CLI, Modal, Tailscale Funnel)
//   Band 1: Core Edge (Gateway, Paired DNS Resolvers, Reverse Proxy)
//   Band 2: Network Gear (Access Points, Switches, Mesh Nodes, Ubiquiti/infra gear)
//   Band 3: Servers & Hosts (Homelab servers, NAS, workstations)
//   Band 4: Quiet Devices pill (IoT, cameras, personal, randomized MAC)
//   Band 5: Expanded Quiet Devices (unfolded when pill is clicked)
function clean(value) {
    const s = String(value || "").trim()
    return /[0-9a-f]{32}|^unix\?$|^\u2014$/i.test(s) ? "" : s
}

function cleanTitle(raw, fallback) {
    const s = clean(raw)
    if (!s) return fallback || ""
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

function isNetworkGear(h) {
    if (!h) return false
    const role = String(h.role || "").toLowerCase()
    const vendor = String(h.vendor || "").toLowerCase()
    const name = String(h.displayName || h.label || "").toLowerCase()
    if (role === "network" || role === "switch" || role === "ap" || role === "router" || role === "infra")
        return true
    if (/(ubiquiti|unifi|mikrotik|cisco|aruba|ruckus|netgear|juniper|omada)/.test(vendor))
        return true
    if (/\b(u6|u7|uap|usw|udm|ucg|usg|switch|ap|mesh|router|redfi|redultra)\b/.test(name))
        return true
    return false
}

function isQuietDevice(h, randomIds) {
    if (!h) return false
    const role = String(h.role || "").toLowerCase()
    const name = String(h.displayName || h.label || "").toLowerCase()
    const vendor = String(h.vendor || "").toLowerCase()
    if (role === "iot" || role === "personal") return true
    if (h.randomizedMac || (randomIds && randomIds.includes(h.id))) return true
    if (/(reolink|wyze|camera|\bcam\b|sonos|espressif|^esp[-_]|shelly|tasmota|ring|nest|hue|deskjet|laserjet|printer|chromecast|appletv|homepod|echo|alexa)/.test(name + " " + vendor))
        return true
    if (!role || /^(unknown|unclassified|other)$/.test(role)) return true
    if (!(clean(h.displayName) || h.primaryIp)) return true
    return false
}

function gearSubtitle(h, ip, title) {
    const vendor = clean(h.vendor)
    if (vendor && ip && ip !== title) return vendor + " · " + ip
    if (ip && ip !== title) return ip
    return vendor || "Network gear"
}

function layout(s, measure, words, expanded, targetWidth) {
    const bands = [[], [], [], [], [], []]
    const hosts = s.hosts || [], routes = s.routes || []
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
        const minW = kind === "resolver" ? 280 : kind === "group" ? 210 : band === 5 ? 156 : 168
        const h = band === 1 ? 76 : band === 2 ? 64 : band === 4 ? 40 : band === 5 ? 56 : 64
        const metricW = metric ? size(metric) + 20 : 0
        const textW = Math.max(size(title) + metricW, size(detail))
        const maxW = kind === "resolver" ? 480 : kind === "external-slot" ? 480 : band === 5 ? 230 : 290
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
        slot.height = 52
    }

    function host(h, role, bandOverride) {
        const dns = records.filter(r => r.hostId === h.id).length
        const count = routes.filter(r => r.proxyHostId === h.id || (r.backendHostIds || []).includes(h.id)).length
        const ip = clean(h.primaryIp || h.ip)
        const title = cleanTitle(h.displayName || h.label, ip || role || clean(h.role) || "Device")
        const targetBand = bandOverride !== undefined ? bandOverride : (role ? 1 : 3)
        const parts = []
        if (targetBand === 2) {
            parts.push(gearSubtitle(h, ip, title))
        } else if (role) {
            parts.push(role)
        } else if (ip && ip !== title) {
            parts.push(ip)
        } else if (clean(h.role)) {
            parts.push(clean(h.role))
        }
        if (dns) parts.push("DNS " + dns)
        if (count) parts.push((w.proxy || "Proxy") + " " + count)
        const rtt = formatRtt(h.rttMs || (h.presence && h.presence.rttMs))
        const tag = role === (w.gateway || "Gateway") ? "GW"
            : role === (w.proxy || "Proxy") ? "PROXY"
            : targetBand === 2 ? "GEAR" : ""
        add(targetBand, "host", h, title, parts.join(" · "), [h.id], rtt, tag)
    }

    if (gw) host(hosts.find(h => h.id === gw.id) || gw, w.gateway || "Gateway", 1)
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
            host(h, w.proxy || "Proxy", 1)
            continue
        }
        if (rs.some(r => r.hostId === h.id)) continue
        if (isQuietDevice(h, random)) {
            const qKey = (cleanTitle(h.displayName || h.label, "") + "|" + clean(h.primaryIp || h.ip) + "|" + String(h.primaryMac || "")).toLowerCase()
            if (qKey !== "||" && seenQuietKeys[qKey]) continue
            seenQuietKeys[qKey] = true
            const role = String(h.role || "").toLowerCase()
            if (role === "personal") hidden.personal++
            else if (role === "iot" || /(reolink|wyze|cam|sonos|esp|shelly|printer)/.test(String(h.displayName || "").toLowerCase())) hidden.iot++
            else hidden.other++
            quietHosts.push(h)
            continue
        }
        const key = (cleanTitle(h.displayName || h.label, "") + "|" + clean(h.primaryIp || h.ip)).toLowerCase()
        if (key !== "|" && seenKeys[key]) continue
        seenKeys[key] = true
        if (isNetworkGear(h)) {
            host(h, "", 2)
        } else {
            host(h, "", 3)
        }
    }

    const total = hidden.iot + hidden.personal + hidden.other
    if (total) {
        const detail = expanded
            ? ["IoT " + hidden.iot, (w.personal || "Personal") + " " + hidden.personal,
               (w.other || "Other") + " " + hidden.other].join(" · ")
            : ""
        add(4, "group", {id: "atlas-tail"},
            (w.tail || "Quiet devices") + " · " + total,
            detail,
            ["atlas-tail"],
            expanded ? "−" : "+",
            "")
        if (expanded) {
            for (const qh of quietHosts) {
                host(qh, "", 5)
            }
        }
    }

    // Pack each band into wrapped rows, leaving quiet left space for tier indices.
    const gapX = 16
    const padLeft = 104
    const padRight = 28
    const maxRowW = Math.max(820, Math.min(1260, (targetWidth && targetWidth > 0 ? targetWidth : 1080) - padLeft - padRight))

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

    const canvasW = Math.max(widest + padLeft + padRight, 420)
    const contentCenterX = Math.round(padLeft + (canvasW - padLeft - padRight) / 2)
    const nodes = []
    const tiers = []
    const seenTierBands = Object.create(null)
    const tierNames = {
        0: w.tierEdge || "EDGE",
        1: w.tierCore || "CORE",
        2: w.tierNetwork || "NETWORK",
        3: w.tierHosts || "HOSTS",
        4: w.tierQuiet || "QUIET"
    }
    let tierSeq = 0
    let y = 20
    let coreX = contentCenterX
    let coreY = 100

    for (let rIdx = 0; rIdx < rows.length; rIdx++) {
        const r = rows[rIdx]
        if (!seenTierBands[r.band] && r.band <= 4) {
            seenTierBands[r.band] = true
            tierSeq++
            tiers.push({
                band: r.band,
                code: (tierSeq < 10 ? "0" : "") + tierSeq,
                label: tierNames[r.band] || "",
                y: y,
                height: r.height
            })
        }
        let x = Math.round(contentCenterX - r.width / 2)
        for (const n of r.items) {
            n.x = x
            n.y = y + Math.round((r.height - n.height) / 2)
            nodes.push(n)
            if (r.band === 1 && n.roleTag === "GW") {
                coreX = Math.round(n.x + n.width / 2)
                coreY = Math.round(n.y + n.height / 2)
            }
            x += n.width + gapX
        }
        const nextRow = rows[rIdx + 1]
        const sameBand = nextRow && nextRow.band === r.band
        const gapY = sameBand ? 18
            : r.band === 0 ? 34
            : r.band === 1 ? 42
            : r.band === 2 ? 36
            : r.band === 3 ? 28
            : r.band === 4 ? 16 : 14
        y += r.height + (rIdx < rows.length - 1 ? gapY : 20)
    }

    return {nodes, tiers, coreCenter: {x: coreX, y: coreY}, width: canvasW, height: Math.max(y, 200)}
}
