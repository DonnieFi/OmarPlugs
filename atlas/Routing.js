// Smooth cubic Bezier water-flow routing generator with parametric curve
// sampling for 60fps tangent-aligned flowing water filaments.
function curveGeometry(x1, y1, x2, y2) {
    if (Math.abs(x1 - x2) <= 1) {
        const my = Math.round((y1 + y2) / 2)
        return {
            path: "M" + x1 + " " + y1 + " L" + x2 + " " + y2,
            pts: [x1, y1, x1, my, x2, my, x2, y2]
        }
    }
    const dy = y2 - y1
    const bend = Math.round(dy * 0.56)
    const cy1 = y1 + bend
    const cy2 = y2 - bend
    return {
        path: "M" + x1 + " " + y1 + " C" + x1 + " " + cy1 + " " + x2 + " " + cy2 + " " + x2 + " " + y2,
        pts: [x1, y1, x1, cy1, x2, cy2, x2, y2]
    }
}

function geometry(a, b) {
    if (a.y > b.y) return geometry(b, a)
    const x = Math.round(a.x + a.width / 2)
    const end = Math.round(b.x + b.width / 2)
    if (a.y === b.y) {
        // Gentle horizontal bridge connecting sibling core nodes (e.g. Gateway <-> DNS).
        const left = a.x < b.x ? a : b
        const right = a.x < b.x ? b : a
        const x1 = Math.round(left.x + left.width)
        const x2 = Math.round(right.x)
        const y1 = Math.round(left.y + left.height / 2)
        const y2 = Math.round(right.y + right.height / 2)
        if (x2 > x1 + 4) {
            const mx = Math.round((x1 + x2) / 2)
            return {
                path: "M" + x1 + " " + y1 + " C" + mx + " " + y1 + " " + mx + " " + y2 + " " + x2 + " " + y2,
                pts: [x1, y1, mx, y1, mx, y2, x2, y2]
            }
        }
        const archY = Math.max(6, a.y - 22)
        return {
            path: "M" + x + " " + a.y + " C" + x + " " + archY + " " + end + " " + archY + " " + end + " " + b.y,
            pts: [x, a.y, x, archY, end, archY, end, b.y]
        }
    }
    const start = Math.round(a.y + a.height)
    const target = Math.round(b.y)
    return curveGeometry(x, start, end, target)
}

function path(a, b) {
    return geometry(a, b).path
}

// Evaluate point (x, y) and tangent angle (degrees) along cubic Bezier at t in [0, 1].
function sampleCurve(pts, t) {
    const u = 1 - t
    const u2 = u * u
    const t2 = t * t
    const x0 = pts[0], y0 = pts[1], x1 = pts[2], y1 = pts[3]
    const x2 = pts[4], y2 = pts[5], x3 = pts[6], y3 = pts[7]
    const x = u2 * u * x0 + 3 * u2 * t * x1 + 3 * u * t2 * x2 + t2 * t * x3
    const y = u2 * u * y0 + 3 * u2 * t * y1 + 3 * u * t2 * y2 + t2 * t * y3
    const dx = 3 * u2 * (x1 - x0) + 6 * u * t * (x2 - x1) + 3 * t2 * (x3 - x2)
    const dy = 3 * u2 * (y1 - y0) + 6 * u * t * (y2 - y1) + 3 * t2 * (y3 - y2)
    const angle = Math.atan2(dy, dx) * 180 / Math.PI
    // Smooth sine-like fade at endpoints so water emerges & dissolves organically.
    const edgeFade = t < 0.14 ? (t / 0.14) : t > 0.86 ? ((1 - t) / 0.14) : 1.0
    return {x, y, angle, edgeFade}
}

function routes(s, nodes) {
    const byId = Object.create(null), lines = []
    for (const n of nodes) for (const id of n.ids) byId[id] = n
    const seen = Object.create(null)
    function link(from, to, kind) {
        const a = byId[from], b = byId[to]
        if (!a || !b || a === b) return
        const key = JSON.stringify([a.id, b.id, kind])
        if (seen[key]) return
        seen[key] = true
        const g = geometry(a, b)
        lines.push({a: a.id, b: b.id, kind, path: g.path, pts: g.pts, idx: lines.length})
    }
    const pair = nodes.find(n => n.kind === "resolver")
    const gateway = s.gateway || nodes.find(n => n.id === ((s.meta || {}).networkScope || {}).gatewayHostId)
    const extSlot = nodes.find(n => n.kind === "external-slot")
    if (extSlot && gateway) link(extSlot.id, gateway.id, "slot")
    const gearNodes = nodes.filter(n => n.band === 2)
    function nearestGear(targetNode) {
        if (!gearNodes.length) return null
        const tx = targetNode.x + targetNode.width / 2
        let best = gearNodes[0]
        let bestDist = Math.abs((best.x + best.width / 2) - tx)
        for (let i = 1; i < gearNodes.length; i++) {
            const d = Math.abs((gearNodes[i].x + gearNodes[i].width / 2) - tx)
            if (d < bestDist) {
                best = gearNodes[i]
                bestDist = d
            }
        }
        return best
    }
    if (gateway) {
        for (const n of nodes) {
            if (n.band === 1) link(gateway.id, n.id, "lan")
            else if (n.band === 2) link(gateway.id, n.id, "infra")
            else if (n.band === 3) {
                const parent = nearestGear(n)
                if (parent) link(parent.id, n.id, "lan")
                else link(gateway.id, n.id, "lan")
            }
        }
    }
    for (const e of s.externalEndpoints || []) {
        link(e.id, e.originHostId, "service")
        for (const u of e.upstreams || []) link(e.id, u.backendHostId, "service")
    }
    for (const r of s.routes || [])
        for (const id of r.backendHostIds || []) link(r.proxyHostId, id, "service")
    for (const e of s.edges || [])
        if (["external_ingress", "proxy_route"].includes(e.kind)) link(e.fromId, e.toId, "service")
    if (pair) for (const r of s.records || []) link(r.hostId, pair.id, "dns")
    return lines
}

// Walk upstream and downstream along infrastructure & service hierarchy so
// selecting any host traces cleanly all the way up through Network Gear -> Gateway!
function trace(lines, id) {
    const active = Object.create(null), paths = [], activeLines = Object.create(null)
    if (id) active[id] = true
    for (const forward of [true, false]) {
        const queue = id ? [id] : []
        for (let i = 0; i < queue.length; i++) for (const l of lines) {
            if (l.kind !== "service" || (forward ? l.a : l.b) !== queue[i]) continue
            const next = forward ? l.b : l.a
            if (!queue.includes(next)) queue.push(next)
            active[next] = true
            activeLines[l.idx] = true
            if (!paths.includes(l.path)) paths.push(l.path)
        }
    }
    // Walk upstream through infra/lan (Host -> Network Gear -> Gateway)
    const upQueue = id ? [id] : []
    for (let i = 0; i < upQueue.length; i++) {
        for (const l of lines) {
            if ((l.kind === "lan" || l.kind === "infra") && l.b === upQueue[i]) {
                active[l.a] = active[l.b] = true
                activeLines[l.idx] = true
                if (!paths.includes(l.path)) paths.push(l.path)
                if (!upQueue.includes(l.a)) upQueue.push(l.a)
            }
        }
    }
    const branch = Object.assign({}, active)
    for (const l of lines) {
        if ((l.kind === "dns" && (branch[l.a] || id === l.b)) ||
            ((l.kind === "lan" || l.kind === "infra" || l.kind === "slot") && (id === l.a || id === l.b))) {
            active[l.a] = active[l.b] = true
            activeLines[l.idx] = true
            if (!paths.includes(l.path)) paths.push(l.path)
        }
    }
    return {active, activeLines, path: paths.join(" ")}
}
