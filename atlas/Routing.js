// Smooth cubic Bezier water-flow routing generator.
// Leaves every parent card vertically downward and arrives vertically into
// every child card, forming graceful flowing curves without mechanical elbows.
function curveBetween(x1, y1, x2, y2) {
    if (Math.abs(x1 - x2) <= 1) {
        return "M" + x1 + " " + y1 + " L" + x2 + " " + y2
    }
    const dy = y2 - y1
    const bend = Math.round(dy * 0.56)
    const cy1 = y1 + bend
    const cy2 = y2 - bend
    return "M" + x1 + " " + y1 + " C" + x1 + " " + cy1 + " " + x2 + " " + cy2 + " " + x2 + " " + y2
}

function path(a, b) {
    if (a.y > b.y) return path(b, a)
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
            return "M" + x1 + " " + y1 + " C" + mx + " " + y1 + " " + mx + " " + y2 + " " + x2 + " " + y2
        }
        const archY = Math.max(6, a.y - 22)
        return "M" + x + " " + a.y + " C" + x + " " + archY + " " + end + " " + archY + " " + end + " " + b.y
    }
    const start = Math.round(a.y + a.height)
    const target = Math.round(b.y)
    return curveBetween(x, start, end, target)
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
        lines.push({a: a.id, b: b.id, kind, path: path(a, b)})
    }
    const pair = nodes.find(n => n.kind === "resolver")
    const gateway = s.gateway || nodes.find(n => n.id === ((s.meta || {}).networkScope || {}).gatewayHostId)
    const extSlot = nodes.find(n => n.kind === "external-slot")
    if (extSlot && gateway) link(extSlot.id, gateway.id, "lan")
    if (gateway) for (const n of nodes)
        if (n.band === 1 || n.band === 2) link(gateway.id, n.id, "lan")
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

// Walk upstream and downstream independently so siblings never become descendants.
function trace(lines, id) {
    const active = Object.create(null), paths = []
    if (id) active[id] = true
    for (const forward of [true, false]) {
        const queue = id ? [id] : []
        for (let i = 0; i < queue.length; i++) for (const l of lines) {
            if (l.kind !== "service" || (forward ? l.a : l.b) !== queue[i]) continue
            const next = forward ? l.b : l.a
            if (!queue.includes(next)) queue.push(next)
            active[next] = true
            if (!paths.includes(l.path)) paths.push(l.path)
        }
    }
    const branch = Object.assign({}, active)
    for (const l of lines) {
        if ((l.kind === "dns" && (branch[l.a] || id === l.b)) ||
            (l.kind === "lan" && (id === l.a || id === l.b))) {
            active[l.a] = active[l.b] = true
            paths.push(l.path)
        }
    }
    return {active, path: paths.join(" ")}
}
