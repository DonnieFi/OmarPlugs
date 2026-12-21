// Flowing curved-elbow architectural routing generator.
// Preserves clean vertical/horizontal channel lanes (zero diagonal spaghetti)
// while rounding every bend with quadratic Bezier curves so routes flow like
// calm water through an architectural blueprint.
function roundedPolyline(pts, maxRadius) {
    if (!pts || pts.length < 2) return ""
    // Deduplicate consecutive identical points
    const clean = [pts[0]]
    for (let i = 1; i < pts.length; i++) {
        const prev = clean[clean.length - 1]
        if (pts[i][0] !== prev[0] || pts[i][1] !== prev[1]) clean.push(pts[i])
    }
    if (clean.length < 2) return ""
    const out = ["M" + clean[0][0] + " " + clean[0][1]]
    for (let i = 1; i < clean.length - 1; i++) {
        const p0 = clean[i - 1], p1 = clean[i], p2 = clean[i + 1]
        const dx1 = p1[0] - p0[0], dy1 = p1[1] - p0[1]
        const dx2 = p2[0] - p1[0], dy2 = p2[1] - p1[1]
        const len1 = Math.abs(dx1) + Math.abs(dy1)
        const len2 = Math.abs(dx2) + Math.abs(dy2)
        // Collinear points: skip
        if ((dx1 === 0 && dx2 === 0) || (dy1 === 0 && dy2 === 0)) continue
        const r = Math.min(maxRadius, Math.floor(len1 / 2), Math.floor(len2 / 2))
        if (r < 2) {
            out.push("L" + p1[0] + " " + p1[1])
            continue
        }
        const ax = p1[0] - Math.sign(dx1) * r
        const ay = p1[1] - Math.sign(dy1) * r
        const bx = p1[0] + Math.sign(dx2) * r
        const by = p1[1] + Math.sign(dy2) * r
        out.push("L" + ax + " " + ay)
        out.push("Q" + p1[0] + " " + p1[1] + " " + bx + " " + by)
    }
    const last = clean[clean.length - 1]
    out.push("L" + last[0] + " " + last[1])
    return out.join(" ")
}

function path(a, b) {
    if (a.y > b.y) return path(b, a)
    const x = Math.round(a.x + a.width / 2)
    const end = Math.round(b.x + b.width / 2)
    if (a.y === b.y) {
        const archY = Math.max(4, a.y - 18)
        return roundedPolyline([[x, a.y], [x, archY], [end, archY], [end, b.y]], 12)
    }
    const start = Math.round(a.y + a.height)
    const target = Math.round(b.y)
    if (Math.abs(x - end) <= 1) {
        return "M" + x + " " + start + " L" + end + " " + target
    }
    const gap = target - start
    if (gap > 78) {
        const drop1 = start + 22
        const drop2 = target - 22
        return roundedPolyline([[x, start], [x, drop1], [16, drop1], [16, drop2], [end, drop2], [end, target]], 14)
    }
    const midY = Math.round(start + gap * 0.5)
    return roundedPolyline([[x, start], [x, midY], [end, midY], [end, target]], 16)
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
