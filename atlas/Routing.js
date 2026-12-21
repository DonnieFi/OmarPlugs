function path(a,b) {
    if (a.y > b.y) return path(b,a)
    const x = a.x+Math.floor(a.width/2), end = b.x+Math.floor(b.width/2)
    if (a.y === b.y) return "M"+x+" "+a.y+" V"+(a.y-16)+" H"+end+" V"+b.y
    const start = a.y+a.height
    const detour = b.y-start > 72 ? " H16 V"+(b.y-24) : ""
    return "M"+x+" "+start+" V"+(start+24)+detour+" H"+end+" V"+b.y
}

function routes(s,nodes) {
    const byId = Object.create(null), lines = []
    for (const n of nodes) for (const id of n.ids) byId[id] = n
    const seen = Object.create(null)
    function link(from,to,kind) {
        const a = byId[from], b = byId[to]
        if (!a || !b || a === b) return
        const key = JSON.stringify([a.id,b.id,kind])
        if (seen[key]) return
        seen[key] = true
        lines.push({a:a.id,b:b.id,kind,path:path(a,b)})
    }
    const pair = nodes.find(n => n.kind === "resolver")
    const gateway = s.gateway || nodes.find(n => n.id === ((s.meta || {}).networkScope || {}).gatewayHostId)
    if (gateway) for (const n of nodes)
        if (n.band === 1 || n.band === 2) link(gateway.id,n.id,"lan")
    for (const e of s.externalEndpoints || []) {
        link(e.id,e.originHostId,"service")
        for (const u of e.upstreams || []) link(e.id,u.backendHostId,"service")
    }
    for (const r of s.routes || [])
        for (const id of r.backendHostIds || []) link(r.proxyHostId,id,"service")
    for (const e of s.edges || [])
        if (["external_ingress","proxy_route"].includes(e.kind)) link(e.fromId,e.toId,"service")
    if (pair) for (const r of s.records || []) link(r.hostId,pair.id,"dns")
    return lines
}

// Walk upstream and downstream independently so siblings never become descendants.
function trace(lines,id) {
    const active = Object.create(null), paths = []
    if (id) active[id] = true
    for (const forward of [true,false]) {
        const queue = id ? [id] : []
        for (let i = 0; i < queue.length; i++) for (const l of lines) {
            if (l.kind !== "service" || (forward ? l.a : l.b) !== queue[i]) continue
            const next = forward ? l.b : l.a
            if (!queue.includes(next)) queue.push(next)
            active[next] = true
            if (!paths.includes(l.path)) paths.push(l.path)
        }
    }
    const branch = Object.assign({},active)
    for (const l of lines) {
        if ((l.kind === "dns" && (branch[l.a] || id === l.b)) ||
            (l.kind === "lan" && (id === l.a || id === l.b))) {
            active[l.a] = active[l.b] = true
            paths.push(l.path)
        }
    }
    return {active,path:paths.join(" ")}
}
