// Coordinates are logical pixels. Rows reserve their own routing corridor.
function clean(value) {
    const s = String(value || "").trim()
    return /[0-9a-f]{32}|^unix\?$|^\u2014$/i.test(s) ? "" : s
}

function layout(s, measure, words, expanded) {
    const bands = [[], [], [], []], hosts = s.hosts || [], routes = s.routes || []
    const rs = s.resolvers || [], records = s.records || []
    const scope = (s.meta || {}).networkScope || {}
    const gw = s.gateway || hosts.find(h => h.id === scope.gatewayHostId || h.isGateway)
    const proxies = routes.map(r => r.proxyHostId)
    const random = (s.interfaces || []).filter(i => i.randomizedMac).map(i => i.hostId)
    const hidden = {iot:0, personal:0, other:0}
    const w = words || {}
    function add(band, kind, data, title, detail, ids) {
        const size = measure || (t => t.length * 9)
        bands[band].push({band, kind, id:data.id, ids:ids || [data.id], data,
            title, detail, width:Math.ceil(Math.max(144,size(title)+48,size(detail)+48)), height:64})
    }
    for (const e of s.externalEndpoints || [])
        add(0,"external",e,clean(e.hostname) || clean(e.url) || clean(e.platform) || w.edge || "External",
            [w.edge || "External",clean(e.platform),clean(e.kind)].filter(Boolean).join(" · "))
    function host(h, role) {
        const dns = records.filter(r => r.hostId === h.id).length
        const count = routes.filter(r => r.proxyHostId === h.id || (r.backendHostIds || []).includes(h.id)).length
        const ip = clean(h.primaryIp || h.ip)
        const title = clean(h.displayName || h.label) || ip || role || clean(h.role)
        add(role ? 1 : 2,"host",h,title,[role || (ip !== title && ip) || clean(h.role),
            dns && "DNS "+dns,count && (w.proxy || "Proxy")+" "+count].filter(Boolean).join(" · "))
    }
    if (gw) host(hosts.find(h => h.id === gw.id) || gw,w.gateway || "Gateway")
    if (rs.length) {
        const names = rs.map(r => clean(r.name) || clean(r.address) || "DNS")
        if (names.length > 1 && w.verdict) names.splice(1,0,w.verdict)
        add(1,"resolver",rs[0],names.join(" ── "),rs.length === 1 ? clean(rs[0].address) : "DNS",
            rs.map(r => r.id).concat(rs.map(r => r.hostId).filter(Boolean)))
    }
    for (const h of hosts) {
        if (gw && gw.id === h.id) continue
        if (proxies.includes(h.id) || h.role === "proxy") host(h,w.proxy || "Proxy")
        else if (rs.some(r => r.hostId === h.id)) continue
        else if (h.role === "iot" || h.role === "personal") hidden[h.role]++
        else if (h.randomizedMac || random.includes(h.id) || !h.role || /^(unknown|unclassified|other)$/.test(h.role)
                 || !(clean(h.displayName) || h.primaryIp)) hidden.other++
        else host(h,"")
    }
    const total = hidden.iot + hidden.personal + hidden.other
    if (total) add(3,"group",{id:"atlas-tail"},(w.tail || "Devices")+" · "+total,
        expanded ? ["IoT "+hidden.iot,(w.personal || "Personal")+" "+hidden.personal,
                    (w.other || "Other")+" "+hidden.other].join(" · ") : "+")
    const nodes = []
    let y = 24, width = 0
    for (const row of bands) {
        if (!row.length) continue
        let x = 36
        for (const n of row) {
            if (x > 36 && x+n.width > 940) { x = 36; y += 128 }
            n.x = x
            n.y = y
            nodes.push(n)
            x += n.width+28
            width = Math.max(width,x)
        }
        y += 128
    }
    return {nodes,width,height:y-40}
}
