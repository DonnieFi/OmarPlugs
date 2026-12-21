.pragma library

function join(values, separator) {
    return values.filter(v => v !== undefined && v !== null && typeof v !== "object")
        .map(v => String(v).trim())
        .filter(v => v && !/^(unknown|unix\?|unnamed|-|\u2014)$/i.test(v) && !/[a-f0-9]{32}/i.test(v))
        .join(separator || "   ·   ")
}

function upstreams(items) {
    return join((items || []).map(u => typeof u === "string" ? u :
        u.dial || u.url || join([u.host, u.port], ":")), ", ")
}

function route(r) {
    const tls = r.tls === true ? "TLS" : r.tls === false ? "No TLS" : r.tls
    return join([join(r.hostPatterns || [], ", ") || r.label, r.sourceId, tls, upstreams(r.upstreams), r.unresolved])
}

function names(host, records) {
    const list = (host.dnsNames || []).concat(records.map(r => r.owner)).map(n => n.toLowerCase())
    return list.filter((n, i) => n && list.indexOf(n) === i)
}

function wakeAllowed(h) {
    if (!h || !/^([\da-f]{2}:){5}[\da-f]{2}$/i.test(h.primaryMac) || h.randomizedMac ||
        h.wolEnabled === false || h.allowWake === false || h.supportsWol === false) return false
    return h.wolEnabled === true || h.allowWake === true || (h.badges || []).includes("wol-enabled") ||
        (h.interfaces || []).some(i => i.mac === h.primaryMac && i.wolEnabled === true && i.supportsWol !== false)
}
