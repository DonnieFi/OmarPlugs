.pragma library

// Pure, honest formatting utilities for network metrics and timestamps.
// Keeps byte transfer rates (B/s, kB/s, MB/s) strictly separate from
// negotiated link speeds (Mbit/s, Gbit/s).

function isValidNumber(value) {
    if (value === null || value === undefined || value === "") return false
    var n = Number(value)
    return isFinite(n)
}

function formatBytesPerSec(bytesPerSec) {
    if (!isValidNumber(bytesPerSec)) return ""
    var v = Number(bytesPerSec)
    if (v < 0) return ""
    if (v < 1000) return Math.round(v) + " B/s"
    if (v < 10000) return (v / 1000).toFixed(1) + " kB/s"
    if (v < 1000000) return Math.round(v / 1000) + " kB/s"
    if (v < 1000000000) return (v / 1000000).toFixed(1) + " MB/s"
    return (v / 1000000000).toFixed(2) + " GB/s"
}

function formatLinkSpeed(mbit) {
    if (!isValidNumber(mbit)) return ""
    var v = Number(mbit)
    if (v <= 0) return ""
    if (v >= 1000) {
        var gbit = v / 1000
        return (Math.abs(gbit - Math.round(gbit)) < 0.05
            ? Math.round(gbit).toFixed(0)
            : gbit.toFixed(1)) + " Gbit/s"
    }
    return Math.round(v) + " Mbit/s"
}

function formatRtt(ms) {
    if (!isValidNumber(ms)) return ""
    var v = Number(ms)
    if (v < 0) return ""
    if (v < 0.1) return v.toFixed(2) + " ms"
    if (v < 100) return v.toFixed(1) + " ms"
    return Math.round(v) + " ms"
}

function formatUptime(seconds) {
    if (!isValidNumber(seconds)) return ""
    var s = Math.floor(Number(seconds))
    if (s < 0) return ""
    if (s < 60) return s + "s"
    if (s < 3600) return Math.floor(s / 60) + "m"
    if (s < 86400) {
        var h = Math.floor(s / 3600)
        var m = Math.floor((s % 3600) / 60)
        return m > 0 ? (h + "h " + m + "m") : (h + "h")
    }
    var d = s / 86400
    return (d < 10 ? d.toFixed(1) : Math.round(d)) + "d"
}

function parseIsoTimestamp(isoString) {
    if (!isoString) return 0
    var parsed = Date.parse(String(isoString))
    return isFinite(parsed) ? parsed : 0
}

function ageSeconds(isoString, nowMs) {
    var ts = parseIsoTimestamp(isoString)
    if (ts <= 0) return -1
    var ref = isValidNumber(nowMs) ? Number(nowMs) : Date.now()
    return Math.max(0, Math.floor((ref - ts) / 1000))
}

function formatRelativeAge(seconds) {
    if (!isValidNumber(seconds)) return ""
    var s = Math.floor(Number(seconds))
    if (s < 0) return ""
    if (s < 5) return "just now"
    if (s < 60) return s + "s ago"
    if (s < 3600) return Math.floor(s / 60) + "m ago"
    if (s < 86400) return Math.floor(s / 3600) + "h ago"
    return Math.floor(s / 86400) + "d ago"
}

function formatCompactAge(seconds) {
    if (!isValidNumber(seconds)) return ""
    var s = Math.floor(Number(seconds))
    if (s < 0) return ""
    if (s < 60) return Math.max(1, s) + "s"
    if (s < 3600) return Math.floor(s / 60) + "m"
    if (s < 86400) return Math.floor(s / 3600) + "h"
    return Math.floor(s / 86400) + "d"
}

function formatClockTime(tsValue) {
    if (tsValue === null || tsValue === undefined || tsValue === "") return ""
    var ms = typeof tsValue === "number" ? tsValue : parseIsoTimestamp(tsValue)
    if (!isFinite(ms) || ms <= 0) return ""
    var d = new Date(ms)
    var hh = d.getHours()
    var mm = d.getMinutes()
    return (hh < 10 ? "0" : "") + hh + ":" + (mm < 10 ? "0" : "") + mm
}

function finiteValues(arr) {
    var out = []
    if (!arr || !arr.length) return out
    for (var i = 0; i < arr.length; i++) {
        if (isValidNumber(arr[i])) out.push(Number(arr[i]))
    }
    return out
}

function minValue(arr) {
    var vals = finiteValues(arr)
    if (vals.length === 0) return null
    var m = vals[0]
    for (var i = 1; i < vals.length; i++) {
        if (vals[i] < m) m = vals[i]
    }
    return m
}

function maxValue(arr) {
    var vals = finiteValues(arr)
    if (vals.length === 0) return null
    var m = vals[0]
    for (var i = 1; i < vals.length; i++) {
        if (vals[i] > m) m = vals[i]
    }
    return m
}

function median(arr) {
    var vals = finiteValues(arr)
    if (vals.length === 0) return null
    vals.sort(function(a, b) { return a - b })
    var mid = Math.floor(vals.length / 2)
    return (vals.length % 2 === 1) ? vals[mid] : (vals[mid - 1] + vals[mid]) / 2
}

function niceCeiling(value, floor) {
    var base = isValidNumber(value) ? Number(value) : 0
    var minFloor = isValidNumber(floor) && Number(floor) > 0 ? Number(floor) : 1
    var n = Math.max(minFloor, base * 1.15)
    if (!isFinite(n) || n <= 0) return minFloor
    var p = Math.pow(10, Math.floor(Math.log(n) / Math.LN10))
    var f = n / p
    var step = f <= 1 ? 1 : (f <= 2 ? 2 : (f <= 5 ? 5 : 10))
    return step * p
}

function formatMetric(value, metricKind) {
    if (!isValidNumber(value)) return ""
    if (metricKind === "rate") return formatBytesPerSec(value)
    return formatRtt(value)
}

// Never surface placeholder values, object coercion, or internal entity IDs in
// human-facing DNS summaries.
function safeDnsText(value) {
    if (value === null || value === undefined || typeof value === "object") return ""
    var s = String(value).trim()
    if (!s) return ""
    var lower = s.toLowerCase()
    if (lower === "undefined" || lower === "null" || lower === "[object object]") return ""
    if (/(?:^|[\s,;])(?:rec|resolver|diff|host|inc|chg|mac|v2|route|source):/i.test(s)) return ""
    return s
}

function formatDnsValueList(value) {
    var raw = []
    if (Array.isArray(value)) raw = value
    else if (typeof value === "string" && value.indexOf(",") !== -1) raw = value.split(",")
    else if (value !== null && value !== undefined) raw = [value]
    var out = []
    for (var i = 0; i < raw.length; i++) {
        var item = safeDnsText(raw[i])
        if (item && out.indexOf(item) === -1) out.push(item)
    }
    return out.length > 0 ? out.join(", ") : "none"
}

function formatDnsChangeSummary(change) {
    if (!change || typeof change !== "object") return ""
    var hasPrevious = Object.prototype.hasOwnProperty.call(change, "previous")
        || Object.prototype.hasOwnProperty.call(change, "previousValues")
    var hasCurrent = Object.prototype.hasOwnProperty.call(change, "current")
        || Object.prototype.hasOwnProperty.call(change, "currentValues")
    if (!hasPrevious && !hasCurrent) return formatDnsDiffSummary(change)

    var previous = formatDnsValueList(change.previousValues !== undefined
        ? change.previousValues : change.previous)
    var current = formatDnsValueList(change.currentValues !== undefined
        ? change.currentValues : change.current)
    var owner = safeDnsText(change.owner) || safeDnsText(change.name)
    var recordType = safeDnsText(change.recordType) || safeDnsText(change.type)
    var head = [owner, recordType].filter(function(part) { return part !== "" }).join(" ")
    var body = previous + " → " + current
    return head !== "" ? (head + ": " + body) : body
}

function formatDnsPreviousCurrent(previous, current, owner, recordType) {
    return formatDnsChangeSummary({
        owner: owner,
        recordType: recordType,
        previous: previous,
        current: current
    })
}

function formatDnsDiffSummary(diff) {
    if (!diff || typeof diff !== "object") return ""
    var owner = safeDnsText(diff.owner) || safeDnsText(diff.name)
    var recordType = safeDnsText(diff.recordType) || safeDnsText(diff.type)
    var head = [owner, recordType].filter(function(part) { return part !== "" }).join(" ")
    var parts = []
    var resolvers = diff.resolvers
    if (resolvers && typeof resolvers === "object" && !Array.isArray(resolvers)) {
        var named = []
        var keys = Object.keys(resolvers)
        for (var i = 0; i < keys.length; i++) {
            var entry = resolvers[keys[i]]
            if (!entry || typeof entry !== "object") continue
            var label = safeDnsText(entry.name) || safeDnsText(entry.address)
            if (!label) label = "Resolver " + (named.length + 1)
            var answers = formatDnsValueList(entry.answers)
            named.push({ label: label, text: label + ": " + answers })
        }
        named.sort(function(a, b) { return a.label.localeCompare(b.label) })
        for (var j = 0; j < named.length; j++) parts.push(named[j].text)
    }
    if (parts.length > 0) {
        var body = parts.join(" · ")
        return head !== "" ? (head + ": " + body) : body
    }
    var fallback = safeDnsText(diff.summary)
    if (fallback && !/\bundefined\b|\[object object\]/i.test(fallback)) {
        return head !== "" ? (head + ": " + fallback) : fallback
    }
    return head
}

function formatDnsDriftSummary(value) {
    if (!value || typeof value !== "object") return ""
    var hasChange = Object.prototype.hasOwnProperty.call(value, "previous")
        || Object.prototype.hasOwnProperty.call(value, "previousValues")
        || Object.prototype.hasOwnProperty.call(value, "current")
        || Object.prototype.hasOwnProperty.call(value, "currentValues")
    return hasChange ? formatDnsChangeSummary(value) : formatDnsDiffSummary(value)
}
