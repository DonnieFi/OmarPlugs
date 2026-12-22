.pragma library

// Pure WCAG 2.1 contrast calculation and luminance-preserving adaptive color
// helpers shared by ui/Theme.qml, ui/StatusMark.qml, and automated 24-theme
// contrast verification tests.

function clamp01(value) {
    const n = Number(value)
    if (!isFinite(n) || n <= 0) return 0
    if (n >= 1) return 1
    return n
}

function parseColor(value) {
    if (value && typeof value === "object" && value.r !== undefined && value.g !== undefined && value.b !== undefined) {
        return {
            r: clamp01(value.r),
            g: clamp01(value.g),
            b: clamp01(value.b),
            a: value.a === undefined ? 1 : clamp01(value.a)
        }
    }
    const raw = String(value || "").trim()
    let m = /^#([0-9a-fA-F]{6})([0-9a-fA-F]{2})?$/.exec(raw)
    if (m) {
        const hex = m[1]
        return {
            r: parseInt(hex.slice(0, 2), 16) / 255,
            g: parseInt(hex.slice(2, 4), 16) / 255,
            b: parseInt(hex.slice(4, 6), 16) / 255,
            a: m[2] ? parseInt(m[2], 16) / 255 : 1
        }
    }
    m = /^#([0-9a-fA-F]{3})$/.exec(raw)
    if (m) {
        const h = m[1]
        return {
            r: parseInt(h[0] + h[0], 16) / 255,
            g: parseInt(h[1] + h[1], 16) / 255,
            b: parseInt(h[2] + h[2], 16) / 255,
            a: 1
        }
    }
    return { r: 0, g: 0, b: 0, a: 1 }
}

function withAlpha(colorValue, alpha) {
    const c = parseColor(colorValue)
    return { r: c.r, g: c.g, b: c.b, a: clamp01(alpha) }
}

function compositeOver(fgValue, bgValue) {
    const fg = parseColor(fgValue)
    const bg = parseColor(bgValue)
    const a = clamp01(fg.a)
    return {
        r: fg.r * a + bg.r * (1 - a),
        g: fg.g * a + bg.g * (1 - a),
        b: fg.b * a + bg.b * (1 - a),
        a: 1
    }
}

function mixRgb(aValue, bValue, t) {
    const a = parseColor(aValue)
    const b = parseColor(bValue)
    const k = clamp01(t)
    return {
        r: a.r + (b.r - a.r) * k,
        g: a.g + (b.g - a.g) * k,
        b: a.b + (b.b - a.b) * k,
        a: 1
    }
}

function channelLum(c) {
    const v = clamp01(c)
    return v <= 0.04045 ? (v / 12.92) : Math.pow((v + 0.055) / 1.055, 2.4)
}

function relativeLuminance(colorValue) {
    const c = parseColor(colorValue)
    return 0.2126 * channelLum(c.r) + 0.7152 * channelLum(c.g) + 0.0722 * channelLum(c.b)
}

function contrastRatio(fgValue, bgValue) {
    const bg = parseColor(bgValue)
    const fg = compositeOver(fgValue, bg)
    const l1 = relativeLuminance(fg)
    const l2 = relativeLuminance(bg)
    const lighter = Math.max(l1, l2)
    const darker = Math.min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)
}

function toHex(colorValue) {
    const c = parseColor(colorValue)
    function byteHex(v) {
        const n = Math.max(0, Math.min(255, Math.round(v * 255)))
        return (n < 16 ? "0" : "") + n.toString(16)
    }
    return "#" + byteHex(c.r) + byteHex(c.g) + byteHex(c.b)
}

// Blend `candidate` toward `target` only as far as needed to reach `minRatio`
// against opaque `background`. Falls back to black/white extreme if `target`
// itself cannot achieve `minRatio`.
function ensureContrast(candidateValue, backgroundValue, targetValue, minRatio) {
    const bg = parseColor(backgroundValue)
    const start = compositeOver(candidateValue, bg)
    const required = Number(minRatio) > 0 ? Number(minRatio) : 4.5
    // Test the rounded sRGB value that QML will actually paint. Checking a
    // floating point intermediate can round a borderline pass down to 4.49.
    if (contrastRatio(toHex(start), bg) >= required) return toHex(start)
    let target = toHex(targetValue)
    if (contrastRatio(target, bg) < required) {
        target = contrastRatio("#000000", bg) > contrastRatio("#ffffff", bg)
            ? "#000000" : "#ffffff"
    }
    let lo = 0
    let hi = 1
    let best = target
    for (let step = 0; step < 12; step++) {
        const mid = (lo + hi) / 2
        const candidate = toHex(mixRgb(start, target, mid))
        if (contrastRatio(candidate, bg) >= required) {
            best = candidate
            hi = mid
        } else lo = mid
    }
    return best
}

function rgbChroma(colorValue) {
    const c = parseColor(colorValue)
    return Math.max(c.r, c.g, c.b) - Math.min(c.r, c.g, c.b)
}

function rgbDistance(aValue, bValue) {
    const a = parseColor(aValue)
    const b = parseColor(bValue)
    const dr = a.r - b.r
    const dg = a.g - b.g
    const db = a.b - b.b
    return Math.sqrt(dr * dr + dg * dg + db * db)
}

function isCoolGreenAccent(colorValue) {
    const c = parseColor(colorValue)
    return c.g >= c.r && (c.g - c.r) >= 0.08 && rgbChroma(c) >= 0.14
}

// Compute the full WCAG-guaranteed token set from Omarchy's live theme tokens
// (paper, ink, accent, selected-fill, plus optional theme warning/urgent/muted).
// Adopts the active Omarchy theme's own hues whenever they carry distinct
// chroma, while guaranteeing >= 4.5:1 text/mark contrast across all 24 themes.
function buildPalette(paperValue, inkValue, accentValue, selectedFillValue, warningValue, urgentValue, mutedValue) {
    const paper = parseColor(paperValue)
    const ink = parseColor(inkValue)
    const accent = parseColor(accentValue)
    const isLight = relativeLuminance(paper) > 0.42

    const selectedSurface = selectedFillValue
        ? compositeOver(selectedFillValue, paper)
        : compositeOver(withAlpha(ink, 0.18), paper)

    const secondaryStart = compositeOver(withAlpha(ink, isLight ? 0.76 : 0.78), paper)
    let subtleStart = compositeOver(withAlpha(ink, isLight ? 0.62 : 0.64), paper)
    if (mutedValue) {
        const muted = compositeOver(mutedValue, paper)
        if (rgbDistance(muted, paper) >= 0.18) {
            subtleStart = mixRgb(subtleStart, muted, 0.45)
        }
    }
    // Structural hairlines stay quiet but never disappear on low-contrast
    // light themes (White, Lupine, Rosé Pine, Catppuccin Latte).
    const hairlineStart = compositeOver(withAlpha(ink, isLight ? 0.16 : 0.14), paper)

    // Harmonize healthy green with the active Omarchy theme's accent so the
    // water-flow streams and status dots feel native to Tokyo Night, Everforest,
    // Gruvbox, Catppuccin, Nord, Osaka Jade, etc., while staying clearly healthy.
    const upFallback = isLight ? "#15803d" : "#72e0a8"
    let upBase = upFallback
    if (rgbChroma(accent) >= 0.14) {
        const pull = isCoolGreenAccent(accent) ? 0.55 : 0.24
        upBase = toHex(mixRgb(upFallback, accent, pull))
    }

    const cautionFallback = isLight ? "#9a6700" : "#d29922"
    let cautionBase = cautionFallback
    if (warningValue && rgbChroma(warningValue) >= 0.16) {
        cautionBase = toHex(mixRgb(warningValue, cautionFallback, 0.20))
    }

    const downFallback = isLight ? "#c62828" : "#f05252"
    let downBase = downFallback
    if (urgentValue && rgbChroma(urgentValue) >= 0.16) {
        downBase = toHex(mixRgb(urgentValue, downFallback, 0.15))
    }
    // Guard extreme monochrome/single-hue themes where warning == urgent.
    if (rgbDistance(cautionBase, downBase) < 0.16) {
        cautionBase = cautionFallback
        downBase = downFallback
    }

    return {
        isLight: isLight,
        paperLuminance: relativeLuminance(paper),
        hairline: ensureContrast(hairlineStart, paper, ink, 1.35),
        secondary: ensureContrast(secondaryStart, paper, ink, 4.5),
        secondaryOnSelected: ensureContrast(secondaryStart, selectedSurface, ink, 4.5),
        upOnSelected: ensureContrast(upBase, selectedSurface, ink, 4.5),
        cautionOnSelected: ensureContrast(cautionBase, selectedSurface, ink, 4.5),
        downOnSelected: ensureContrast(downBase, selectedSurface, ink, 4.5),
        subtle: ensureContrast(subtleStart, paper, ink, 4.5),
        statusUp: ensureContrast(upBase, paper, ink, 4.5),
        statusCaution: ensureContrast(cautionBase, paper, ink, 4.5),
        statusDown: ensureContrast(downBase, paper, ink, 4.5),
        accentText: ensureContrast(accent, paper, ink, 4.5),
        accentOnSelected: ensureContrast(accent, selectedSurface, ink, 4.5),
        statusUnknownMark: ensureContrast(subtleStart, paper, ink, 3.0)
    }
}


// Status marks share the same inputs, even in a long ledger. Recompute only
// when a theme token changes, including the alpha of the selected fill.
var cachedKey = ""
var cachedPalette = null
function themePalette(paper, ink, accent, fill, warning, urgent, muted) {
    const key = [paper, ink, accent, fill, warning || "", urgent || "", muted || ""].join("|")
    if (key !== cachedKey) {
        cachedPalette = buildPalette(paper, ink, accent, fill, warning, urgent, muted)
        cachedKey = key
    }
    return cachedPalette
}
