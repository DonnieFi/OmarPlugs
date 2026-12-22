pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import "../ui" as Kit

// Japanese-architectural drafting backdrop for the Spatial Atlas.
// Combines an Omarchy-themed atmospheric radial pool, subtle blueprint
// micro-crosshair grid, concentric Zen contour arcs centered on the Gateway,
// and horizontal elevation tier guides. Repaints ONLY on resize, theme swap,
// or layout change (zero per-frame CPU overhead).
Item {
    id: root

    required property Kit.Theme theme
    property var tiers: []
    property real coreX: width * 0.5
    property real coreY: height * 0.32
    property real fieldOffsetX: 0
    property real fieldOffsetY: 0
    property real zoom: 1.0
    property string fontFamily: theme.fontFamily

    function repaint() {
        backdropCanvas.requestPaint()
    }

    onWidthChanged: repaint()
    onHeightChanged: repaint()
    onCoreXChanged: repaint()
    onCoreYChanged: repaint()
    onFieldOffsetXChanged: repaint()
    onFieldOffsetYChanged: repaint()
    onZoomChanged: repaint()
    onTiersChanged: repaint()

    Connections {
        target: root.theme
        function onPaperChanged() { root.repaint() }
        function onInkChanged() { root.repaint() }
        function onAccentChanged() { root.repaint() }
        function onStatusUpChanged() { root.repaint() }
    }

    // Subtle framed drafting table surface.
    Rectangle {
        anchors.fill: parent
        radius: Commons.Style.cornerRadius + 2
        color: root.theme.isLight
            ? Commons.Util.alpha(root.theme.ink, 0.025)
            : Commons.Util.alpha("#000000", 0.22)
        border.width: 1
        border.color: Commons.Util.alpha(root.theme.rule, 0.85)
    }

    Canvas {
        id: backdropCanvas
        anchors.fill: parent
        anchors.margins: 1
        antialiasing: true
        Component.onCompleted: requestPaint()

        onPaint: {
            const ctx = getContext("2d")
            const w = width
            const h = height
            if (w <= 2 || h <= 2) return
            ctx.reset()
            ctx.clearRect(0, 0, w, h)

            const isLight = root.theme.isLight
            const accent = root.theme.accent
            const healthy = root.theme.statusUp
            const ink = root.theme.ink

            // 1. Atmospheric radial focal pool anchored behind the Gateway / Core.
            const cx = Math.max(w * 0.25, Math.min(w * 0.75, root.fieldOffsetX + root.coreX * root.zoom))
            const cy = Math.max(h * 0.18, Math.min(h * 0.65, root.fieldOffsetY + root.coreY * root.zoom))
            const rad = Math.max(w, h) * 0.68
            const focal = ctx.createRadialGradient(cx, cy, 12, cx, cy, rad)
            focal.addColorStop(0.0, String(Commons.Util.alpha(accent, isLight ? 0.11 : 0.17)))
            focal.addColorStop(0.40, String(Commons.Util.alpha(healthy, isLight ? 0.05 : 0.08)))
            focal.addColorStop(0.76, "transparent")
            focal.addColorStop(1.0, String(Commons.Util.alpha(isLight ? ink : "#000000", isLight ? 0.05 : 0.34)))
            ctx.fillStyle = focal
            ctx.fillRect(0, 0, w, h)

            // 2. Subtle top architectural mist gradient (echoes Omarchy EdgeMist).
            const topWash = ctx.createLinearGradient(0, 0, 0, Math.min(120, h * 0.35))
            topWash.addColorStop(0.0, String(Commons.Util.alpha(accent, isLight ? 0.06 : 0.09)))
            topWash.addColorStop(1.0, "transparent")
            ctx.fillStyle = topWash
            ctx.fillRect(0, 0, w, Math.min(120, h * 0.35))

            // 3. Japanese drafting paper dot & micro-crosshair grid (32px pitch).
            const step = 32
            ctx.fillStyle = String(Commons.Util.alpha(ink, isLight ? 0.14 : 0.11))
            ctx.strokeStyle = String(Commons.Util.alpha(ink, isLight ? 0.20 : 0.16))
            ctx.lineWidth = 1
            for (let gx = step; gx < w; gx += step) {
                const majorX = (Math.round(gx / step) % 4) === 0
                for (let gy = step; gy < h; gy += step) {
                    const majorY = (Math.round(gy / step) % 4) === 0
                    if (majorX && majorY) {
                        ctx.beginPath()
                        ctx.moveTo(gx - 3.5, gy + 0.5)
                        ctx.lineTo(gx + 4.5, gy + 0.5)
                        ctx.moveTo(gx + 0.5, gy - 3.5)
                        ctx.lineTo(gx + 0.5, gy + 4.5)
                        ctx.stroke()
                    } else {
                        ctx.fillRect(gx, gy, 1.3, 1.3)
                    }
                }
            }

            // 4. Gossamer concentric Zen contour rings radiating from Core.
            const rings = [110, 210, 320, 440]
            for (let rIdx = 0; rIdx < rings.length; rIdx++) {
                const r = rings[rIdx] * Math.max(0.7, Math.min(1.15, root.zoom))
                ctx.beginPath()
                ctx.strokeStyle = String(Commons.Util.alpha(
                    rIdx % 2 === 0 ? accent : healthy,
                    (isLight ? 0.14 : 0.13) * (1 - rIdx * 0.15)
                ))
                ctx.lineWidth = 1.1
                ctx.arc(cx, cy, r, 0, Math.PI * 2)
                ctx.stroke()
            }

            // 5. Horizontal architectural elevation guidelines per occupied tier.
            const tierList = root.tiers || []
            for (let i = 0; i < tierList.length; i++) {
                const tier = tierList[i]
                if (!tier || tier.band >= 4) continue
                const lineY = Math.round(root.fieldOffsetY + (tier.y - 10) * root.zoom) + 0.5
                if (lineY < 10 || lineY > h - 10) continue
                ctx.beginPath()
                ctx.setLineDash([3, 6])
                ctx.strokeStyle = String(Commons.Util.alpha(ink, isLight ? 0.16 : 0.14))
                ctx.lineWidth = 1
                ctx.moveTo(14, lineY)
                ctx.lineTo(w - 14, lineY)
                ctx.stroke()
            }
            ctx.setLineDash([])
        }
    }

    // Whisper-quiet left-edge architectural tier markers aligned to each level.
    Repeater {
        model: root.tiers
        delegate: Text {
            id: tierLabel
            required property var modelData
            readonly property real mappedY: Math.round(root.fieldOffsetY + (modelData.y - 6) * root.zoom)
            visible: modelData.band < 4 && root.width >= 640 && mappedY >= 6 && mappedY <= root.height - 18
            x: 14
            y: mappedY
            textFormat: Text.PlainText
            text: modelData.code + "  " + modelData.label
            font.family: root.fontFamily
            font.pixelSize: Math.max(10, root.theme.fontCaption)
            font.weight: Font.Medium
            font.letterSpacing: 1.2
            color: Commons.Util.alpha(root.theme.secondary, 0.90)
        }
    }
}
