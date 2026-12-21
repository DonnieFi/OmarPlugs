import QtQuick
import qs.Commons as Commons
import "../model/Format.js" as Format

// Single-metric 24h Canvas chart.
// - Never mixes RTT and byte-rate on the same line.
// - Renders null/missing samples as honest gaps.
// - Repaints ONLY on data/geometry/color changes and NEVER when closed/hidden.
// - Provides hover crosshair and min/median/peak tabular caption.
Item {
    id: root

    property var values: []
    property var timestamps: []
    // "rtt" | "rate"
    property string metricKind: "rtt"
    property string title: ""
    property bool active: true
    property color lineColor: Commons.Color.popups.text
    property color accentColor: Commons.Color.accent
    property color secondaryColor: Commons.Util.alpha(Commons.Color.popups.text, 0.72)
    property color ruleColor: Commons.Util.alpha(Commons.Color.popups.text, 0.16)
    property string fontFamily: Commons.Style.font.family
    property Commons.Translations strings: null

    property int hoverIndex: -1

    readonly property var series: Array.isArray(root.values) ? root.values : []
    readonly property int sampleCount: root.series.length
    readonly property var minVal: Format.minValue(root.series)
    readonly property var medianVal: Format.median(root.series)
    readonly property var peakVal: Format.maxValue(root.series)
    readonly property bool hasData: root.peakVal !== null && Format.finiteValues(root.series).length >= 2
    readonly property real ceiling: Format.niceCeiling(root.peakVal, root.metricKind === "rate" ? 1000 : 2)

    readonly property string hoverReadout: {
        if (root.hoverIndex < 0 || root.hoverIndex >= root.sampleCount) return ""
        var rawVal = root.series[root.hoverIndex]
        var ts = Array.isArray(root.timestamps) && root.hoverIndex < root.timestamps.length
            ? Format.formatClockTime(root.timestamps[root.hoverIndex])
            : ""
        var missingLabel = root.strings ? root.strings.t("chart.missingSample", "No sample") : "No sample"
        var valueStr = Format.isValidNumber(rawVal)
            ? Format.formatMetric(rawVal, root.metricKind)
            : missingLabel
        return ts !== "" ? (ts + "  ·  " + valueStr) : valueStr
    }

    function repaintIfActive() {
        if (!root.active || !root.visible) return
        if (canvas.width <= 0 || canvas.height <= 0) return
        canvas.requestPaint()
    }

    function xForIndex(idx, plotW) {
        if (root.sampleCount <= 1) return plotW / 2
        return 2 + (plotW - 4) * idx / (root.sampleCount - 1)
    }

    function yForValue(val, plotH) {
        if (root.ceiling <= 0) return plotH - 2
        var t = Number(val) / root.ceiling
        if (t < 0) t = 0
        if (t > 1) t = 1
        return 3 + (plotH - 6) * (1 - t)
    }

    implicitWidth: Commons.Style.space(260)
    implicitHeight: chartColumn.implicitHeight

    onValuesChanged: {
        root.hoverIndex = -1
        root.repaintIfActive()
    }
    onMetricKindChanged: root.repaintIfActive()
    onLineColorChanged: root.repaintIfActive()
    onAccentColorChanged: root.repaintIfActive()
    onRuleColorChanged: root.repaintIfActive()
    onActiveChanged: {
        if (!root.active) root.hoverIndex = -1
        else root.repaintIfActive()
    }
    onVisibleChanged: {
        if (!root.visible) root.hoverIndex = -1
        else root.repaintIfActive()
    }

    Column {
        id: chartColumn
        width: parent.width
        spacing: Commons.Style.spacing.sm

        Item {
            width: parent.width
            height: Math.max(titleLabel.implicitHeight, hoverLabel.implicitHeight)
            visible: root.title !== "" || root.hoverReadout !== ""

            Text {
                id: titleLabel
                anchors.left: parent.left
                anchors.verticalCenter: parent.verticalCenter
                text: root.title
                textFormat: Text.PlainText
                color: root.secondaryColor
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.bodySmall
            }

            Text {
                id: hoverLabel
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                text: root.hoverReadout
                textFormat: Text.PlainText
                color: root.accentColor
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.bodySmall
                font.features: ({ "tnum": 1 })
            }
        }

        Item {
            id: plotArea
            width: parent.width
            height: Commons.Style.space(52)

            Canvas {
                id: canvas
                anchors.fill: parent
                visible: root.hasData
                onWidthChanged: root.repaintIfActive()
                onHeightChanged: root.repaintIfActive()
                onPaint: {
                    if (!root.active || !root.visible) return
                    var ctx = getContext("2d")
                    var w = width
                    var h = height
                    ctx.reset()
                    ctx.clearRect(0, 0, w, h)
                    if (!root.hasData) return

                    // Baseline and mid-ceiling hairlines.
                    ctx.strokeStyle = root.ruleColor
                    ctx.lineWidth = 1
                    ctx.beginPath()
                    ctx.moveTo(0, h - 1.5)
                    ctx.lineTo(w, h - 1.5)
                    ctx.moveTo(0, Math.round(h / 2) + 0.5)
                    ctx.lineTo(w, Math.round(h / 2) + 0.5)
                    ctx.stroke()

                    // Single metric trace with honest null gaps.
                    ctx.strokeStyle = root.lineColor
                    ctx.lineWidth = 1.5
                    ctx.lineJoin = "round"
                    ctx.lineCap = "round"
                    ctx.beginPath()
                    let penDown = false
                    let lastIdx = -1
                    for (let i = 0; i < root.sampleCount; i++) {
                        const raw = root.series[i]
                        if (!Format.isValidNumber(raw)) {
                            penDown = false
                            continue
                        }
                        const px = root.xForIndex(i, w)
                        const py = root.yForValue(raw, h)
                        if (!penDown) ctx.moveTo(px, py)
                        else ctx.lineTo(px, py)
                        penDown = true
                        lastIdx = i
                    }
                    ctx.stroke()

                    // Crisp terminal sample dot.
                    if (lastIdx >= 0) {
                        ctx.fillStyle = root.lineColor
                        ctx.beginPath()
                        ctx.arc(
                            root.xForIndex(lastIdx, w),
                            root.yForValue(root.series[lastIdx], h),
                            2.2,
                            0,
                            Math.PI * 2
                        )
                        ctx.fill()
                    }
                }
            }

            // Quiet empty-chart caption when fewer than 2 samples exist.
            Text {
                visible: !root.hasData
                anchors.centerIn: parent
                text: root.strings ? root.strings.t("chart.noSamples", "Waiting for history samples") : "Waiting for history samples"
                textFormat: Text.PlainText
                color: root.secondaryColor
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.caption
            }

            // Hover crosshair hairline.
            Rectangle {
                visible: root.hasData && root.hoverIndex >= 0
                x: root.hoverIndex >= 0 ? Math.round(root.xForIndex(root.hoverIndex, plotArea.width)) : 0
                y: 0
                width: 1
                height: plotArea.height
                color: root.accentColor
                opacity: 0.7
            }

            // Highlight dot on hovered valid sample.
            Rectangle {
                readonly property bool validHover: root.hasData
                    && root.hoverIndex >= 0
                    && root.hoverIndex < root.sampleCount
                    && Format.isValidNumber(root.series[root.hoverIndex])
                visible: validHover
                width: 6
                height: 6
                radius: 3
                color: root.accentColor
                x: validHover ? Math.round(root.xForIndex(root.hoverIndex, plotArea.width) - 3) : 0
                y: validHover ? Math.round(root.yForValue(root.series[root.hoverIndex], plotArea.height) - 3) : 0
            }

            MouseArea {
                anchors.fill: parent
                enabled: root.hasData && root.active
                hoverEnabled: enabled
                acceptedButtons: Qt.NoButton
                onExited: root.hoverIndex = -1
                onPositionChanged: function(mouse) {
                    if (root.sampleCount <= 0) {
                        root.hoverIndex = -1
                        return
                    }
                    var idx = Math.round((mouse.x - 2) / Math.max(1, plotArea.width - 4) * (root.sampleCount - 1))
                    if (idx < 0) idx = 0
                    if (idx >= root.sampleCount) idx = root.sampleCount - 1
                    root.hoverIndex = idx
                }
            }
        }

        // Min / Median / Peak tabular summary caption.
        Flow {
            visible: root.hasData
            width: parent.width
            spacing: Commons.Style.space(14)

            Text {
                text: (root.strings ? root.strings.t("chart.min", "Min %1") : "Min %1")
                    .arg(Format.formatMetric(root.minVal, root.metricKind))
                textFormat: Text.PlainText
                color: root.secondaryColor
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.caption
                font.features: ({ "tnum": 1 })
            }

            Text {
                text: (root.strings ? root.strings.t("chart.median", "Median %1") : "Median %1")
                    .arg(Format.formatMetric(root.medianVal, root.metricKind))
                textFormat: Text.PlainText
                color: root.secondaryColor
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.caption
                font.features: ({ "tnum": 1 })
            }

            Text {
                text: (root.strings ? root.strings.t("chart.peak", "Peak %1") : "Peak %1")
                    .arg(Format.formatMetric(root.peakVal, root.metricKind))
                textFormat: Text.PlainText
                color: root.secondaryColor
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.caption
                font.features: ({ "tnum": 1 })
            }
        }
    }
}
