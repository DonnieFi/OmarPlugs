pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi
import "../model" as LanarchyModel
import "../model/Format.js" as Format

// Phase 5 live shell for Destination 1 (Atlas):
// Architectural two-column composition (structured network overview + collapsible
// Inspector Rail) backed directly by SnapshotStore, ready for Phase 7's full
// orthogonal spatial routing engine.
Item {
    id: root

    required property LanarchyModel.SnapshotStore store
    required property LanarchyModel.NavigationState navigation
    required property LanarchyModel.CollectorBridge bridge
    required property Commons.Translations strings
    property bool panelOpen: false
    property string fontFamily: theme.fontFamily

    LanarchyUi.Theme { id: theme }

    readonly property var allHosts: Array.isArray(root.store.hosts) ? root.store.hosts : []
    readonly property var primaryHosts: {
        const out = []
        for (let i = 0; i < allHosts.length; i++) {
            const h = allHosts[i]
            if (!h) continue
            if (h.role !== "iot" && h.role !== "personal") out.push(h)
        }
        return out.length > 0 ? out : allHosts
    }
    readonly property int peripheralCount: Math.max(0, allHosts.length - primaryHosts.length)
    readonly property var resolvers: Array.isArray(root.store.resolvers) ? root.store.resolvers : []
    readonly property var routes: Array.isArray(root.store.routes) ? root.store.routes : []

    readonly property var selectedHost: root.navigation.selectedKind === "host"
        ? root.store.hostById(root.navigation.selectedId)
        : (root.primaryHosts.length > 0 && root.navigation.selectedId === "" ? root.primaryHosts[0] : null)

    readonly property var selectedResolver: root.navigation.selectedKind === "resolver"
        ? root.store.resolverById(root.navigation.selectedId)
        : null

    readonly property var selectedHostRecords: selectedHost
        ? root.store.recordsForHost(selectedHost.id)
        : []

    readonly property var selectedHostRoutes: selectedHost
        ? root.store.routesForHost(selectedHost.id)
        : []

    readonly property var selectedHistory: selectedHost
        ? root.store.historyFor(selectedHost.id)
        : null

    readonly property bool inspecting: root.navigation.inspectorOpen && (selectedHost !== null || selectedResolver !== null)
    readonly property bool splitLayout: root.inspecting && root.width >= Commons.Style.space(800)
    readonly property real inspectorWidth: Math.min(Commons.Style.space(310), Math.max(Commons.Style.space(260), Math.round(root.width * 0.28)))

    function ensureSelectedVisible(index) {
        if (index < 0 || index >= hostRepeater.count) return
        const item = hostRepeater.itemAt(index)
        if (!item) return
        const mapped = item.mapToItem(canvasColumn, 0, 0)
        const topY = mapped.y
        const bottomY = topY + item.height
        if (topY < canvasScroll.contentY) {
            canvasScroll.contentY = Math.max(0, topY - Commons.Style.space(8))
        } else if (bottomY > canvasScroll.contentY + canvasScroll.height) {
            const maxY = Math.max(0, canvasScroll.contentHeight - canvasScroll.height)
            canvasScroll.contentY = Math.min(maxY, bottomY - canvasScroll.height + Commons.Style.space(8))
        }
    }

    function stepSelection(delta) {
        if (root.primaryHosts.length === 0) return
        let idx = -1
        for (let i = 0; i < root.primaryHosts.length; i++) {
            if (root.primaryHosts[i].id === root.navigation.selectedId) {
                idx = i
                break
            }
        }
        const next = idx < 0 ? 0 : Math.max(0, Math.min(root.primaryHosts.length - 1, idx + delta))
        root.navigation.select(root.primaryHosts[next].id, "host", true)
        Qt.callLater(function() { root.ensureSelectedVisible(next) })
    }

    function activateSelection() {
        if (!root.selectedHost && !root.selectedResolver) {
            root.stepSelection(1)
            return
        }
        if (root.selectedHost) root.navigation.select(root.selectedHost.id, "host")
        root.navigation.inspectorOpen = !root.navigation.inspectorOpen
    }

    implicitHeight: root.store.loaded && (root.allHosts.length > 0 || root.resolvers.length > 0 || root.routes.length > 0)
        ? Commons.Style.space(480)
        : emptyView.implicitHeight

    LanarchyUi.EmptyState {
        id: emptyView
        visible: !root.store.loaded || (root.allHosts.length === 0 && root.resolvers.length === 0 && root.routes.length === 0)
        anchors.centerIn: parent
        width: parent.width
        title: root.strings.t("atlas.emptyTitle", "Listening to your local network")
        detail: root.strings.t("atlas.emptyDetail", "Local interfaces, neighbours, and configured sources will appear here automatically once the collector completes its first pass.")
        actionLabel: root.strings.t("action.refresh", "Refresh now")
        foreground: theme.ink
        secondary: theme.secondary
        accent: theme.accent
        fontFamily: root.fontFamily
        onActionTriggered: root.bridge.requestRefresh()
    }

    Item {
        visible: !emptyView.visible
        anchors.fill: parent

        // Left / primary spatial canvas frame.
        Flickable {
            id: canvasScroll
            anchors.top: parent.top
            anchors.left: parent.left
            width: root.splitLayout ? Math.max(0, parent.width - root.inspectorWidth - Commons.Style.space(24)) : parent.width
            height: !root.inspecting || root.splitLayout ? parent.height : Math.round(parent.height * 0.54)
            contentWidth: width
            contentHeight: canvasColumn.implicitHeight
            clip: true
            boundsBehavior: Flickable.StopAtBounds

            Column {
                id: canvasColumn
                width: canvasScroll.width
                spacing: Commons.Style.space(20)

                // Egress summary line (Gateway / Internet) when present.
                Flow {
                    visible: root.store.gateway !== null || root.store.wan !== null
                    width: parent.width
                    spacing: Commons.Style.space(20)

                    Row {
                        visible: root.store.wan !== null
                        spacing: theme.spacingMd

                        LanarchyUi.StatusMark {
                            anchors.verticalCenter: parent.verticalCenter
                            status: root.store.wan ? String(root.store.wan.status || "unknown") : "unknown"
                            size: Commons.Style.space(8)
                            strings: root.strings
                        }

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            text: root.strings.t("atlas.internetLabel", "Internet")
                            textFormat: Text.PlainText
                            color: theme.ink
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBody
                        }

                        Text {
                            visible: root.store.wan && Format.isValidNumber(root.store.wan.rttMs)
                            anchors.verticalCenter: parent.verticalCenter
                            text: root.store.wan ? Format.formatRtt(root.store.wan.rttMs) : ""
                            textFormat: Text.PlainText
                            color: theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBodySmall
                            font.features: ({ "tnum": 1 })
                        }
                    }

                    Row {
                        visible: root.store.gateway !== null
                        spacing: theme.spacingMd

                        LanarchyUi.StatusMark {
                            anchors.verticalCenter: parent.verticalCenter
                            status: root.store.gateway ? String(root.store.gateway.status || "unknown") : "unknown"
                            size: Commons.Style.space(8)
                            strings: root.strings
                        }

                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            text: root.store.gateway
                                ? String(root.store.gateway.label || root.strings.t("atlas.gatewayLabel", "Gateway"))
                                : ""
                            textFormat: Text.PlainText
                            color: theme.ink
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBody
                            font.bold: true
                        }

                        Text {
                            visible: root.store.gateway && Boolean(root.store.gateway.ip)
                            anchors.verticalCenter: parent.verticalCenter
                            text: root.store.gateway ? String(root.store.gateway.ip || "") : ""
                            textFormat: Text.PlainText
                            color: theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBodySmall
                            font.features: ({ "tnum": 1 })
                        }

                        Text {
                            visible: root.store.gateway && Format.isValidNumber(root.store.gateway.rttMs)
                            anchors.verticalCenter: parent.verticalCenter
                            text: root.store.gateway ? Format.formatRtt(root.store.gateway.rttMs) : ""
                            textFormat: Text.PlainText
                            color: theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBodySmall
                            font.features: ({ "tnum": 1 })
                        }
                    }
                }

                // Primary Hosts lane (content-measured card widths, zero circular binding).
                Column {
                    width: parent.width
                    spacing: theme.spacingMd

                    Ui.PanelSectionHeader {
                        text: root.strings.t("atlas.hostsHeading", "HOSTS")
                        foreground: theme.ink
                        fontFamily: root.fontFamily
                    }

                    Flow {
                        width: parent.width
                        spacing: Commons.Style.space(12)

                        Repeater {
                            id: hostRepeater
                            model: root.primaryHosts

                            delegate: Item {
                                id: nodeDelegate
                                required property var modelData

                                readonly property bool isSelected: root.selectedHost !== null && root.selectedHost.id === modelData.id
                                readonly property string hostLabel: String(modelData.displayName || modelData.id || "")
                                readonly property string subline: {
                                    const bits = []
                                    if (Format.isValidNumber(modelData.rttMs)) bits.push(Format.formatRtt(modelData.rttMs))
                                    if (Format.isValidNumber(modelData.rxBytesPerSec) && modelData.rxBytesPerSec > 0)
                                        bits.push("↓ " + Format.formatBytesPerSec(modelData.rxBytesPerSec))
                                    if (bits.length === 0 && modelData.primaryIp) bits.push(String(modelData.primaryIp))
                                    return bits.join("  ·  ")
                                }

                                TextMetrics {
                                    id: titleMetrics
                                    font.family: root.fontFamily
                                    font.pixelSize: theme.fontBody
                                    font.bold: true
                                    text: nodeDelegate.hostLabel
                                }

                                TextMetrics {
                                    id: subMetrics
                                    font.family: root.fontFamily
                                    font.pixelSize: theme.fontCaption
                                    text: nodeDelegate.subline
                                }

                                readonly property real measuredInnerWidth: Math.max(
                                    titleMetrics.advanceWidth + Commons.Style.space(16),
                                    subMetrics.advanceWidth + Commons.Style.space(14)
                                )
                                readonly property real maxCardW: Math.min(Commons.Style.space(220), Math.max(Commons.Style.space(144), canvasScroll.width))

                                width: Math.max(
                                    Commons.Style.space(144),
                                    Math.min(maxCardW, Math.ceil(measuredInnerWidth) + Commons.Style.space(26))
                                )
                                height: Math.max(Commons.Style.space(52), nodeCol.implicitHeight + Commons.Style.space(16))

                                Rectangle {
                                    anchors.fill: parent
                                    radius: Commons.Style.cornerRadius
                                    color: nodeDelegate.isSelected
                                        ? theme.selectedFill
                                        : (nodeMouse.containsMouse ? theme.hoverFill : "transparent")

                                    Behavior on color {
                                        ColorAnimation {
                                            duration: Commons.Style.duration(120)
                                            easing.type: Easing.Bezier
                                            easing.bezierCurve: Commons.Style.easeOut
                                        }
                                    }
                                }

                                // Restrained left focus rule on selection.
                                Rectangle {
                                    visible: nodeDelegate.isSelected
                                    anchors.left: parent.left
                                    anchors.top: parent.top
                                    anchors.bottom: parent.bottom
                                    anchors.topMargin: theme.spacingSm
                                    anchors.bottomMargin: theme.spacingSm
                                    width: Commons.Style.space(2)
                                    color: theme.accentOnSelected
                                }

                                Column {
                                    id: nodeCol
                                    anchors.left: parent.left
                                    anchors.right: parent.right
                                    anchors.verticalCenter: parent.verticalCenter
                                    anchors.leftMargin: Commons.Style.space(12)
                                    anchors.rightMargin: Commons.Style.space(10)
                                    spacing: theme.spacingXs

                                    Row {
                                        width: parent.width
                                        spacing: theme.spacingMd

                                        LanarchyUi.StatusMark {
                                            anchors.verticalCenter: parent.verticalCenter
                                            status: nodeDelegate.modelData.isNew ? "new" : String(nodeDelegate.modelData.status || "unknown")
                                            selected: nodeDelegate.isSelected
                                            size: Commons.Style.space(7)
                                            strings: root.strings
                                        }

                                        Text {
                                            anchors.verticalCenter: parent.verticalCenter
                                            width: Math.max(0, parent.width - Commons.Style.space(15))
                                            wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                            text: nodeDelegate.hostLabel
                                            textFormat: Text.PlainText
                                            color: nodeDelegate.isSelected ? theme.accentOnSelected : theme.ink
                                            font.family: root.fontFamily
                                            font.pixelSize: theme.fontBody
                                            font.bold: nodeDelegate.isSelected
                                        }
                                    }

                                    Text {
                                        visible: nodeDelegate.subline !== ""
                                        width: parent.width
                                        leftPadding: Commons.Style.space(13)
                                        elide: Text.ElideRight
                                        text: nodeDelegate.subline
                                        textFormat: Text.PlainText
                                        color: nodeDelegate.isSelected ? theme.secondaryOnSelected : theme.secondary
                                        font.family: root.fontFamily
                                        font.pixelSize: theme.fontCaption
                                        font.features: ({ "tnum": 1 })
                                    }
                                }

                                MouseArea {
                                    id: nodeMouse
                                    anchors.fill: parent
                                    hoverEnabled: true
                                    cursorShape: Qt.PointingHandCursor
                                    onClicked: root.navigation.select(nodeDelegate.modelData.id, "host", true)
                                }
                            }
                        }
                    }
                }

                // Collapsed peripheral devices summary row.
                Row {
                    visible: root.peripheralCount > 0
                    spacing: theme.spacingLg

                    Text {
                        anchors.verticalCenter: parent.verticalCenter
                        text: root.strings.tn("atlas.otherDevices", root.peripheralCount, "%1 other observed devices")
                            .arg(Commons.I18n.formatNumber(root.peripheralCount))
                        textFormat: Text.PlainText
                        color: theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBodySmall
                        font.features: ({ "tnum": 1 })
                    }

                    Ui.Button {
                        text: root.strings.t("action.showInLedger", "Show in Hosts & DNS")
                        foreground: theme.ink
                        accent: theme.accent
                        fontFamily: root.fontFamily
                        fontSize: theme.fontBodySmall
                        onClicked: root.navigation.setView("ledger")
                    }
                }

                // Proxy routes lane (when present).
                Column {
                    visible: root.routes.length > 0
                    width: parent.width
                    spacing: theme.spacingMd

                    Ui.PanelSectionHeader {
                        text: root.strings.t("atlas.routesHeading", "PROXY ROUTES")
                        foreground: theme.ink
                        fontFamily: root.fontFamily
                    }

                    Flow {
                        width: parent.width
                        spacing: theme.spacingLg

                        Repeater {
                            model: root.routes.slice(0, 12)

                            delegate: Row {
                                id: routeChip
                                required property var modelData
                                spacing: theme.spacingSm

                                LanarchyUi.StatusMark {
                                    anchors.verticalCenter: parent.verticalCenter
                                    status: String(routeChip.modelData.status || "observed")
                                    size: Commons.Style.space(7)
                                    strings: root.strings
                                }

                                Text {
                                    anchors.verticalCenter: parent.verticalCenter
                                    text: String(routeChip.modelData.label || "")
                                    textFormat: Text.PlainText
                                    color: theme.secondary
                                    font.family: root.fontFamily
                                    font.pixelSize: theme.fontBodySmall
                                }
                            }
                        }
                    }
                }
            }
        }

        // Hairline divider between canvas and inspector rail.
        Rectangle {
            visible: root.splitLayout
            anchors.top: parent.top
            anchors.bottom: parent.bottom
            anchors.right: inspectorRail.left
            anchors.rightMargin: Commons.Style.space(12)
            width: 1
            color: theme.rule
        }

        Ui.PanelSeparator {
            visible: root.inspecting && !root.splitLayout
            anchors.top: canvasScroll.bottom
            anchors.topMargin: theme.spacingLg
            width: parent.width
            foreground: theme.ink
        }

        // Collapsible Inspector Rail.
        Flickable {
            id: inspectorRail
            visible: root.inspecting
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.top: !root.inspecting || root.splitLayout ? parent.top : canvasScroll.bottom
            anchors.topMargin: root.splitLayout ? 0 : Commons.Style.space(16)
            width: root.splitLayout ? root.inspectorWidth : parent.width
            contentWidth: width
            contentHeight: inspectorCol.implicitHeight
            clip: true
            boundsBehavior: Flickable.StopAtBounds

            Column {
                id: inspectorCol
                width: inspectorRail.width
                spacing: theme.spacingXl

                Ui.PanelSectionHeader {
                    text: root.strings.t("atlas.inspectorHeading", "INSPECTOR")
                    foreground: theme.ink
                    fontFamily: root.fontFamily
                }

                // Resolver detail when a resolver chip was selected.
                Column {
                    visible: root.selectedResolver !== null
                    width: parent.width
                    spacing: theme.spacingMd

                    Row {
                        spacing: theme.spacingMd
                        LanarchyUi.StatusMark {
                            anchors.verticalCenter: parent.verticalCenter
                            status: root.selectedResolver ? String(root.selectedResolver.status || "unknown") : "unknown"
                            size: Commons.Style.space(8)
                            strings: root.strings
                        }
                        Text {
                            anchors.verticalCenter: parent.verticalCenter
                            text: root.selectedResolver ? String(root.selectedResolver.name || "") : ""
                            textFormat: Text.PlainText
                            color: theme.ink
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontSubtitle
                            font.bold: true
                        }
                    }

                    Text {
                        visible: root.selectedResolver && Boolean(root.selectedResolver.address)
                        text: root.selectedResolver ? String(root.selectedResolver.address || "") : ""
                        textFormat: Text.PlainText
                        color: theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBody
                        font.features: ({ "tnum": 1 })
                    }

                    Text {
                        visible: root.selectedResolver && Format.isValidNumber(root.selectedResolver.rttMs)
                        text: root.selectedResolver ? Format.formatRtt(root.selectedResolver.rttMs) : ""
                        textFormat: Text.PlainText
                        color: theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBodySmall
                        font.features: ({ "tnum": 1 })
                    }

                    Text {
                        visible: root.selectedResolver && Format.isValidNumber(root.selectedResolver.recordCount)
                        text: root.selectedResolver
                            ? root.strings.tn("resolver.records", Number(root.selectedResolver.recordCount), "%1 records")
                                .arg(Commons.I18n.formatNumber(Number(root.selectedResolver.recordCount)))
                            : ""
                        textFormat: Text.PlainText
                        color: theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBodySmall
                        font.features: ({ "tnum": 1 })
                    }
                }

                // Host detail.
                Column {
                    visible: root.selectedResolver === null && root.selectedHost !== null
                    width: parent.width
                    spacing: theme.spacingLg

                    Column {
                        width: parent.width
                        spacing: theme.spacingXs

                        Row {
                            width: parent.width
                            spacing: theme.spacingMd

                            LanarchyUi.StatusMark {
                                anchors.verticalCenter: parent.verticalCenter
                                status: root.selectedHost ? (root.selectedHost.isNew ? "new" : String(root.selectedHost.status || "unknown")) : "unknown"
                                size: Commons.Style.space(8)
                                strings: root.strings
                            }

                            Text {
                                anchors.verticalCenter: parent.verticalCenter
                                width: Math.max(0, parent.width - Commons.Style.space(18))
                                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                text: root.selectedHost ? String(root.selectedHost.displayName || "") : ""
                                textFormat: Text.PlainText
                                color: theme.ink
                                font.family: root.fontFamily
                                font.pixelSize: theme.fontSubtitle
                                font.bold: true
                            }
                        }

                        Text {
                            visible: root.selectedHost && Boolean(root.selectedHost.primaryIp)
                            text: root.selectedHost ? String(root.selectedHost.primaryIp || "") : ""
                            textFormat: Text.PlainText
                            color: theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBody
                            font.features: ({ "tnum": 1 })
                        }

                        Text {
                            visible: root.selectedHost && Boolean(root.selectedHost.primaryMac)
                            text: root.selectedHost
                                ? (root.selectedHost.vendor
                                    ? (String(root.selectedHost.primaryMac) + "  ·  " + String(root.selectedHost.vendor))
                                    : String(root.selectedHost.primaryMac))
                                : ""
                            textFormat: Text.PlainText
                            color: theme.subtle
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontCaption
                            font.features: ({ "tnum": 1 })
                        }
                    }

                    // Key measurements (RTT, link speed, byte rates kept cleanly distinct).
                    Flow {
                        width: parent.width
                        spacing: Commons.Style.space(12)

                        Text {
                            visible: root.selectedHost && Format.isValidNumber(root.selectedHost.rttMs)
                            text: root.selectedHost ? Format.formatRtt(root.selectedHost.rttMs) : ""
                            textFormat: Text.PlainText
                            color: theme.ink
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBodySmall
                            font.features: ({ "tnum": 1 })
                        }

                        Text {
                            visible: root.selectedHost && Format.isValidNumber(root.selectedHost.linkSpeedMbit)
                            text: root.selectedHost ? Format.formatLinkSpeed(root.selectedHost.linkSpeedMbit) : ""
                            textFormat: Text.PlainText
                            color: theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBodySmall
                            font.features: ({ "tnum": 1 })
                        }

                        Text {
                            visible: root.selectedHost && Format.isValidNumber(root.selectedHost.rxBytesPerSec)
                            text: root.selectedHost ? ("↓ " + Format.formatBytesPerSec(root.selectedHost.rxBytesPerSec)) : ""
                            textFormat: Text.PlainText
                            color: theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBodySmall
                            font.features: ({ "tnum": 1 })
                        }

                        Text {
                            visible: root.selectedHost && Format.isValidNumber(root.selectedHost.txBytesPerSec)
                            text: root.selectedHost ? ("↑ " + Format.formatBytesPerSec(root.selectedHost.txBytesPerSec)) : ""
                            textFormat: Text.PlainText
                            color: theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBodySmall
                            font.features: ({ "tnum": 1 })
                        }
                    }

                    // Associated DNS names.
                    Column {
                        visible: root.selectedHost && ((root.selectedHost.dnsNames && root.selectedHost.dnsNames.length > 0) || root.selectedHostRecords.length > 0)
                        width: parent.width
                        spacing: theme.spacingXs

                        Ui.PanelSectionHeader {
                            text: root.strings.t("ledger.dnsSection", "DNS RECORDS")
                            foreground: theme.ink
                            fontFamily: root.fontFamily
                        }

                        Repeater {
                            model: root.selectedHostRecords.length > 0
                                ? root.selectedHostRecords.slice(0, 6)
                                : (root.selectedHost ? root.selectedHost.dnsNames.slice(0, 6) : [])

                            delegate: Text {
                                required property var modelData
                                width: parent.width
                                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                                text: typeof modelData === "string"
                                    ? modelData
                                    : (String(modelData.owner || "") + "  " + String(modelData.type || "A") + "  " + String(modelData.value || ""))
                                textFormat: Text.PlainText
                                color: theme.secondary
                                font.family: root.fontFamily
                                font.pixelSize: theme.fontBodySmall
                                font.features: ({ "tnum": 1 })
                            }
                        }
                    }

                    // Single-metric RTT chart (only repaints while open and visible).
                    LanarchyUi.HistoryChart {
                        visible: root.selectedHistory !== null && root.selectedHistory.rtt && root.selectedHistory.rtt.length > 0
                        width: parent.width
                        active: root.panelOpen && root.visible
                        metricKind: "rtt"
                        title: root.strings.t("chart.latencyTitle", "Latency · %1h").arg(root.selectedHistory ? root.selectedHistory.windowHours : 24)
                        values: root.selectedHistory ? root.selectedHistory.rtt : []
                        timestamps: root.selectedHistory ? (root.selectedHistory.rttTimestamps || root.selectedHistory.timestamps || []) : []
                        lineColor: theme.ink
                        accentColor: theme.accentText
                        secondaryColor: theme.secondary
                        ruleColor: theme.rule
                        fontFamily: root.fontFamily
                        strings: root.strings
                    }

                    // Contextual quick actions.
                    Flow {
                        width: parent.width
                        spacing: theme.spacingMd

                        Ui.Button {
                            visible: root.selectedHost && Boolean(root.selectedHost.sshTarget)
                            text: root.strings.t("action.ssh", "SSH")
                            bordered: true
                            foreground: theme.ink
                            accent: theme.accent
                            fontFamily: root.fontFamily
                            fontSize: theme.fontBodySmall
                            onClicked: root.bridge.openSsh(root.selectedHost.sshTarget)
                        }

                        Ui.Button {
                            visible: root.selectedHost && Boolean(root.selectedHost.primaryIp)
                            text: root.strings.t("action.copyIp", "Copy IP")
                            bordered: true
                            foreground: theme.ink
                            accent: theme.accent
                            fontFamily: root.fontFamily
                            fontSize: theme.fontBodySmall
                            onClicked: root.bridge.copyText(root.selectedHost.primaryIp, "IP")
                        }

                        Ui.Button {
                            visible: root.selectedHost && root.selectedHost.dnsNames && root.selectedHost.dnsNames.length > 0
                            text: root.strings.t("action.copyDns", "Copy DNS")
                            bordered: true
                            foreground: theme.ink
                            accent: theme.accent
                            fontFamily: root.fontFamily
                            fontSize: theme.fontBodySmall
                            onClicked: root.bridge.copyText(root.selectedHost.dnsNames[0], "DNS")
                        }

                        Ui.Button {
                            readonly property string targetUrl: {
                                if (!root.selectedHost) return ""
                                if (root.selectedHost.httpsUrl) return String(root.selectedHost.httpsUrl)
                                if (root.selectedHostRoutes.length > 0 && root.selectedHostRoutes[0].httpsUrl)
                                    return String(root.selectedHostRoutes[0].httpsUrl)
                                return ""
                            }
                            visible: targetUrl !== ""
                            text: root.strings.t("action.openHttps", "Open HTTPS")
                            bordered: true
                            foreground: theme.ink
                            accent: theme.accent
                            fontFamily: root.fontFamily
                            fontSize: theme.fontBodySmall
                            onClicked: root.bridge.openHttps(targetUrl)
                        }

                        Ui.Button {
                            text: root.strings.t("action.showInLedger", "Show in Hosts & DNS")
                            bordered: true
                            foreground: theme.ink
                            accent: theme.accent
                            fontFamily: root.fontFamily
                            fontSize: theme.fontBodySmall
                            onClicked: if (root.selectedHost) root.navigation.inspectInLedger(root.selectedHost.id, "host")
                        }
                    }
                }

                Text {
                    visible: root.selectedResolver === null && root.selectedHost === null
                    width: parent.width
                    wrapMode: Text.WordWrap
                    text: root.strings.t("atlas.inspectorEmpty", "Select a host, resolver, or route to trace its relationships.")
                    textFormat: Text.PlainText
                    color: theme.secondary
                    font.family: root.fontFamily
                    font.pixelSize: theme.fontBodySmall
                }
            }
        }
    }
}
