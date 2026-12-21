pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi
import "../model" as LanarchyModel
import "../model/Format.js" as Format
import "../model/Search.js" as Search

// Phase 5 live shell for Destination 2 (Hosts & DNS):
// Native Ui.FilterInput + Ui.ButtonGroup category tabs + aligned tabular live
// host rows + inline expandable detail drawer, ready for Phase 6 expansion.
Item {
    id: root

    required property LanarchyModel.SnapshotStore store
    required property LanarchyModel.NavigationState navigation
    required property LanarchyModel.CollectorBridge bridge
    required property Commons.Translations strings
    property bool panelOpen: false
    property string fontFamily: Commons.Style.font.family

    LanarchyUi.Theme { id: theme }

    readonly property var filteredHosts: Search.filterHosts(
        root.store.hosts,
        root.navigation.filterText,
        root.navigation.filterMode,
        root.store.recordsByHostId,
        root.store.routesByHostId
    )

    readonly property var filterOptions: [
        { value: "all", label: root.strings.t("ledger.filter.all", "All") },
        { value: "attention", label: root.strings.t("ledger.filter.attention", "Attention") },
        { value: "hosts", label: root.strings.t("ledger.filter.hosts", "Hosts") },
        { value: "dns", label: root.strings.t("ledger.filter.dns", "DNS") },
        { value: "routes", label: root.strings.t("ledger.filter.routes", "Routes") },
        { value: "new", label: root.strings.t("ledger.filter.new", "New") }
    ]

    readonly property bool showRates: root.width >= Commons.Style.space(860)
    readonly property bool compactRow: root.width < Commons.Style.space(640)

    function focusFilter() {
        filterInput.forceActiveFocus()
    }

    function stepSelection(delta) {
        if (root.filteredHosts.length === 0) return
        let idx = -1
        for (let i = 0; i < root.filteredHosts.length; i++) {
            if (root.filteredHosts[i].id === root.navigation.selectedId) {
                idx = i
                break
            }
        }
        const next = idx < 0 ? 0 : Math.max(0, Math.min(root.filteredHosts.length - 1, idx + delta))
        root.navigation.select(root.filteredHosts[next].id, "host", root.navigation.inspectorOpen)
        hostList.positionViewAtIndex(next, ListView.Contain)
    }

    function activateSelection() {
        if (root.filteredHosts.length === 0) return
        if (!root.navigation.selectedId) {
            root.navigation.select(root.filteredHosts[0].id, "host", true)
            return
        }
        root.navigation.inspectorOpen = !root.navigation.inspectorOpen
    }

    Connections {
        target: root.navigation
        function onFocusFilterRequested() {
            if (root.navigation.activeView === "ledger") {
                Qt.callLater(root.focusFilter)
            }
        }
    }

    implicitHeight: Commons.Style.space(520)

    Column {
        anchors.fill: parent
        spacing: Commons.Style.spacing.lg

        // Filter bar: native Ui.FilterInput inside subtle BorderSurface.
        Ui.BorderSurface {
            width: parent.width
            height: Commons.Style.space(34)
            color: theme.subtleSurface
            borderSpec: Commons.Border.controlSpec(
                filterInput.activeFocus ? "focus" : "normal",
                theme.ink,
                theme.accent,
                theme.statusDown
            )
            radius: Commons.Style.cornerRadius

            Item {
                id: filterKeyHandler
                Keys.onPressed: function(event) {
                    if (event.key === Qt.Key_Escape) {
                        root.navigation.back()
                        event.accepted = true
                    } else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                        root.navigation.filterFocused = false
                        root.navigation.restorePanelFocusRequested()
                        event.accepted = true
                    } else if (event.key === Qt.Key_Down) {
                        root.stepSelection(1)
                        event.accepted = true
                    } else if (event.key === Qt.Key_Up) {
                        root.stepSelection(-1)
                        event.accepted = true
                    }
                }
            }

            Text {
                id: slashPrefix
                anchors.left: parent.left
                anchors.leftMargin: Commons.Style.spacing.rowPaddingX
                anchors.verticalCenter: parent.verticalCenter
                text: "/"
                textFormat: Text.PlainText
                color: filterInput.activeFocus ? theme.accent : theme.subtle
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.body
                font.bold: true
            }

            Text {
                visible: filterInput.text === ""
                anchors.left: slashPrefix.right
                anchors.leftMargin: Commons.Style.spacing.lg
                anchors.right: parent.right
                anchors.rightMargin: Commons.Style.spacing.rowPaddingX
                anchors.verticalCenter: parent.verticalCenter
                text: root.strings.t("ledger.filterPlaceholder", "Filter hosts, addresses, MACs, DNS names, or routes… (/)")
                textFormat: Text.PlainText
                color: theme.subtle
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.body
                elide: Text.ElideRight
            }

            Ui.FilterInput {
                id: filterInput
                anchors.left: slashPrefix.right
                anchors.leftMargin: Commons.Style.spacing.lg
                anchors.right: parent.right
                anchors.rightMargin: Commons.Style.spacing.rowPaddingX
                anchors.verticalCenter: parent.verticalCenter
                keyHandler: filterKeyHandler
                text: root.navigation.filterText
                color: theme.ink
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.body
                onTextEdited: root.navigation.filterText = text
                onActiveFocusChanged: root.navigation.filterFocused = activeFocus
            }
        }

        // Category pills using native Ui.ButtonGroup.
        Ui.ButtonGroup {
            options: root.filterOptions
            value: root.navigation.filterMode
            foreground: theme.ink
            background: "transparent"
            accent: theme.accent
            fontFamily: root.fontFamily
            fontSize: Commons.Style.font.bodySmall
            focusable: false
            onChanged: function(nextMode) {
                root.navigation.filterMode = nextMode
            }
        }

        // Fixed-column table header (hidden on narrow stacked rows).
        Item {
            visible: !root.compactRow && root.filteredHosts.length > 0
            width: parent.width
            height: Commons.Style.space(22)

            readonly property real rttW: Commons.Style.space(76)
            readonly property real rateW: root.showRates ? Commons.Style.space(92) : 0
            readonly property real dnsW: Commons.Style.space(120)
            readonly property real addrW: Commons.Style.space(146)

            Text {
                anchors.left: parent.left
                anchors.leftMargin: Commons.Style.space(28)
                anchors.verticalCenter: parent.verticalCenter
                text: root.strings.t("ledger.col.host", "HOST")
                textFormat: Text.PlainText
                color: theme.subtle
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.caption
                font.bold: true
            }

            Text {
                id: hdrTx
                visible: root.showRates
                anchors.right: parent.right
                anchors.rightMargin: Commons.Style.spacing.lg
                anchors.verticalCenter: parent.verticalCenter
                width: parent.rateW
                horizontalAlignment: Text.AlignRight
                text: root.strings.t("ledger.col.tx", "TX")
                textFormat: Text.PlainText
                color: theme.subtle
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.caption
                font.bold: true
            }

            Text {
                id: hdrRx
                visible: root.showRates
                anchors.right: hdrTx.left
                anchors.rightMargin: Commons.Style.space(12)
                anchors.verticalCenter: parent.verticalCenter
                width: parent.rateW
                horizontalAlignment: Text.AlignRight
                text: root.strings.t("ledger.col.rx", "RX")
                textFormat: Text.PlainText
                color: theme.subtle
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.caption
                font.bold: true
            }

            Text {
                id: hdrRtt
                anchors.right: root.showRates ? hdrRx.left : parent.right
                anchors.rightMargin: root.showRates ? Commons.Style.space(12) : Commons.Style.spacing.lg
                anchors.verticalCenter: parent.verticalCenter
                width: parent.rttW
                horizontalAlignment: Text.AlignRight
                text: root.strings.t("ledger.col.rtt", "RTT")
                textFormat: Text.PlainText
                color: theme.subtle
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.caption
                font.bold: true
            }

            Text {
                id: hdrDns
                anchors.right: hdrRtt.left
                anchors.rightMargin: Commons.Style.space(12)
                anchors.verticalCenter: parent.verticalCenter
                width: parent.dnsW
                horizontalAlignment: Text.AlignLeft
                text: root.strings.t("ledger.col.dns", "DNS")
                textFormat: Text.PlainText
                color: theme.subtle
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.caption
                font.bold: true
            }

            Text {
                anchors.right: hdrDns.left
                anchors.rightMargin: Commons.Style.space(12)
                anchors.verticalCenter: parent.verticalCenter
                width: parent.addrW
                horizontalAlignment: Text.AlignLeft
                text: root.strings.t("ledger.col.address", "ADDRESS")
                textFormat: Text.PlainText
                color: theme.subtle
                font.family: root.fontFamily
                font.pixelSize: Commons.Style.font.caption
                font.bold: true
            }
        }

        Ui.PanelSeparator {
            visible: root.filteredHosts.length > 0
            width: parent.width
            foreground: theme.ink
        }

        // Empty states.
        LanarchyUi.EmptyState {
            visible: root.filteredHosts.length === 0
            width: parent.width
            title: root.navigation.filterText !== "" || root.navigation.filterMode !== "all"
                ? root.strings.t("ledger.emptyFilterTitle", "No matching records")
                : root.strings.t("ledger.emptyTitle", "No hosts observed yet")
            detail: root.navigation.filterText !== "" || root.navigation.filterMode !== "all"
                ? root.strings.t("ledger.emptyFilterDetail", "Clear the filter or switch categories to see the rest of your network.")
                : root.strings.t("ledger.emptyDetail", "Start or refresh the local collector to populate hosts, addresses, and local DNS records.")
            actionLabel: root.navigation.filterText !== "" || root.navigation.filterMode !== "all"
                ? root.strings.t("action.clearFilter", "Clear filter")
                : root.strings.t("action.refresh", "Refresh now")
            foreground: theme.ink
            secondary: theme.secondary
            accent: theme.accent
            fontFamily: root.fontFamily
            onActionTriggered: {
                if (root.navigation.filterText !== "" || root.navigation.filterMode !== "all") {
                    root.navigation.filterMode = "all"
                    root.navigation.clearFilter()
                } else {
                    root.bridge.requestRefresh()
                }
            }
        }

        // Virtualised tabular ledger list with single inline expandable drawer.
        ListView {
            id: hostList
            visible: root.filteredHosts.length > 0
            width: parent.width
            height: Math.max(Commons.Style.space(180), parent.height - y)
            clip: true
            spacing: Commons.Style.spacing.xxs
            boundsBehavior: Flickable.StopAtBounds
            model: root.filteredHosts

            delegate: Column {
                id: rowWrapper
                required property var modelData

                readonly property bool isSelected: root.navigation.selectedId === modelData.id
                readonly property bool expanded: isSelected && root.navigation.inspectorOpen
                readonly property var hostRecords: root.store.recordsForHost(modelData.id)
                readonly property var hostRoutes: root.store.routesForHost(modelData.id)
                readonly property int dnsCount: Math.max(hostRecords.length, modelData.dnsNames ? modelData.dnsNames.length : 0)
                readonly property var hostHistory: root.store.historyFor(modelData.id)

                width: hostList.width

                Rectangle {
                    id: rowSurface
                    width: parent.width
                    height: root.compactRow ? Commons.Style.space(48) : Commons.Style.space(36)
                    radius: Commons.Style.cornerRadius
                    color: rowWrapper.isSelected
                        ? theme.selectedFill
                        : (rowMouse.containsMouse ? theme.hoverFill : "transparent")

                    Behavior on color {
                        ColorAnimation {
                            duration: Commons.Style.duration(120)
                            easing.type: Easing.Bezier
                            easing.bezierCurve: Commons.Style.easeOut
                        }
                    }

                    Rectangle {
                        visible: rowWrapper.isSelected
                        anchors.left: parent.left
                        anchors.top: parent.top
                        anchors.bottom: parent.bottom
                        anchors.topMargin: Commons.Style.spacing.sm
                        anchors.bottomMargin: Commons.Style.spacing.sm
                        width: Commons.Style.space(2)
                        color: theme.accent
                    }

                    LanarchyUi.StatusMark {
                        id: rowMark
                        anchors.left: parent.left
                        anchors.leftMargin: Commons.Style.space(10)
                        anchors.verticalCenter: parent.verticalCenter
                        status: rowWrapper.modelData.isNew ? "new" : String(rowWrapper.modelData.status || "unknown")
                        size: Commons.Style.space(8)
                        paperColor: theme.paper
                        inkColor: theme.ink
                        accentColor: theme.accent
                    }

                    Text {
                        id: txCell
                        visible: !root.compactRow && root.showRates
                        anchors.right: parent.right
                        anchors.rightMargin: Commons.Style.spacing.lg
                        anchors.verticalCenter: parent.verticalCenter
                        width: Commons.Style.space(92)
                        horizontalAlignment: Text.AlignRight
                        text: Format.formatBytesPerSec(rowWrapper.modelData.txBytesPerSec)
                        textFormat: Text.PlainText
                        color: theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: Commons.Style.font.bodySmall
                        font.features: ({ "tnum": 1 })
                    }

                    Text {
                        id: rxCell
                        visible: !root.compactRow && root.showRates
                        anchors.right: txCell.left
                        anchors.rightMargin: Commons.Style.space(12)
                        anchors.verticalCenter: parent.verticalCenter
                        width: Commons.Style.space(92)
                        horizontalAlignment: Text.AlignRight
                        text: Format.formatBytesPerSec(rowWrapper.modelData.rxBytesPerSec)
                        textFormat: Text.PlainText
                        color: theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: Commons.Style.font.bodySmall
                        font.features: ({ "tnum": 1 })
                    }

                    Text {
                        id: rttCell
                        anchors.right: (!root.compactRow && root.showRates) ? rxCell.left : parent.right
                        anchors.rightMargin: (!root.compactRow && root.showRates) ? Commons.Style.space(12) : Commons.Style.spacing.lg
                        anchors.verticalCenter: parent.verticalCenter
                        width: Commons.Style.space(76)
                        horizontalAlignment: Text.AlignRight
                        text: Format.formatRtt(rowWrapper.modelData.rttMs)
                        textFormat: Text.PlainText
                        color: theme.ink
                        font.family: root.fontFamily
                        font.pixelSize: Commons.Style.font.bodySmall
                        font.features: ({ "tnum": 1 })
                    }

                    Text {
                        id: dnsCell
                        visible: !root.compactRow
                        anchors.right: rttCell.left
                        anchors.rightMargin: Commons.Style.space(12)
                        anchors.verticalCenter: parent.verticalCenter
                        width: Commons.Style.space(120)
                        text: rowWrapper.dnsCount > 0
                            ? root.strings.tn("ledger.dnsCount", rowWrapper.dnsCount, "%1 names")
                                .arg(Commons.I18n.formatNumber(rowWrapper.dnsCount))
                            : ""
                        textFormat: Text.PlainText
                        color: rowWrapper.modelData.hasDrift ? theme.statusCaution : theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: Commons.Style.font.bodySmall
                        font.features: ({ "tnum": 1 })
                    }

                    Text {
                        id: addrCell
                        visible: !root.compactRow
                        anchors.right: dnsCell.left
                        anchors.rightMargin: Commons.Style.space(12)
                        anchors.verticalCenter: parent.verticalCenter
                        width: Commons.Style.space(146)
                        text: String(rowWrapper.modelData.primaryIp || "")
                        textFormat: Text.PlainText
                        color: theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: Commons.Style.font.body
                        font.features: ({ "tnum": 1 })
                    }

                    Column {
                        anchors.left: rowMark.right
                        anchors.leftMargin: Commons.Style.spacing.lg
                        anchors.right: root.compactRow ? rttCell.left : addrCell.left
                        anchors.rightMargin: Commons.Style.space(12)
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: Commons.Style.spacing.xxs

                        Text {
                            width: parent.width
                            text: String(rowWrapper.modelData.displayName || rowWrapper.modelData.id || "")
                            textFormat: Text.PlainText
                            color: rowWrapper.isSelected ? theme.accent : theme.ink
                            font.family: root.fontFamily
                            font.pixelSize: Commons.Style.font.body
                            font.bold: rowWrapper.isSelected
                            elide: Text.ElideRight
                        }

                        Text {
                            visible: root.compactRow && Boolean(rowWrapper.modelData.primaryIp)
                            width: parent.width
                            text: String(rowWrapper.modelData.primaryIp || "")
                            textFormat: Text.PlainText
                            color: theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: Commons.Style.font.caption
                            font.features: ({ "tnum": 1 })
                        }
                    }

                    MouseArea {
                        id: rowMouse
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: {
                            if (rowWrapper.isSelected) {
                                root.navigation.inspectorOpen = !root.navigation.inspectorOpen
                            } else {
                                root.navigation.select(rowWrapper.modelData.id, "host", true)
                            }
                        }
                    }
                }

                // Inline expandable drawer (only one open at a time).
                Rectangle {
                    visible: rowWrapper.expanded
                    width: parent.width
                    height: visible ? (drawerCol.implicitHeight + Commons.Style.space(24)) : 0
                    color: theme.subtleSurface
                    radius: Commons.Style.cornerRadius

                    Column {
                        id: drawerCol
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.top: parent.top
                        anchors.margins: Commons.Style.space(12)
                        anchors.leftMargin: Commons.Style.space(28)
                        spacing: Commons.Style.spacing.lg

                        Flow {
                            width: parent.width
                            spacing: Commons.Style.space(16)

                            Text {
                                visible: Boolean(rowWrapper.modelData.primaryIp)
                                text: String(rowWrapper.modelData.primaryIp || "")
                                textFormat: Text.PlainText
                                color: theme.ink
                                font.family: root.fontFamily
                                font.pixelSize: Commons.Style.font.bodySmall
                                font.features: ({ "tnum": 1 })
                            }

                            Text {
                                visible: Boolean(rowWrapper.modelData.primaryMac)
                                text: String(rowWrapper.modelData.primaryMac || "")
                                textFormat: Text.PlainText
                                color: theme.secondary
                                font.family: root.fontFamily
                                font.pixelSize: Commons.Style.font.bodySmall
                                font.features: ({ "tnum": 1 })
                            }

                            Text {
                                visible: Format.isValidNumber(rowWrapper.modelData.linkSpeedMbit)
                                text: Format.formatLinkSpeed(rowWrapper.modelData.linkSpeedMbit)
                                textFormat: Text.PlainText
                                color: theme.secondary
                                font.family: root.fontFamily
                                font.pixelSize: Commons.Style.font.bodySmall
                                font.features: ({ "tnum": 1 })
                            }
                        }

                        LanarchyUi.HistoryChart {
                            visible: rowWrapper.expanded && rowWrapper.hostHistory !== null && rowWrapper.hostHistory.rtt && rowWrapper.hostHistory.rtt.length > 0
                            width: Math.min(parent.width, Commons.Style.space(420))
                            active: root.panelOpen && root.visible && rowWrapper.expanded
                            metricKind: "rtt"
                            title: root.strings.t("chart.latencyTitle", "Latency · 24h")
                            values: rowWrapper.hostHistory ? rowWrapper.hostHistory.rtt : []
                            timestamps: rowWrapper.hostHistory ? rowWrapper.hostHistory.timestamps : []
                            lineColor: theme.ink
                            accentColor: theme.accent
                            secondaryColor: theme.secondary
                            ruleColor: theme.rule
                            fontFamily: root.fontFamily
                            strings: root.strings
                        }

                        Flow {
                            width: parent.width
                            spacing: Commons.Style.spacing.md

                            Ui.Button {
                                visible: Boolean(rowWrapper.modelData.sshTarget)
                                text: root.strings.t("action.ssh", "SSH")
                                bordered: true
                                foreground: theme.ink
                                accent: theme.accent
                                fontFamily: root.fontFamily
                                fontSize: Commons.Style.font.bodySmall
                                onClicked: root.bridge.openSsh(rowWrapper.modelData.sshTarget)
                            }

                            Ui.Button {
                                visible: Boolean(rowWrapper.modelData.primaryIp)
                                text: root.strings.t("action.copyIp", "Copy IP")
                                bordered: true
                                foreground: theme.ink
                                accent: theme.accent
                                fontFamily: root.fontFamily
                                fontSize: Commons.Style.font.bodySmall
                                onClicked: root.bridge.copyText(rowWrapper.modelData.primaryIp, "IP")
                            }

                            Ui.Button {
                                visible: rowWrapper.modelData.dnsNames && rowWrapper.modelData.dnsNames.length > 0
                                text: root.strings.t("action.copyDns", "Copy DNS")
                                bordered: true
                                foreground: theme.ink
                                accent: theme.accent
                                fontFamily: root.fontFamily
                                fontSize: Commons.Style.font.bodySmall
                                onClicked: root.bridge.copyText(rowWrapper.modelData.dnsNames[0], "DNS")
                            }

                            Ui.Button {
                                readonly property string targetUrl: {
                                    if (rowWrapper.modelData.httpsUrl) return String(rowWrapper.modelData.httpsUrl)
                                    if (rowWrapper.hostRoutes.length > 0 && rowWrapper.hostRoutes[0].httpsUrl)
                                        return String(rowWrapper.hostRoutes[0].httpsUrl)
                                    return ""
                                }
                                visible: targetUrl !== ""
                                text: root.strings.t("action.openHttps", "Open HTTPS")
                                bordered: true
                                foreground: theme.ink
                                accent: theme.accent
                                fontFamily: root.fontFamily
                                fontSize: Commons.Style.font.bodySmall
                                onClicked: root.bridge.openHttps(targetUrl)
                            }

                            Ui.Button {
                                text: root.strings.t("action.showInAtlas", "Show in Atlas")
                                bordered: true
                                foreground: theme.ink
                                accent: theme.accent
                                fontFamily: root.fontFamily
                                fontSize: Commons.Style.font.bodySmall
                                onClicked: root.navigation.inspectInAtlas(rowWrapper.modelData.id, "host")
                            }
                        }
                    }
                }
            }
        }
    }
}
