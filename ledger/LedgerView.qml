pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi
import "../model" as LanarchyModel
import "../model/Format.js" as Format
import "../model/Search.js" as Search

// Phase 5 live shell for Destination 2 (Hosts & DNS):
// Native Ui.FilterInput + Ui.ButtonGroup category tabs + discriminated tabular
// ledger rendering hosts, DNS discrepancies, dangling records, and routes.
Item {
    id: root

    required property LanarchyModel.SnapshotStore store
    required property LanarchyModel.NavigationState navigation
    required property LanarchyModel.CollectorBridge bridge
    required property Commons.Translations strings
    property bool panelOpen: false
    property string fontFamily: theme.fontFamily

    LanarchyUi.Theme { id: theme }

    readonly property var ledgerEntries: Search.buildLedgerEntries(
        root.store.hosts,
        root.store.records,
        root.store.dnsDiffs,
        root.store.routes,
        root.navigation.filterText,
        root.navigation.filterMode,
        root.store.recordsByHostId,
        root.store.routesByHostId,
        root.store.incidentsBySubjectId,
        root.store.diffsByOwner,
        root.store.resolvers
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

    Binding {
        target: root.navigation
        property: "filterFocused"
        value: filterInput.activeFocus
    }

    function focusFilter() {
        if (root.visible && root.panelOpen) filterInput.forceActiveFocus()
    }

    function stepSelection(delta) {
        if (root.ledgerEntries.length === 0) return
        let idx = -1
        for (let i = 0; i < root.ledgerEntries.length; i++) {
            if (root.ledgerEntries[i].id === root.navigation.selectedId) {
                idx = i
                break
            }
        }
        const next = idx < 0 ? 0 : Math.max(0, Math.min(root.ledgerEntries.length - 1, idx + delta))
        const entry = root.ledgerEntries[next]
        root.navigation.select(entry.id, entry.rowKind, root.navigation.inspectorOpen)
        entryList.positionViewAtIndex(next, ListView.Contain)
    }

    function activateSelection() {
        if (root.ledgerEntries.length === 0) return
        if (!root.ledgerEntries.some(function(row) { return row.id === root.navigation.selectedId })) {
            const first = root.ledgerEntries[0]
            root.navigation.select(first.id, first.rowKind, true)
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

    implicitHeight: Commons.Style.space(480)

    Column {
        anchors.fill: parent
        spacing: theme.spacingLg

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
                anchors.leftMargin: theme.spacingRowPaddingX
                anchors.verticalCenter: parent.verticalCenter
                text: "/"
                textFormat: Text.PlainText
                color: filterInput.activeFocus ? theme.accentText : theme.subtle
                font.family: root.fontFamily
                font.pixelSize: theme.fontBody
                font.bold: true
            }

            Text {
                visible: filterInput.text === ""
                anchors.left: slashPrefix.right
                anchors.leftMargin: theme.spacingLg
                anchors.right: parent.right
                anchors.rightMargin: theme.spacingRowPaddingX
                anchors.verticalCenter: parent.verticalCenter
                text: root.strings.t("ledger.filterPlaceholder", "Filter hosts, addresses, MACs, DNS names, or routes… (/)")
                textFormat: Text.PlainText
                color: theme.subtle
                font.family: root.fontFamily
                font.pixelSize: theme.fontBody
                elide: Text.ElideRight
            }

            Ui.FilterInput {
                id: filterInput
                focus: false
                anchors.left: slashPrefix.right
                anchors.leftMargin: theme.spacingLg
                anchors.right: parent.right
                anchors.rightMargin: theme.spacingRowPaddingX
                anchors.verticalCenter: parent.verticalCenter
                keyHandler: filterKeyHandler
                text: root.navigation.filterText
                color: theme.ink
                font.family: root.fontFamily
                font.pixelSize: theme.fontBody
                onTextEdited: root.navigation.filterText = text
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
            fontSize: theme.fontBodySmall
            focusable: false
            onChanged: function(nextMode) {
                root.navigation.filterMode = nextMode
            }
        }

        // Fixed-column table header (hidden on narrow stacked rows).
        Item {
            visible: !root.compactRow && root.ledgerEntries.length > 0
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
                font.pixelSize: theme.fontCaption
                font.bold: true
            }

            Text {
                id: hdrTx
                visible: root.showRates
                anchors.right: parent.right
                anchors.rightMargin: theme.spacingLg
                anchors.verticalCenter: parent.verticalCenter
                width: parent.rateW
                horizontalAlignment: Text.AlignRight
                text: root.strings.t("ledger.col.tx", "TX")
                textFormat: Text.PlainText
                color: theme.subtle
                font.family: root.fontFamily
                font.pixelSize: theme.fontCaption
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
                font.pixelSize: theme.fontCaption
                font.bold: true
            }

            Text {
                id: hdrRtt
                anchors.right: root.showRates ? hdrRx.left : parent.right
                anchors.rightMargin: root.showRates ? Commons.Style.space(12) : theme.spacingLg
                anchors.verticalCenter: parent.verticalCenter
                width: parent.rttW
                horizontalAlignment: Text.AlignRight
                text: root.strings.t("ledger.col.rtt", "RTT")
                textFormat: Text.PlainText
                color: theme.subtle
                font.family: root.fontFamily
                font.pixelSize: theme.fontCaption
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
                font.pixelSize: theme.fontCaption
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
                font.pixelSize: theme.fontCaption
                font.bold: true
            }
        }

        Ui.PanelSeparator {
            visible: root.ledgerEntries.length > 0
            width: parent.width
            foreground: theme.ink
        }

        // Empty states.
        LanarchyUi.EmptyState {
            visible: root.ledgerEntries.length === 0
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
            id: entryList
            visible: root.ledgerEntries.length > 0
            width: parent.width
            height: Math.max(0, parent.height - y)
            clip: true
            spacing: theme.spacingXxs
            boundsBehavior: Flickable.StopAtBounds
            model: root.ledgerEntries

            delegate: Column {
                id: rowWrapper
                required property var modelData

                readonly property string rowKind: String(modelData.rowKind || "host")
                readonly property var hostObj: modelData.host || null
                readonly property var diffObj: modelData.diff || null
                readonly property var recObj: modelData.record || null
                readonly property var resolverObj: modelData.resolver || null
                readonly property var routeObj: modelData.route || null

                readonly property bool isSelected: root.navigation.selectedId === modelData.id
                readonly property bool expanded: isSelected && root.navigation.inspectorOpen
                readonly property var hostRecords: hostObj ? root.store.recordsForHost(hostObj.id) : []
                readonly property var hostRoutes: hostObj ? root.store.routesForHost(hostObj.id) : []
                readonly property int dnsCount: hostObj
                    ? hostObj.dnsNames.length
                    : 0
                readonly property var hostHistory: hostObj ? root.store.historyFor(hostObj.id) : null

                readonly property string rowStatus: {
                    if (resolverObj) return resolverObj.status
                    if (rowKind === "host" && hostObj) return hostObj.isNew ? "new" : String(hostObj.status || "unknown")
                    if (rowKind === "diff") return "drift"
                    if (rowKind === "record" && recObj) return recObj.dangling ? "degraded" : "observed"
                    if (rowKind === "route" && routeObj) return String(routeObj.status || "observed")
                    return "unknown"
                }

                readonly property string primaryTitle: {
                    if (resolverObj) return resolverObj.name || resolverObj.address || resolverObj.id
                    if (rowKind === "host" && hostObj) return String(hostObj.displayName || hostObj.id || "")
                    if (rowKind === "diff" && diffObj) return String(diffObj.owner || diffObj.id || "")
                    if (rowKind === "record" && recObj) return String(recObj.owner || recObj.id || "")
                    if (rowKind === "route" && routeObj) return String(routeObj.label || routeObj.id || "")
                    return ""
                }

                readonly property string addressColumnText: {
                    if (resolverObj) return resolverObj.address || ""
                    if (rowKind === "host" && hostObj) return String(hostObj.primaryIp || "")
                    if (rowKind === "record" && recObj) return String(recObj.value || "")
                    if (rowKind === "diff" && diffObj) return String(diffObj.kind || "")
                    if (rowKind === "route" && routeObj) {
                        return routeObj.upstreams && routeObj.upstreams.length > 0
                            ? String(routeObj.upstreams[0].dial || "")
                            : ""
                    }
                    return ""
                }

                readonly property string dnsColumnText: {
                    if (resolverObj) return root.strings.t("ledger.resolverBadge", "Resolver")
                    if (rowKind === "host" && hostObj) {
                        return rowWrapper.dnsCount > 0
                            ? root.strings.tn("ledger.dnsCount", rowWrapper.dnsCount, "%1 names")
                                .arg(Commons.I18n.formatNumber(rowWrapper.dnsCount))
                            : ""
                    }
                    if (rowKind === "diff") return root.strings.t("ledger.diffBadge", "DNS diff")
                    if (rowKind === "record" && recObj) {
                        return recObj.dangling
                            ? root.strings.t("ledger.danglingBadge", "No host")
                            : String(recObj.type || "A")
                    }
                    if (rowKind === "route") return root.strings.t("ledger.routeBadge", "Route")
                    return ""
                }

                width: entryList.width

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
                        anchors.topMargin: theme.spacingSm
                        anchors.bottomMargin: theme.spacingSm
                        width: Commons.Style.space(2)
                        color: theme.accentOnSelected
                    }

                    LanarchyUi.StatusMark {
                        id: rowMark
                        selected: rowWrapper.isSelected
                        anchors.left: parent.left
                        anchors.leftMargin: Commons.Style.space(10)
                        anchors.verticalCenter: parent.verticalCenter
                        status: rowWrapper.rowStatus
                        size: Commons.Style.space(8)
                        strings: root.strings
                    }

                    Text {
                        id: txCell
                        visible: !root.compactRow && root.showRates
                        anchors.right: parent.right
                        anchors.rightMargin: theme.spacingLg
                        anchors.verticalCenter: parent.verticalCenter
                        width: Commons.Style.space(92)
                        horizontalAlignment: Text.AlignRight
                        text: rowWrapper.hostObj ? Format.formatBytesPerSec(rowWrapper.hostObj.txBytesPerSec) : ""
                        textFormat: Text.PlainText
                        color: rowWrapper.isSelected ? theme.secondaryOnSelected : theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBodySmall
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
                        text: rowWrapper.hostObj ? Format.formatBytesPerSec(rowWrapper.hostObj.rxBytesPerSec) : ""
                        textFormat: Text.PlainText
                        color: rowWrapper.isSelected ? theme.secondaryOnSelected : theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBodySmall
                        font.features: ({ "tnum": 1 })
                    }

                    Text {
                        id: rttCell
                        anchors.right: (!root.compactRow && root.showRates) ? rxCell.left : parent.right
                        anchors.rightMargin: (!root.compactRow && root.showRates) ? Commons.Style.space(12) : theme.spacingLg
                        anchors.verticalCenter: parent.verticalCenter
                        width: Commons.Style.space(76)
                        horizontalAlignment: Text.AlignRight
                        text: rowWrapper.resolverObj ? Format.formatRtt(rowWrapper.resolverObj.rttMs)
                            : rowWrapper.hostObj ? Format.formatRtt(rowWrapper.hostObj.rttMs) : ""
                        textFormat: Text.PlainText
                        color: rowWrapper.isSelected ? theme.secondaryOnSelected : theme.ink
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBodySmall
                        font.features: ({ "tnum": 1 })
                    }

                    Text {
                        id: dnsCell
                        visible: !root.compactRow
                        anchors.right: rttCell.left
                        anchors.rightMargin: Commons.Style.space(12)
                        anchors.verticalCenter: parent.verticalCenter
                        width: Commons.Style.space(120)
                        elide: Text.ElideRight
                        text: rowWrapper.dnsColumnText
                        textFormat: Text.PlainText
                        color: (rowWrapper.rowKind === "diff"
                            || (rowWrapper.hostObj && rowWrapper.hostObj.hasDrift)
                            || (rowWrapper.recObj && rowWrapper.recObj.dangling))
                            ? (rowWrapper.isSelected ? theme.cautionOnSelected : theme.statusCaution)
                            : (rowWrapper.isSelected ? theme.secondaryOnSelected : theme.secondary)
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBodySmall
                        font.features: ({ "tnum": 1 })
                    }

                    Text {
                        id: addrCell
                        visible: !root.compactRow
                        anchors.right: dnsCell.left
                        anchors.rightMargin: Commons.Style.space(12)
                        anchors.verticalCenter: parent.verticalCenter
                        width: Commons.Style.space(146)
                        elide: Text.ElideRight
                        text: rowWrapper.addressColumnText
                        textFormat: Text.PlainText
                        color: rowWrapper.isSelected ? theme.secondaryOnSelected : theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontBody
                        font.features: ({ "tnum": 1 })
                    }

                    Column {
                        anchors.left: rowMark.right
                        anchors.leftMargin: theme.spacingLg
                        anchors.right: root.compactRow ? rttCell.left : addrCell.left
                        anchors.rightMargin: Commons.Style.space(12)
                        anchors.verticalCenter: parent.verticalCenter
                        spacing: theme.spacingXxs

                        Text {
                            width: parent.width
                            text: rowWrapper.primaryTitle
                            textFormat: Text.PlainText
                            color: rowWrapper.isSelected ? theme.accentOnSelected : theme.ink
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBody
                            font.bold: rowWrapper.isSelected
                            elide: Text.ElideRight
                        }

                        Text {
                            visible: root.compactRow && rowWrapper.addressColumnText !== ""
                            width: parent.width
                            elide: Text.ElideRight
                            text: rowWrapper.addressColumnText
                            textFormat: Text.PlainText
                            color: rowWrapper.isSelected ? theme.secondaryOnSelected : theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontCaption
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
                                root.navigation.select(rowWrapper.modelData.id, rowWrapper.rowKind, true)
                            }
                        }
                    }
                }

                // Inline expandable drawer (supports hosts, DNS diffs, records, and routes).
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
                        spacing: theme.spacingLg

                        Text {
                            visible: rowWrapper.resolverObj !== null
                            width: parent.width
                            wrapMode: Text.Wrap
                            text: rowWrapper.resolverObj ? [rowWrapper.resolverObj.address,
                                rowWrapper.resolverObj.sourceId, rowWrapper.resolverObj.rawStatus].filter(Boolean).join(" · ") : ""
                            textFormat: Text.PlainText
                            color: theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBodySmall
                        }

                        // DNS discrepancy summary drawer.
                        Column {
                            visible: rowWrapper.rowKind === "diff" && rowWrapper.diffObj !== null
                            width: parent.width
                            spacing: theme.spacingSm

                            Text {
                                width: parent.width
                                wrapMode: Text.WordWrap
                                text: rowWrapper.diffObj ? String(rowWrapper.diffObj.summary || rowWrapper.diffObj.kind || "") : ""
                                textFormat: Text.PlainText
                                color: theme.statusCaution
                                font.family: root.fontFamily
                                font.pixelSize: theme.fontBodySmall
                            }

                            Flow {
                                width: parent.width
                                spacing: theme.spacingMd

                                Ui.Button {
                                    visible: rowWrapper.diffObj && Boolean(rowWrapper.diffObj.owner)
                                    text: root.strings.t("action.copyDns", "Copy DNS")
                                    bordered: true
                                    foreground: theme.ink
                                    accent: theme.accent
                                    fontFamily: root.fontFamily
                                    fontSize: theme.fontBodySmall
                                    onClicked: root.bridge.copyText(rowWrapper.diffObj.owner, "DNS")
                                }
                            }
                        }

                        // Standalone DNS record drawer.
                        Column {
                            visible: rowWrapper.rowKind === "record" && rowWrapper.recObj !== null
                            width: parent.width
                            spacing: theme.spacingSm

                            Text {
                                width: parent.width
                                wrapMode: Text.WordWrap
                                text: rowWrapper.recObj
                                    ? (String(rowWrapper.recObj.type || "A") + "  →  " + String(rowWrapper.recObj.value || "") + "  (" + String(rowWrapper.recObj.sourceId || rowWrapper.recObj.origin || "") + ")")
                                    : ""
                                textFormat: Text.PlainText
                                color: theme.secondary
                                font.family: root.fontFamily
                                font.pixelSize: theme.fontBodySmall
                                font.features: ({ "tnum": 1 })
                            }
                        }

                        // Route drawer.
                        Column {
                            visible: rowWrapper.rowKind === "route" && rowWrapper.routeObj !== null
                            width: parent.width
                            spacing: theme.spacingSm

                            Text {
                                width: parent.width
                                wrapMode: Text.Wrap
                                textFormat: Text.PlainText
                                text: rowWrapper.routeObj ? String(rowWrapper.routeObj.unresolved
                                    || (rowWrapper.routeObj.hostPatterns || []).join(", ") || rowWrapper.primaryTitle) : ""
                                color: theme.secondary
                                font.family: root.fontFamily
                                font.pixelSize: theme.fontBodySmall
                            }

                            Ui.Button {
                                visible: rowWrapper.routeObj && Boolean(rowWrapper.routeObj.httpsUrl)
                                text: root.strings.t("action.openHttps", "Open HTTPS")
                                bordered: true
                                foreground: theme.ink
                                accent: theme.accent
                                fontFamily: root.fontFamily
                                fontSize: theme.fontBodySmall
                                onClicked: root.bridge.openHttps(rowWrapper.routeObj.httpsUrl)
                            }
                        }

                        // Host drawer.
                        Column {
                            visible: rowWrapper.rowKind === "host" && rowWrapper.hostObj !== null
                            width: parent.width
                            spacing: theme.spacingLg

                            Flow {
                                width: parent.width
                                spacing: Commons.Style.space(16)

                                Text {
                                    visible: rowWrapper.hostObj && Boolean(rowWrapper.hostObj.primaryIp)
                                    text: rowWrapper.hostObj ? String(rowWrapper.hostObj.primaryIp || "") : ""
                                    textFormat: Text.PlainText
                                    color: theme.ink
                                    font.family: root.fontFamily
                                    font.pixelSize: theme.fontBodySmall
                                    font.features: ({ "tnum": 1 })
                                }

                                Text {
                                    visible: rowWrapper.hostObj && Boolean(rowWrapper.hostObj.primaryMac)
                                    text: rowWrapper.hostObj ? String(rowWrapper.hostObj.primaryMac || "") : ""
                                    textFormat: Text.PlainText
                                    color: theme.secondary
                                    font.family: root.fontFamily
                                    font.pixelSize: theme.fontBodySmall
                                    font.features: ({ "tnum": 1 })
                                }

                                Text {
                                    visible: rowWrapper.hostObj && Format.isValidNumber(rowWrapper.hostObj.linkSpeedMbit)
                                    text: rowWrapper.hostObj ? Format.formatLinkSpeed(rowWrapper.hostObj.linkSpeedMbit) : ""
                                    textFormat: Text.PlainText
                                    color: theme.secondary
                                    font.family: root.fontFamily
                                    font.pixelSize: theme.fontBodySmall
                                    font.features: ({ "tnum": 1 })
                                }
                            }

                            LanarchyUi.HistoryChart {
                                visible: rowWrapper.expanded && rowWrapper.hostHistory !== null && rowWrapper.hostHistory.rtt && rowWrapper.hostHistory.rtt.length > 0
                                width: Math.min(parent.width, Commons.Style.space(420))
                                active: root.panelOpen && root.visible && rowWrapper.expanded
                                metricKind: "rtt"
                                title: root.strings.t("chart.latencyTitle", "Latency · %1h").arg(rowWrapper.hostHistory ? rowWrapper.hostHistory.windowHours : 24)
                                values: rowWrapper.hostHistory ? rowWrapper.hostHistory.rtt : []
                                timestamps: rowWrapper.hostHistory ? (rowWrapper.hostHistory.rttTimestamps || rowWrapper.hostHistory.timestamps || []) : []
                                lineColor: theme.ink
                                accentColor: theme.accentText
                                secondaryColor: theme.secondary
                                ruleColor: theme.rule
                                fontFamily: root.fontFamily
                                strings: root.strings
                            }

                            Flow {
                                width: parent.width
                                spacing: theme.spacingMd

                                Ui.Button {
                                    visible: rowWrapper.hostObj && Boolean(rowWrapper.hostObj.sshTarget)
                                    text: root.strings.t("action.ssh", "SSH")
                                    bordered: true
                                    foreground: theme.ink
                                    accent: theme.accent
                                    fontFamily: root.fontFamily
                                    fontSize: theme.fontBodySmall
                                    onClicked: root.bridge.openSsh(rowWrapper.hostObj.sshTarget)
                                }

                                Ui.Button {
                                    visible: rowWrapper.hostObj && Boolean(rowWrapper.hostObj.primaryIp)
                                    text: root.strings.t("action.copyIp", "Copy IP")
                                    bordered: true
                                    foreground: theme.ink
                                    accent: theme.accent
                                    fontFamily: root.fontFamily
                                    fontSize: theme.fontBodySmall
                                    onClicked: root.bridge.copyText(rowWrapper.hostObj.primaryIp, "IP")
                                }

                                Ui.Button {
                                    visible: rowWrapper.hostObj && rowWrapper.hostObj.dnsNames && rowWrapper.hostObj.dnsNames.length > 0
                                    text: root.strings.t("action.copyDns", "Copy DNS")
                                    bordered: true
                                    foreground: theme.ink
                                    accent: theme.accent
                                    fontFamily: root.fontFamily
                                    fontSize: theme.fontBodySmall
                                    onClicked: root.bridge.copyText(rowWrapper.hostObj.dnsNames[0], "DNS")
                                }

                                Ui.Button {
                                    readonly property string targetUrl: {
                                        if (!rowWrapper.hostObj) return ""
                                        if (rowWrapper.hostObj.httpsUrl) return String(rowWrapper.hostObj.httpsUrl)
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
                                    fontSize: theme.fontBodySmall
                                    onClicked: root.bridge.openHttps(targetUrl)
                                }

                                Ui.Button {
                                    text: root.strings.t("action.showInAtlas", "Show in Atlas")
                                    bordered: true
                                    foreground: theme.ink
                                    accent: theme.accent
                                    fontFamily: root.fontFamily
                                    fontSize: theme.fontBodySmall
                                    onClicked: if (rowWrapper.hostObj) root.navigation.inspectInAtlas(rowWrapper.hostObj.id, "host")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
