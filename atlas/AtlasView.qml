pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls
import QtQuick.Shapes
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi
import "../model" as LanarchyModel
import "../inspector" as Inspector
import "Layout.js" as Spatial
import "Routing.js" as Routing

Item {
    id: root

    required property LanarchyModel.SnapshotStore store
    required property LanarchyModel.NavigationState navigation
    required property LanarchyModel.CollectorBridge bridge
    required property Commons.Translations strings
    property bool panelOpen: false
    property string fontFamily: theme.fontFamily

    LanarchyUi.Theme { id: theme }

    objectName: "spatialAtlas"
    property bool expanded: false
    property string hoveredId: ""
    property bool autoFit: true
    property real manualZoom: 1.0
    property real flowPhase: 0

    // Derive rail visibility from navigation state (not root.current/plan) to
    // prevent a binding cycle between availableCanvasWidth, plan, and current.
    readonly property bool railOpen: navigation.inspectorOpen
        && navigation.selectedId !== ""
        && navigation.selectedKind !== "group"
        && navigation.selectedKind !== "external-slot"
    readonly property real railWidth: root.split ? Math.max(300, Math.round(root.width * 0.30)) : root.width
    readonly property real availableCanvasWidth: Math.max(
        320,
        root.railOpen && root.split ? root.width - root.railWidth - 28 : root.width
    )
    readonly property real availableCanvasHeight: Math.max(
        180,
        (root.height - canvas.y - (legendStrip.visible ? legendStrip.implicitHeight + 6 : 0))
            * (root.railOpen && !root.split ? 0.52 : 1)
    )

    onPlanChanged: hoveredId = ""
    onVisibleChanged: if (!visible) hoveredId = ""
    onCurrentChanged: if (rail) rail.contentY = 0

    // Silky 60fps vsync-locked water-flow phase — runs ONLY while the panel is
    // open and visible (zero idle CPU when closed).
    FrameAnimation {
        id: flowClock
        running: root.visible && root.panelOpen && !root.empty
        onTriggered: {
            root.flowPhase = (root.flowPhase + frameTime * 0.36) % 1.0
        }
    }

    readonly property var diffs: store.dnsDiffs.filter(d => d.kind !== "agree")
    ResolverInstrument {
        id: instrument
        strings: root.strings
        resolvers: root.store.resolvers
        agree: root.store.summary.agreedOwnerCount || 0
        differ: root.diffs.length
    }
    FontMetrics {
        id: metrics
        font.family: root.fontFamily
        font.bold: true
        font.pixelSize: theme.fontBody
    }
    readonly property var plan: Spatial.layout(
        store,
        t => metrics.advanceWidth(t),
        {
            gateway: strings.t("atlas.gatewayLabel", "Gateway"),
            edge: strings.t("atlas.edge", "External edge"),
            edgeTag: "EDGE",
            externalTitle: strings.t("atlas.externalEmptyTitle", "External edge · Not connected"),
            externalDetail: strings.t("atlas.externalEmptyDetail", "Connect Cloudflare cf CLI, Modal, or Tailscale in Sources"),
            sourcesCta: strings.t("atlas.openSources", "3 Sources →"),
            proxy: strings.t("atlas.proxy", "Proxy"),
            tail: strings.t("atlas.tail", "Quiet devices"),
            personal: strings.t("atlas.personal", "Personal"),
            other: strings.t("atlas.other", "Other"),
            verdict: instrument.verdict,
            showExternalSlot: true
        },
        expanded,
        root.availableCanvasWidth
    )
    readonly property var lines: Routing.routes(store, plan.nodes)
    readonly property var current: plan.nodes.find(n => n.ids.includes(navigation.selectedId)
        || (n.kind === "resolver" && navigation.selectedKind === "diff")) || null
    readonly property string traceId: hoveredId || (current ? current.id : "")
    readonly property var trace: Routing.trace(lines, traceId)
    readonly property bool inspecting: navigation.inspectorOpen && current !== null && current.band !== 4 && current.kind !== "external-slot"
    readonly property bool split: width >= 800
    readonly property bool empty: !store.loaded || !plan.nodes.length
    readonly property bool shortcuts: visible && panelOpen && !navigation.inputCaptured && !navigation.helpOpen && !empty

    readonly property real fitZoom: {
        if (!plan.width || !plan.height) return 1.0
        const zx = (availableCanvasWidth - 16) / plan.width
        const zy = (availableCanvasHeight - 16) / plan.height
        return Math.max(0.45, Math.min(1.15, Math.min(zx, zy)))
    }
    readonly property real zoom: autoFit ? fitZoom : manualZoom

    implicitHeight: empty ? notice.implicitHeight : Math.max(360, Math.min(460, plan.height + toolsBar.height + 16))

    function cycleFocus(delta) {
        const count = controls.count + cards.count
        if (!count) return
        function at(i) {
            return i < controls.count ? controls.itemAt(i) : cards.itemAt(i - controls.count)
        }
        let i = 0
        while (i < count && !at(i).activeFocus) i++
        const next = i === count ? (delta > 0 ? 0 : count - 1) : (i + delta + count) % count
        at(next).forceActiveFocus(Qt.TabFocusReason)
    }
    Shortcut { enabled: root.shortcuts; sequence: "Tab"; onActivated: root.cycleFocus(1) }
    Shortcut { enabled: root.shortcuts; sequence: "Shift+Tab"; onActivated: root.cycleFocus(-1) }

    Keys.onPressed: event => {
        if (!root.shortcuts) return
        if ([Qt.Key_J, Qt.Key_Right, Qt.Key_Down].includes(event.key)) root.stepSelection(1)
        else if ([Qt.Key_K, Qt.Key_Left, Qt.Key_Up].includes(event.key)) root.stepSelection(-1)
        else return
        event.accepted = true
    }

    function reveal(n) {
        canvas.contentX = Math.max(0, Math.min(canvas.contentWidth - canvas.width, (n.x + n.width / 2) * zoom - canvas.width / 2))
        canvas.contentY = Math.max(0, Math.min(canvas.contentHeight - canvas.height, (n.y + n.height / 2) * zoom - canvas.height / 2))
    }
    function choose(n) {
        hoveredId = ""
        if (n.kind === "external-slot") {
            navigation.setView("sources")
            return
        }
        navigation.select(n.id, n.kind, true)
        if (rail) rail.contentY = 0
        Qt.callLater(function() { root.reveal(n) })
    }
    function stepSelection(delta) {
        const nodes = plan.nodes.filter(n => n.kind !== "external-slot")
        if (!nodes.length) return
        const i = nodes.indexOf(current)
        const next = i < 0 ? 0 : Math.max(0, Math.min(nodes.length - 1, i + delta))
        choose(nodes[next])
        for (let j = 0; j < cards.count; j++) {
            const cardItem = cards.itemAt(j) as AtlasNode
            if (cardItem && cardItem.node === nodes[next]) {
                cardItem.forceActiveFocus()
                break
            }
        }
    }
    function activateSelection() {
        if (!current) stepSelection(1)
        else if (current.kind === "external-slot") navigation.setView("sources")
        else if (current.band === 4) expanded = !expanded
        else navigation.inspectorOpen = !navigation.inspectorOpen
    }
    function fitToScreen() {
        autoFit = true
        canvas.contentX = 0
        canvas.contentY = 0
    }
    function magnify(value) {
        autoFit = false
        manualZoom = Math.max(0.35, Math.min(2.5, value))
        if (current) reveal(current)
        else canvas.returnToBounds()
    }
    Shortcut { enabled: root.shortcuts; sequence: "+"; onActivated: root.magnify(root.zoom * 1.2) }
    Shortcut { enabled: root.shortcuts; sequence: "-"; onActivated: root.magnify(root.zoom / 1.2) }
    Shortcut { enabled: root.shortcuts; sequence: "0"; onActivated: root.fitToScreen() }
    Shortcut {
        enabled: root.shortcuts && root.traceId !== ""
        sequence: "Esc"
        onActivated: {
            root.hoveredId = ""
            root.navigation.select("", "", false)
        }
    }

    LanarchyUi.EmptyState {
        id: notice
        visible: root.empty
        width: parent.width
        title: root.strings.t("atlas.emptyTitle", "Listening to your local network")
        detail: root.strings.t("atlas.emptyDetail", "Local interfaces, neighbours, and configured sources will appear here automatically once the collector completes its first pass.")
        actionLabel: root.strings.t("action.refresh", "Refresh now")
        onActionTriggered: root.bridge.requestRefresh()
    }

    Item {
        id: toolsBar
        visible: !root.empty
        y: notice.visible ? notice.height + 4 : 0
        width: root.availableCanvasWidth
        height: tools.implicitHeight + 6

        Row {
            id: tools
            anchors.left: parent.left
            anchors.verticalCenter: parent.verticalCenter
            spacing: theme.spacingSm
            Repeater {
                id: controls
                model: ["−", "+", root.strings.t("atlas.fit", "Fit"), "100%"]
                delegate: Ui.Button {
                    required property string modelData
                    required property int index
                    text: modelData
                    activeFocusOnTab: true
                    bordered: activeFocus || (index === 2 && root.autoFit)
                    Keys.onReturnPressed: clicked()
                    Keys.onEnterPressed: clicked()
                    Keys.onSpacePressed: clicked()
                    foreground: (index === 2 && root.autoFit) || (index === 3 && !root.autoFit && Math.abs(root.manualZoom - 1) < 0.01)
                        ? theme.accentText : theme.ink
                    accent: theme.accent
                    fontFamily: root.fontFamily
                    fontSize: theme.fontBodySmall
                    onClicked: {
                        if (index === 0) root.magnify(root.zoom / 1.2)
                        else if (index === 1) root.magnify(root.zoom * 1.2)
                        else if (index === 2) root.fitToScreen()
                        else root.magnify(1)
                    }
                }
            }
        }

        Text {
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            textFormat: Text.PlainText
            text: Math.round(root.zoom * 100) + "%" + (root.autoFit ? " · " + root.strings.t("atlas.fit", "Fit") : "")
            font.family: root.fontFamily
            font.pixelSize: theme.fontCaption
            color: theme.secondary
        }
    }

    AtlasBackdrop {
        id: backdrop
        visible: !root.empty
        x: canvas.x
        y: canvas.y
        width: canvas.width
        height: canvas.height
        theme: root.paletteTheme
        tiers: root.plan.tiers || []
        coreX: root.plan.coreCenter ? root.plan.coreCenter.x : root.plan.width * 0.5
        coreY: root.plan.coreCenter ? root.plan.coreCenter.y : 100
        fieldOffsetX: field.x - canvas.contentX
        fieldOffsetY: field.y - canvas.contentY
        zoom: field.scale
        fontFamily: root.fontFamily
    }

    Flickable {
        id: canvas
        visible: !root.empty
        y: toolsBar.y + toolsBar.height + 4
        width: root.availableCanvasWidth
        height: root.availableCanvasHeight
        contentWidth: Math.max(width, field.width * root.zoom)
        contentHeight: Math.max(height, field.height * root.zoom)
        boundsBehavior: Flickable.StopAtBounds
        clip: true

        ScrollBar.horizontal: ScrollBar {
            policy: !root.autoFit && canvas.contentWidth > canvas.width + 6 ? ScrollBar.AlwaysOn : ScrollBar.AlwaysOff
            contentItem: Rectangle {
                implicitHeight: 5
                radius: 2.5
                color: Commons.Util.alpha(theme.ink, 0.35)
            }
        }
        ScrollBar.vertical: ScrollBar {
            policy: !root.autoFit && canvas.contentHeight > canvas.height + 6 ? ScrollBar.AlwaysOn : ScrollBar.AlwaysOff
            contentItem: Rectangle {
                implicitWidth: 5
                radius: 2.5
                color: Commons.Util.alpha(theme.ink, 0.35)
            }
        }

        Item {
            id: field
            width: root.plan.width
            height: root.plan.height
            x: Math.max(0, Math.round((canvas.width - width * root.zoom) / 2))
            y: Math.max(0, Math.round((canvas.height - height * root.zoom) / 2))
            scale: root.zoom
            transformOrigin: Item.TopLeft

            Behavior on scale {
                NumberAnimation { duration: 200; easing.type: Easing.OutCubic }
            }
            Behavior on x {
                NumberAnimation { duration: 200; easing.type: Easing.OutCubic }
            }
            Behavior on y {
                NumberAnimation { duration: 200; easing.type: Easing.OutCubic }
            }

            Shape {
                anchors.fill: parent
                antialiasing: true
                layer.enabled: true
                layer.samples: 4
                // Quiet architectural riverbed: smooth solid cubic Bezier conduits.
                ShapePath {
                    fillColor: "transparent"
                    strokeColor: root.traceId
                        ? Commons.Util.alpha(theme.rule, 0.42)
                        : Commons.Util.alpha(theme.statusUp, 0.34)
                    strokeWidth: 1.5 / root.zoom
                    capStyle: ShapePath.RoundCap
                    joinStyle: ShapePath.RoundJoin
                    PathSvg { path: root.lines.filter(l => l.kind !== "slot").map(l => l.path).join(" ") }
                }
                // Faint dashed tether for unconnected external edge slot.
                ShapePath {
                    fillColor: "transparent"
                    strokeColor: Commons.Util.alpha(theme.secondary, 0.28)
                    strokeWidth: 1.2 / root.zoom
                    strokeStyle: ShapePath.DashLine
                    dashPattern: [4, 6]
                    PathSvg { path: root.lines.filter(l => l.kind === "slot").map(l => l.path).join(" ") }
                }
                // Living Architectural Trace: active Omarchy theme accent river along focused branch.
                ShapePath {
                    fillColor: "transparent"
                    strokeColor: theme.accentText
                    strokeWidth: 2.4 / root.zoom
                    capStyle: ShapePath.RoundCap
                    joinStyle: ShapePath.RoundJoin
                    PathSvg { path: root.trace.path }
                }
            }

            // Japanese-architectural flowing water filaments: sleek tapered
            // strokes gliding smoothly at 60fps along exact cubic Bezier tangents.
            // Two staggered currents per active route; unrelated currents still
            // when a Living Architectural Trace is focused.
            Repeater {
                model: root.lines
                delegate: Item {
                    id: streamItem
                    required property var modelData
                    readonly property bool isSlot: modelData.kind === "slot"
                    readonly property bool isTraced: Boolean(root.trace.activeLines && root.trace.activeLines[modelData.idx])
                    readonly property bool activeStream: !isSlot && (root.traceId === "" || isTraced)
                    readonly property real speedMult: isTraced ? 1.35 : 1.0
                    readonly property real baseOffset: (modelData.idx * 0.29) % 1.0

                    Repeater {
                        model: 2
                        delegate: Rectangle {
                            id: droplet
                            required property int index
                            readonly property real t: (root.flowPhase * streamItem.speedMult + streamItem.baseOffset + index * 0.5) % 1.0
                            readonly property var sample: Routing.sampleCurve(streamItem.modelData.pts, t)
                            readonly property real filamentLen: streamItem.isTraced ? 18 : 13
                            readonly property real filamentH: streamItem.isTraced ? 3.0 : 2.2

                            visible: streamItem.activeStream
                            width: filamentLen
                            height: filamentH
                            radius: filamentH / 2
                            x: sample.x - width / 2
                            y: sample.y - height / 2
                            rotation: sample.angle
                            antialiasing: true
                            color: streamItem.isTraced ? theme.ink : theme.statusUp
                            opacity: sample.edgeFade * (streamItem.isTraced ? 0.92 : 0.72)
                        }
                    }
                }
            }

            Repeater {
                id: cards
                model: root.plan.nodes
                delegate: AtlasNode {
                    required property var modelData
                    node: modelData
                    theme: root.paletteTheme
                    family: root.fontFamily
                    strings: root.strings
                    selected: root.current === node
                    traced: root.traceId !== "" && Boolean(root.trace.active[node.id])
                    dimmed: root.traceId !== "" && !root.trace.active[node.id]
                    status: node.kind === "resolver" && instrument.paused ? "down"
                        : node.kind === "resolver" && root.diffs.length ? "drift"
                        : node.data.isNew ? "new" : node.data.status || "unknown"
                    onHoveredChanged: {
                        if (hovered) root.hoveredId = node.id
                        else if (root.hoveredId === node.id) root.hoveredId = ""
                    }
                    onActiveFocusChanged: if (activeFocus) root.reveal(node)
                    onInvoked: {
                        if (node.kind === "external-slot") {
                            root.navigation.setView("sources")
                        } else if (node.band === 4) {
                            root.expanded = !root.expanded
                        } else if (selected) {
                            root.activateSelection()
                        } else {
                            root.choose(node)
                        }
                    }
                }
            }
        }
    }

    AtlasLegend {
        id: legendStrip
        visible: !root.empty
        anchors.left: parent.left
        anchors.bottom: parent.bottom
        width: root.availableCanvasWidth
        theme: root.paletteTheme
        strings: root.strings
        fontFamily: root.fontFamily
    }

    readonly property alias paletteTheme: theme

    Rectangle {
        visible: root.inspecting && root.split && !root.empty
        x: root.width - root.railWidth - 14
        y: 0
        width: 1
        height: root.height
        color: theme.rule
    }
    Flickable {
        id: rail
        visible: root.inspecting && !root.empty
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        width: root.railWidth
        height: root.split ? root.height : Math.max(0, root.height - canvas.y - canvas.height - 8)
        contentWidth: width
        contentHeight: details.implicitHeight
        clip: true
        Column {
            id: details
            width: rail.width
            spacing: theme.spacingMd
            Item {
                width: rail.width
                height: Math.max(inspectorHeader.implicitHeight, closeRailBtn.implicitHeight)
                Ui.PanelSectionHeader {
                    id: inspectorHeader
                    anchors.left: parent.left
                    anchors.verticalCenter: parent.verticalCenter
                    text: root.strings.t("atlas.inspectorHeading", "INSPECTOR")
                    foreground: theme.ink
                    fontFamily: root.fontFamily
                }
                Ui.Button {
                    id: closeRailBtn
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    text: root.strings.t("action.close", "Close")
                    foreground: theme.secondary
                    accent: theme.accent
                    fontFamily: root.fontFamily
                    fontSize: theme.fontCaption
                    onClicked: root.navigation.select("", "", false)
                }
            }
            Repeater {
                model: root.inspecting && root.navigation.selectedKind === "host" && root.store.hostById(root.navigation.selectedId)
                    ? [root.store.hostById(root.navigation.selectedId)] : []
                delegate: Inspector.HostInspectorCard {
                    required property var modelData
                    width: rail.width
                    host: modelData
                    store: root.store
                    bridge: root.bridge
                    strings: root.strings
                    dialogParent: root
                    active: root.panelOpen && rail.visible
                }
            }
            Inspector.ResolverInspectorCard {
                visible: root.inspecting && root.current !== null && root.current.kind === "resolver"
                width: rail.width
                store: root.store
                bridge: root.bridge
                strings: root.strings
                diffs: root.diffs
                selectedResolverId: root.navigation.selectedKind === "resolver" ? root.navigation.selectedId : ""
                verdict: instrument.verdict
                paused: instrument.paused
                fontFamily: root.fontFamily
                onOpenSourcesRequested: root.navigation.setView("sources")
                onOpenLedgerRequested: root.navigation.setView("ledger")
            }
            Text {
                width: rail.width
                wrapMode: Text.WrapAnywhere
                visible: root.current !== null && root.current.kind !== "resolver" && !root.store.hostById(root.navigation.selectedId)
                text: root.current ? root.current.title + "\n" + root.current.detail : ""
                textFormat: Text.PlainText
                color: theme.ink
                font.family: root.fontFamily
                font.pixelSize: theme.fontBody
            }
        }
    }
}
