pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi
import "../model" as LanarchyModel
import QtQuick.Shapes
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
    property real zoom: 1
    onPlanChanged: hoveredId = ""
    onVisibleChanged: if (!visible) hoveredId = ""
    onCurrentChanged: if (rail) rail.contentY = 0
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
    readonly property var plan: Spatial.layout(store, t => metrics.advanceWidth(t), {
        gateway: strings.t("atlas.gatewayLabel", "Gateway"),
        edge: strings.t("atlas.edge", "External edge"),
        proxy: strings.t("atlas.proxy", "Proxy"),
        tail: strings.t("atlas.tail", "Quiet devices"),
        personal: strings.t("atlas.personal", "Personal"),
        other: strings.t("atlas.other", "Other"),
        verdict: instrument.verdict
    }, expanded)
    readonly property var lines: Routing.routes(store, plan.nodes)
    readonly property var current: plan.nodes.find(n => n.ids.includes(navigation.selectedId)
        || (n.kind === "resolver" && navigation.selectedKind === "diff")) || null
    readonly property string traceId: hoveredId || (current ? current.id : "")
    readonly property var trace: Routing.trace(lines, traceId)
    readonly property bool inspecting: navigation.inspectorOpen && current !== null && current.band !== 3
    readonly property bool split: width >= 800
    readonly property bool empty: !store.loaded || !plan.nodes.length
    readonly property bool shortcuts: visible && panelOpen && !navigation.inputCaptured && !navigation.helpOpen && !empty
    implicitHeight: empty ? notice.implicitHeight : 480

    // PanelKeyCatcher normally uses Tab to leave the panel. Keep the Atlas
    // cycle local while it is the active destination.
    function cycleFocus(delta) {
        const count = controls.count + cards.count
        if (!count) return
        function at(i) {
            return i < controls.count ? controls.itemAt(i) : cards.itemAt(i-controls.count)
        }
        let i = 0
        while (i < count && !at(i).activeFocus) i++
        const next = i === count ? (delta > 0 ? 0 : count-1) : (i+delta+count)%count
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
        canvas.contentX = Math.max(0, Math.min(canvas.contentWidth-canvas.width, (n.x+n.width/2)*zoom-canvas.width/2))
        canvas.contentY = Math.max(0, Math.min(canvas.contentHeight-canvas.height, (n.y+n.height/2)*zoom-canvas.height/2))
    }
    function choose(n) {
        hoveredId = ""
        navigation.select(n.id,n.kind,true)
        rail.contentY = 0
        Qt.callLater(function() { root.reveal(n) })
    }
    function stepSelection(delta) {
        const nodes = plan.nodes
        if (!nodes.length) return
        const i = nodes.indexOf(current)
        const next = i < 0 ? 0 : Math.max(0,Math.min(nodes.length-1,i+delta))
        choose(nodes[next])
        for (let j = 0; j < cards.count; j++) {
            if (cards.itemAt(j).activeFocus) {
                cards.itemAt(next).forceActiveFocus()
                break
            }
        }
    }
    function activateSelection() {
        if (!current) stepSelection(1)
        else if (current.band === 3) expanded = !expanded
        else navigation.inspectorOpen = !navigation.inspectorOpen
    }
    function magnify(value) {
        zoom = Math.max(0.01,Math.min(3,value))
        if (current) reveal(current)
        else canvas.returnToBounds()
    }
    Shortcut { enabled: root.shortcuts; sequence: "+"; onActivated: root.magnify(root.zoom*1.2) }
    Shortcut { enabled: root.shortcuts; sequence: "-"; onActivated: root.magnify(root.zoom/1.2) }
    Shortcut { enabled: root.shortcuts; sequence: "0"; onActivated: root.magnify(1) }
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
        visible: root.empty || root.store.isStale || instrument.paused
        width: parent.width
        title: root.empty ? root.strings.t("atlas.emptyTitle", "Listening to your local network")
            : root.store.isStale ? root.strings.t("atlas.stale", "Last known topology · %1").arg(root.store.freshnessText)
            : instrument.verdict
        detail: root.empty ? root.strings.t("atlas.emptyDetail", "Local interfaces, neighbours, and configured sources will appear here automatically once the collector completes its first pass.")
            : root.strings.t("atlas.resume", "Refresh to check current status.")
        actionLabel: root.strings.t("action.refresh", "Refresh now")
        onActionTriggered: root.bridge.requestRefresh()
    }
    Row {
        id: tools
        visible: !root.empty
        y: notice.visible ? notice.height : 0
        spacing: theme.spacingSm
        Repeater {
            id: controls
            model: ["−", "+", root.strings.t("atlas.fit", "Fit"), "100%"]
            delegate: Ui.Button {
                required property string modelData
                required property int index
                text: modelData
                activeFocusOnTab: true
                bordered: activeFocus
                Keys.onReturnPressed: clicked()
                Keys.onEnterPressed: clicked()
                Keys.onSpacePressed: clicked()
                foreground: theme.ink
                accent: theme.accent
                fontFamily: root.fontFamily
                fontSize: theme.fontBodySmall
                onClicked: root.magnify(index === 0 ? root.zoom/1.2 : index === 1 ? root.zoom*1.2 :
                    index === 2 ? Math.min(canvas.width/root.plan.width,canvas.height/root.plan.height) : 1)
            }
        }
    }
    Flickable {
        id: canvas
        visible: !root.empty
        y: tools.y + tools.height
        width: root.inspecting && root.split ? root.width-rail.width-16 : root.width
        height: Math.max(0,(root.height-y)*(root.inspecting && !root.split ? 0.52 : 1))
        contentWidth: field.width*root.zoom
        contentHeight: field.height*root.zoom
        boundsBehavior: Flickable.StopAtBounds
        clip: true
        Item {
            id: field
            width: root.plan.width
            height: root.plan.height
            scale: root.zoom
            transformOrigin: Item.TopLeft
            Shape {
                anchors.fill: parent
                ShapePath {
                    fillColor: "transparent"
                    strokeColor: root.traceId ? theme.rule : Commons.Util.alpha(theme.ink, 0.32)
                    strokeWidth: 1/root.zoom
                    PathSvg { path: root.lines.map(l => l.path).join(" ") }
                }
                ShapePath {
                    fillColor: "transparent"
                    strokeColor: theme.accentText
                    strokeWidth: 2/root.zoom
                    PathSvg { path: root.trace.path }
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
                        if (selected) root.activateSelection()
                        else {
                            root.choose(node)
                            if (node.band === 3) root.expanded = !root.expanded
                        }
                    }
                }
            }
        }
    }
    readonly property alias paletteTheme: theme
    Flickable {
        id: rail
        visible: root.inspecting && !root.empty
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        width: root.split ? Math.max(300,root.width*0.31) : root.width
        height: root.split ? root.height : Math.max(0,root.height-canvas.y-canvas.height-8)
        contentWidth: width
        contentHeight: details.implicitHeight
        clip: true
        Column {
            id: details
            width: rail.width
            spacing: theme.spacingMd
            Ui.PanelSectionHeader {
                text: root.strings.t("atlas.inspectorHeading", "INSPECTOR")
                foreground: theme.ink
                fontFamily: root.fontFamily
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
            Text {
                width: rail.width
                wrapMode: Text.WrapAnywhere
                visible: root.current !== null && !root.store.hostById(root.navigation.selectedId)
                text: root.current ? root.current.title + "\n" + root.current.detail : ""
                textFormat: Text.PlainText
                color: theme.ink
                font.family: root.fontFamily
                font.pixelSize: theme.fontBody
            }
            Repeater {
                model: root.inspecting && root.current.kind === "resolver" && !instrument.paused ? root.diffs : []
                delegate: Inspector.DnsDiffCard {
                    required property var modelData
                    width: rail.width
                    diff: modelData
                }
            }
        }
    }
}
