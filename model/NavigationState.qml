import QtQuick

// Shared cross-view navigation, selection, filter, and Escape-hierarchy state.
// Selecting an entity in Atlas and switching to Hosts & DNS (or vice versa)
// preserves exact identity focus without hunting twice.
QtObject {
    id: root

    // "atlas" | "ledger" | "sources"
    property string activeView: "atlas"
    property string selectedId: ""
    // "" | "host" | "record" | "route" | "resolver" | "source" | "group"
    property string selectedKind: ""

    property string filterText: ""
    // "all" | "attention" | "hosts" | "dns" | "routes" | "new"
    property string filterMode: "all"
    property bool filterFocused: false

    property bool inspectorOpen: false
    property bool editing: false
    property bool confirmOpen: false
    property bool helpOpen: false

    readonly property bool inputCaptured: confirmOpen || editing || filterFocused

    signal closePanelRequested()
    signal cancelConfirmRequested()
    signal cancelEditRequested()
    signal focusFilterRequested()
    signal restorePanelFocusRequested()

    function setView(viewName) {
        var v = String(viewName || "")
        if (v !== "atlas" && v !== "ledger" && v !== "sources") return
        if (root.activeView === v) return
        root.filterFocused = false
        root.activeView = v
        root.restorePanelFocusRequested()
    }

    function select(id, kind, openInspector) {
        root.selectedId = String(id || "")
        root.selectedKind = String(kind || "")
        if (openInspector !== undefined) {
            root.inspectorOpen = Boolean(openInspector)
        }
    }

    function inspectInLedger(id, kind) {
        root.selectedId = String(id || "")
        root.selectedKind = String(kind || "host")
        root.inspectorOpen = true
        root.filterFocused = false
        root.activeView = "ledger"
        root.restorePanelFocusRequested()
    }

    function inspectInAtlas(id, kind) {
        root.selectedId = String(id || "")
        root.selectedKind = String(kind || "host")
        root.inspectorOpen = true
        root.filterFocused = false
        root.activeView = "atlas"
        root.restorePanelFocusRequested()
    }

    function openDiscrepancies() {
        root.filterMode = "attention"
        root.filterText = ""
        root.filterFocused = false
        root.activeView = "ledger"
        root.restorePanelFocusRequested()
    }

    function openFilter() {
        if (root.activeView === "sources") {
            root.activeView = "ledger"
        }
        root.filterFocused = true
        root.focusFilterRequested()
    }

    function clearFilter() {
        root.filterText = ""
        root.filterFocused = false
        root.restorePanelFocusRequested()
    }

    // Strict Escape hierarchy:
    // Confirmation -> Help -> Editor -> Filter text -> Filter focus -> Inspector -> Panel
    function back() {
        if (root.confirmOpen) {
            root.confirmOpen = false
            root.cancelConfirmRequested()
            root.restorePanelFocusRequested()
            return true
        }
        if (root.helpOpen) {
            root.helpOpen = false
            root.restorePanelFocusRequested()
            return true
        }
        if (root.editing) {
            root.editing = false
            root.cancelEditRequested()
            root.restorePanelFocusRequested()
            return true
        }
        if (root.filterText !== "") {
            root.filterText = ""
            return true
        }
        if (root.filterFocused) {
            root.filterFocused = false
            root.restorePanelFocusRequested()
            return true
        }
        if (root.inspectorOpen) {
            root.inspectorOpen = false
            return true
        }
        root.closePanelRequested()
        return false
    }

    function resetTransient() {
        root.confirmOpen = false
        root.helpOpen = false
        root.editing = false
        root.filterFocused = false
    }
}
