import QtQuick

// Shared cross-view navigation, selection, filter, and Escape-hierarchy state.
// Selecting an entity in Atlas and switching to Hosts & DNS (or vice versa)
// preserves exact identity focus without hunting twice.
QtObject {
    id: root

    // "atlas" | "ledger" | "sources"
    property string activeView: "atlas"
    property string selectedId: ""
    // "" | "host" | "record" | "diff" | "route" | "resolver" | "source" | "group"
    property string selectedKind: ""

    property string filterText: ""
    // "all" | "attention" | "hosts" | "dns" | "routes" | "new"
    property string filterMode: "all"
    // Driven strictly by the real FilterInput.activeFocus so keyboard Escape
    // can never be locked out on views without an active text input.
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
        const v = String(viewName || "")
        if (v !== "atlas" && v !== "ledger" && v !== "sources") return
        if (root.activeView === v) return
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
        root.activeView = "ledger"
        root.restorePanelFocusRequested()
    }

    function inspectInAtlas(id, kind) {
        root.selectedId = String(id || "")
        root.selectedKind = String(kind || "host")
        root.inspectorOpen = true
        root.activeView = "atlas"
        root.restorePanelFocusRequested()
    }

    function openDiscrepancies() {
        root.filterMode = "attention"
        root.filterText = ""
        root.activeView = "ledger"
        root.restorePanelFocusRequested()
    }

    // Always switches to Hosts & DNS (including from Atlas) before requesting
    // focus on FilterInput; FilterInput.activeFocus drives filterFocused.
    function openFilter() {
        root.activeView = "ledger"
        root.focusFilterRequested()
    }

    function clearFilter() {
        root.filterText = ""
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
        if (root.activeView === "ledger" && root.filterText !== "") {
            root.filterText = ""
            return true
        }
        if (root.filterFocused) {
            root.restorePanelFocusRequested()
            return true
        }
        if (root.activeView === "ledger" && root.filterMode !== "all") {
            root.filterMode = "all"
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
    }
}
