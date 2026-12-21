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

    // Remembered cross-view selections: preserved across 1/2/3 view switches
    // so choosing a host in Atlas carries into Hosts & DNS and back.
    property string selectedHostId: ""
    property string selectedDiffId: ""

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

    property bool _syncGuard: false

    onSelectedIdChanged: root._syncSelectionMemory()
    onSelectedKindChanged: root._syncSelectionMemory()
    onSelectedHostIdChanged: {
        if (root._syncGuard) return
        const id = String(root.selectedHostId || "")
        if (id !== "" && (root.selectedKind !== "host" || root.selectedId !== id)) {
            root._syncGuard = true
            root.selectedKind = "host"
            root.selectedId = id
            root._syncGuard = false
        }
    }
    onSelectedDiffIdChanged: {
        if (root._syncGuard) return
        const id = String(root.selectedDiffId || "")
        if (id !== "" && (root.selectedKind !== "diff" || root.selectedId !== id)) {
            root._syncGuard = true
            root.selectedKind = "diff"
            root.selectedId = id
            root._syncGuard = false
        }
    }

    function _syncSelectionMemory() {
        if (root._syncGuard) return
        if (root.selectedKind === "host" && root.selectedHostId !== root.selectedId) {
            root.selectedHostId = root.selectedId
        } else if (root.selectedKind === "diff" && root.selectedDiffId !== root.selectedId) {
            root.selectedDiffId = root.selectedId
        }
    }

    function _applySelection(id, kind) {
        const nextId = String(id || "")
        const nextKind = String(kind || "")
        root._syncGuard = true
        if (root.selectedKind !== nextKind) root.selectedKind = nextKind
        if (root.selectedId !== nextId) root.selectedId = nextId
        if (nextKind === "host" && root.selectedHostId !== nextId) root.selectedHostId = nextId
        else if (nextKind === "diff" && root.selectedDiffId !== nextId) root.selectedDiffId = nextId
        root._syncGuard = false
    }

    function setView(viewName) {
        const v = String(viewName || "")
        if (v !== "atlas" && v !== "ledger" && v !== "sources") return
        if (root.activeView === v) return
        root.activeView = v
        root.restorePanelFocusRequested()
    }

    function select(id, kind, openInspector) {
        root._applySelection(id, kind)
        if (openInspector !== undefined) {
            root.inspectorOpen = Boolean(openInspector)
        }
    }

    function selectHost(id, openInspector) {
        root.select(id, "host", openInspector)
    }

    function selectDiff(id, openInspector) {
        root.select(id, "diff", openInspector)
    }

    function inspectInLedger(id, kind) {
        root._applySelection(id, kind || "host")
        root.inspectorOpen = true
        root.activeView = "ledger"
        root.restorePanelFocusRequested()
    }

    function inspectInAtlas(id, kind) {
        root._applySelection(id, kind || "host")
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
