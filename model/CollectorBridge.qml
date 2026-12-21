import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons as Commons

// Idempotent daemon launcher + safe argv-only action bridge.
// Lives outside lazy panel content so the bar stays current before first open.
QtObject {
    id: root

    required property string pluginDir
    required property string stateDir
    property bool panelOpen: false

    readonly property bool daemonRunning: daemonProc.running
    readonly property bool refreshing: refreshProc.running
    property string lastActionMessage: ""
    property string lastActionError: ""
    property int _restartAttempts: 0

    // Keep CPython bytecode outside the watched plugin directory so importing
    // Python modules never triggers omarchy-shell plugin hot-reloads.
    readonly property var pyEnv: ({ "PYTHONPYCACHEPREFIX": root.stateDir + "/pycache" })

    signal refreshRequested()
    signal actionCompleted(string message)
    signal actionFailed(string error)

    function ensureDaemon() {
        if (!root.pluginDir || daemonProc.running) return
        daemonProc.command = ["python3", root.pluginDir + "/daemon.py"]
        daemonProc.running = true
    }

    function touchHeartbeat() {
        if (!root.stateDir || heartbeatProc.running) return
        heartbeatProc.command = ["touch", root.stateDir + "/.panel-heartbeat"]
        heartbeatProc.running = true
    }

    function requestRefresh() {
        root.ensureDaemon()
        root.touchHeartbeat()
        root.refreshRequested()
        if (!root.pluginDir || refreshProc.running) return
        refreshProc.command = ["python3", root.pluginDir + "/probe.py"]
        refreshProc.running = true
    }

    function _sanitizeHostTarget(raw) {
        var s = String(raw || "").trim()
        if (!s || s.charAt(0) === "-") return ""
        if (!/^[A-Za-z0-9._:@%\[\]-]+$/.test(s)) return ""
        return s
    }

    function openSsh(rawTarget) {
        var target = _sanitizeHostTarget(rawTarget)
        if (!target) {
            root.lastActionError = "No valid SSH target"
            root.actionFailed(root.lastActionError)
            return false
        }
        Quickshell.execDetached([
            "uwsm-app", "--", "xdg-terminal-exec",
            "--app-id=org.omarchy.terminal",
            "-e", "ssh", "--", target
        ])
        root.lastActionError = ""
        root.lastActionMessage = "SSH · " + target
        root.actionCompleted(root.lastActionMessage)
        return true
    }

    function copyText(rawValue, label) {
        var text = String(rawValue || "").trim()
        if (!text) {
            root.lastActionError = "Nothing to copy"
            root.actionFailed(root.lastActionError)
            return false
        }
        Commons.Util.execArgv(["wl-copy", "--", text])
        root.lastActionError = ""
        root.lastActionMessage = label ? ("Copied " + label) : "Copied"
        root.actionCompleted(root.lastActionMessage)
        return true
    }

    function openHttps(rawTarget) {
        var s = String(rawTarget || "").trim()
        if (!s) {
            root.lastActionError = "No URL available"
            root.actionFailed(root.lastActionError)
            return false
        }
        let url = s
        if (url.indexOf("://") === -1) {
            const host = _sanitizeHostTarget(url)
            if (!host) {
                root.lastActionError = "Invalid host"
                root.actionFailed(root.lastActionError)
                return false
            }
            url = "https://" + host
        } else if (!/^https?:\/\//i.test(url)) {
            root.lastActionError = "Blocked unsupported URL scheme"
            root.actionFailed(root.lastActionError)
            return false
        }
        Commons.Util.execArgv(["xdg-open", url])
        root.lastActionError = ""
        root.lastActionMessage = "Opened " + url
        root.actionCompleted(root.lastActionMessage)
        return true
    }

    function sendWake(rawMac) {
        var mac = String(rawMac || "").trim().toLowerCase()
        if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) {
            root.lastActionError = "Invalid MAC address"
            root.actionFailed(root.lastActionError)
            return false
        }
        if (wakeProc.running || !root.pluginDir) return false
        wakeProc.command = ["python3", root.pluginDir + "/probe.py", "wol", mac]
        wakeProc.running = true
        return true
    }

    property Process _daemonProc: Process {
        id: daemonProc
        environment: root.pyEnv
        stdout: StdioCollector { waitForEnd: false }
        stderr: StdioCollector { waitForEnd: false }
        onRunningChanged: {
            if (running) root._restartAttempts = 0
        }
        onExited: function(exitCode) {
            // Exit 0 means another instance holds .daemon.lock or daemon exited cleanly.
            if (exitCode === 0) return
            if (root._restartAttempts < 5) {
                root._restartAttempts++
                restartTimer.restart()
            }
        }
    }

    property Process _refreshProc: Process {
        id: refreshProc
        environment: root.pyEnv
        stdout: StdioCollector { waitForEnd: true }
        stderr: StdioCollector { waitForEnd: true }
        onExited: root.refreshRequested()
    }

    property Process _heartbeatProc: Process {
        id: heartbeatProc
    }

    property Process _wakeProc: Process {
        id: wakeProc
        environment: root.pyEnv
        stdout: StdioCollector {
            waitForEnd: true
            onStreamFinished: {
                var data = {}
                try { data = JSON.parse(text || "{}") || {} } catch (e) { data = {} }
                if (data.ok) {
                    root.lastActionError = ""
                    root.lastActionMessage = "Magic packet sent" + (data.mac ? (" · " + String(data.mac)) : "")
                    root.actionCompleted(root.lastActionMessage)
                } else {
                    root.lastActionError = String(data.error || "Wake failed")
                    root.actionFailed(root.lastActionError)
                }
            }
        }
        stderr: StdioCollector { waitForEnd: true }
    }

    property Timer _restartTimer: Timer {
        id: restartTimer
        interval: 1500
        repeat: false
        onTriggered: root.ensureDaemon()
    }

    property Timer _bootTimer: Timer {
        id: bootTimer
        interval: 400
        running: true
        repeat: false
        onTriggered: {
            root.ensureDaemon()
            root.refreshRequested()
        }
    }

    property Timer _heartbeatTimer: Timer {
        id: heartbeatTimer
        interval: 8000
        running: root.panelOpen
        repeat: true
        triggeredOnStart: true
        onTriggered: root.touchHeartbeat()
    }

    Component.onDestruction: {
        bootTimer.stop()
        restartTimer.stop()
        heartbeatTimer.stop()
    }
}
