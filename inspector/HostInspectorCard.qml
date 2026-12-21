pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../model" as Model
import "../ui" as Kit
import "Details.js" as D

Column {
    id: root
    objectName: "hostInspector"
    required property var host
    required property Model.SnapshotStore store
    required property Model.CollectorBridge bridge
    required property Commons.Translations strings
    required property Item dialogParent
    property bool active: false
    signal restoreFocus
    signal showAtlas
    readonly property var records: store.recordsForHost(host.id)
    readonly property var routes: store.routesForHost(host.id)
    readonly property var names: D.names(host, records)
    readonly property var history: store.historyFor(host.id)
    readonly property string url: host.httpsUrl || (routes.find(r => r.httpsUrl) || {}).httpsUrl || ""
    readonly property bool canWake: D.wakeAllowed(host)
    Kit.Theme {
        id: theme
    }
    spacing: theme.spacingMd

    DetailLine {
        width: root.width
        color: theme.ink
        font.bold: true
        text: D.join([root.host.displayName, root.host.role, root.host.vendor, root.host.os, root.host.primaryMac])
    }
    Flow {
        width: root.width
        spacing: theme.spacingSm
        Repeater {
            model: root.host.presenceEvidence || []
            delegate: Rectangle {
                id: badge
                required property var modelData
                width: Math.min(root.width, evidence.implicitWidth + 16)
                height: evidence.height + 8
                color: theme.subtleSurface
                radius: Commons.Style.cornerRadius
                DetailLine {
                    id: evidence
                    anchors.centerIn: parent
                    width: Math.max(0, badge.width - 16)
                    text: D.join([badge.modelData.strength, badge.modelData.signal]).replace(/_/g, " ")
                }
            }
        }
    }
    DetailLine {
        width: root.width
        text: D.join([root.host.primaryIp].concat((root.host.addresses || []).map(a => a.ip)).filter((ip, i, list) => list.indexOf(ip) === i))
    }
    Repeater {
        model: root.host.interfaces || []
        delegate: DetailLine {
            required property var modelData
            width: root.width
            text: D.join([modelData.name, modelData.mac, modelData.operstate, D.join(modelData.addresses || [], ", ")])
        }
    }
    Repeater {
        model: root.names
        delegate: Column {
            id: dns
            required property string modelData
            readonly property var comparisons: root.store.dnsDiffs.filter(d => d.owner === modelData)
            width: root.width
            spacing: theme.spacingSm
            DetailLine {
                width: dns.width
                text: D.join([dns.modelData, dns.comparisons.length ? "" : "Not compared", D.join(root.records.filter(r => r.owner === dns.modelData).map(r => D.join([r.sourceId, r.type, r.value], " ")), ", ")])
            }
            Repeater {
                model: dns.comparisons
                delegate: DnsDiffCard {
                    required property var modelData
                    width: dns.width
                    diff: modelData
                }
            }
        }
    }
    Repeater {
        model: root.routes
        delegate: DetailLine {
            required property var modelData
            width: root.width
            text: D.route(modelData)
        }
    }
    Kit.HistoryChart {
        visible: values.length > 0
        width: Math.min(root.width, Commons.Style.space(420))
        active: root.active && visible
        metricKind: "rtt"
        title: root.strings.t("chart.latencyTitle", "Latency · %1h").arg(root.history ? root.history.windowHours : 24)
        values: root.history ? root.history.rtt || [] : []
        timestamps: root.history ? root.history.rttTimestamps || root.history.timestamps || [] : []
        lineColor: theme.ink
        accentColor: theme.accentText
        secondaryColor: theme.secondary
        ruleColor: theme.rule
        fontFamily: theme.fontFamily
        strings: root.strings
    }
    Repeater {
        model: root.host.incidents || []
        delegate: DetailLine {
            required property var modelData
            width: root.width
            text: D.join([modelData.lastSeen, modelData.state, modelData.title, modelData.detail])
        }
    }
    component Action: Ui.Button {
        bordered: true
        foreground: theme.ink
        accent: theme.accent
        fontFamily: theme.fontFamily
        fontSize: theme.fontBodySmall
    }
    Flow {
        width: root.width
        spacing: theme.spacingSm
        Action {
            visible: !!root.host.sshTarget
            text: root.strings.t("action.ssh", "SSH")
            onClicked: root.bridge.openSsh(root.host.sshTarget)
        }
        Action {
            visible: !!root.host.primaryIp
            text: root.strings.t("action.copyIp", "Copy IP")
            onClicked: root.bridge.copyText(root.host.primaryIp, "IP")
        }
        Action {
            visible: root.names.length > 0
            text: root.strings.t("action.copyDns", "Copy DNS")
            onClicked: root.bridge.copyText(root.names[0], "DNS")
        }
        Action {
            visible: !!root.url
            text: root.strings.t("action.openHttps", "Open HTTPS")
            onClicked: root.bridge.openHttps(root.url)
        }
        Action {
            text: root.strings.t("action.showInAtlas", "Show in Atlas")
            onClicked: root.showAtlas()
        }
        Action {
            objectName: "wakeAction"
            visible: root.canWake
            text: root.strings.t("action.wake", "Wake")
            onClicked: if (root.canWake) {
                dialog.mac = root.host.primaryMac;
                dialog.selectedIndex = 0;
                dialog.opened = true;
                dialog.forceActiveFocus();
            }
        }
    }
    Ui.ConfirmDialog {
        id: dialog
        objectName: "wakeConfirmation"
        property string mac: ""
        parent: root.dialogParent
        anchors.fill: parent
        z: 10
        message: root.strings.t("ledger.wakePrompt", "Send a wake packet to %1?").arg(mac)
        background: theme.paper
        foreground: theme.ink
        selectedText: theme.accentOnSelected
        onCanceled: {
            opened = false;
            root.restoreFocus();
        }
        onConfirmed: {
            if (opened && root.active && root.canWake && mac === root.host.primaryMac)
                root.bridge.sendWake(mac);
            canceled();
        }
        Keys.onPressed: event => {
            dialog.handleKey(event);
            event.accepted = true;
        }
    }
    onActiveChanged: if (!active && dialog.opened)
        dialog.canceled()
}
