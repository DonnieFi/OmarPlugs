pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../model" as Model
import "../model/Format.js" as Format
import "../ui" as Kit

// Dedicated tectonic Inspector card for DNS resolvers & dual-resolver comparison.
// Makes clicking any DNS chip or the Paired Resolver Instrument immediately clear
// and actionable, even in zero-config passive mode.
Column {
    id: root

    required property Model.SnapshotStore store
    required property Model.CollectorBridge bridge
    required property Commons.Translations strings
    required property var diffs
    property string selectedResolverId: ""
    property string verdict: ""
    property bool paused: false
    property string fontFamily: theme.fontFamily

    signal openSourcesRequested()
    signal openLedgerRequested()

    Kit.Theme { id: theme }

    readonly property var resolverList: Array.isArray(root.store.resolvers) ? root.store.resolvers : []
    readonly property int recordCount: Number(root.store.summary.dnsRecordCount || 0)
    readonly property int agreedCount: Number(root.store.summary.agreedOwnerCount || 0)
    readonly property bool hasComparison: Boolean(root.store.summary.hasDnsComparison)
    readonly property string resolverIpsText: {
        const ips = []
        for (let i = 0; i < resolverList.length; i++) {
            const addr = String((resolverList[i] && resolverList[i].address) || "").trim()
            if (addr && ips.indexOf(addr) < 0) ips.push(addr)
        }
        return ips.join(", ")
    }

    spacing: theme.spacingMd

    Column {
        width: parent.width
        spacing: 4

        Text {
            width: parent.width
            textFormat: Text.PlainText
            wrapMode: Text.WordWrap
            text: root.strings.t("inspector.dnsTitle", "DNS Resolvers")
            color: theme.ink
            font.family: root.fontFamily
            font.pixelSize: theme.fontSubtitle
            font.bold: true
        }

        Text {
            width: parent.width
            textFormat: Text.PlainText
            wrapMode: Text.WordWrap
            text: {
                if (root.paused) return root.strings.t("inspector.dnsPaused", "Comparison paused while a resolver is unreachable.")
                if (root.diffs.length > 0) {
                    return root.strings.tn("inspector.dnsDiffSummary", root.diffs.length, "%1 DNS differences detected across resolvers.")
                        .arg(Commons.I18n.formatNumber(root.diffs.length))
                }
                if (root.hasComparison && root.agreedCount > 0) {
                    return root.strings.tn("inspector.dnsAgreeSummary", root.agreedCount, "Resolvers agree on %1 local names.")
                        .arg(Commons.I18n.formatNumber(root.agreedCount))
                }
                if (root.recordCount > 0) {
                    return root.strings.tn("inspector.dnsRecordSummary", root.recordCount, "%1 local DNS records observed.")
                        .arg(Commons.I18n.formatNumber(root.recordCount))
                }
                return root.strings.t("inspector.dnsPassiveSummary", "Detected from system resolver configuration.")
            }
            color: root.paused ? theme.statusDown
                : root.diffs.length > 0 ? theme.statusCaution
                : root.hasComparison ? theme.statusUp
                : theme.secondary
            font.family: root.fontFamily
            font.pixelSize: theme.fontBodySmall
        }
    }

    Rectangle {
        width: parent.width
        height: 1
        color: theme.rule
    }

    Column {
        width: parent.width
        spacing: theme.spacingSm

        Text {
            textFormat: Text.PlainText
            text: root.strings.t("inspector.dnsServersHeading", "ACTIVE RESOLVERS")
            color: theme.subtle
            font.family: root.fontFamily
            font.pixelSize: theme.fontCaption
            font.bold: true
        }

        Repeater {
            model: root.resolverList
            delegate: Rectangle {
                id: resRow
                required property var modelData
                readonly property string resId: String(modelData.id || "")
                readonly property string resName: String(modelData.name || modelData.address || "DNS")
                readonly property string resAddr: String(modelData.address || "")
                readonly property string resStatus: String(modelData.status || "unknown")
                readonly property bool focused: root.selectedResolverId !== "" && root.selectedResolverId === resId
                readonly property string rttStr: resStatus === "down"
                    ? root.strings.t("resolver.noResponse", "No response")
                    : (Format.formatRtt(modelData.rttMs) || root.strings.t("status.reachable", "Reachable"))

                width: parent.width
                implicitHeight: rowContent.implicitHeight + 14
                radius: Commons.Style.cornerRadius
                color: focused ? theme.selectedFill : theme.subtleSurface
                border.width: 1
                border.color: focused ? theme.statusUp : theme.rule

                Row {
                    id: rowContent
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10
                    spacing: 8

                    Kit.StatusMark {
                        anchors.verticalCenter: parent.verticalCenter
                        status: resRow.resStatus
                        selected: resRow.focused
                        size: 8
                        strings: root.strings
                    }

                    Column {
                        width: Math.max(0, parent.width - rttLabel.implicitWidth - 28)
                        spacing: 2

                        Text {
                            width: parent.width
                            textFormat: Text.PlainText
                            elide: Text.ElideRight
                            text: resRow.resName
                            color: theme.ink
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBodySmall
                            font.bold: true
                        }

                        Text {
                            width: parent.width
                            textFormat: Text.PlainText
                            elide: Text.ElideRight
                            text: resRow.resAddr
                            visible: text.length > 0 && text !== resRow.resName
                            color: resRow.focused ? theme.secondaryOnSelected : theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontCaption
                        }
                    }

                    Text {
                        id: rttLabel
                        anchors.verticalCenter: parent.verticalCenter
                        textFormat: Text.PlainText
                        text: resRow.rttStr
                        color: resRow.resStatus === "down" ? theme.statusDown
                            : resRow.resStatus === "ok" || resRow.resStatus === "reachable" ? theme.statusUp
                            : theme.secondary
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontCaption
                        font.features: ({ "tnum": 1 })
                    }
                }
            }
        }
    }

    Rectangle {
        visible: root.recordCount === 0 && root.diffs.length === 0
        width: parent.width
        implicitHeight: hintCol.implicitHeight + 18
        radius: Commons.Style.cornerRadius
        color: theme.subtleSurface
        border.width: 1
        border.color: theme.rule

        Column {
            id: hintCol
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            anchors.margins: 10
            spacing: 6

            Text {
                width: parent.width
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                text: root.strings.t("inspector.dnsConnectHeading", "No local DNS records synced yet")
                color: theme.ink
                font.family: root.fontFamily
                font.pixelSize: theme.fontBodySmall
                font.bold: true
            }

            Text {
                width: parent.width
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                text: root.strings.t(
                    "inspector.dnsConnectDetail",
                    "System resolvers report reachability only. Connect read-only Pi-hole v6, AdGuard Home, or Technitium in Sources to view all local records and detect resolver drift."
                )
                color: theme.secondary
                font.family: root.fontFamily
                font.pixelSize: theme.fontCaption
            }
        }
    }

    Repeater {
        model: !root.paused ? root.diffs : []
        delegate: DnsDiffCard {
            required property var modelData
            width: root.width
            diff: modelData
        }
    }

    Flow {
        width: parent.width
        spacing: theme.spacingSm

        Ui.Button {
            text: root.strings.t("inspector.configureDns", "Configure DNS source")
            bordered: true
            foreground: theme.accentText
            accent: theme.accent
            fontFamily: root.fontFamily
            fontSize: theme.fontCaption
            onClicked: root.openSourcesRequested()
        }

        Ui.Button {
            text: root.strings.t("inspector.openLedger", "Hosts & DNS")
            bordered: true
            foreground: theme.ink
            accent: theme.accent
            fontFamily: root.fontFamily
            fontSize: theme.fontCaption
            onClicked: root.openLedgerRequested()
        }

        Ui.Button {
            visible: root.resolverIpsText !== ""
            text: root.strings.t("inspector.copyIps", "Copy IPs")
            bordered: true
            foreground: theme.ink
            accent: theme.accent
            fontFamily: root.fontFamily
            fontSize: theme.fontCaption
            onClicked: root.bridge.copyText(root.resolverIpsText)
        }
    }
}
