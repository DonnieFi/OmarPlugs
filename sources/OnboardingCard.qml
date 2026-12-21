pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi

// Quiet first-minute onboarding card shown when only passive local discovery
// is active or when zero optional providers are configured. No setup is
// required: it explains what already works and lists read-only enrichments.
Ui.BorderSurface {
    id: root

    property Commons.Translations strings: null
    property string fontFamily: theme.fontFamily

    readonly property var connectorGroups: [
        { label: "DNS", items: "Pi-hole v6  ·  AdGuard Home  ·  Technitium DNS" },
        { label: "Proxy", items: "Caddy  ·  Traefik  ·  Nginx Proxy Manager" },
        { label: "Network", items: "UniFi Integration v1" },
        { label: "External", items: "Cloudflare cf CLI  ·  Modal  ·  Tailscale" }
    ]

    signal setupGuideRequested()

    LanarchyUi.Theme { id: theme }

    implicitHeight: body.implicitHeight + Commons.Style.space(28)
    height: implicitHeight
    color: theme.subtleSurface
    borderSpec: Commons.Border.flat(theme.rule, Commons.Style.normalBorderWidth)
    radius: Commons.Style.cornerRadius

    Column {
        id: body
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.leftMargin: Commons.Style.space(18)
        anchors.rightMargin: Commons.Style.space(18)
        anchors.topMargin: Commons.Style.space(14)
        spacing: theme.spacingMd

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            text: root.strings
                ? root.strings.t("sources.onboarding.title", "Works right now, without configuring anything")
                : "Works right now, without configuring anything"
            textFormat: Text.PlainText
            color: theme.ink
            font.family: root.fontFamily
            font.pixelSize: theme.fontSubtitle
            font.bold: true
        }

        Text {
            width: parent.width
            wrapMode: Text.WordWrap
            text: root.strings
                ? root.strings.t("sources.onboarding.detail", "Lanarchy passively observes local interfaces, default routes, neighbours, mDNS, /etc/hosts, and system resolvers. Everything is read-only and needs no credentials.")
                : "Lanarchy passively observes local interfaces, default routes, neighbours, mDNS, /etc/hosts, and system resolvers. Everything is read-only and needs no credentials."
            textFormat: Text.PlainText
            color: theme.secondary
            font.family: root.fontFamily
            font.pixelSize: theme.fontBody
        }

        Text {
            width: parent.width
            topPadding: theme.spacingXs
            text: root.strings
                ? root.strings.t("sources.onboarding.optionalHeading", "OPTIONAL READ-ONLY CONNECTORS")
                : "OPTIONAL READ-ONLY CONNECTORS"
            textFormat: Text.PlainText
            color: theme.subtle
            font.family: root.fontFamily
            font.pixelSize: theme.fontCaption
            font.bold: true
            font.letterSpacing: 0.8
        }

        Repeater {
            model: root.connectorGroups

            delegate: Item {
                id: groupRow
                required property var modelData
                width: body.width
                height: Math.max(groupLabel.implicitHeight, groupItems.implicitHeight)

                Text {
                    id: groupLabel
                    anchors.left: parent.left
                    anchors.top: parent.top
                    width: Commons.Style.space(72)
                    text: String(groupRow.modelData.label || "")
                    textFormat: Text.PlainText
                    color: theme.subtle
                    font.family: root.fontFamily
                    font.pixelSize: theme.fontBodySmall
                    font.bold: true
                }

                Text {
                    id: groupItems
                    anchors.left: groupLabel.right
                    anchors.leftMargin: theme.spacingMd
                    anchors.right: parent.right
                    anchors.top: parent.top
                    wrapMode: Text.WordWrap
                    text: String(groupRow.modelData.items || "")
                    textFormat: Text.PlainText
                    color: theme.secondary
                    font.family: root.fontFamily
                    font.pixelSize: theme.fontBodySmall
                }
            }
        }

        Item {
            width: parent.width
            height: setupButton.implicitHeight + theme.spacingXs

            Ui.Button {
                id: setupButton
                anchors.left: parent.left
                objectName: "sourcesOnboardingSetupButton"
                text: root.strings
                    ? root.strings.t("sources.setupGuide", "Setup guide")
                    : "Setup guide"
                bordered: true
                foreground: theme.ink
                accent: theme.accentText
                fontFamily: root.fontFamily
                fontSize: theme.fontBodySmall
                onClicked: root.setupGuideRequested()
            }
        }
    }
}
