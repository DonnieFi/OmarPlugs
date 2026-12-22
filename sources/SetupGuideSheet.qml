pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi

// Read-only setup reference overlay. Shows exact CLI and owner-only 0600
// secret-file conventions for every connector. No secret input fields exist
// here and no credential is ever persisted in QML or inventory.
Item {
    id: root

    property bool opened: false
    property Commons.Translations strings: null
    property string fontFamily: theme.fontFamily

    readonly property var guides: [
        {
            group: "Config",
            name: "Connector manifest (sources.json)",
            access: "Define non-secret connector endpoints in ~/.local/state/lanarchy/sources.json. Passwords and API tokens ALWAYS stay in separate 0600 secret files below.",
            commands: [
                "install -d -m 700 ~/.local/state/lanarchy",
                "cat > ~/.local/state/lanarchy/sources.json <<'EOF'\n{\n  \"pihole\": [{\"id\":\"suji\",\"name\":\"suji\",\"url\":\"https://192.168.1.7\",\"resolverIp\":\"192.168.1.7\",\"tofu\":true}, {\"id\":\"aka\",\"name\":\"aka\",\"url\":\"https://192.168.1.11\",\"resolverIp\":\"192.168.1.11\",\"tofu\":true}],\n  \"caddy\": [{\"endpoint\":\"ssh://user@192.168.1.92\",\"proxyHostIp\":\"192.168.1.92\"}],\n  \"unifi\": {\"url\":\"https://192.168.1.1\"},\n  \"cloudflare\": {\"enabled\":true,\"includeTunnels\":true}\n}\nEOF"
            ]
        },
        {
            group: "DNS",
            name: "Pi-hole v6",
            access: "Read-only API calls with an app password. The password lives only in an owner-only 0600 file.",
            commands: [
                "install -m 600 /dev/null ~/.local/state/lanarchy/pihole-secrets.json",
                "printf '%s\\n' '{\"pihole:suji\":{\"password\":\"<app-password>\"}}' > ~/.local/state/lanarchy/pihole-secrets.json",
                "chmod 600 ~/.local/state/lanarchy/pihole-secrets.json"
            ]
        },
        {
            group: "DNS",
            name: "AdGuard Home",
            access: "Read-only GET endpoints with HTTP Basic credentials from a 0600 file.",
            commands: [
                "install -m 600 /dev/null ~/.local/state/lanarchy/adguard-secrets.json",
                "printf '%s\\n' '{\"adguard:main\":{\"username\":\"<admin-user>\",\"password\":\"<admin-password>\"}}' > ~/.local/state/lanarchy/adguard-secrets.json",
                "chmod 600 ~/.local/state/lanarchy/adguard-secrets.json"
            ]
        },
        {
            group: "DNS",
            name: "Technitium DNS",
            access: "Read-only zone and DHCP GET endpoints with a Bearer token from a 0600 file.",
            commands: [
                "install -m 600 /dev/null ~/.local/state/lanarchy/technitium-secrets.json",
                "printf '%s\\n' '{\"technitium:main\":{\"token\":\"<api-token>\"}}' > ~/.local/state/lanarchy/technitium-secrets.json",
                "chmod 600 ~/.local/state/lanarchy/technitium-secrets.json"
            ]
        },
        {
            group: "Proxy",
            name: "Caddy",
            access: "Read-only admin JSON over loopback, a local admin socket, or BatchMode SSH. No Caddy credentials are stored by Lanarchy.",
            commands: [
                "curl -fsS http://127.0.0.1:2019/config/",
                "ssh -o BatchMode=yes user@caddy.lan 'curl -fsS http://127.0.0.1:2019/config/'",
                "ssh -o BatchMode=yes user@caddy.lan 'cat -- /etc/caddy/config.json'"
            ]
        },
        {
            group: "Proxy",
            name: "Traefik",
            access: "Read-only GET /api/http/routers and /api/http/services. Keep HTTPS verified with a CA or SHA-256 pin.",
            commands: [
                "install -m 600 /dev/null ~/.local/state/lanarchy/traefik-secrets.json",
                "printf '%s\\n' '{\"bearerToken\":\"<read-only-api-token>\"}' > ~/.local/state/lanarchy/traefik-secrets.json",
                "chmod 600 ~/.local/state/lanarchy/traefik-secrets.json"
            ]
        },
        {
            group: "Proxy",
            name: "Nginx Proxy Manager",
            access: "Read-only GET /api/nginx/proxy-hosts with a token from a 0600 file.",
            commands: [
                "install -m 600 /dev/null ~/.local/state/lanarchy/npm-secrets.json",
                "printf '%s\\n' '{\"token\":\"<npm-api-token>\"}' > ~/.local/state/lanarchy/npm-secrets.json",
                "chmod 600 ~/.local/state/lanarchy/npm-secrets.json"
            ]
        },
        {
            group: "Network",
            name: "UniFi Integration v1",
            access: "GET-only Integration API v1. HTTPS is always verified with a CA or SHA-256 pin; never disable TLS verification.",
            commands: [
                "install -m 600 /dev/null ~/.local/state/lanarchy/unifi-secrets.json",
                "printf '%s\\n' '{\"apiKey\":\"<unifi-api-key>\"}' > ~/.local/state/lanarchy/unifi-secrets.json",
                "chmod 600 ~/.local/state/lanarchy/unifi-secrets.json"
            ]
        },
        {
            group: "External",
            name: "Cloudflare cf CLI",
            access: "Read-only Workers and Tunnels discovery through the Cloudflare cf CLI. Use cf; never deprecated legacy tools.",
            commands: [
                "cf auth login",
                "cf -q workers list",
                "cf -q tunnels list --is-deleted=false"
            ]
        },
        {
            group: "External",
            name: "Cloudflare API fallback",
            access: "Optional read-only Cloudflare v4 API token fallback in a 0600 file when cf is not logged in.",
            commands: [
                "install -m 600 /dev/null ~/.local/state/lanarchy/cloudflare-secrets.json",
                "printf '%s\\n' '{\"apiToken\":\"<read-only-token>\",\"accountId\":\"<account-id>\"}' > ~/.local/state/lanarchy/cloudflare-secrets.json",
                "chmod 600 ~/.local/state/lanarchy/cloudflare-secrets.json"
            ]
        },
        {
            group: "External",
            name: "Modal",
            access: "Read-only modal app list. Lanarchy reads profile metadata from ~/.modal.toml and never token_id or token_secret.",
            commands: [
                "chmod 600 ~/.modal.toml",
                "modal app list --json"
            ]
        },
        {
            group: "External",
            name: "Tailscale",
            access: "Read-only status only. Overlay peers stay isolated from physical LAN counts; no secret file is needed.",
            commands: [
                "tailscale status --json"
            ]
        }
    ]

    signal closeRequested()

    visible: root.opened
    z: 20

    LanarchyUi.Theme { id: theme }

    Rectangle {
        anchors.fill: parent
        color: Commons.Util.alpha(theme.paper, 0.94)

        MouseArea {
            anchors.fill: parent
            acceptedButtons: Qt.AllButtons
            onClicked: root.closeRequested()
        }
    }

    Ui.BorderSurface {
        id: card
        anchors.centerIn: parent
        width: Math.min(parent.width - Commons.Style.space(32), Commons.Style.space(680))
        height: Math.min(parent.height - Commons.Style.space(32), Commons.Style.space(600))
        color: theme.paper
        borderSpec: Commons.Border.flat(theme.rule, Commons.Style.normalBorderWidth)
        radius: Commons.Style.cornerRadius

        MouseArea {
            anchors.fill: parent
            acceptedButtons: Qt.AllButtons
            onClicked: {}
        }

        Flickable {
            id: scroll
            anchors.fill: parent
            anchors.leftMargin: Commons.Style.space(20)
            anchors.rightMargin: Commons.Style.space(20)
            anchors.topMargin: Commons.Style.space(16)
            anchors.bottomMargin: Commons.Style.space(16)
            contentWidth: width
            contentHeight: guideColumn.implicitHeight
            clip: true
            boundsBehavior: Flickable.StopAtBounds

            Column {
                id: guideColumn
                width: scroll.width
                spacing: theme.spacingMd

                Item {
                    width: parent.width
                    height: Math.max(titleText.implicitHeight, closeButton.implicitHeight)

                    Text {
                        id: titleText
                        anchors.left: parent.left
                        anchors.right: closeButton.left
                        anchors.rightMargin: theme.spacingLg
                        anchors.verticalCenter: parent.verticalCenter
                        text: root.strings
                            ? root.strings.t("sources.setupGuide.title", "Read-only setup reference")
                            : "Read-only setup reference"
                        textFormat: Text.PlainText
                        color: theme.ink
                        font.family: root.fontFamily
                        font.pixelSize: theme.fontSubtitle
                        font.bold: true
                    }

                    Ui.Button {
                        id: closeButton
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        objectName: "sourcesSetupGuideClose"
                        text: root.strings
                            ? root.strings.t("sources.setupGuide.close", "Close")
                            : "Close"
                        bordered: true
                        foreground: theme.ink
                        accent: theme.accentText
                        fontFamily: root.fontFamily
                        fontSize: theme.fontBodySmall
                        onClicked: root.closeRequested()
                    }
                }

                Text {
                    width: parent.width
                    wrapMode: Text.WordWrap
                    text: root.strings
                        ? root.strings.t("sources.setupGuide.intro", "Lanarchy only reads from these services. Secret files are owner-only (chmod 600) under ~/.local/state/lanarchy; secrets are never stored in QML, snapshot files, logs, or inventory. Replace <placeholders> on your own machine.")
                        : "Lanarchy only reads from these services. Secret files are owner-only (chmod 600) under ~/.local/state/lanarchy; secrets are never stored in QML, snapshot files, logs, or inventory. Replace <placeholders> on your own machine."
                    textFormat: Text.PlainText
                    color: theme.secondary
                    font.family: root.fontFamily
                    font.pixelSize: theme.fontBodySmall
                }

                Repeater {
                    model: root.guides

                    delegate: Column {
                        id: guideEntry
                        required property var modelData
                        width: guideColumn.width
                        spacing: theme.spacingXs

                        Rectangle {
                            width: parent.width
                            height: 1
                            color: theme.rule
                        }

                        Text {
                            width: parent.width
                            wrapMode: Text.WordWrap
                            text: String(guideEntry.modelData.group || "").toUpperCase()
                                + "  ·  " + String(guideEntry.modelData.name || "")
                            textFormat: Text.PlainText
                            color: theme.ink
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBody
                            font.bold: true
                        }

                        Text {
                            width: parent.width
                            wrapMode: Text.WordWrap
                            text: String(guideEntry.modelData.access || "")
                            textFormat: Text.PlainText
                            color: theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBodySmall
                        }

                        Repeater {
                            model: Array.isArray(guideEntry.modelData.commands)
                                ? guideEntry.modelData.commands : []

                            delegate: Text {
                                id: commandText
                                required property var modelData
                                width: guideEntry.width
                                leftPadding: Commons.Style.space(8)
                                wrapMode: Text.WrapAnywhere
                                text: String(commandText.modelData || "")
                                textFormat: Text.PlainText
                                color: theme.accentText
                                font.family: root.fontFamily
                                font.pixelSize: theme.fontCaption
                                font.features: ({ "tnum": 1 })
                            }
                        }
                    }
                }
            }
        }
    }
}
