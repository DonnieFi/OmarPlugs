pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi
import "../model" as LanarchyModel
import "../model/Format.js" as Format

// Phase 5 live shell for Destination 3 (Sources):
// Displays live connector coverage, capability tags, freshness, and resolver
// status from SnapshotStore, ready for Phase 8's credentialed test-before-add
// connector workflow.
Item {
    id: root

    required property LanarchyModel.SnapshotStore store
    required property LanarchyModel.NavigationState navigation
    required property LanarchyModel.CollectorBridge bridge
    required property Commons.Translations strings
    property string fontFamily: Commons.Style.font.family

    LanarchyUi.Theme { id: theme }

    readonly property var sources: Array.isArray(root.store.coverageList) ? root.store.coverageList : []
    readonly property var resolvers: Array.isArray(root.store.resolvers) ? root.store.resolvers : []

    function statusMarkForSource(rawStatus) {
        var s = String(rawStatus || "").toLowerCase()
        if (s === "ok") return "reachable"
        if (s === "partial" || s === "stale" || s === "rate_limited") return "degraded"
        if (s === "unreachable" || s === "auth_failed") return "down"
        return "observed"
    }

    function statusLabelForSource(rawStatus) {
        var s = String(rawStatus || "ok").toLowerCase()
        return root.strings.t("sources.status." + s, s)
    }

    implicitHeight: root.sources.length > 0 || root.resolvers.length > 0
        ? Commons.Style.space(460)
        : emptySources.implicitHeight

    LanarchyUi.EmptyState {
        id: emptySources
        visible: root.sources.length === 0 && root.resolvers.length === 0
        anchors.centerIn: parent
        width: parent.width
        title: root.strings.t("sources.emptyTitle", "No source coverage reported yet")
        detail: root.strings.t("sources.emptyDetail", "Lanarchy discovers local interfaces, default routes, and neighbours automatically without credentials.")
        actionLabel: root.strings.t("action.refresh", "Refresh now")
        foreground: theme.ink
        secondary: theme.secondary
        accent: theme.accent
        fontFamily: root.fontFamily
        onActionTriggered: root.bridge.requestRefresh()
    }

    Flickable {
        visible: !emptySources.visible
        anchors.fill: parent
        contentWidth: width
        contentHeight: sourcesCol.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds

        Column {
            id: sourcesCol
            width: parent.width
            spacing: Commons.Style.space(20)

            Column {
                visible: root.sources.length > 0
                width: parent.width
                spacing: Commons.Style.spacing.md

                Ui.PanelSectionHeader {
                    text: root.strings.t("sources.heading", "OBSERVATION SOURCES")
                    foreground: theme.ink
                    fontFamily: root.fontFamily
                }

                Repeater {
                    model: root.sources

                    delegate: Rectangle {
                        id: srcCard
                        required property var modelData
                        width: parent.width
                        height: srcRow.implicitHeight + Commons.Style.space(18)
                        radius: Commons.Style.cornerRadius
                        color: srcMouse.containsMouse ? theme.hoverFill : "transparent"

                        Column {
                            id: srcRow
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.verticalCenter: parent.verticalCenter
                            anchors.leftMargin: Commons.Style.spacing.lg
                            anchors.rightMargin: Commons.Style.spacing.lg
                            spacing: Commons.Style.spacing.xs

                            Item {
                                width: parent.width
                                height: Math.max(srcNameRow.implicitHeight, srcStatusText.implicitHeight)

                                Row {
                                    id: srcNameRow
                                    anchors.left: parent.left
                                    anchors.verticalCenter: parent.verticalCenter
                                    spacing: Commons.Style.spacing.md

                                    LanarchyUi.StatusMark {
                                        anchors.verticalCenter: parent.verticalCenter
                                        status: root.statusMarkForSource(srcCard.modelData.status)
                                        size: Commons.Style.space(8)
                                        paperColor: theme.paper
                                        inkColor: theme.ink
                                        accentColor: theme.accent
                                    }

                                    Text {
                                        anchors.verticalCenter: parent.verticalCenter
                                        text: String(srcCard.modelData.name || srcCard.modelData.id || "")
                                        textFormat: Text.PlainText
                                        color: theme.ink
                                        font.family: root.fontFamily
                                        font.pixelSize: Commons.Style.font.body
                                        font.bold: true
                                    }
                                }

                                Text {
                                    id: srcStatusText
                                    anchors.right: parent.right
                                    anchors.verticalCenter: parent.verticalCenter
                                    text: root.statusLabelForSource(srcCard.modelData.status)
                                    textFormat: Text.PlainText
                                    color: theme.colorForStatus(srcCard.modelData.status)
                                    font.family: root.fontFamily
                                    font.pixelSize: Commons.Style.font.bodySmall
                                }
                            }

                            Text {
                                visible: Boolean(srcCard.modelData.detail)
                                width: parent.width
                                leftPadding: Commons.Style.space(16)
                                wrapMode: Text.WordWrap
                                text: String(srcCard.modelData.detail || "")
                                textFormat: Text.PlainText
                                color: theme.secondary
                                font.family: root.fontFamily
                                font.pixelSize: Commons.Style.font.bodySmall
                            }

                            Text {
                                visible: Array.isArray(srcCard.modelData.capabilities) && srcCard.modelData.capabilities.length > 0
                                width: parent.width
                                leftPadding: Commons.Style.space(16)
                                wrapMode: Text.WordWrap
                                text: Array.isArray(srcCard.modelData.capabilities) ? srcCard.modelData.capabilities.join("  ·  ") : ""
                                textFormat: Text.PlainText
                                color: theme.subtle
                                font.family: root.fontFamily
                                font.pixelSize: Commons.Style.font.caption
                            }
                        }

                        MouseArea {
                            id: srcMouse
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: root.navigation.select(String(srcCard.modelData.id || ""), "source", true)
                        }
                    }
                }
            }

            Column {
                visible: root.resolvers.length > 0
                width: parent.width
                spacing: Commons.Style.spacing.md

                Ui.PanelSectionHeader {
                    text: root.strings.t("sources.resolversHeading", "DNS RESOLVERS")
                    foreground: theme.ink
                    fontFamily: root.fontFamily
                }

                Repeater {
                    model: root.resolvers

                    delegate: Item {
                        id: resRow
                        required property var modelData
                        width: parent.width
                        height: Commons.Style.space(32)

                        Row {
                            anchors.left: parent.left
                            anchors.leftMargin: Commons.Style.spacing.lg
                            anchors.verticalCenter: parent.verticalCenter
                            spacing: Commons.Style.spacing.md

                            LanarchyUi.StatusMark {
                                anchors.verticalCenter: parent.verticalCenter
                                status: String(resRow.modelData.status || "unknown")
                                size: Commons.Style.space(8)
                                paperColor: theme.paper
                                inkColor: theme.ink
                                accentColor: theme.accent
                            }

                            Text {
                                anchors.verticalCenter: parent.verticalCenter
                                text: String(resRow.modelData.name || resRow.modelData.id || "")
                                textFormat: Text.PlainText
                                color: theme.ink
                                font.family: root.fontFamily
                                font.pixelSize: Commons.Style.font.body
                            }

                            Text {
                                visible: Boolean(resRow.modelData.address)
                                anchors.verticalCenter: parent.verticalCenter
                                text: String(resRow.modelData.address || "")
                                textFormat: Text.PlainText
                                color: theme.secondary
                                font.family: root.fontFamily
                                font.pixelSize: Commons.Style.font.bodySmall
                                font.features: ({ "tnum": 1 })
                            }
                        }

                        Text {
                            anchors.right: parent.right
                            anchors.rightMargin: Commons.Style.spacing.lg
                            anchors.verticalCenter: parent.verticalCenter
                            text: String(resRow.modelData.status) === "down"
                                ? root.strings.t("resolver.noResponse", "No response")
                                : Format.formatRtt(resRow.modelData.rttMs)
                            textFormat: Text.PlainText
                            color: String(resRow.modelData.status) === "down" ? theme.statusDown : theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: Commons.Style.font.bodySmall
                            font.features: ({ "tnum": 1 })
                        }
                    }
                }
            }
        }
    }
}
