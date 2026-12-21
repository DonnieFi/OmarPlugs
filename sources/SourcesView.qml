pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi
import "../model" as LanarchyModel
import "../model/Format.js" as Format

// Phase 5 live shell for Destination 3 (Sources):
// Displays live connector coverage, capability tags, freshness, and resolver
// status from SnapshotStore with full keyboard cursor navigation and
// non-colliding responsive rows.
Item {
    id: root

    required property LanarchyModel.SnapshotStore store
    required property LanarchyModel.NavigationState navigation
    required property LanarchyModel.CollectorBridge bridge
    required property Commons.Translations strings
    property string fontFamily: theme.fontFamily

    LanarchyUi.Theme { id: theme }

    readonly property var sources: Array.isArray(root.store.coverageList) ? root.store.coverageList : []
    readonly property var resolvers: Array.isArray(root.store.resolvers) ? root.store.resolvers : []

    readonly property var selectableIds: {
        const list = []
        for (let i = 0; i < sources.length; i++) {
            list.push({ id: String(sources[i].id || ""), kind: "source" })
        }
        for (let j = 0; j < resolvers.length; j++) {
            list.push({ id: String(resolvers[j].id || ""), kind: "resolver" })
        }
        return list
    }

    function stepSelection(delta) {
        if (root.selectableIds.length === 0) return
        let idx = -1
        for (let i = 0; i < root.selectableIds.length; i++) {
            if (root.selectableIds[i].id === root.navigation.selectedId) {
                idx = i
                break
            }
        }
        const next = idx < 0 ? 0 : Math.max(0, Math.min(root.selectableIds.length - 1, idx + delta))
        const target = root.selectableIds[next]
        root.navigation.select(target.id, target.kind, false)
        const item = next < root.sources.length ? sourceRows.itemAt(next) : resolverRows.itemAt(next - root.sources.length)
        if (!item) return
        const top = item.mapToItem(sourcesCol, 0, 0).y
        if (top < scroll.contentY) scroll.contentY = top
        else if (top + item.height > scroll.contentY + scroll.height)
            scroll.contentY = Math.max(0, top + item.height - scroll.height)
    }

    function activateSelection() {
        if (root.selectableIds.length === 0) return
        if (!root.selectableIds.some(function(row) { return row.id === root.navigation.selectedId })) {
            const first = root.selectableIds[0]
            root.navigation.select(first.id, first.kind, true)
            return
        }
        if (root.navigation.selectedKind === "resolver") {
            root.navigation.inspectInAtlas(root.navigation.selectedId, "resolver")
        } else {
            root.navigation.inspectorOpen = !root.navigation.inspectorOpen
        }
    }

    function statusMarkForSource(rawStatus) {
        const s = String(rawStatus || "").toLowerCase()
        if (s === "ok") return "reachable"
        if (s === "partial" || s === "stale" || s === "rate_limited") return "degraded"
        if (s === "unreachable" || s === "auth_failed") return "down"
        return "observed"
    }

    function statusLabelForSource(rawStatus) {
        const s = String(rawStatus || "ok").toLowerCase()
        return root.strings.t("sources.status." + s, s)
    }

    implicitHeight: root.sources.length > 0 || root.resolvers.length > 0
        ? Commons.Style.space(420)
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
        id: scroll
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
                spacing: theme.spacingMd

                Ui.PanelSectionHeader {
                    text: root.strings.t("sources.heading", "OBSERVATION SOURCES")
                    foreground: theme.ink
                    fontFamily: root.fontFamily
                }

                Repeater {
                    id: sourceRows
                    model: root.sources

                    delegate: Rectangle {
                        id: srcCard
                        required property var modelData
                        readonly property bool isSelected: root.navigation.selectedKind === "source"
                            && root.navigation.selectedId === String(modelData.id || "")

                        width: parent.width
                        height: srcRow.implicitHeight + Commons.Style.space(18)
                        radius: Commons.Style.cornerRadius
                        color: isSelected
                            ? theme.selectedFill
                            : (srcMouse.containsMouse ? theme.hoverFill : "transparent")

                        Rectangle {
                            visible: srcCard.isSelected
                            anchors.left: parent.left
                            anchors.top: parent.top
                            anchors.bottom: parent.bottom
                            anchors.topMargin: theme.spacingSm
                            anchors.bottomMargin: theme.spacingSm
                            width: Commons.Style.space(2)
                            color: theme.accentOnSelected
                        }

                        Column {
                            id: srcRow
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.verticalCenter: parent.verticalCenter
                            anchors.leftMargin: theme.spacingLg
                            anchors.rightMargin: theme.spacingLg
                            spacing: theme.spacingXs

                            Item {
                                width: parent.width
                                height: Math.max(srcNameText.implicitHeight, srcStatusText.implicitHeight)

                                LanarchyUi.StatusMark {
                                    id: srcMark
                                    selected: srcCard.isSelected
                                    anchors.left: parent.left
                                    anchors.verticalCenter: parent.verticalCenter
                                    status: root.statusMarkForSource(srcCard.modelData.status)
                                    size: Commons.Style.space(8)
                                    strings: root.strings
                                }

                                Text {
                                    id: srcStatusText
                                    width: Math.min(implicitWidth, parent.width * 0.45)
                                    elide: Text.ElideRight
                                    anchors.right: parent.right
                                    anchors.verticalCenter: parent.verticalCenter
                                    text: root.statusLabelForSource(srcCard.modelData.status)
                                    textFormat: Text.PlainText
                                    color: srcCard.isSelected ? theme.secondaryOnSelected : theme.colorForStatus(srcCard.modelData.status)
                                    font.family: root.fontFamily
                                    font.pixelSize: theme.fontBodySmall
                                }

                                Text {
                                    id: srcNameText
                                    anchors.left: srcMark.right
                                    anchors.leftMargin: theme.spacingMd
                                    anchors.right: srcStatusText.left
                                    anchors.rightMargin: theme.spacingLg
                                    anchors.verticalCenter: parent.verticalCenter
                                    elide: Text.ElideRight
                                    text: String(srcCard.modelData.name || srcCard.modelData.id || "")
                                    textFormat: Text.PlainText
                                    color: srcCard.isSelected ? theme.accentOnSelected : theme.ink
                                    font.family: root.fontFamily
                                    font.pixelSize: theme.fontBody
                                    font.bold: true
                                }
                            }

                            Text {
                                visible: srcCard.isSelected && root.navigation.inspectorOpen
                                width: parent.width
                                wrapMode: Text.Wrap
                                text: [srcCard.modelData.providerKind, srcCard.modelData.sourceId,
                                    srcCard.modelData.observedAt].filter(Boolean).join("  ·  ")
                                textFormat: Text.PlainText
                                color: theme.secondaryOnSelected
                                font.family: root.fontFamily
                                font.pixelSize: theme.fontBodySmall
                            }

                            Text {
                                visible: Boolean(srcCard.modelData.detail)
                                width: parent.width
                                leftPadding: Commons.Style.space(16)
                                wrapMode: Text.WordWrap
                                text: String(srcCard.modelData.detail || "")
                                textFormat: Text.PlainText
                                color: srcCard.isSelected ? theme.secondaryOnSelected : theme.secondary
                                font.family: root.fontFamily
                                font.pixelSize: theme.fontBodySmall
                            }

                            Text {
                                visible: Array.isArray(srcCard.modelData.capabilities) && srcCard.modelData.capabilities.length > 0
                                width: parent.width
                                leftPadding: Commons.Style.space(16)
                                wrapMode: Text.WordWrap
                                text: Array.isArray(srcCard.modelData.capabilities) ? srcCard.modelData.capabilities.join("  ·  ") : ""
                                textFormat: Text.PlainText
                                color: srcCard.isSelected ? theme.secondaryOnSelected : theme.subtle
                                font.family: root.fontFamily
                                font.pixelSize: theme.fontCaption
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
                spacing: theme.spacingMd

                Ui.PanelSectionHeader {
                    text: root.strings.t("sources.resolversHeading", "DNS RESOLVERS")
                    foreground: theme.ink
                    fontFamily: root.fontFamily
                }

                Repeater {
                    id: resolverRows
                    model: root.resolvers

                    delegate: Rectangle {
                        id: resRow
                        required property var modelData
                        readonly property bool isSelected: root.navigation.selectedKind === "resolver"
                            && root.navigation.selectedId === String(modelData.id || "")
                        readonly property string resSubtitle: Boolean(modelData.address)
                            ? (String(modelData.name || modelData.id || "") + "  ·  " + String(modelData.address))
                            : String(modelData.name || modelData.id || "")

                        width: parent.width
                        height: Commons.Style.space(34)
                        radius: Commons.Style.cornerRadius
                        color: isSelected
                            ? theme.selectedFill
                            : (resMouse.containsMouse ? theme.hoverFill : "transparent")

                        Rectangle {
                            visible: resRow.isSelected
                            anchors.left: parent.left
                            anchors.top: parent.top
                            anchors.bottom: parent.bottom
                            anchors.topMargin: theme.spacingSm
                            anchors.bottomMargin: theme.spacingSm
                            width: Commons.Style.space(2)
                            color: theme.accentOnSelected
                        }

                        LanarchyUi.StatusMark {
                            id: resMark
                            selected: resRow.isSelected
                            anchors.left: parent.left
                            anchors.leftMargin: theme.spacingLg
                            anchors.verticalCenter: parent.verticalCenter
                            status: String(resRow.modelData.status || "unknown")
                            size: Commons.Style.space(8)
                            strings: root.strings
                        }

                        Text {
                            id: resRttText
                            width: Math.min(implicitWidth, parent.width * 0.40)
                            elide: Text.ElideRight
                            anchors.right: parent.right
                            anchors.rightMargin: theme.spacingLg
                            anchors.verticalCenter: parent.verticalCenter
                            text: String(resRow.modelData.status) === "down"
                                ? root.strings.t("resolver.noResponse", "No response")
                                : Format.formatRtt(resRow.modelData.rttMs)
                            textFormat: Text.PlainText
                            color: resRow.isSelected ? theme.secondaryOnSelected : String(resRow.modelData.status) === "down" ? theme.statusDown : theme.secondary
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBodySmall
                            font.features: ({ "tnum": 1 })
                        }

                        Text {
                            anchors.left: resMark.right
                            anchors.leftMargin: theme.spacingMd
                            anchors.right: resRttText.left
                            anchors.rightMargin: theme.spacingLg
                            anchors.verticalCenter: parent.verticalCenter
                            elide: Text.ElideRight
                            text: resRow.resSubtitle
                            textFormat: Text.PlainText
                            color: resRow.isSelected ? theme.accentOnSelected : theme.ink
                            font.family: root.fontFamily
                            font.pixelSize: theme.fontBody
                            font.features: ({ "tnum": 1 })
                        }

                        MouseArea {
                            id: resMouse
                            anchors.fill: parent
                            hoverEnabled: true
                            cursorShape: Qt.PointingHandCursor
                            onClicked: root.navigation.inspectInAtlas(resRow.modelData.id, "resolver")
                        }
                    }
                }
            }
        }
    }
}
