pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import "../ui" as LanarchyUi
import "../model" as LanarchyModel
import "../model/Format.js" as Format
import "SourcesModel.js" as SourcesModel

// Destination 3 (Sources): complete read-only connector health view.
// Pluggable connectors are shown as calm tectonic rows with semantic status
// marks, read-only capability summaries, honest counts, freshness, latency,
// safe error codes, and inline expandable detail/setup hints. A quiet
// first-minute onboarding card appears when only passive local discovery is
// active; the setup sheet is a read-only CLI/0600 reference with zero secret
// input fields.
Item {
    id: root

    required property LanarchyModel.SnapshotStore store
    required property LanarchyModel.NavigationState navigation
    required property LanarchyModel.CollectorBridge bridge
    required property Commons.Translations strings
    property string fontFamily: theme.fontFamily
    property bool setupGuideOpen: false

    LanarchyUi.Theme { id: theme }

    readonly property var sources: Array.isArray(root.store.coverageList) ? root.store.coverageList : []
    readonly property var resolvers: Array.isArray(root.store.resolvers) ? root.store.resolvers : []
    readonly property var sourceRows: SourcesModel.buildSourceRows(
        root.sources,
        root.store.hosts,
        root.store.records,
        root.store.routes,
        root.store.externalEndpoints,
        root.resolvers
    )
    readonly property bool showOnboarding: root.store.loaded && SourcesModel.shouldShowOnboarding(root.sources)

    readonly property var selectableIds: {
        const list = []
        for (let i = 0; i < root.sourceRows.length; i++) {
            list.push({ id: String(root.sourceRows[i].id || ""), kind: "source" })
        }
        for (let j = 0; j < root.resolvers.length; j++) {
            list.push({ id: String(root.resolvers[j].id || ""), kind: "resolver" })
        }
        return list
    }

    function selectSource(id) {
        const sid = String(id || "")
        if (root.navigation.selectedKind === "source" && root.navigation.selectedId === sid) {
            root.navigation.inspectorOpen = !root.navigation.inspectorOpen
            return
        }
        root.navigation.select(sid, "source", true)
    }

    function stepSelection(delta) {
        if (root.selectableIds.length === 0) return
        let idx = -1
        for (let i = 0; i < root.selectableIds.length; i++) {
            if (root.selectableIds[i].id === root.navigation.selectedId
                    && root.selectableIds[i].kind === root.navigation.selectedKind) {
                idx = i
                break
            }
        }
        const next = idx < 0 ? 0 : Math.max(0, Math.min(root.selectableIds.length - 1, idx + delta))
        const target = root.selectableIds[next]
        root.navigation.select(target.id, target.kind, false)
        const item = next < root.sourceRows.length
            ? sourceRowsRepeater.itemAt(next)
            : resolverRows.itemAt(next - root.sourceRows.length)
        if (!item) return
        const top = item.mapToItem(contentColumn, 0, 0).y
        if (top < scroll.contentY) scroll.contentY = top
        else if (top + item.height > scroll.contentY + scroll.height)
            scroll.contentY = Math.max(0, top + item.height - scroll.height)
    }

    function activateSelection() {
        if (root.selectableIds.length === 0) return
        let found = false
        for (let i = 0; i < root.selectableIds.length; i++) {
            if (root.selectableIds[i].id === root.navigation.selectedId
                    && root.selectableIds[i].kind === root.navigation.selectedKind) {
                found = true
                break
            }
        }
        if (!found) {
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

    implicitHeight: root.store.loaded
        ? Commons.Style.space(460)
        : Math.max(loadingState.implicitHeight, Commons.Style.space(220))

    LanarchyUi.EmptyState {
        id: loadingState
        visible: root.store.loading && !root.store.loaded
        anchors.centerIn: parent
        width: parent.width
        title: root.strings.t("sources.loadingTitle", "Listening to your local network")
        detail: root.strings.t("sources.loadingDetail", "Local interfaces, routes, neighbours, and mDNS will appear after the first collector pass.")
        foreground: theme.ink
        secondary: theme.secondary
        accent: theme.accent
        fontFamily: root.fontFamily
    }

    Flickable {
        id: scroll
        visible: root.store.loaded
        anchors.fill: parent
        contentWidth: width
        contentHeight: contentColumn.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds

        Column {
            id: contentColumn
            width: parent.width
            spacing: Commons.Style.space(18)

            OnboardingCard {
                id: onboardingCard
                objectName: "sourcesOnboardingCard"
                visible: root.showOnboarding
                width: parent.width
                strings: root.strings
                fontFamily: root.fontFamily
                onSetupGuideRequested: root.setupGuideOpen = true
            }

            LanarchyUi.EmptyState {
                id: emptySources
                visible: root.sourceRows.length === 0 && root.resolvers.length === 0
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

            Column {
                id: sourceSection
                visible: root.sourceRows.length > 0
                width: parent.width
                spacing: theme.spacingMd

                Item {
                    width: parent.width
                    height: Math.max(sourcesHeader.implicitHeight, setupGuideButton.implicitHeight)

                    Ui.PanelSectionHeader {
                        id: sourcesHeader
                        anchors.left: parent.left
                        anchors.verticalCenter: parent.verticalCenter
                        text: root.strings.t("sources.heading", "OBSERVATION SOURCES")
                        foreground: theme.ink
                        fontFamily: root.fontFamily
                    }

                    Ui.Button {
                        id: setupGuideButton
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        objectName: "sourcesHeaderSetupGuideButton"
                        text: root.strings.t("sources.setupGuide", "Setup guide")
                        bordered: true
                        foreground: theme.ink
                        accent: theme.accentText
                        fontFamily: root.fontFamily
                        fontSize: theme.fontBodySmall
                        onClicked: root.setupGuideOpen = true
                    }
                }

                Repeater {
                    id: sourceRowsRepeater
                    model: root.sourceRows

                    delegate: SourceRow {
                        id: sourceRow
                        required property var modelData
                        width: sourceSection.width
                        row: sourceRow.modelData
                        selected: root.navigation.selectedKind === "source"
                            && root.navigation.selectedId === String(sourceRow.modelData.id || "")
                        expanded: sourceRow.selected && root.navigation.inspectorOpen
                        strings: root.strings
                        fontFamily: root.fontFamily
                        onActivated: root.selectSource(String(sourceRow.modelData.id || ""))
                        onSetupRequested: root.setupGuideOpen = true
                    }
                }
            }

            Column {
                id: resolverSection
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

                        width: resolverSection.width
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
                            color: resRow.isSelected ? theme.secondaryOnSelected
                                : String(resRow.modelData.status) === "down" ? theme.statusDown : theme.secondary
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

    SetupGuideSheet {
        objectName: "sourcesSetupGuideSheet"
        anchors.fill: parent
        opened: root.setupGuideOpen
        strings: root.strings
        fontFamily: root.fontFamily
        onCloseRequested: root.setupGuideOpen = false
    }
}
