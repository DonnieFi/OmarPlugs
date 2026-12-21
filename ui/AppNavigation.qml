import QtQuick
import qs.Commons as Commons
import qs.Ui as Ui
import ".." as Root

// Single-line chromeless top navigation bar: Castle Socket mark, LANARCHY
// wordmark, native Ui.ButtonGroup destination tabs, and PanelActionButton
// refresh. Accounts for centered tabs against the wider side anchor so brand
// and tabs never collide before wrapping cleanly onto two rows.
Item {
    id: root

    Theme { id: theme }

    required property string activeView
    required property Commons.Translations strings
    property bool alarmed: false
    property color foreground: theme.ink
    property color accent: Commons.Color.accent
    property color alertColor: Commons.Color.urgent
    property string fontFamily: theme.fontFamily

    signal viewSelected(string viewName)
    signal refreshRequested()

    readonly property var tabOptions: [
        { value: "atlas", label: root.strings.t("nav.atlas", "1 Atlas") },
        { value: "ledger", label: root.strings.t("nav.ledger", "2 Hosts & DNS") },
        { value: "sources", label: root.strings.t("nav.sources", "3 Sources") }
    ]

    // Centered tabs require clearance equal to twice the wider flanking control.
    readonly property real singleRowRequiredWidth: navTabs.implicitWidth
        + 2 * Math.max(brandRow.implicitWidth, refreshBtn.implicitWidth)
        + Commons.Style.space(32)
    readonly property bool stacked: root.width > 0 && root.width < root.singleRowRequiredWidth

    implicitHeight: stacked
        ? (Math.max(brandRow.implicitHeight, refreshBtn.implicitHeight) + theme.spacingLg + navTabs.implicitHeight)
        : Math.max(Commons.Style.space(36), brandRow.implicitHeight, navTabs.implicitHeight, refreshBtn.implicitHeight)

    Row {
        id: brandRow
        anchors.left: parent.left
        anchors.top: root.stacked ? parent.top : undefined
        anchors.verticalCenter: root.stacked ? undefined : parent.verticalCenter
        spacing: theme.spacingLg

        Root.LanarchyIcon {
            anchors.verticalCenter: parent.verticalCenter
            iconSize: Commons.Style.space(16)
            color: root.foreground
            accent: root.accent
            alert: root.alertColor
            alarmed: root.alarmed
        }

        Text {
            anchors.verticalCenter: parent.verticalCenter
            text: root.strings.t("app.title", "LANARCHY")
            textFormat: Text.PlainText
            color: root.foreground
            font.family: root.fontFamily
            font.pixelSize: theme.fontTitle
            font.bold: true
            font.letterSpacing: 1.5
        }
    }

    Ui.ButtonGroup {
        id: navTabs
        options: root.tabOptions
        value: root.activeView
        foreground: root.foreground
        background: "transparent"
        accent: root.accent
        fontFamily: root.fontFamily
        fontSize: theme.fontBody
        focusable: false

        anchors.horizontalCenter: root.stacked ? undefined : parent.horizontalCenter
        anchors.verticalCenter: root.stacked ? undefined : parent.verticalCenter
        anchors.left: root.stacked ? parent.left : undefined
        anchors.top: root.stacked ? brandRow.bottom : undefined
        anchors.topMargin: root.stacked ? theme.spacingLg : 0

        onChanged: function(nextValue) {
            root.viewSelected(nextValue)
        }
    }

    Ui.PanelActionButton {
        id: refreshBtn
        anchors.right: parent.right
        anchors.top: root.stacked ? parent.top : undefined
        anchors.verticalCenter: root.stacked ? undefined : parent.verticalCenter
        iconText: "↻"
        tooltipText: root.strings.t("nav.refreshTooltip", "Refresh observations (r)")
        foreground: root.foreground
        fontFamily: root.fontFamily
        onClicked: root.refreshRequested()
    }
}
