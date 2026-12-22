pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Shapes
import qs.Commons as Commons
import "../ui" as Kit

// Quiet single-line architectural legend anchored along the bottom edge of the
// Atlas. Uses live StatusMark shapes and active Omarchy theme colors so the key
// always matches the canvas across all 24 dark & light themes.
Item {
    id: root

    required property Kit.Theme theme
    required property Commons.Translations strings
    property string fontFamily: theme.fontFamily

    readonly property var items: [
        { status: "reachable", label: root.strings.t("legend.reachable", "Reachable") },
        { status: "observed", label: root.strings.t("legend.observed", "Observed") },
        { status: "new", label: root.strings.t("legend.new", "New") },
        { status: "drift", label: root.strings.t("legend.caution", "Drift / caution") },
        { status: "down", label: root.strings.t("legend.down", "Down") }
    ]

    readonly property bool wrapHint: root.width > 0
        && (keyFlow.implicitWidth + hintText.implicitWidth + 24) > root.width

    implicitHeight: topRule.height + 8
        + (wrapHint
            ? (keyFlow.implicitHeight + 6 + hintText.implicitHeight)
            : Math.max(keyFlow.implicitHeight, hintText.implicitHeight))
        + 4

    Rectangle {
        id: topRule
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        height: 1
        color: root.theme.rule
    }

    Flow {
        id: keyFlow
        anchors.top: topRule.bottom
        anchors.topMargin: 8
        anchors.left: parent.left
        width: root.wrapHint ? parent.width : Math.max(0, parent.width - hintText.implicitWidth - 16)
        spacing: 14

        Repeater {
            model: root.items
            delegate: Row {
                id: entry
                required property var modelData
                spacing: 6

                Kit.StatusMark {
                    anchors.verticalCenter: parent.verticalCenter
                    status: entry.modelData.status
                    size: 7
                    strings: root.strings
                }

                Text {
                    anchors.verticalCenter: parent.verticalCenter
                    textFormat: Text.PlainText
                    text: entry.modelData.label
                    font.family: root.fontFamily
                    font.pixelSize: root.theme.fontCaption
                    color: root.theme.secondary
                }
            }
        }

        // Flowing water trace key swatch (matches active Omarchy theme accent).
        Row {
            spacing: 6

            Shape {
                width: 22
                height: 10
                anchors.verticalCenter: parent.verticalCenter
                antialiasing: true
                ShapePath {
                    fillColor: "transparent"
                    strokeColor: root.theme.accentText
                    strokeWidth: 2
                    capStyle: ShapePath.RoundCap
                    PathSvg { path: "M1 8 C7 8 15 2 21 2" }
                }
            }

            Text {
                anchors.verticalCenter: parent.verticalCenter
                textFormat: Text.PlainText
                text: root.strings.t("legend.trace", "Live trace")
                font.family: root.fontFamily
                font.pixelSize: root.theme.fontCaption
                color: root.theme.secondary
            }
        }
    }

    Text {
        id: hintText
        anchors.top: root.wrapHint ? keyFlow.bottom : topRule.bottom
        anchors.topMargin: root.wrapHint ? 6 : 8
        anchors.left: root.wrapHint ? parent.left : undefined
        anchors.right: root.wrapHint ? undefined : parent.right
        textFormat: Text.PlainText
        text: root.strings.t("legend.hint", "Hover to trace · Click to inspect · ? keys")
        font.family: root.fontFamily
        font.pixelSize: root.theme.fontCaption
        color: root.theme.subtle
    }
}
