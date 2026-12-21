pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import "../ui" as Kit
import "Details.js" as D

Column {
    id: root
    objectName: "dnsComparison"
    required property var diff
    readonly property var answers: diff.resolvers || ({})
    Kit.Theme {
        id: theme
    }
    spacing: theme.spacingSm
    DetailLine {
        width: root.width
        font.bold: true
        color: root.diff.kind === "agree" ? theme.ink : theme.statusCaution
        text: D.join([root.diff.owner, root.diff.recordType, root.diff.kind.replace(/_/g, " "), root.diff.severity])
    }
    Flow {
        width: root.width
        spacing: theme.spacingLg
        Repeater {
            model: Object.keys(root.answers)
            delegate: Column {
                id: side
                required property string modelData
                readonly property var result: root.answers[modelData]
                width: root.width < Commons.Style.space(380) ? root.width : (root.width - theme.spacingLg) / 2
                spacing: theme.spacingXxs
                DetailLine {
                    width: side.width
                    color: theme.ink
                    font.bold: true
                    text: D.join([side.result.name || side.modelData, side.result.rcode, side.result.status])
                }
                DetailLine {
                    width: side.width
                    text: D.join(side.result.answers || [], "\n") || "No answer"
                }
                DetailLine {
                    width: side.width
                    text: D.join([side.result.wildcardMatch ? "Wildcard" : "", side.result.matchedOwner, D.join(side.result.recordIds || [], ", ")])
                }
            }
        }
    }
    DetailLine {
        width: root.width
        text: D.join([root.diff.summary]) || (root.diff.kind === "agree" ? "Resolver answers agree." : "Check the resolver results above for missing or different answers.")
    }
}
