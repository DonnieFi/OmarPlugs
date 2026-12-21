pragma ComponentBehavior: Bound
import QtQuick
import "../ui" as Kit
import "../inspector" as Inspector
import "../inspector/Details.js" as D

Column {
    id: root
    objectName: "externalSection"
    required property var endpoints
    visible: endpoints.length > 0
    spacing: theme.spacingMd
    Kit.Theme {
        id: theme
    }
    Rectangle {
        width: root.width
        height: 1
        color: theme.rule
    }
    Inspector.DetailLine {
        width: root.width
        font.bold: true
        color: theme.ink
        text: "External endpoints  ·  " + root.endpoints.length
    }
    Repeater {
        model: root.endpoints
        delegate: Row {
            id: edge
            required property var modelData
            spacing: theme.spacingMd
            Kit.StatusMark {
                status: edge.modelData.status || "unknown"
            }
            Inspector.DetailLine {
                width: Math.max(0, root.width - theme.spacingXl)
                text: D.join([edge.modelData.platform || edge.modelData.provider, edge.modelData.kind, edge.modelData.hostname, edge.modelData.url, edge.modelData.origin_ref || edge.modelData.originRef, D.upstreams(edge.modelData.upstreams), edge.modelData.status])
            }
        }
    }
}
