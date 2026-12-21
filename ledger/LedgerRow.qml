pragma ComponentBehavior: Bound
import QtQuick
import qs.Commons as Commons
import "../ui" as Kit
import "../inspector" as Inspector
import "../inspector/Details.js" as D
import "../model" as Model
import "../model/Format.js" as Format

Rectangle {
    id: root
    required property Model.SnapshotStore store
    required property var entry
    property bool selected: false
    property bool heading: false
    signal activated
    Kit.Theme {
        id: theme
    }
    readonly property var h: entry.host
    readonly property var item: entry[entry.rowKind] || ({})
    readonly property var names: h ? D.names(h, store.recordsForHost(h.id)) : []
    readonly property int compared: names.filter(n => store.dnsDiffs.some(d => d.owner === n)).length
    readonly property int agreements: names.filter(n => !store.diffsByOwner[n] && store.dnsDiffs.some(d => d.owner === n && d.kind === "agree")).length
    readonly property bool compact: width < Commons.Style.space(720)
    readonly property var cells: {
        if (heading)
            return ["HOST / ITEM", "ADDRESS", "DNS", "PROXY", "PRESENCE", "SOURCE"];
        if (entry.group)
            return [entry.group];
        if (h)
            return [D.join([h.displayName, h.role], "\n"), h.primaryIp, D.join(names.concat(compared ? [agreements + "/" + compared + " agree"] : names.length ? ["Not compared"] : []), "\n"), D.join(store.routesForHost(h.id).map(r => r.label), "\n"), D.join([h.status, Format.isValidNumber(h.rttMs) ? Format.formatRtt(h.rttMs) : ""], "\n"), h.sourceIds[0] || h.provenance];
        return [D.join([item.owner || item.name || item.label, entry.rowKind], "\n"), item.address || item.value, item.kind || item.type, D.upstreams(item.upstreams), item.severity || item.status, item.sourceId];
    }
    height: body.height + theme.spacingMd * 2
    color: selected ? theme.selectedFill : mouse.containsMouse ? theme.hoverFill : "transparent"
    radius: Commons.Style.cornerRadius
    Kit.StatusMark {
        visible: !root.heading && !root.entry.group
        x: theme.spacingSm
        anchors.verticalCenter: parent.verticalCenter
        selected: root.selected
        status: root.entry.diff || root.item.hasDrift ? "drift" : root.item.isNew ? "new" : root.item.status || "observed"
    }
    Row {
        id: body
        x: Commons.Style.space(26)
        y: theme.spacingMd
        width: Math.max(0, root.width - x)
        Repeater {
            model: root.compact || root.entry.group ? [D.join(root.cells)] : root.cells
            delegate: Inspector.DetailLine {
                required property int index
                required property var modelData
                width: body.width * (root.compact || root.entry.group ? 1 : [.20, .17, .20, .16, .13, .14][index])
                rightPadding: theme.spacingSm
                visible: !root.compact || !!text
                text: D.join([modelData])
                font.bold: index === 0 || root.heading
                font.pixelSize: root.heading ? theme.fontCaption : theme.fontBodySmall
                color: root.selected ? (index ? theme.secondaryOnSelected : theme.accentOnSelected) : index ? theme.secondary : theme.ink
            }
        }
    }
    MouseArea {
        id: mouse
        anchors.fill: parent
        enabled: !root.heading
        hoverEnabled: true
        cursorShape: Qt.PointingHandCursor
        onClicked: root.activated()
    }
}
