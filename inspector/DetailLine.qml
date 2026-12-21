import QtQuick
import "../ui" as Kit

Text {
    Kit.Theme {
        id: theme
    }
    textFormat: Text.PlainText
    wrapMode: Text.Wrap
    visible: text.length > 0
    font.family: theme.fontFamily
    font.pixelSize: theme.fontBodySmall
    color: theme.secondary
}
