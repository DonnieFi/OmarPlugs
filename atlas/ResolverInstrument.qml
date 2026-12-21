import QtQuick
import qs.Commons as Commons

QtObject {
    required property Commons.Translations strings
    required property var resolvers
    required property int agree
    required property int differ
    readonly property bool paused: resolvers.length >= 2 && resolvers.some(r => r.status === "down")
    readonly property string verdict: paused ? strings.t("resolver.comparisonPaused", "Comparison paused")
        : agree + differ > 0 ? strings.t("atlas.verdict", "%1 agree · %2 differ").arg(agree).arg(differ)
        : strings.t("atlas.uncompared", "No comparison")
}
