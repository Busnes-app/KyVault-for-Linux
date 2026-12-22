import QtQuick
import QtQuick.Layouts
import com.kysecurity.vault 1.0

// One labelled value on the item page. A secret is fetched only when shown and dropped when hidden.
RowLayout {
    id: root
    property string itemId
    property string field
    property string label
    property string value
    property bool secret: false
    property bool mono: secret
    property string link
    property string revealed
    readonly property bool shown: revealed !== ""
    width: parent ? parent.width : implicitWidth
    spacing: 0
    function toggle() {
        if (shown) {
            revealed = ""
            return
        }
        const r = Vault.get("secret", { id: itemId, field: field })
        if (r.ok)
            revealed = r.value.value
        else
            Vault.toast(r.text)
    }
    // Never show one item's secret under another, or an old value after a sync.
    onItemIdChanged: revealed = ""
    onFieldChanged: revealed = ""
    Connections {
        target: Vault
        enabled: root.shown
        function onContentsChanged() { root.revealed = ""; root.toggle() }
    }
    Column {
        Layout.fillWidth: true
        Layout.minimumWidth: 40
        spacing: 2
        KvText { width: parent.width; text: root.label; color: Theme.inkMuted; font.pixelSize: 13 }
        KvText {
            width: parent.width
            text: root.secret ? (root.shown ? root.revealed : "••••••••") : root.value
            color: Theme.inkStrong
            font.family: root.mono ? "IBM Plex Mono" : "Space Grotesk"
            wrapMode: Text.WrapAnywhere
            Accessible.name: root.label + ": " + (root.secret && !root.shown ? i18n("hidden") : text)
        }
    }
    KvIconButton { visible: root.secret; iconName: root.shown ? "eye-off" : "eye"; text: root.shown ? i18n("Hide %1", root.label) : i18n("Show %1", root.label); onClicked: root.toggle() }
    KvIconButton { visible: root.link !== ""; iconName: "external-link"; text: i18n("Open in browser"); onClicked: Vault.openUrl(root.link) }
    KvIconButton {
        iconName: "copy"
        text: i18n("Copy %1", root.label)
        onClicked: root.secret ? Vault.copyField(root.itemId, root.field) : Vault.copyPlain(root.value)
    }
}
