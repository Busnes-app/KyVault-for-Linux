import QtQuick
import QtQuick.Layouts
import com.kysecurity.vault 1.0
import "../components"

Item {
    id: root
    property string itemId
    property string notice
    property bool showBack: false
    property var d: null
    // An item that asks for the master password first has only what the list shows, see item::detail.
    readonly property bool open: d !== null && !d.needsReprompt
    signal back()
    signal edit()
    signal gone()

    readonly property var idLabels: ({
        title: i18n("Title"), firstName: i18n("First name"), middleName: i18n("Middle name"), lastName: i18n("Last name"),
        username: i18n("Username"), company: i18n("Company"), ssn: i18n("Social security number"), passportNumber: i18n("Passport number"),
        licenseNumber: i18n("Licence number"), email: i18n("Email"), phone: i18n("Phone"), address1: i18n("Address"), address2: i18n("Address line 2"),
        address3: i18n("Address line 3"), city: i18n("Town or city"), state: i18n("State or county"), postalCode: i18n("Postal code"), country: i18n("Country") })

    function load() {
        const r = itemId ? Vault.get("item", { id: itemId }) : { ok: false }
        d = r.ok ? Object.assign({ uris: [], identity: [], fields: [], notes: "", attachments: 0 }, r.value) : null
        if (itemId && !r.ok && r.code === "not_found")
            gone()
        tick()
    }
    function tick() {
        if (!d || !d.hasTotp || d.needsReprompt)
            return
        const r = Vault.get("totp", { id: itemId })
        code.text = r.ok ? r.value.code.replace(/^(\d{3})(\d{3})$/, "$1 $2") : i18n("Not available")
        code.remaining = r.ok ? r.value.remaining : 0
        code.period = r.ok ? r.value.period : 30
    }
    onItemIdChanged: { flick.contentY = 0; load() }
    Component.onCompleted: load()
    Connections { target: Vault; function onContentsChanged() { root.load() } }
    Timer { interval: 1000; repeat: true; running: root.visible && root.open && root.d.hasTotp; onTriggered: root.tick() }

    function act(method, done) {
        Vault.run(method, { id: itemId, base: d.base }, r => { if (!r.ok) Vault.toast(r.text); else if (done) Vault.toast(done) })
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0
        visible: root.d !== null
        RowLayout {
            Layout.fillWidth: true
            Layout.preferredHeight: 56
            Layout.leftMargin: root.showBack ? 4 : 16
            Layout.rightMargin: 4
            spacing: 0
            KvIconButton { objectName: "back"; visible: root.showBack; iconName: "arrow-left"; text: i18n("Back"); onClicked: root.back() }
            Item { Layout.fillWidth: true }
            KvIconButton {
                visible: root.d !== null && !root.d.trashed
                iconName: root.d && root.d.favorite ? "star-filled" : "star"
                tint: root.d && root.d.favorite ? Theme.accent : Theme.ink
                text: root.d && root.d.favorite ? i18n("Remove from favourites") : i18n("Add to favourites")
                onClicked: Vault.run("set_favorite", { id: root.itemId, base: root.d.base, on: !root.d.favorite }, r => { if (!r.ok) Vault.toast(r.text) })
            }
            KvIconButton { objectName: "edit"; visible: root.d !== null && root.d.editable && root.d.viewPassword && !root.d.needsReprompt && ["login", "card", "identity", "note"].includes(root.d.type); iconName: "pencil"; text: i18n("Edit"); onClicked: root.edit() }
            KvIconButton { visible: root.d !== null && root.d.trashed; iconName: "rotate-ccw"; text: i18n("Restore"); onClicked: root.act("restore_item", i18n("Restored")) }
            KvIconButton { visible: root.d !== null && (root.d.trashed || root.d.editable); iconName: "trash-2"; tint: Theme.danger; text: root.d && root.d.trashed ? i18n("Delete for good") : i18n("Move to trash"); onClicked: remove.question() }
        }
        FormFlick {
            id: flick
            Layout.fillWidth: true
            Layout.fillHeight: true
            maxWidth: 640
            margin: 16

            Banner { objectName: "notice"; text: root.notice; kind: "warning" }
            KvText { width: parent.width; text: root.d ? root.d.name : ""; color: Theme.inkStrong; font.pixelSize: 24; font.weight: Font.DemiBold; wrapMode: Text.Wrap; Accessible.role: Accessible.Heading }

            Card {
                visible: root.d !== null && root.d.needsReprompt
                title: i18n("This item is protected")
                KvText { width: parent.width; text: i18n("Enter your master password to see or change it.") }
                KvButton { text: i18n("Enter master password"); iconName: "lock"; onClicked: reprompt.open() }
            }
            Card {
                visible: root.open && root.d.type === "login" && !!(root.d.username || root.d.hasPassword || root.d.hasTotp || root.d.uris.length || root.d.passkeys)
                ValueRow { visible: value !== ""; itemId: root.itemId; label: i18n("Username"); value: root.d && root.d.username || "" }
                ValueRow { objectName: "passwordRow"; visible: root.d !== null && root.d.hasPassword; itemId: root.itemId; field: "password"; secret: true; label: i18n("Password") }
                RowLayout {
                    id: code
                    property string text
                    property int remaining
                    property int period: 30
                    visible: root.d !== null && root.d.hasTotp
                    width: parent.width
                    spacing: 0
                    Column {
                        Layout.fillWidth: true
                        spacing: 2
                        KvText { text: i18n("Verification code"); color: Theme.inkMuted; font.pixelSize: 13 }
                        KvText { text: code.text; color: Theme.inkStrong; font.family: "IBM Plex Mono"; font.pixelSize: 20 }
                    }
                    KvText { text: i18np("%1 s", "%1 s", code.remaining); color: code.remaining <= 5 ? Theme.danger : Theme.inkMuted; font.pixelSize: 13; Accessible.name: i18np("%1 second left", "%1 seconds left", code.remaining) }
                    KvIconButton { iconName: "copy"; text: i18n("Copy verification code"); onClicked: Vault.copyCode(root.itemId) }
                }
                Repeater {
                    model: root.d && root.d.uris || []
                    ValueRow { required property string modelData; required property int index; itemId: root.itemId; label: index === 0 ? i18n("Website") : i18n("Website %1", index + 1); value: modelData; link: /^https?:\/\//i.test(modelData) || !/:\/\//.test(modelData) ? modelData : "" }
                }
                KvText { width: parent.width; visible: root.d !== null && root.d.passkeys > 0; text: i18n("This login has a passkey. Passkeys cannot be used from this app yet."); color: Theme.inkMuted; font.pixelSize: 13 }
                KvText { width: parent.width; visible: root.d !== null && !root.d.viewPassword; text: i18n("Your organisation lets you use this login without seeing its password."); color: Theme.inkMuted; font.pixelSize: 13 }
            }
            Card {
                visible: root.open && root.d.type === "card"
                readonly property var c: root.d && root.d.card || {}
                ValueRow { visible: value !== ""; itemId: root.itemId; label: i18n("Name on card"); value: parent.parent.c.cardholderName || "" }
                ValueRow { visible: !!parent.parent.c.hasNumber; itemId: root.itemId; field: "number"; secret: true; label: i18n("Card number") }
                ValueRow { visible: value !== ""; itemId: root.itemId; label: i18n("Brand"); value: parent.parent.c.brand || "" }
                ValueRow { visible: !!(parent.parent.c.expMonth || parent.parent.c.expYear); itemId: root.itemId; label: i18n("Expires"); value: [parent.parent.c.expMonth, parent.parent.c.expYear].filter(x => x).join(" / ") }
                ValueRow { visible: !!parent.parent.c.hasCode; itemId: root.itemId; field: "code"; secret: true; label: i18n("Security code") }
            }
            Card {
                visible: root.open && root.d.type === "identity" && root.d.identity.length > 0
                Repeater {
                    model: root.d && root.d.identity || []
                    ValueRow { required property var modelData; itemId: root.itemId; field: modelData.field; label: root.idLabels[modelData.field]; secret: modelData.secret; value: modelData.value }
                }
            }
            Card {
                visible: root.open && root.d.type === "sshkey"
                ValueRow { itemId: root.itemId; label: i18n("Public key"); mono: true; value: root.d && root.d.sshKey ? root.d.sshKey.publicKey : "" }
                ValueRow { itemId: root.itemId; label: i18n("Fingerprint"); mono: true; value: root.d && root.d.sshKey ? root.d.sshKey.fingerprint : "" }
                ValueRow { itemId: root.itemId; field: "privateKey"; label: i18n("Private key"); secret: true }
            }
            Card {
                visible: root.open && root.d.fields.length > 0
                title: i18n("Custom fields")
                Repeater {
                    model: root.d && root.d.fields || []
                    ValueRow { required property var modelData; required property int index; itemId: root.itemId; field: "field:" + index; label: modelData.name || i18n("Field"); secret: modelData.secret; value: modelData.type === 2 ? (modelData.value === "true" ? i18n("Yes") : i18n("No")) : modelData.value }
                }
            }
            Card {
                visible: root.d !== null && root.d.notes !== ""
                title: i18n("Notes")
                KvText { width: parent.width; text: root.d ? root.d.notes : ""; color: Theme.inkStrong }
                KvButton { kind: "plain"; iconName: "copy"; text: i18n("Copy notes"); onClicked: Vault.copyField(root.itemId, "notes") }
            }
            Card {
                visible: root.open && (root.d.historyCount || 0) > 0 && root.d.viewPassword
                title: i18n("Earlier passwords")
                Repeater {
                    model: root.d && root.d.historyCount || 0
                    ValueRow { required property int index; itemId: root.itemId; field: "history:" + index; secret: true; label: i18n("Earlier password %1", index + 1) }
                }
            }
            Column {
                width: parent.width
                spacing: 4
                KvText { width: parent.width; visible: root.d !== null && root.d.attachments > 0; text: root.d ? i18np("%1 attachment. Open it in the web vault.", "%1 attachments. Open them in the web vault.", root.d.attachments) : ""; color: Theme.inkMuted; font.pixelSize: 13 }
                KvText { width: parent.width; visible: root.open; text: root.open ? i18n("Updated %1", new Date(root.d.updated).toLocaleString(Qt.locale(), Locale.ShortFormat)) : ""; color: Theme.inkMuted; font.pixelSize: 13 }
            }
        }
    }
    KvDialog {
        id: remove
        objectName: "remove"
        // The question is about the item as it was when it was asked.
        property bool forever: false
        property string base
        function question() { forever = root.d.trashed; base = root.d.base; open() }
        title: forever ? i18n("Delete for good?") : i18n("Move to trash?")
        text: forever ? i18n("This cannot be undone.") : i18n("You can restore it from the trash.")
        action: forever ? i18n("Delete") : i18n("Move to trash")
        danger: true
        onConfirmed: {
            busy = true
            Vault.run(forever ? "delete" : "trash", { id: root.itemId, base: base }, r => { busy = false; if (r.ok) { close(); root.gone() } else error = r.text })
        }
    }
    KvDialog {
        id: reprompt
        title: i18n("Master password")
        ask: true
        askSecret: true
        label: i18n("Master password")
        action: i18n("Continue")
        onConfirmed: {
            busy = true
            Vault.run("verify", { id: root.itemId, password: value }, r => { busy = false; if (r.ok) { close(); root.load() } else error = i18n("That master password is not right.") })
        }
    }
}
