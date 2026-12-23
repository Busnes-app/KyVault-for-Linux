import QtQuick
import QtQuick.Layouts
import com.kysecurity.vault 1.0
import "../components"

Item {
    id: root
    property string itemId
    property string type: "login"
    property string folderId
    property string collectionId
    property var f: null
    property string error
    property string opened // the form as it was, to tell whether there is anything to discard
    property bool busy: false
    readonly property bool comparing: diff.theirs !== null
    property bool gone: false // deleted elsewhere: what was typed can only become a new item
    signal closed()
    // An empty `id`: this account cannot see the item any more. `notice` is about what did not work.
    signal saved(string id, string notice)
    // Names this form, so that sending it again after a lost answer changes the item instead of making two.
    readonly property string draft: Date.now().toString(36) + Math.random().toString(36).slice(2)

    readonly property bool isNew: itemId === ""
    readonly property var names: ({ login: i18n("Login"), card: i18n("Card"), identity: i18n("Identity"), note: i18n("Secure note") })
    readonly property var cardRows: [["cardholderName", i18n("Name on card")], ["number", i18n("Card number")], ["brand", i18n("Brand")], ["expMonth", i18n("Expiry month")], ["expYear", i18n("Expiry year")], ["code", i18n("Security code")]]
    readonly property var idRows: [["title", i18n("Title")], ["firstName", i18n("First name")], ["middleName", i18n("Middle name")], ["lastName", i18n("Last name")], ["username", i18n("Username")], ["company", i18n("Company")], ["email", i18n("Email")], ["phone", i18n("Phone")], ["address1", i18n("Address")], ["address2", i18n("Address line 2")], ["address3", i18n("Address line 3")], ["city", i18n("Town or city")], ["state", i18n("State or county")], ["postalCode", i18n("Postal code")], ["country", i18n("Country")], ["ssn", i18n("Social security number")], ["passportNumber", i18n("Passport number")], ["licenseNumber", i18n("Licence number")]]
    readonly property var secretRows: ["number", "code", "ssn", "passportNumber", "licenseNumber"]
    readonly property var collections: (Vault.sections.collections || []).filter(c => f && c.organizationId === f.organizationId)

    readonly property var labels: {
        const l = { "name": i18n("Name"), "notes": i18n("Notes"), "fields": i18n("Custom fields"), "folderId": i18n("Folder"), "collectionIds": i18n("Collections"), "favorite": i18n("Favourite"), "reprompt": i18n("Ask for the master password"), "login.username": i18n("Username"), "login.password": i18n("Password"), "login.totp": i18n("Authenticator key"), "login.uris": i18n("Website") }
        cardRows.forEach(r => l["card." + r[0]] = r[1])
        idRows.forEach(r => l["identity." + r[0]] = r[1])
        return l
    }

    ListModel { id: uris }
    ListModel { id: fields }

    function blank() {
        const n = { id: "", type: type, name: "", notes: "", favorite: false, reprompt: false, folderId: folderId, organizationId: "", collectionIds: [], fields: [], login: { username: "", password: "", totp: "", uris: [""] }, card: {}, identity: {} }
        const c = (Vault.sections.collections || []).find(x => x.id === collectionId && !x.readOnly)
        if (c) {
            n.organizationId = c.organizationId
            n.collectionIds = [c.id]
            n.folderId = ""
        }
        return n
    }
    Component.onCompleted: {
        if (isNew) {
            f = blank()
        } else {
            const r = Vault.get("edit_form", { id: itemId })
            if (!r.ok) {
                Vault.toast(r.text)
                Qt.callLater(closed)
                return
            }
            f = r.value
            type = f.type
        }
        fill()
        opened = JSON.stringify(collect())
        if (isNew)
            name.input.forceActiveFocus()
    }
    function fill() {
        uris.clear()
        fields.clear()
        for (const u of (f.login ? f.login.uris : []))
            uris.append({ uri: u })
        if (uris.count === 0)
            uris.append({ uri: "" })
        for (const x of f.fields)
            fields.append({ name: x.name, value: x.value, kind: x.type })
        // Set once, not bound: a later change to `f` must not undo what was typed.
        if (f.login) {
            username.text = f.login.username
            password.text = f.login.password
            totp.text = f.login.totp
        }
        for (const [repeater, values] of [[cardRepeater, f.card || {}], [idRepeater, f.identity || {}]])
            for (let i = 0; i < repeater.count; ++i)
                repeater.itemAt(i).text = values[repeater.itemAt(i).key] || ""
        name.text = f.name
        notes.text = f.notes
    }
    function group(repeater) {
        const o = {}
        for (let i = 0; i < repeater.count; ++i)
            o[repeater.itemAt(i).key] = repeater.itemAt(i).text
        return o
    }
    function save() {
        if (busy)
            return
        if (comparing) {
            f = diff.merged()
            opened = JSON.stringify(diff.theirs)
            diff.theirs = null
            fill()
        }
        busy = true
        error = ""
        Vault.run("save", { form: collect() }, r => {
            busy = false
            if (r.ok)
                saved(r.value.id || "", "")
            else if (r.code.startsWith("collections_"))
                saved(itemId, r.text)
            else if (r.code === "conflict")
                compare()
            else if (r.code === "reprompt")
                protect.open()
            else
                error = r.text
        })
    }
    // Somebody else changed the item. Fetches what is new, then shows both; what was typed stays.
    function compare() {
        busy = true
        Vault.run("sync", { force: true }, () => {
            busy = false
            const r = Vault.get("edit_form", { id: itemId })
            if (r.ok) {
                diff.mine = collect()
                diff.before = JSON.parse(opened)
                diff.theirs = r.value
                diff.compare()
            } else if (r.code === "reprompt") {
                protect.open()
            } else {
                gone = true
            }
        })
    }
    function collect() {
        const out = { id: gone ? "" : itemId, draft: draft, base: gone ? "" : f.base || "", type: type, name: name.text, notes: notes.text, favorite: f.favorite, reprompt: f.reprompt, folderId: f.folderId || "", organizationId: f.organizationId || "", collectionIds: f.collectionIds || [], fields: [] }
        for (let i = 0; i < fields.count; ++i)
            out.fields.push({ name: fields.get(i).name, value: fields.get(i).value, type: fields.get(i).kind })
        if (type === "login") {
            out.login = { username: username.text, password: password.text, totp: totp.text, uris: [] }
            for (let i = 0; i < uris.count; ++i)
                out.login.uris.push(uris.get(i).uri)
        } else if (type === "card") {
            out.card = group(cardRepeater)
        } else if (type === "identity") {
            out.identity = group(idRepeater)
        }
        return out
    }
    function set(key, value) { const n = Object.assign({}, f); n[key] = value; f = n }
    function leave() { if (JSON.stringify(collect()) === opened) closed(); else discard.open() }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0
        RowLayout {
            Layout.fillWidth: true
            Layout.preferredHeight: 56
            Layout.leftMargin: 4
            Layout.rightMargin: 12
            spacing: 4
            KvIconButton { iconName: "x"; text: i18n("Cancel"); onClicked: root.leave() }
            KvText { Layout.fillWidth: true; text: root.isNew ? i18n("New item") : i18n("Edit item"); color: Theme.inkStrong; font.pixelSize: 20; font.weight: Font.DemiBold; elide: Text.ElideRight; wrapMode: Text.NoWrap; Accessible.role: Accessible.Heading }
            KvButton { objectName: "save"; text: root.busy ? i18n("Saving…") : root.gone ? i18n("Save as new") : i18n("Save"); enabled: !root.busy; onClicked: root.save() }
        }
        FormFlick {
            visible: root.comparing
            Layout.fillWidth: true
            Layout.fillHeight: true
            maxWidth: 640
            margin: 16
            VersionDiff { id: diff; objectName: "diff"; width: parent.width; labels: root.labels }
        }
        FormFlick {
            visible: !root.comparing
            Layout.fillWidth: true
            Layout.fillHeight: true
            maxWidth: 640
            margin: 16
            Banner { text: root.error; kind: "error" }
            Banner { objectName: "gone"; text: root.gone ? i18n("This item was deleted elsewhere, or you may no longer change it. What you typed is still here, and you can save it as a new item.") : ""; kind: "warning" }
            KvCombo {
                visible: root.isNew
                width: parent.width
                label: i18n("Type")
                options: ["login", "card", "identity", "note"].map(t => ({ id: t, name: root.names[t] }))
                value: root.type
                onChosen: id => root.type = id
            }
            KvField { id: name; objectName: "name"; width: parent.width; label: i18n("Name") }
            Column {
                visible: root.type === "login"
                width: parent.width
                spacing: 16
                KvField { id: username; objectName: "username"; width: parent.width; label: i18n("Username"); inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText }
                KvField {
                    id: password
                    width: parent.width
                    label: i18n("Password")
                    secret: true
                    KvIconButton { iconName: "wand-sparkles"; text: i18n("Generate password"); onClicked: { const r = Vault.get("generate"); if (r.ok) { password.text = r.value.value; password.shown = true } } }
                }
                KvField { id: totp; width: parent.width; label: i18n("Authenticator key"); secret: true }
                Repeater {
                    model: uris
                    KvField {
                        id: uriField
                        required property int index
                        required property var model
                        width: parent.width
                        label: index === 0 ? i18n("Website") : i18n("Website %1", index + 1)
                        inputMethodHints: Qt.ImhUrlCharactersOnly | Qt.ImhNoAutoUppercase
                        Component.onCompleted: text = model.uri
                        onTextChanged: if (model.uri !== text) model.uri = text
                        KvIconButton { visible: uris.count > 1; iconName: "x"; text: i18n("Remove website"); onClicked: uris.remove(uriField.index) }
                    }
                }
                KvButton { kind: "plain"; iconName: "plus"; text: i18n("Add website"); onClicked: uris.append({ uri: "" }) }
            }
            Column {
                visible: root.type === "card"
                width: parent.width
                spacing: 16
                Repeater {
                    id: cardRepeater
                    model: root.cardRows
                    KvField { required property var modelData; readonly property string key: modelData[0]; width: parent.width; label: modelData[1]; secret: root.secretRows.includes(key); inputMethodHints: ["number", "expMonth", "expYear", "code"].includes(key) ? Qt.ImhDigitsOnly | Qt.ImhSensitiveData : Qt.ImhNone }
                }
            }
            Column {
                visible: root.type === "identity"
                width: parent.width
                spacing: 16
                Repeater {
                    id: idRepeater
                    model: root.idRows
                    KvField { required property var modelData; readonly property string key: modelData[0]; width: parent.width; label: modelData[1]; secret: root.secretRows.includes(key) }
                }
            }
            KvArea { id: notes; width: parent.width; label: i18n("Notes") }
            Repeater {
                model: fields
                Card {
                    id: fieldCard
                    required property int index
                    required property var model
                    KvField { width: parent.width; label: i18n("Field name"); Component.onCompleted: text = fieldCard.model.name; onTextChanged: if (fieldCard.model.name !== text) fieldCard.model.name = text }
                    KvField { visible: fieldCard.model.kind < 2; width: parent.width; label: i18n("Value"); secret: fieldCard.model.kind === 1; Component.onCompleted: text = fieldCard.model.value; onTextChanged: if (fieldCard.model.value !== text) fieldCard.model.value = text }
                    KvSwitch { visible: fieldCard.model.kind === 2; width: parent.width; text: i18n("On"); checked: fieldCard.model.value === "true"; onToggled: fieldCard.model.value = checked ? "true" : "false" }
                    KvButton { kind: "plain"; iconName: "x"; text: i18n("Remove field"); onClicked: fields.remove(fieldCard.index) }
                }
            }
            Flow {
                width: parent.width
                spacing: 8
                KvButton { kind: "plain"; iconName: "plus"; text: i18n("Add text field"); onClicked: fields.append({ name: "", value: "", kind: 0 }) }
                KvButton { kind: "plain"; iconName: "plus"; text: i18n("Add hidden field"); onClicked: fields.append({ name: "", value: "", kind: 1 }) }
            }
            KvCombo {
                visible: root.isNew && (Vault.sections.organizations || []).length > 0
                width: parent.width
                label: i18n("Owner")
                options: [{ id: "", name: i18n("Only me") }].concat(Vault.sections.organizations || [])
                value: root.f ? root.f.organizationId : ""
                onChosen: id => { root.set("organizationId", id); root.set("collectionIds", []) }
            }
            Card {
                visible: root.f !== null && root.f.organizationId !== ""
                title: i18n("Collections")
                Repeater {
                    model: root.collections
                    KvSwitch {
                        required property var modelData
                        width: parent.width
                        text: modelData.name
                        enabled: !modelData.readOnly
                        checked: root.f !== null && root.f.collectionIds.includes(modelData.id)
                        onToggled: root.set("collectionIds", checked ? root.f.collectionIds.concat([modelData.id]) : root.f.collectionIds.filter(c => c !== modelData.id))
                    }
                }
            }
            KvCombo {
                visible: root.f !== null && !(root.isNew && root.f.organizationId !== "")
                width: parent.width
                label: i18n("Folder")
                options: [{ id: "", name: i18n("No folder") }].concat(Vault.sections.folders || [])
                value: root.f ? root.f.folderId : ""
                onChosen: id => root.set("folderId", id)
            }
            KvSwitch { width: parent.width; text: i18n("Favourite"); checked: root.f !== null && root.f.favorite; onToggled: root.set("favorite", checked) }
            KvSwitch { width: parent.width; text: i18n("Ask for the master password before showing this item"); checked: root.f !== null && root.f.reprompt; onToggled: root.set("reprompt", checked) }
        }
    }
    KvDialog {
        id: protect
        title: i18n("Master password")
        text: i18n("This item is protected. Enter your master password to go on.")
        ask: true
        askSecret: true
        label: i18n("Master password")
        action: i18n("Continue")
        onConfirmed: {
            busy = true
            Vault.run("verify", { id: root.itemId, password: value }, r => { busy = false; if (r.ok) { close(); root.compare() } else error = i18n("That master password is not right.") })
        }
    }
    KvDialog { id: discard; title: i18n("Discard changes?"); text: i18n("What you entered here will be lost."); action: i18n("Discard"); danger: true; onConfirmed: { close(); root.closed() } }
}
