import QtQuick
import com.kysecurity.vault 1.0

// Two versions of one item side by side. What only one side changed is chosen already; the user has
// the last word on every line. Secrets stay hidden until asked for.
Card {
    id: root
    property var mine: null
    property var theirs: null
    property var before: null // what both started from
    property var picks: ({}) // key: true for the user's own value
    property var labels: ({})
    title: i18n("Choose what to keep")

    readonly property var keys: ["name", "login.username", "login.password", "login.totp", "login.uris"]
        .concat(["cardholderName", "number", "brand", "expMonth", "expYear", "code"].map(k => "card." + k))
        .concat(["title", "firstName", "middleName", "lastName", "username", "company", "email", "phone", "address1", "address2", "address3", "city", "state", "postalCode", "country", "ssn", "passportNumber", "licenseNumber"].map(k => "identity." + k))
        .concat(["notes", "fields", "folderId", "collectionIds", "favorite", "reprompt"])
    readonly property var secrets: ["login.password", "login.totp", "card.number", "card.code", "identity.ssn", "identity.passportNumber", "identity.licenseNumber"]
    readonly property var rows: mine && theirs ? keys.filter(k => text(mine, k) !== text(theirs, k)) : []

    function at(item, key) { return key.split(".").reduce((o, k) => o ? o[k] : undefined, item) }
    // The same text means the same value.
    function text(item, key) {
        const v = at(item, key)
        if (Array.isArray(v))
            return JSON.stringify(key === "login.uris" ? v.filter(u => u.trim() !== "") : key === "collectionIds" ? v.slice().sort() : key === "fields" ? v.map(f => [f.name, f.value, f.type]) : v)
        return v === undefined || v === null ? "" : String(v)
    }
    function hidden(key) { return secrets.includes(key) || key === "fields" && [mine, theirs].some(i => (i.fields || []).some(f => f.type === 1)) }
    function shown(item, key) {
        const v = at(item, key)
        const nameOf = (list, id) => { const x = (list || []).find(y => y.id === id); return x ? x.name : i18n("Unknown") }
        if (key === "favorite" || key === "reprompt")
            return v ? i18n("Yes") : i18n("No")
        if (key === "folderId")
            return v ? nameOf(Vault.sections.folders, v) : i18n("No folder")
        if (key === "collectionIds")
            return (v || []).map(id => nameOf(Vault.sections.collections, id)).join(", ") || i18n("None")
        if (key === "fields")
            return (v || []).map(f => f.name + ": " + f.value).join("\n") || i18n("None")
        if (key === "login.uris")
            return (v || []).join("\n") || i18n("None")
        return v || i18n("Empty")
    }
    function compare() {
        const p = {}
        for (const k of rows)
            p[k] = text(mine, k) !== text(before, k)
        picks = p
    }
    // The user's version with every line of the other one that was chosen, based on the other one.
    function merged() {
        const out = JSON.parse(JSON.stringify(mine))
        for (const k of rows) {
            if (picks[k])
                continue
            const parts = k.split(".")
            const last = parts.pop()
            const o = parts.length ? (out[parts[0]] = out[parts[0]] || {}) : out
            o[last] = at(theirs, k)
        }
        out.base = theirs.base
        return out
    }

    KvText { width: parent.width; text: root.rows.length ? i18n("Another device changed this item while you were editing. Nothing was saved yet.") : i18n("Another device made the same changes.") }
    Repeater {
        model: root.rows
        Column {
            id: row
            required property string modelData
            readonly property bool secret: root.hidden(modelData)
            readonly property string label: root.labels[modelData] || modelData
            property bool open: !secret
            width: parent.width
            spacing: 6
            Item {
                width: parent.width
                height: Math.max(name.implicitHeight, 44)
                KvText { id: name; anchors { left: parent.left; right: eye.left; verticalCenter: parent.verticalCenter } text: row.label; color: Theme.inkStrong; font.weight: Font.DemiBold }
                KvIconButton { id: eye; visible: row.secret; anchors.right: parent.right; iconName: row.open ? "eye-off" : "eye"; text: row.open ? i18n("Hide %1", row.label) : i18n("Show %1", row.label); onClicked: row.open = !row.open }
            }
            Choice {
                objectName: "mine-" + row.modelData
                text: i18n("Yours")
                value: row.open ? root.shown(root.mine, row.modelData) : "••••••••"
                checked: root.picks[row.modelData] === true
                onClicked: root.picks = Object.assign({}, root.picks, { [row.modelData]: true })
            }
            Choice {
                objectName: "theirs-" + row.modelData
                text: i18n("The other version")
                value: row.open ? root.shown(root.theirs, row.modelData) : "••••••••"
                checked: root.picks[row.modelData] === false
                onClicked: root.picks = Object.assign({}, root.picks, { [row.modelData]: false })
            }
        }
    }
}
