import QtQuick
import QtQuick.Controls.Basic
import com.kysecurity.vault 1.0
import "../components"

// Sidebar on wide windows, drawer on narrow ones.
Flickable {
    id: root
    property string section: "all"
    property string sectionId
    property string sectionName
    property string page: "vault"
    signal picked()
    signal openPage(string name)
    contentHeight: column.implicitHeight + 24
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    ScrollBar.vertical: ScrollBar { }

    function pick(s, id, name) {
        section = s
        sectionId = id
        sectionName = name
        picked()
    }

    component Entry: AbstractButton {
        id: entry
        property string iconName
        property bool current: false
        property bool canEdit: false
        signal edit()
        width: parent ? parent.width : 0
        implicitHeight: 44
        Accessible.role: Accessible.ListItem
        Accessible.name: text
        Accessible.selected: current
        background: Rectangle {
            radius: 8
            color: entry.current ? Theme.accentSoft : entry.hovered || entry.down ? Theme.panelHover : "transparent"
            border { width: entry.visualFocus ? 2 : 0; color: Theme.accent }
        }
        contentItem: Item {
            KvIcon { id: glyph; x: 12; anchors.verticalCenter: parent.verticalCenter; name: entry.iconName; tint: entry.current ? Theme.accent : Theme.ink }
            KvText {
                anchors { left: glyph.right; leftMargin: 12; right: parent.right; rightMargin: entry.canEdit ? 48 : 12; verticalCenter: parent.verticalCenter }
                text: entry.text
                color: entry.current ? Theme.accent : Theme.inkStrong
                font.weight: entry.current ? Font.DemiBold : Font.Normal
                elide: Text.ElideRight
                wrapMode: Text.NoWrap
            }
            KvIconButton { visible: entry.canEdit; anchors.right: parent.right; iconName: "pencil"; tint: Theme.ink; text: i18n("Edit folder %1", entry.text); onClicked: entry.edit() }
        }
    }
    component Heading: Item {
        property alias text: t.text
        width: parent ? parent.width : 0
        height: 40
        KvText { id: t; x: 12; anchors.bottom: parent.bottom; anchors.bottomMargin: 6; color: Theme.inkMuted; font.pixelSize: 13; font.weight: Font.DemiBold; Accessible.role: Accessible.Heading }
    }

    Column {
        id: column
        x: 12
        y: 12
        width: root.width - 24
        spacing: 2
        Item {
            width: parent.width
            height: 52
            Image { id: mark; x: 8; source: "qrc:/brand/icon.svg"; width: 32; height: 32; sourceSize: Qt.size(96, 96); anchors.verticalCenter: parent.verticalCenter; Accessible.ignored: true }
            KvText { anchors { left: mark.right; leftMargin: 10; right: lockNow.left; verticalCenter: parent.verticalCenter } text: brand.name; color: Theme.inkStrong; font.pixelSize: 17; font.weight: Font.DemiBold; elide: Text.ElideRight; wrapMode: Text.NoWrap }
            KvIconButton { id: lockNow; anchors { right: parent.right; verticalCenter: parent.verticalCenter } iconName: "lock"; text: i18n("Lock now"); onClicked: Vault.lock() }
        }
        KvText { objectName: "accountServer"; visible: !Vault.demo; x: 12; width: parent.width - 24; bottomPadding: 8; text: Vault.email + "\n" + Vault.server; font.pixelSize: 13; color: Theme.inkMuted; wrapMode: Text.WrapAnywhere }
        Repeater {
            model: [
                { s: "all", i: "", n: i18n("All items"), g: "layout-grid" },
                { s: "favorites", i: "", n: i18n("Favourites"), g: "star" },
                { s: "type", i: "login", n: i18n("Logins"), g: "globe" },
                { s: "type", i: "card", n: i18n("Cards"), g: "credit-card" },
                { s: "type", i: "identity", n: i18n("Identities"), g: "contact-round" },
                { s: "type", i: "note", n: i18n("Secure notes"), g: "sticky-note" },
                { s: "type", i: "sshkey", n: i18n("SSH keys"), g: "terminal" }
            ]
            Entry {
                required property var modelData
                text: modelData.n
                iconName: modelData.g
                current: root.page === "vault" && root.section === modelData.s && root.sectionId === modelData.i
                onClicked: root.pick(modelData.s, modelData.i, modelData.n)
            }
        }
        Heading { text: i18n("Folders") }
        Repeater {
            model: Vault.sections.folders || []
            Entry {
                required property var modelData
                text: modelData.name
                iconName: "folder"
                canEdit: true
                current: root.page === "vault" && root.section === "folder" && root.sectionId === modelData.id
                onClicked: root.pick("folder", modelData.id, modelData.name)
                onEdit: folderDialog.edit(modelData.id, modelData.name)
            }
        }
        Entry { text: i18n("New folder"); iconName: "plus"; onClicked: folderDialog.edit("", "") }
        Heading { text: i18n("Collections"); visible: (Vault.sections.collections || []).length > 0 }
        Repeater {
            model: Vault.sections.collections || []
            Entry {
                required property var modelData
                text: modelData.organization ? modelData.name + " · " + modelData.organization : modelData.name
                iconName: "users"
                current: root.page === "vault" && root.section === "collection" && root.sectionId === modelData.id
                onClicked: root.pick("collection", modelData.id, modelData.name)
            }
        }
        Item { width: 1; height: 12 }
        Entry { visible: (Vault.sections.archived || 0) > 0; text: i18n("Archive"); iconName: "archive"; current: root.page === "vault" && root.section === "archive"; onClicked: root.pick("archive", "", text) }
        Entry { text: i18n("Trash"); iconName: "trash-2"; current: root.page === "vault" && root.section === "trash"; onClicked: root.pick("trash", "", text) }
        Entry { text: i18n("Generator"); iconName: "wand-sparkles"; current: root.page === "generator"; onClicked: root.openPage("generator") }
        Entry { text: i18n("Settings"); iconName: "settings"; current: root.page === "settings"; onClicked: root.openPage("settings") }
    }

    KvDialog {
        id: folderDialog
        property string folderId
        property string draft // see ItemEditor
        function edit(id, name) { folderId = id; draft = Date.now().toString(36) + Math.random().toString(36).slice(2); open(); value = name }
        title: folderId ? i18n("Edit folder") : i18n("New folder")
        ask: true
        label: i18n("Folder name")
        action: i18n("Save")
        onConfirmed: {
            busy = true
            Vault.run("save_folder", { id: folderId, draft: draft, name: value }, r => { busy = false; if (r.ok) close(); else error = r.text })
        }
        KvButton {
            visible: folderDialog.folderId !== ""
            kind: "danger"
            text: i18n("Delete folder")
            onClicked: { folderDialog.close(); deleteDialog.open() }
        }
    }
    KvDialog {
        id: deleteDialog
        title: i18n("Delete this folder?")
        text: i18n("Its items stay in your vault without a folder.")
        action: i18n("Delete folder")
        danger: true
        onConfirmed: {
            busy = true
            Vault.run("delete_folder", { id: folderDialog.folderId }, r => {
                busy = false
                if (!r.ok) { error = r.text; return }
                close()
                if (root.section === "folder" && root.sectionId === folderDialog.folderId)
                    root.pick("all", "", i18n("All items"))
            })
        }
    }
}
