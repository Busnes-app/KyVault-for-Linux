import QtQuick
import QtQuick.Controls.Basic
import com.kysecurity.vault 1.0
import "components"
import "pages"

// Three layouts from one tree: sidebar + list + detail (wide), list + detail (medium), one pane (phone).
Item {
    id: root
    readonly property bool wide: width >= 960
    readonly property bool split: width >= 640
    readonly property bool phone: !split
    property string page: "vault" // vault, generator, settings
    property string selected
    property bool editing: false
    property string notice // about the selected item, after a save that was not complete
    property string editId

    // Moving on asks for the master password of a protected item again. Its editor belongs to it.
    onSelectedChanged: { Vault.get("close_item"); notice = "" }

    function openItem(id) { if (!editing) selected = id }
    function openEditor(id) { editId = id; editing = true; notice = "" }
    // Handles Escape and the phone's back gesture. Returns false when there is nothing to close.
    function goBack() {
        if (drawer.opened) drawer.close()
        else if (editing) editor.item.leave()
        else if (page === "licences") { if (!other.item.goBack()) page = "settings" }
        else if (page !== "vault") page = "vault"
        else if (phone && selected !== "") selected = ""
        else return false
        return true
    }
    function focusSearch() { page = "vault"; if (phone) selected = ""; list.search.forceActiveFocus() }

    Drawer {
        id: drawer
        width: Math.min(320, root.width - 48)
        height: root.height
        interactive: !root.wide
        focus: true
        background: Rectangle { color: Theme.sidebar }
        Overlay.modal: Rectangle { color: Qt.rgba(0, 0, 0, 0.45) }
    }
    Rectangle { id: side; width: 248; height: root.height; visible: root.wide; color: Theme.sidebar; Rectangle { anchors.right: parent.right; width: 1; height: parent.height; color: Theme.line } }
    SectionList {
        id: sections
        parent: root.wide ? side : drawer.contentItem
        anchors.fill: parent
        anchors.rightMargin: root.wide ? 1 : 0
        page: root.page
        sectionName: i18n("All items")
        onPicked: { root.page = "vault"; root.selected = ""; drawer.close() }
        onOpenPage: name => { root.page = name; drawer.close() }
    }

    Item {
        id: main
        anchors { left: root.wide ? side.right : parent.left; right: parent.right; top: parent.top; bottom: nav.visible ? nav.top : parent.bottom }

        ItemList {
            id: list
            readonly property bool alone: root.phone
            visible: root.page === "vault" && !(root.phone && (root.selected !== "" || root.editing))
            width: alone ? parent.width : Math.min(380, parent.width * 0.42)
            height: parent.height
            title: sections.sectionName
            section: sections.section
            sectionId: sections.sectionId
            selected: root.selected
            showMenu: !root.wide
            enabled: !root.editing
            opacity: root.editing ? 0.6 : 1
            onMenu: drawer.open()
            onOpened: id => root.openItem(id)
            onAdd: root.openEditor("")
        }
        Rectangle { id: divider; visible: root.split && root.page === "vault"; x: list.width; width: 1; height: parent.height; color: Theme.line }
        Item {
            id: right
            visible: root.page === "vault" && (root.split || root.selected !== "" || root.editing)
            x: root.split ? list.width + 1 : 0
            width: parent.width - x
            height: parent.height
            Loader {
                anchors.fill: parent
                active: root.selected !== "" && !root.editing
                sourceComponent: ItemDetail {
                    itemId: root.selected
                    notice: root.notice
                    showBack: root.phone
                    onBack: root.selected = ""
                    onGone: root.selected = ""
                    onEdit: root.openEditor(root.selected)
                }
            }
            Loader {
                id: editor
                anchors.fill: parent
                active: root.editing
                sourceComponent: ItemEditor {
                    itemId: root.editId
                    type: sections.section === "type" && ["login", "card", "identity", "note"].includes(sections.sectionId) ? sections.sectionId : "login"
                    folderId: sections.section === "folder" ? sections.sectionId : ""
                    collectionId: sections.section === "collection" ? sections.sectionId : ""
                    onClosed: root.editing = false
                    onSaved: (id, notice) => { root.editing = false; root.selected = id; root.notice = notice; if (!notice) Vault.toast(id ? i18n("Saved") : i18n("Saved. You can no longer see this item.")) }
                }
            }
            Column {
                anchors.centerIn: parent
                width: Math.min(parent.width - 48, 320)
                spacing: 12
                visible: root.split && root.selected === "" && !root.editing
                KvIcon { anchors.horizontalCenter: parent.horizontalCenter; name: "key-round"; size: 40; tint: Theme.inkMuted }
                KvText { width: parent.width; text: i18n("Choose an item to see it here."); color: Theme.inkMuted; horizontalAlignment: Text.AlignHCenter }
            }
        }
        Loader {
            id: other
            anchors.fill: parent
            active: root.page !== "vault"
            source: ({ generator: "pages/Generator.qml", settings: "pages/Settings.qml", licences: "pages/Licences.qml" })[root.page] || ""
        }
        Connections {
            target: other.item
            ignoreUnknownSignals: true
            function onOpenPage(name) { root.page = name }
            function onBack() { root.page = "settings" }
        }
    }

    Rectangle {
        id: nav
        visible: !root.wide && !root.editing
        anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
        height: 60
        color: Theme.sidebar
        Rectangle { width: parent.width; height: 1; color: Theme.line }
        Row {
            anchors.fill: parent
            Repeater {
                model: [{ p: "vault", n: i18n("Vault"), g: "key-round" }, { p: "generator", n: i18n("Generator"), g: "wand-sparkles" }, { p: "settings", n: i18n("Settings"), g: "settings" }]
                AbstractButton {
                    id: tab
                    required property var modelData
                    readonly property bool current: root.page === modelData.p || root.page === "licences" && modelData.p === "settings"
                    objectName: "nav-" + modelData.p
                    width: nav.width / 3
                    height: nav.height
                    Accessible.role: Accessible.PageTab
                    Accessible.name: modelData.n
                    Accessible.selected: current
                    onClicked: { if (current && root.phone) root.selected = ""; root.page = modelData.p }
                    background: Rectangle { color: "transparent"; border { width: tab.visualFocus ? 2 : 0; color: Theme.accent } }
                    contentItem: Item {
                        KvIcon { id: g; anchors.horizontalCenter: parent.horizontalCenter; y: 10; name: tab.modelData.g; tint: tab.current ? Theme.accent : Theme.ink }
                        KvText { anchors { horizontalCenter: parent.horizontalCenter; top: g.bottom; topMargin: 3 } text: tab.modelData.n; color: tab.current ? Theme.accent : Theme.ink; font.pixelSize: 12; font.weight: tab.current ? Font.DemiBold : Font.Normal; wrapMode: Text.NoWrap }
                    }
                }
            }
        }
    }
}
