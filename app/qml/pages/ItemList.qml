import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import com.kysecurity.vault 1.0
import "../components"

Item {
    id: root
    property string title
    property string section: "all"
    property string sectionId
    property string selected
    property bool showMenu: false
    property alias search: search
    signal menu()
    signal opened(string id)
    signal add()
    function apply() { Vault.filter(section, sectionId, search.text) }
    onSectionChanged: Qt.callLater(apply)
    onSectionIdChanged: Qt.callLater(apply)
    Component.onCompleted: apply()

    readonly property var icons: ({ login: "globe", card: "credit-card", identity: "contact-round", note: "sticky-note", sshkey: "terminal", other: "key-round" })

    ColumnLayout {
        anchors.fill: parent
        spacing: 0
        RowLayout {
            Layout.fillWidth: true
            Layout.leftMargin: root.showMenu ? 4 : 16
            Layout.rightMargin: 4
            Layout.preferredHeight: 56
            spacing: 4
            KvIconButton { objectName: "menu"; visible: root.showMenu; iconName: "menu"; text: i18n("Menu"); onClicked: root.menu() }
            KvText { Layout.fillWidth: true; text: root.title; color: Theme.inkStrong; font.pixelSize: 20; font.weight: Font.DemiBold; elide: Text.ElideRight; wrapMode: Text.NoWrap; Accessible.role: Accessible.Heading }
            KvIconButton { visible: !Vault.demo; iconName: "refresh-cw"; enabled: !Vault.syncing; text: i18n("Sync now"); onClicked: Vault.sync(true) }
            KvIconButton { objectName: "add"; visible: root.section !== "trash"; iconName: "plus"; tint: Theme.accent; text: i18n("Add item"); onClicked: root.add() }
        }
        TextField {
            id: search
            objectName: "search"
            Layout.fillWidth: true
            Layout.leftMargin: 16
            Layout.rightMargin: 16
            Layout.bottomMargin: 8
            implicitHeight: 44
            leftPadding: 40
            rightPadding: 44
            placeholderText: i18n("Search vault")
            Accessible.name: placeholderText
            color: Theme.inkStrong
            placeholderTextColor: Theme.inkMuted
            selectionColor: Theme.accent
            selectedTextColor: Theme.buttonText
            font.family: "Space Grotesk"
            font.pixelSize: 15
            inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
            onTextChanged: root.apply()
            background: Rectangle { radius: 8; color: Theme.panel; border { width: search.activeFocus ? 2 : 1; color: search.activeFocus ? Theme.accent : Theme.fieldBorder } }
            KvIcon { name: "search"; x: 12; anchors.verticalCenter: parent.verticalCenter }
            KvIconButton { visible: search.text !== ""; anchors.right: parent.right; iconName: "x"; text: i18n("Clear search"); onClicked: search.clear() }
        }
        ListView {
            id: list
            objectName: "itemList"
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: Vault.items
            boundsBehavior: Flickable.StopAtBounds
            keyNavigationEnabled: true
            activeFocusOnTab: true
            // Until the person moves away from the top, a new message comes into view. A new layout moves the
            // position as well, so only their own input counts.
            property bool resting: true
            onMovementEnded: resting = atYBeginning
            ScrollBar.vertical: ScrollBar { onPressedChanged: if (!pressed) list.resting = list.atYBeginning }
            Keys.onPressed: event => { resting = false; event.accepted = false }
            Keys.onReturnPressed: if (currentItem) root.opened(currentItem.itemId)
            // In the list, so that on a low screen they scroll away and never leave the items without room.
            header: Item {
                width: list.width
                height: said.implicitHeight
                onHeightChanged: if (list.resting) Qt.callLater(list.positionViewAtBeginning)
                Column {
                    id: said
                    x: 16
                    width: parent.width - 32
                    spacing: 8
                    bottomPadding: 8
                    Banner { text: Vault.demo ? i18n("Demo with sample data. Nothing is saved.") : "" }
                    Banner { text: Vault.offline ? i18n("Offline. Showing the copy from %1.", Vault.syncedAt.toLocaleString(Qt.locale(), Locale.ShortFormat)) : ""; kind: "warning" }
                    Banner { text: Vault.memoryOnly ? i18n("The desktop keyring is missing or does not answer, so you will need to sign in again after closing the app.") : ""; kind: "warning" }
                    Banner { objectName: "syncProblem"; text: Vault.syncProblem; kind: "warning" }
                    Banner { objectName: "copyFailed"; text: Vault.copyFailed ? i18n("Your vault could not be stored for offline use. The disk may be full or read-only.") : ""; kind: "warning" }
                    Banner { text: Vault.unreadable > 0 ? i18np("%1 item cannot be read by this version.", "%1 items cannot be read by this version.", Vault.unreadable) : ""; kind: "warning" }
                    Banner { objectName: "unreadablePlaces"; text: Vault.unreadablePlaces > 0 ? i18np("%1 folder, collection or organisation cannot be read by this version.", "%1 folders, collections or organisations cannot be read by this version.", Vault.unreadablePlaces) : ""; kind: "warning" }
                }
            }
            delegate: ItemDelegate {
                id: row
                required property int index
                required property string itemId
                required property string name
                required property string subtitle
                required property string itemType
                required property bool favorite
                required property bool shared
                required property bool hasPassword
                readonly property bool current: root.selected === itemId
                width: list.width
                implicitHeight: 64
                Accessible.name: name + (subtitle ? ", " + subtitle : "")
                onClicked: { list.currentIndex = index; root.opened(itemId) }
                background: Rectangle {
                    color: row.current ? Theme.accentSoft : row.hovered || row.down ? Theme.panelHover : "transparent"
                    border { width: list.activeFocus && row.ListView.isCurrentItem ? 2 : 0; color: Theme.accent }
                }
                contentItem: Item {
                    Rectangle {
                        id: badge
                        width: 40
                        height: 40
                        radius: 8
                        x: 4
                        anchors.verticalCenter: parent.verticalCenter
                        color: Theme.accentSoft
                        KvIcon { anchors.centerIn: parent; name: root.icons[row.itemType] || "key-round"; tint: Theme.accent }
                    }
                    Column {
                        anchors { left: badge.right; leftMargin: 12; right: copy.visible ? copy.left : parent.right; rightMargin: 4; verticalCenter: parent.verticalCenter }
                        spacing: 2
                        Row {
                            width: parent.width
                            spacing: 6
                            KvText { text: row.name; color: Theme.inkStrong; font.weight: Font.Medium; elide: Text.ElideRight; wrapMode: Text.NoWrap; width: Math.min(implicitWidth, parent.width - (row.favorite ? 20 : 0) - (row.shared ? 20 : 0)) }
                            KvIcon { visible: row.favorite; name: "star-filled"; size: 14; tint: Theme.accent; anchors.verticalCenter: parent.verticalCenter }
                            KvIcon { visible: row.shared; name: "users"; size: 14; anchors.verticalCenter: parent.verticalCenter }
                        }
                        KvText { width: parent.width; text: row.subtitle; visible: text !== ""; color: Theme.inkMuted; font.pixelSize: 13; elide: Text.ElideRight; wrapMode: Text.NoWrap }
                    }
                    KvIconButton { id: copy; visible: row.hasPassword; anchors { right: parent.right; verticalCenter: parent.verticalCenter } iconName: "copy"; tint: Theme.ink; text: i18n("Copy password of %1", row.name); onClicked: Vault.copyField(row.itemId, "password") }
                }
            }
            footer: Item {
                width: list.width
                height: foot.implicitHeight + 32
                Column {
                    id: foot
                    x: 16
                    y: 16
                    width: parent.width - 32
                    spacing: 16
                    KvText {
                        width: parent.width
                        visible: list.count === 0
                        topPadding: 24
                        horizontalAlignment: Text.AlignHCenter
                        text: search.text !== "" ? i18n("Nothing matches “%1”.", search.text)
                            : root.section === "trash" ? i18n("The trash is empty.") : i18n("Nothing here yet.")
                    }
                    KvButton { visible: list.count === 0 && search.text === "" && root.section !== "trash"; anchors.horizontalCenter: parent.horizontalCenter; iconName: "plus"; text: i18n("Add item"); onClicked: root.add() }
                    LegalFooter { }
                }
            }
        }
    }
}
