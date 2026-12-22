import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import com.kysecurity.vault 1.0

// options: [{ id, name }]
ColumnLayout {
    id: root
    property string label
    property var options: []
    property var value
    signal chosen(var id)
    spacing: 4
    KvText { text: root.label; color: Theme.inkMuted; font.pixelSize: 13; visible: text !== ""; Layout.fillWidth: true }
    ComboBox {
        id: box
        Layout.fillWidth: true
        implicitHeight: 44
        model: root.options
        textRole: "name"
        currentIndex: Math.max(0, root.options.findIndex(o => o.id === root.value))
        Accessible.name: root.label
        onActivated: index => root.chosen(root.options[index].id)
        contentItem: KvText {
            leftPadding: 12
            rightPadding: 36
            text: box.displayText
            color: Theme.inkStrong
            elide: Text.ElideRight
            wrapMode: Text.NoWrap
            verticalAlignment: Text.AlignVCenter
        }
        indicator: KvIcon {
            name: "chevron-down"
            x: box.width - width - 12
            anchors.verticalCenter: parent.verticalCenter
        }
        background: Rectangle {
            radius: 8
            color: Theme.panel
            border { width: box.visualFocus ? 2 : 1; color: box.visualFocus ? Theme.accent : Theme.fieldBorder }
        }
        delegate: ItemDelegate {
            id: entry
            required property var modelData
            required property int index
            width: ListView.view ? ListView.view.width : 0
            implicitHeight: 44
            highlighted: box.highlightedIndex === index
            contentItem: KvText { text: entry.modelData.name; color: Theme.inkStrong; elide: Text.ElideRight; wrapMode: Text.NoWrap; verticalAlignment: Text.AlignVCenter }
            background: Rectangle { color: entry.highlighted ? Theme.panelHover : "transparent" }
        }
        popup: Popup {
            y: box.height + 4
            width: box.width
            implicitHeight: Math.min(contentItem.implicitHeight + 2, 320)
            padding: 1
            contentItem: ListView {
                clip: true
                implicitHeight: contentHeight
                model: box.popup.visible ? box.delegateModel : null
                currentIndex: box.highlightedIndex
            }
            background: Rectangle { radius: 8; color: Theme.panel; border { width: 1; color: Theme.fieldBorder } }
        }
    }
}
