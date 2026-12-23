import QtQuick
import QtQuick.Controls.Basic
import com.kysecurity.vault 1.0

// One of several values to choose from, as tall as its text needs.
AbstractButton {
    id: root
    property string value
    width: parent ? parent.width : implicitWidth
    implicitHeight: Math.max(44, column.implicitHeight + 16)
    Accessible.role: Accessible.RadioButton
    Accessible.name: text + ": " + value
    Accessible.checked: checked
    background: Rectangle {
        radius: 8
        color: root.checked ? Theme.accentSoft : root.hovered ? Theme.panelHover : "transparent"
        border { width: root.checked || root.visualFocus ? 2 : 1; color: root.checked || root.visualFocus ? Theme.accent : Theme.fieldBorder }
    }
    contentItem: Item {
        KvIcon { id: mark; x: 12; anchors.verticalCenter: parent.verticalCenter; name: "check"; tint: Theme.accent; opacity: root.checked ? 1 : 0 }
        Column {
            id: column
            anchors { left: mark.right; leftMargin: 10; right: parent.right; rightMargin: 12; verticalCenter: parent.verticalCenter }
            KvText { width: parent.width; text: root.text; color: Theme.inkMuted; font.pixelSize: 13 }
            KvText { width: parent.width; text: root.value; color: Theme.inkStrong; wrapMode: Text.WrapAnywhere }
        }
    }
}
