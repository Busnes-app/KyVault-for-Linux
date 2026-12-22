import QtQuick
import QtQuick.Controls.Basic
import com.kysecurity.vault 1.0

// `text` is the accessible name and the desktop tooltip; nothing depends on hovering.
AbstractButton {
    id: root
    property string iconName
    property color tint: Theme.inkStrong
    implicitWidth: 44
    implicitHeight: 44
    opacity: enabled ? 1 : 0.4
    Accessible.role: Accessible.Button
    Accessible.name: text
    ToolTip.text: text
    ToolTip.visible: hovered && ToolTip.text !== ""
    ToolTip.delay: 700
    background: Rectangle {
        radius: 8
        color: root.down || root.hovered ? Theme.panelHover : "transparent"
        border { width: root.visualFocus ? 2 : 0; color: Theme.accent }
    }
    contentItem: Item {
        KvIcon { anchors.centerIn: parent; name: root.iconName; tint: root.tint }
    }
}
