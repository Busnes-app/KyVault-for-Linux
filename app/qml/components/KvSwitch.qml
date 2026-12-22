import QtQuick
import QtQuick.Controls.Basic
import com.kysecurity.vault 1.0

Switch {
    id: root
    implicitHeight: Math.max(48, label.implicitHeight + 16)
    padding: 0
    Accessible.name: text
    indicator: Rectangle {
        width: 44
        height: 26
        radius: 13
        x: root.width - width
        anchors.verticalCenter: parent.verticalCenter
        color: root.checked ? Theme.accent : Theme.panel
        border { width: root.visualFocus ? 3 : 1; color: root.checked ? Theme.accent : Theme.fieldBorder }
        Rectangle {
            width: 18
            height: 18
            radius: 9
            y: 4
            x: root.checked ? 22 : 4
            color: root.checked ? Theme.buttonText : Theme.ink
            Behavior on x { NumberAnimation { duration: 100 } }
        }
    }
    contentItem: KvText {
        id: label
        text: root.text
        color: Theme.inkStrong
        rightPadding: 56
        verticalAlignment: Text.AlignVCenter
    }
    background: null
}
