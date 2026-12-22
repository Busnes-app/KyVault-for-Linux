import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import com.kysecurity.vault 1.0

ColumnLayout {
    id: root
    property alias text: input.text
    property alias input: input
    property string label
    spacing: 4
    KvText { text: root.label; color: Theme.inkMuted; font.pixelSize: 13; Layout.fillWidth: true }
    TextArea {
        id: input
        Layout.fillWidth: true
        Layout.minimumHeight: 110
        padding: 12
        color: Theme.inkStrong
        selectionColor: Theme.accent
        selectedTextColor: Theme.buttonText
        selectByMouse: true
        wrapMode: TextEdit.Wrap
        textFormat: TextEdit.PlainText
        font.family: "Space Grotesk"
        font.pixelSize: 15
        Accessible.name: root.label
        background: Rectangle {
            radius: 8
            color: Theme.panel
            border { width: input.activeFocus ? 2 : 1; color: input.activeFocus ? Theme.accent : Theme.fieldBorder }
        }
    }
}
