import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import com.kysecurity.vault 1.0

// Labelled text field. `secret` adds a show/hide button.
ColumnLayout {
    id: root
    property alias text: input.text
    property string label
    property alias placeholder: input.placeholderText
    property alias input: input
    property alias inputMethodHints: input.inputMethodHints
    property bool secret: false
    property bool mono: false
    property bool shown: false
    default property alias trailing: extra.data
    signal accepted()
    spacing: 4
    KvText {
        text: root.label
        color: Theme.inkMuted
        font.pixelSize: 13
        visible: text !== ""
        Layout.fillWidth: true
    }
    RowLayout {
        spacing: 4
        Layout.fillWidth: true
        TextField {
            id: input
            Layout.fillWidth: true
            Layout.minimumWidth: 60
            implicitHeight: 44
            opacity: enabled ? 1 : 0.5
            leftPadding: 12
            rightPadding: 12
            color: Theme.inkStrong
            placeholderTextColor: Theme.inkMuted
            selectionColor: Theme.accent
            selectedTextColor: Theme.buttonText
            selectByMouse: true
            font.family: root.mono || (root.secret && root.shown) ? "IBM Plex Mono" : "Space Grotesk"
            font.pixelSize: 15
            echoMode: root.secret && !root.shown ? TextInput.Password : TextInput.Normal
            inputMethodHints: root.secret ? Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase : Qt.ImhNone
            Accessible.name: root.label
            onAccepted: root.accepted()
            background: Rectangle {
                radius: 8
                color: Theme.panel
                border { width: input.activeFocus ? 2 : 1; color: input.activeFocus ? Theme.accent : Theme.fieldBorder }
            }
        }
        KvIconButton {
            visible: root.secret
            iconName: root.shown ? "eye-off" : "eye"
            text: root.shown ? i18n("Hide %1", root.label) : i18n("Show %1", root.label)
            onClicked: root.shown = !root.shown
        }
        RowLayout { id: extra; spacing: 0; visible: implicitWidth > 0 }
    }
}
