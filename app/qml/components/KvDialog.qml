import QtQuick
import QtQuick.Controls.Basic
import com.kysecurity.vault 1.0

// Small modal with an optional input. `confirm` is called by the main button.
Popup {
    id: root
    property string title
    property string text
    property string action: i18n("OK")
    property bool danger: false
    property bool ask: false
    property bool askSecret: false
    property string label
    property string error
    property bool busy: false
    property alias value: field.text
    default property alias extra: extraColumn.data
    signal confirmed()
    parent: Overlay.overlay
    anchors.centerIn: parent
    width: Math.min(420, parent ? parent.width - 32 : 420)
    modal: true
    focus: true // so Escape reaches it
    padding: 20
    closePolicy: Popup.CloseOnEscape
    onAboutToShow: { error = ""; busy = false }
    onOpened: if (ask) field.input.forceActiveFocus()
    onClosed: field.text = ""
    Overlay.modal: Rectangle { color: Qt.rgba(0, 0, 0, 0.45) }
    background: Rectangle { radius: 12; color: Theme.panel; border { width: 1; color: Theme.line } }
    contentItem: Column {
        spacing: 14
        KvText { width: parent.width; text: root.title; color: Theme.inkStrong; font.pixelSize: 18; font.weight: Font.DemiBold; Accessible.role: Accessible.Heading }
        KvText { width: parent.width; text: root.text; visible: text !== "" }
        KvField { id: field; width: parent.width; visible: root.ask; label: root.label; secret: root.askSecret; onAccepted: if (!root.busy) root.confirmed() }
        Column { id: extraColumn; width: parent.width; spacing: 8 }
        KvText { width: parent.width; text: root.error; visible: text !== ""; color: Theme.danger; Accessible.role: Accessible.AlertMessage }
        Row {
            anchors.right: parent.right
            spacing: 8
            KvButton { kind: "plain"; text: i18n("Cancel"); onClicked: root.close() }
            KvButton { objectName: "dialogAction"; kind: root.danger ? "danger" : "primary"; text: root.action; enabled: !root.busy; onClicked: root.confirmed() }
        }
    }
}
