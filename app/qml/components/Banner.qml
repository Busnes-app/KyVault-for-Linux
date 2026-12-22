import QtQuick
import com.kysecurity.vault 1.0

// kind: "info", "warning" or "error"
Rectangle {
    id: root
    property string text
    property string kind: "info"
    readonly property color tone: kind === "error" ? Theme.danger : kind === "warning" ? Theme.warning : Theme.accent
    width: parent ? parent.width : implicitWidth
    implicitHeight: label.implicitHeight + 20
    visible: text !== ""
    radius: 8
    color: Qt.tint(Theme.panel, Qt.alpha(tone, 0.12))
    border { width: 1; color: Qt.alpha(tone, 0.5) }
    Accessible.role: Accessible.AlertMessage
    Accessible.name: text
    KvIcon { id: icon; x: 12; y: 10; name: root.kind === "info" ? "shield-check" : "triangle-alert"; tint: root.tone }
    KvText {
        id: label
        anchors { left: icon.right; right: parent.right; top: parent.top; leftMargin: 10; rightMargin: 12; topMargin: 10 }
        text: root.text
        color: Theme.inkStrong
        font.pixelSize: 14
    }
}
