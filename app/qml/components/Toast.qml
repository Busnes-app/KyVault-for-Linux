import QtQuick
import com.kysecurity.vault 1.0

Rectangle {
    id: root
    function show(text) { label.text = text; opacity = 1; timer.interval = Math.max(3000, 70 * text.length); timer.restart() }
    function hide() { timer.stop(); opacity = 0; label.text = "" }
    anchors { horizontalCenter: parent.horizontalCenter; bottom: parent.bottom; bottomMargin: 76 }
    width: Math.min(parent.width - 32, label.implicitWidth + 32)
    height: label.implicitHeight + 20
    radius: 8
    color: Theme.inkStrong
    opacity: 0
    visible: opacity > 0
    z: 100
    Behavior on opacity { NumberAnimation { duration: 150 } }
    Timer { id: timer; onTriggered: root.opacity = 0 }
    KvText { id: label; anchors.centerIn: parent; width: Math.min(implicitWidth, root.parent.width - 64); color: Theme.bg; font.pixelSize: 14; horizontalAlignment: Text.AlignHCenter; Accessible.role: Accessible.AlertMessage; Accessible.name: text }
}
