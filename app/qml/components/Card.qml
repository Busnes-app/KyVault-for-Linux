import QtQuick
import com.kysecurity.vault 1.0

Rectangle {
    default property alias content: inner.data
    property alias spacing: inner.spacing
    property string title
    width: parent ? parent.width : implicitWidth
    implicitHeight: inner.implicitHeight + 24
    radius: 10
    color: Theme.panel
    border { width: 1; color: Theme.line }
    Column {
        id: inner
        anchors { left: parent.left; right: parent.right; top: parent.top; margins: 12; leftMargin: 16; rightMargin: 16 }
        spacing: 8
        KvText { text: parent.parent.title; visible: text !== ""; width: parent.width; color: Theme.inkStrong; font.pixelSize: 16; font.weight: Font.DemiBold; Accessible.role: Accessible.Heading }
    }
}
