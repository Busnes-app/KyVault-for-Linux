import QtQuick
import QtQuick.Window
import com.kysecurity.vault 1.0

Item {
    id: root
    property string name
    property color tint: Theme.ink
    property int size: 20
    implicitWidth: size
    implicitHeight: size
    Accessible.ignored: true
    Image {
        anchors.fill: parent
        source: root.name ? "image://icon/" + root.name + "/" + Qt.rgba(root.tint.r, root.tint.g, root.tint.b, 1).toString().slice(1) : ""
        sourceSize: Qt.size(Math.ceil(root.size * Screen.devicePixelRatio), Math.ceil(root.size * Screen.devicePixelRatio))
    }
}
