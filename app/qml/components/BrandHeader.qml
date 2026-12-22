import QtQuick
import com.kysecurity.vault 1.0

Column {
    property string subtitle
    width: parent ? parent.width : implicitWidth
    spacing: 12
    Image {
        anchors.horizontalCenter: parent.horizontalCenter
        source: "qrc:/brand/icon.svg"
        width: 72
        height: 72
        sourceSize: Qt.size(216, 216)
        Accessible.ignored: true
    }
    KvText {
        width: parent.width
        text: brand.name
        color: Theme.inkStrong
        font.pixelSize: 26
        font.weight: Font.DemiBold
        horizontalAlignment: Text.AlignHCenter
        Accessible.role: Accessible.Heading
    }
    KvText { width: parent.width; text: parent.subtitle; visible: text !== ""; horizontalAlignment: Text.AlignHCenter }
}
