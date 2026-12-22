import QtQuick
import QtQuick.Controls.Basic
import com.kysecurity.vault 1.0

// kind: "primary", "plain" or "danger"
Button {
    id: root
    property string kind: "primary"
    property string iconName
    readonly property color fg: !enabled ? Theme.inkMuted : kind === "primary" ? Theme.buttonText : kind === "danger" ? Theme.danger : Theme.inkStrong
    implicitHeight: Math.max(44, label.implicitHeight + 20)
    implicitWidth: label.implicitWidth + (iconName ? 28 : 0) + 36
    // Disabled is a readable colour, not a fade: some disabled buttons carry the message.
    font.family: "Space Grotesk"
    font.pixelSize: 15
    font.weight: Font.Medium
    Accessible.name: text
    background: Rectangle {
        radius: 8
        color: !root.enabled ? Theme.panelHover : root.kind === "primary" ? (root.down || root.hovered ? Qt.tint(Theme.accent, Qt.alpha(Theme.inkStrong, 0.12)) : Theme.accent)
                                       : (root.down || root.hovered ? Theme.panelHover : Theme.panel)
        border.width: root.kind === "primary" && root.enabled ? 0 : 1
        border.color: !root.enabled ? Theme.line : root.kind === "danger" ? Theme.danger : Theme.fieldBorder
        Rectangle {
            anchors { fill: parent; margins: -3 }
            radius: 11
            color: "transparent"
            border { width: 2; color: Theme.accent }
            visible: root.visualFocus
        }
    }
    contentItem: Item {
        Row {
            anchors.centerIn: parent
            spacing: 8
            KvIcon {
                visible: root.iconName !== ""
                name: root.iconName
                tint: root.fg
                anchors.verticalCenter: parent.verticalCenter
            }
            KvText {
                id: label
                text: root.text
                color: root.fg
                font: root.font
                horizontalAlignment: Text.AlignHCenter
                width: Math.min(implicitWidth, root.width - (root.iconName ? 56 : 28))
                anchors.verticalCenter: parent.verticalCenter
            }
        }
    }
}
