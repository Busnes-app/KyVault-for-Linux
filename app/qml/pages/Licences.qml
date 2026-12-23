import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts
import com.kysecurity.vault 1.0
import "../components"

// The app's own licence and every notice its parts ask for. One text can be very long, so it is
// shown line by line.
Item {
    id: root
    property string open
    property var lines: []
    signal back()
    // Returns false when the list itself is showing.
    function goBack() {
        if (open === "")
            return false
        open = ""
        lines = []
        return true
    }
    ColumnLayout {
        anchors.fill: parent
        spacing: 0
        RowLayout {
            Layout.fillWidth: true
            Layout.preferredHeight: 56
            Layout.leftMargin: 4
            Layout.rightMargin: 16
            spacing: 4
            KvIconButton { objectName: "licencesBack"; iconName: "arrow-left"; text: i18n("Back"); onClicked: if (!root.goBack()) root.back() }
            KvText { Layout.fillWidth: true; text: root.open || i18n("Licences"); color: Theme.inkStrong; font.pixelSize: 20; font.weight: Font.DemiBold; elide: Text.ElideRight; wrapMode: Text.NoWrap; Accessible.role: Accessible.Heading }
        }
        ListView {
            objectName: "licenceList"
            visible: root.open === ""
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            activeFocusOnTab: true
            ScrollBar.vertical: ScrollBar { }
            model: Notices.list
            delegate: ItemDelegate {
                id: row
                required property var modelData
                width: ListView.view.width
                implicitHeight: 52
                Accessible.name: modelData.name
                onClicked: { root.lines = Notices.lines(modelData.path); root.open = modelData.name }
                background: Rectangle { color: row.hovered || row.down ? Theme.panelHover : "transparent"; border { width: row.visualFocus ? 2 : 0; color: Theme.accent } }
                contentItem: Item {
                    KvText { anchors { left: parent.left; leftMargin: 8; right: arrow.left; rightMargin: 8; verticalCenter: parent.verticalCenter } text: row.modelData.name; color: Theme.inkStrong; elide: Text.ElideRight; wrapMode: Text.NoWrap }
                    KvIcon { id: arrow; anchors { right: parent.right; rightMargin: 8; verticalCenter: parent.verticalCenter } name: "chevron-right" }
                }
            }
        }
        ListView {
            objectName: "licenceText"
            visible: root.open !== ""
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.leftMargin: 16
            Layout.rightMargin: 16
            clip: true
            boundsBehavior: Flickable.StopAtBounds
            activeFocusOnTab: true
            ScrollBar.vertical: ScrollBar { }
            model: root.lines
            delegate: KvText { required property string modelData; width: ListView.view.width; text: modelData || " "; textFormat: Text.PlainText; font.pixelSize: 13; wrapMode: Text.WrapAtWordBoundaryOrAnywhere }
        }
    }
}
