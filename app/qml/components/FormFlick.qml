import QtQuick
import QtQuick.Controls.Basic
import com.kysecurity.vault 1.0

// Scrolling page with a centred column. Keeps the focused field visible when it gains focus and
// when the on-screen keyboard shrinks the window.
Flickable {
    id: root
    default property alias content: column.data
    property int maxWidth: 560
    property int margin: width < 600 ? 16 : 32
    property bool centred: false
    property alias column: column
    contentWidth: width
    contentHeight: Math.max(column.implicitHeight + margin * 2, centred ? height : 0)
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    ScrollBar.vertical: ScrollBar { }
    function reveal() {
        const f = Window.activeFocusItem
        if (!f)
            return
        for (let p = f; p; p = p.parent) {
            if (p === contentItem) {
                const y = f.mapToItem(contentItem, 0, 0).y
                if (y + f.height + 24 > contentY + height)
                    contentY = Math.max(0, Math.min(contentHeight - height, y + f.height + 24 - height))
                else if (y - 32 < contentY)
                    contentY = Math.max(0, y - 32)
                return
            }
        }
    }
    onHeightChanged: Qt.callLater(reveal)
    Connections {
        target: root.Window.window
        function onActiveFocusItemChanged() { Qt.callLater(root.reveal) }
    }
    Column {
        id: column
        width: Math.min(root.maxWidth, root.width - root.margin * 2)
        x: (root.width - width) / 2
        y: root.centred ? Math.max(root.margin, (root.contentHeight - implicitHeight) / 2) : root.margin
        spacing: 16
    }
}
