import QtQuick
import com.kysecurity.vault 1.0

// EULA · Privacy Policy directly above the operator line (ky-ui legal footer).
Column {
    id: root
    width: parent ? parent.width : implicitWidth
    spacing: 2
    component LinkText: KvText {
        id: link
        property string url
        color: Theme.accent
        font.pixelSize: 13
        font.underline: true
        height: 44
        verticalAlignment: Text.AlignVCenter
        activeFocusOnTab: true
        Accessible.role: Accessible.Link
        Accessible.name: text
        Accessible.onPressAction: Vault.openUrl(url)
        Keys.onReturnPressed: Vault.openUrl(url)
        TapHandler { onTapped: Vault.openUrl(link.url) }
        HoverHandler { cursorShape: Qt.PointingHandCursor }
        Rectangle { anchors.fill: parent; anchors.margins: -2; color: "transparent"; radius: 4; border { width: 2; color: Theme.accent } visible: link.activeFocus }
    }
    Row {
        anchors.horizontalCenter: parent.horizontalCenter
        spacing: 8
        visible: brand.eula !== ""
        LinkText { text: i18n("EULA"); url: brand.eula; width: Math.max(44, implicitWidth); horizontalAlignment: Text.AlignRight }
        KvText { text: "·"; color: Theme.inkMuted; font.pixelSize: 13; height: 44; verticalAlignment: Text.AlignVCenter; Accessible.ignored: true }
        LinkText { text: i18n("Privacy Policy"); url: brand.privacy }
    }
    KvText {
        width: parent.width
        text: brand.operatorLine
        color: Theme.inkMuted
        font.pixelSize: 13
        horizontalAlignment: Text.AlignHCenter
    }
}
