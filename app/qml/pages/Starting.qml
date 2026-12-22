import QtQuick
import com.kysecurity.vault 1.0
import "../components"

FormFlick {
    id: root
    centred: true
    maxWidth: 400
    property bool slow: false
    Timer { interval: 2500; running: true; onTriggered: root.slow = true }
    BrandHeader { subtitle: root.slow ? i18n("Waiting for the desktop keyring") : "" }
    KvButton {
        visible: root.slow
        width: parent.width
        kind: "plain"
        text: i18n("Continue without the keyring")
        onClicked: Vault.continueWithoutKeyring()
    }
}
