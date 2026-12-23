import QtQuick
import com.kysecurity.vault 1.0
import "../components"

// This start may not go on: the app is open elsewhere, or the data folder is not safe.
FormFlick {
    centred: true
    maxWidth: 480
    BrandHeader { subtitle: i18n("Your vault was not opened") }
    Banner { objectName: "blocked"; text: Vault.blocked; kind: "warning" }
    KvButton { objectName: "close"; width: parent.width; text: i18n("Close"); onClicked: Qt.quit() }
}
