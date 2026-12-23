import QtQuick
import com.kysecurity.vault 1.0
import "../components"

FormFlick {
    id: root
    centred: true
    maxWidth: 400
    property bool busy: false
    property string error
    function submit() {
        if (busy)
            return
        busy = true
        error = ""
        Vault.run("unlock", { password: password.text }, r => {
            busy = false
            password.text = ""
            if (r.ok)
                Vault.sync(false)
            else {
                error = r.text
                password.input.forceActiveFocus()
            }
        })
    }
    Component.onCompleted: password.input.forceActiveFocus()
    // The reply to an unlock that was still running does not come any more.
    Connections { target: Vault; function onForgotten() { password.text = ""; root.busy = false } }

    BrandHeader { subtitle: Vault.settling ? i18n("Locking…") : i18n("Locked") }
    Banner { visible: Vault.demo; text: i18n("Demo. The sample master password is: demo") }
    KvText { width: parent.width; text: Vault.email; color: Theme.inkStrong; horizontalAlignment: Text.AlignHCenter; wrapMode: Text.WrapAnywhere }
    KvText { objectName: "accountServer"; visible: !Vault.demo; width: parent.width; text: i18n("Server: %1", Vault.server); font.pixelSize: 13; color: Theme.inkMuted; horizontalAlignment: Text.AlignHCenter; wrapMode: Text.WrapAnywhere }
    Banner { objectName: "removed"; text: Vault.removed ? i18n("The server says that this account no longer exists. The offline copy stays on this device until you sign out.") : ""; kind: "error" }
    KvField { id: password; objectName: "unlockPassword"; width: parent.width; label: i18n("Master password"); secret: true; onAccepted: root.submit() }
    Banner { text: root.error; kind: "error" }
    KvButton { objectName: "unlock"; width: parent.width; enabled: !root.busy; text: root.busy ? i18n("Unlocking…") : i18n("Unlock"); onClicked: root.submit() }
    KvButton { width: parent.width; kind: "plain"; text: Vault.demo ? i18n("Leave demo") : i18n("Sign out"); onClicked: Vault.demo ? Vault.run("sign_out", {}) : confirm.open() }
    LegalFooter { }
    KvDialog {
        id: confirm
        title: i18n("Sign out?")
        text: i18n("This removes the vault's offline copy from this device. Your items stay on the server.")
        action: i18n("Sign out")
        onConfirmed: { close(); Vault.run("sign_out", {}) }
    }
}
