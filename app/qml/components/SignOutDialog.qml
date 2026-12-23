import QtQuick
import com.kysecurity.vault 1.0

KvDialog {
    title: i18n("Sign out?")
    text: i18n("This removes the vault's offline copy from this device. Your items stay on the server.")
    action: i18n("Sign out")
    onConfirmed: { close(); Vault.run("sign_out", {}) }
}
