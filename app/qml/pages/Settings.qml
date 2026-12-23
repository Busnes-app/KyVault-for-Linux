import QtQuick
import com.kysecurity.vault 1.0
import "../components"

FormFlick {
    id: root
    signal openPage(string name)
    KvText { text: i18n("Settings"); color: Theme.inkStrong; font.pixelSize: 24; font.weight: Font.DemiBold; Accessible.role: Accessible.Heading }
    Card {
        title: i18n("Appearance")
        KvCombo { width: parent.width; label: i18n("Theme"); options: Theme.pairs; value: Theme.pair; onChosen: id => Theme.pair = id }
        KvCombo { width: parent.width; label: i18n("Light or dark"); options: [{ id: "system", name: i18n("Match system") }, { id: "light", name: i18n("Light") }, { id: "dark", name: i18n("Dark") }]; value: Theme.scheme; onChosen: id => Theme.scheme = id }
    }
    Card {
        title: i18n("Security")
        KvCombo { width: parent.width; label: i18n("Lock after no activity"); options: [1, 5, 15, 30, 60, 240].map(m => ({ id: m, name: m < 60 ? i18np("%1 minute", "%1 minutes", m) : i18np("%1 hour", "%1 hours", m / 60) })); value: Vault.lockMinutes; onChosen: id => Vault.lockMinutes = id }
        KvCombo { width: parent.width; label: i18n("Clear copied secrets after"); options: [10, 20, 30, 60, 120, 300].map(s => ({ id: s, name: s < 60 ? i18np("%1 second", "%1 seconds", s) : i18np("%1 minute", "%1 minutes", s / 60) })); value: Vault.clipboardSeconds; onChosen: id => Vault.clipboardSeconds = id }
        KvText { width: parent.width; text: i18n("The vault also locks when the computer or phone sleeps and when the screen locks."); font.pixelSize: 13; color: Theme.inkMuted }
    }
    Card {
        title: Vault.demo ? i18n("Demo") : i18n("Account")
        KvText { width: parent.width; text: Vault.demo ? i18n("You are looking at sample data. It is not a real account.") : Vault.email; color: Theme.inkStrong; wrapMode: Text.WrapAnywhere }
        KvText { width: parent.width; visible: !Vault.demo; text: i18n("Server: %1", Vault.server); wrapMode: Text.WrapAnywhere; font.pixelSize: 13; color: Theme.inkMuted }
        KvText { width: parent.width; visible: !Vault.demo; text: i18n("Last sync: %1", Vault.syncedAt.toLocaleString(Qt.locale(), Locale.ShortFormat)); font.pixelSize: 13; color: Theme.inkMuted }
        Flow {
            width: parent.width
            spacing: 8
            KvButton { kind: "plain"; iconName: "lock"; text: i18n("Lock now"); onClicked: Vault.lock() }
            KvButton { kind: "danger"; iconName: "log-out"; text: Vault.demo ? i18n("Leave demo") : i18n("Sign out"); onClicked: Vault.demo ? Vault.run("sign_out", {}) : confirm.open() }
        }
    }
    Card {
        title: i18n("About")
        KvText { width: parent.width; text: i18n("%1 %2", brand.name, brand.version); color: Theme.inkStrong }
        KvText { objectName: "legalNotice"; width: parent.width; font.pixelSize: 13; text: i18n("Copyright © 2026 Busnes.app. This is free software. You may pass it on and change it under the GNU General Public License, version 3. It comes with no warranty, to the extent the law permits.") }
        Flow {
            width: parent.width
            spacing: 8
            KvButton { objectName: "licences"; kind: "plain"; text: i18n("Licences"); onClicked: root.openPage("licences") }
            KvButton { kind: "plain"; iconName: "external-link"; text: i18n("Source code"); onClicked: Vault.openUrl(brand.source) }
        }
    }
    LegalFooter { }
    KvDialog { id: confirm; title: i18n("Sign out?"); text: i18n("This removes the vault's offline copy from this device. Your items stay on the server."); action: i18n("Sign out"); onConfirmed: { close(); Vault.run("sign_out", {}) } }
}
