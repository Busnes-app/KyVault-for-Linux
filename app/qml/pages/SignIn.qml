import QtQuick
import com.kysecurity.vault 1.0
import "../components"

FormFlick {
    id: root
    centred: true
    maxWidth: 400
    property bool busy: false
    property string error
    property var providers: []
    property int provider: 0
    readonly property var known: ({ 0: i18n("Authenticator app"), 1: i18n("Email"), 3: i18n("YubiKey"), 8: i18n("Recovery code") })
    readonly property bool second: providers.length > 0
    // The Krotri build starts with its own account; a self-hosted server is the quieter second choice.
    property bool selfHosted: !brand.krotri || Vault.ended
    // A Krotri address locks the form before a Krotri password can be typed into it.
    readonly property var address: Vault.get("check_server", { server: server.text })
    readonly property bool krotriAddress: address.code === "krotri_address"
    onKrotriAddressChanged: if (krotriAddress) password.text = ""

    function submit() {
        if (busy || krotriAddress)
            return
        error = ""
        busy = true
        const p = { server: server.text, email: email.text, password: password.text }
        if (second) {
            p.provider = provider
            p.code = code.text
        }
        Vault.run("sign_in", p, r => {
            busy = false
            if (r.ok) {
                password.text = ""
                code.text = ""
                return
            }
            if (r.code === "two_factor_required") {
                const usable = r.providers.filter(n => root.known[n] !== undefined)
                if (usable.length === 0) {
                    error = i18n("This account's second step is not supported on Linux yet. Add an authenticator app in the web vault.")
                    return
                }
                providers = usable.concat([8])
                provider = usable[0]
                Qt.callLater(() => code.input.forceActiveFocus())
                return
            }
            error = r.text
        })
    }
    function back() {
        error = ""
        code.text = ""
        if (second) {
            providers = []
            return
        }
        password.text = ""
        selfHosted = false
    }
    function demo() {
        busy = true
        Vault.run("start_demo", {}, r => { busy = false; error = r.ok ? "" : r.text })
    }

    Connections { target: Vault; function onForgotten() { password.text = ""; code.text = ""; root.busy = false } }
    // This page stays when the user signs out from here, but nothing of the account does.
    readonly property bool ended: Vault.ended
    onEndedChanged: if (Vault.phase === "signed_out") {
        error = ""
        email.text = ""
        selfHosted = !brand.krotri
    }

    BrandHeader { subtitle: root.selfHosted ? i18n("Sign in to your own vault server") : i18n("Your passwords, only yours to read") }
    Banner { objectName: "ended"; text: root.ended ? i18n("The server ended this session. It does not say why: it may have expired, the master password may have changed, or the account may be switched off or removed. Sign in again to open your vault. The encrypted offline copy stays on this device until you sign out.") : ""; kind: "warning" }
    Banner { objectName: "dropped"; text: Vault.dropped ? i18n("The offline copy on this device could not be opened any more, so it was deleted. Your items are on the server. Sign in to get them again.") : ""; kind: "warning" }
    Banner { objectName: "remains"; text: Vault.remains ? i18n("The encrypted offline copy of the last account could not be deleted. Delete this folder yourself: %1", Vault.remains) : ""; kind: "error" }
    Banner { objectName: "keyringRemains"; text: Vault.keyringRemains ? i18n("The keyring did not delete the entry of the last account. The app tries again at the next start. You can also delete the entry for %1 in your keyring app.", "com.kysecurity.vault") : ""; kind: "error" }

    // Hosted build: no approved sign-in for Linux yet, and it says so.
    Column {
        visible: !root.selfHosted
        width: parent.width
        spacing: 12
        KvText { width: parent.width; text: i18n("Krotri Account"); color: Theme.inkStrong; font.pixelSize: 17; font.weight: Font.DemiBold; horizontalAlignment: Text.AlignHCenter; Accessible.role: Accessible.Heading }
        KvButton { objectName: "hostedSignIn"; width: parent.width; enabled: false; text: i18n("Sign-in on Linux is not available yet") }
        KvButton { objectName: "useSelfHosted"; width: parent.width; kind: "plain"; enabled: !root.busy; text: i18n("Use a self-hosted server"); onClicked: { root.error = ""; root.selfHosted = true; server.input.forceActiveFocus() } }
    }

    Column {
        visible: root.selfHosted && !root.second
        width: parent.width
        spacing: 12
        KvField { id: server; objectName: "server"; width: parent.width; label: i18n("Server address"); placeholder: "https://vault.example.org"; text: Vault.lastServer; inputMethodHints: Qt.ImhUrlCharactersOnly | Qt.ImhNoAutoUppercase; onAccepted: email.input.forceActiveFocus() }
        Banner { objectName: "krotriAddress"; text: root.krotriAddress ? root.address.text : ""; kind: "error" }
        KvField { id: email; objectName: "email"; enabled: !root.krotriAddress; width: parent.width; label: i18n("Email address"); text: Vault.lastEmail; inputMethodHints: Qt.ImhEmailCharactersOnly | Qt.ImhNoAutoUppercase; onAccepted: password.input.forceActiveFocus() }
        KvField { id: password; objectName: "password"; enabled: !root.krotriAddress; width: parent.width; label: i18n("Master password"); secret: true; onAccepted: root.submit() }
    }
    Column {
        visible: root.second
        width: parent.width
        spacing: 12
        KvText { width: parent.width; text: i18n("Server: %1", server.text); font.pixelSize: 13; color: Theme.inkMuted; wrapMode: Text.WrapAnywhere; horizontalAlignment: Text.AlignHCenter }
        KvCombo {
            width: parent.width
            label: i18n("Second step")
            options: root.providers.map(n => ({ id: n, name: root.known[n] }))
            value: root.provider
            onChosen: id => root.provider = id
        }
        KvField { id: code; objectName: "code"; width: parent.width; label: root.provider === 8 ? i18n("Recovery code") : i18n("Verification code"); mono: true; inputMethodHints: root.provider < 2 ? Qt.ImhDigitsOnly : Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText; onAccepted: root.submit() }
        KvButton {
            visible: root.provider === 1
            width: parent.width
            kind: "plain"
            text: i18n("Email me a code")
            onClicked: Vault.run("send_email_code", { server: server.text, email: email.text, password: password.text }, r => Vault.toast(r.ok ? i18n("Code sent") : r.text))
        }
    }
    Banner { text: root.error; kind: "error" }
    KvButton { objectName: "signIn"; visible: root.selfHosted; width: parent.width; enabled: !root.busy && !root.krotriAddress; text: root.busy ? i18n("Signing in…") : i18n("Sign in"); onClicked: root.submit() }
    KvButton { objectName: "signInBack"; visible: root.second || (brand.krotri && root.selfHosted && !root.ended); width: parent.width; kind: "plain"; text: i18n("Back"); enabled: !root.busy; onClicked: root.back() }
    KvText { visible: !root.selfHosted; width: parent.width; text: i18n("Or look around with sample data:"); font.pixelSize: 14; horizontalAlignment: Text.AlignHCenter }
    KvButton { objectName: "tryDemo"; visible: !root.second && !root.ended && !(brand.krotri && root.selfHosted); width: parent.width; kind: "plain"; enabled: !root.busy; text: i18n("Try demo"); onClicked: root.demo() }
    KvButton { objectName: "signOut"; visible: root.ended && !root.second; width: parent.width; kind: "plain"; text: i18n("Sign out"); enabled: !root.busy; onClicked: confirm.open() }
    LegalFooter { }
    SignOutDialog { id: confirm }
}
