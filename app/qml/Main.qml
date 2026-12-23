import QtQuick
import QtQuick.Controls.Basic
import org.kde.kirigami as Kirigami
import com.kysecurity.vault 1.0
import "components"

ApplicationWindow {
    id: window
    // Phones give the window their own size; desktops start with room for all three panes.
    width: Kirigami.Settings.isMobile ? 360 : 1100
    height: Kirigami.Settings.isMobile ? 720 : 760
    minimumWidth: 320
    minimumHeight: 280
    visible: true
    title: Vault.demo ? i18n("%1 (demo)", brand.name) : brand.name
    color: Theme.bg
    palette {
        window: Theme.bg
        windowText: Theme.ink
        base: Theme.panel
        text: Theme.inkStrong
        button: Theme.panel
        buttonText: Theme.inkStrong
        highlight: Theme.accent
        highlightedText: Theme.buttonText
        toolTipBase: Theme.inkStrong
        toolTipText: Theme.bg
        mid: Theme.fieldBorder
        dark: Theme.fieldBorder
    }
    Loader {
        id: loader
        objectName: "view"
        anchors.fill: parent
        source: Vault.ended ? "pages/SignIn.qml" : ({ blocked: "pages/Blocked.qml", starting: "pages/Starting.qml", signed_out: "pages/SignIn.qml", locked: "pages/Lock.qml", unlocked: "Shell.qml" })[Vault.phase]
    }
    function back() { return loader.item && loader.item.goBack ? loader.item.goBack() : false }
    Shortcut { sequences: ["Escape", StandardKey.Back]; enabled: window.Overlay.overlay.visibleChildren.length === 0; onActivated: window.back() }
    Shortcut { sequences: [StandardKey.Find]; enabled: Vault.phase === "unlocked"; onActivated: loader.item.focusSearch() }
    Shortcut { sequences: ["Ctrl+L"]; enabled: Vault.phase === "unlocked"; onActivated: Vault.lock() }
    Shortcut { sequences: [StandardKey.Quit]; onActivated: Qt.quit() }
    // The phone's back button closes the current page before it closes the app.
    onClosing: close => { if (Kirigami.Settings.isMobile && back()) close.accepted = false }
    Toast { id: toast }
    Connections { target: Vault; function onToast(text) { toast.show(text) } function onForgotten() { toast.hide() } }
}
