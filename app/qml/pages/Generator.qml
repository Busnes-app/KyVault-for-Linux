import QtQuick
import QtQuick.Controls.Basic
import com.kysecurity.vault 1.0
import "../components"

FormFlick {
    id: root
    property string kind: "password"
    property int length: 20
    property int words: 6
    property bool upper: true
    property bool lower: true
    property bool digits: true
    property bool symbols: true
    property bool clear: false
    property bool capitalize: false
    property bool number: false
    property string value
    property string error
    function make() {
        const r = Vault.get("generate", kind === "passphrase" ? { kind: kind, words: words, capitalize: capitalize, number: number }
                                                              : { length: length, uppercase: upper, lowercase: lower, numbers: digits, special: symbols, avoidAmbiguous: clear })
        value = r.ok ? r.value.value : ""
        error = r.ok ? "" : r.text
    }
    Component.onCompleted: make()
    KvText { text: i18n("Generator"); color: Theme.inkStrong; font.pixelSize: 24; font.weight: Font.DemiBold; Accessible.role: Accessible.Heading }
    Card {
        KvText { width: parent.width; objectName: "generated"; text: root.value; visible: root.value !== ""; color: Theme.inkStrong; font.family: "IBM Plex Mono"; font.pixelSize: 18; wrapMode: Text.WrapAnywhere }
        KvText { width: parent.width; text: root.error; visible: text !== ""; color: Theme.danger }
        Flow {
            width: parent.width
            spacing: 8
            KvButton { text: i18n("Copy"); iconName: "copy"; enabled: root.value !== ""; onClicked: Vault.copySecretText(root.value) }
            KvButton { kind: "plain"; text: i18n("New one"); iconName: "refresh-cw"; onClicked: root.make() }
        }
    }
    KvCombo { width: parent.width; label: i18n("Kind"); options: [{ id: "password", name: i18n("Password") }, { id: "passphrase", name: i18n("Passphrase") }]; value: root.kind; onChosen: id => { root.kind = id; root.make() } }
    Column {
        width: parent.width
        spacing: 4
        KvText { text: root.kind === "password" ? i18n("Length: %1", root.length) : i18n("Words: %1", root.words); color: Theme.inkStrong }
        Slider {
            id: slider
            width: parent.width
            implicitHeight: 44
            from: root.kind === "password" ? 8 : 3
            to: root.kind === "password" ? 64 : 12
            stepSize: 1
            snapMode: Slider.SnapAlways
            value: root.kind === "password" ? root.length : root.words
            Accessible.name: root.kind === "password" ? i18n("Length") : i18n("Words")
            onMoved: { if (root.kind === "password") root.length = value; else root.words = value; root.make() }
            background: Rectangle { x: slider.leftPadding; y: (slider.height - height) / 2; width: slider.availableWidth; height: 4; radius: 2; color: Theme.fieldBorder; Rectangle { width: slider.visualPosition * parent.width; height: 4; radius: 2; color: Theme.accent } }
            handle: Rectangle { x: slider.leftPadding + slider.visualPosition * (slider.availableWidth - width); y: (slider.height - height) / 2; width: 24; height: 24; radius: 12; color: Theme.accent; border { width: slider.visualFocus ? 3 : 0; color: Theme.inkStrong } }
        }
    }
    Card {
        visible: root.kind === "password"
        KvSwitch { width: parent.width; text: i18n("Capital letters"); checked: root.upper; onToggled: { root.upper = checked; root.make() } }
        KvSwitch { width: parent.width; text: i18n("Small letters"); checked: root.lower; onToggled: { root.lower = checked; root.make() } }
        KvSwitch { width: parent.width; text: i18n("Numbers"); checked: root.digits; onToggled: { root.digits = checked; root.make() } }
        KvSwitch { width: parent.width; text: i18n("Symbols"); checked: root.symbols; onToggled: { root.symbols = checked; root.make() } }
        KvSwitch { width: parent.width; text: i18n("Leave out look-alikes (I, l, 1, O, 0)"); checked: root.clear; onToggled: { root.clear = checked; root.make() } }
    }
    Card {
        visible: root.kind === "passphrase"
        KvSwitch { width: parent.width; text: i18n("Capitalise words"); checked: root.capitalize; onToggled: { root.capitalize = checked; root.make() } }
        KvSwitch { width: parent.width; text: i18n("Include a number"); checked: root.number; onToggled: { root.number = checked; root.make() } }
    }
    LegalFooter { }
}
