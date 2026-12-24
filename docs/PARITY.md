# Parity with the Android app

Compared with `KyVault-for-Android` at `6e65feb`. Everything here is the same in Krotri Vault and KyVault,
which are two apps with their own IDs and data.
Both sign in to a self-hosted server; neither can sign in to a hosted Krotri account.

## Done

| Feature | Notes |
| --- | --- |
| Master-password sign-in | Self-hosted servers. PBKDF2 from 5,000 rounds, Argon2id from 2 rounds and 16 MiB; the server also allows 1 round and 15 MiB, which the SDK does not derive. The message for settings outside the limits is the one of Vault for Android. Accounts with the newer keys (V2) as well |
| Second step: authenticator app, email, YubiKey code, recovery code | Only the authenticator app is tested against a real server; for the others, what is asked for and sent |
| Refusing Krotri addresses in the self-hosted form | Krotri build only |
| Showing which server the account belongs to | Menu, Settings, lock screen |
| Unlock with the master password | Works offline, but not after the server ended the session. Unlike Android, the encrypted copy stays then. After a crash in between the server is asked first |
| View, add, edit, trash, restore and delete logins, cards, identities, notes | An item that changed elsewhere during an edit is shown in both versions |
| Custom fields | Text and hidden can be added; yes/no can be changed; linked fields are kept but not shown as links |
| Master-password prompt for protected items | Nothing but the list row is shown before it |
| Password history | |
| Folders | |
| Shared collections: read, add and edit items | Read-only and hidden-password rights are respected. Changing an item and its collections takes two requests; the app says when only the first one worked |
| Search, favourites, trash, archive view | |
| Verification codes | |
| Password and passphrase generator | |
| Clipboard clearing | With the KDE password-manager hint |
| Lock: timeout, sleep, screen lock, by hand | |
| Encrypted offline copy | Reading only. One running app at a time |
| Themes: Heather or Busnes, Matter, Keystone, Forest, Damson, Nord | Light, dark or matching the system |
| Demo | |

## Partial

| Feature | What is missing |
| --- | --- |
| Sync | Every 5 minutes, after waking and on request. No live push |
| SSH keys | View and copy only |
| Archive | Items can be seen, not archived or unarchived |
| Passkeys | Kept, and shown as present. They cannot be used |
| Attachments | Counted. They cannot be opened or added |
| Lock timeout | 1 minute to 4 hours. No "on restart" choice, and no "never" on purpose |
| Languages | English only; the texts are ready for translation |

## Missing

- Hosted Krotri sign-in and keyring unlock: no approved design for Linux
- Autofill: left out on purpose (see below)
- Passkey sign-in
- Creating an account, changing or resetting the master password, password hint
- Sign-in with single sign-on, a trusted device or another device; WebAuthn, passkey and Duo second steps
- PIN, fingerprint and face unlock
- More than one account
- Send
- Moving a personal item to an organisation; leaving an organisation
- Import and export
- Scanning a QR code or a card with the camera
- User name generator, generator history
- Website icons
- Editing while offline

## Autofill is not part of this app

This app does not fill passwords and has no setting for it. That is a decision, not a gap: filling is planned for a
separate Krotri Vault browser extension. There is no date for it.

The reasons, for anyone who wants to reopen it:

- **Wayland** does not let one app read or type into another. An app can only ask the user, through the desktop's
  remote-control portal, for permission to send keys. That permission covers every window, so a password could be typed
  into the wrong one, and support differs between desktops.
- **X11** lets any app read and type anywhere, which is exactly what a vault should not build on.
- **Passkeys**: the desktops have no released, common interface for an app to act as a passkey provider yet.

Copy with automatic clearing is what this app offers.
