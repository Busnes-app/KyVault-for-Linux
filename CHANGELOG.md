# Changelog

## 0.1.0 (unreleased)

First version: vault, folders, shared collections, verification codes, generator, automatic lock and encrypted
offline copy, for desktops and phones. The Krotri build signs in to a self-hosted server or opens a demo;
Krotri Account sign-in is not available on Linux yet.

- Krotri Vault (`com.krotri.vault`) and KyVault (`com.kysecurity.vault`) are two apps. They can be installed side by side
  and share no data.
- The Krotri build refuses `krotri.app` and every name under it as a self-hosted address, before a password can be typed.
- The account's server is shown in the menu, in Settings and on the lock screen.
- Locking and signing out clear the search, typed text and anything the app copied, and a late answer never reaches the next account.
- Signing out works at once, also while the server does not answer.
- An edit never replaces a version of an item that you have not seen. The app shows both and keeps what you typed.
- An item that asks for the master password shows nothing but its list row before it,
  and a search finds it only by that.
- The offline copy belongs to one server, one account and one version. An older or foreign copy is not opened, and a copy
  or a keyring entry that cannot be deleted is reported. The copy is never read or deleted through a linked folder.
- Answers from a server have a size limit, and settings for the master password a lowest and a highest value.
- A sync notices when the server ended the session and when the account's keys changed.
- When the server ends a session, the vault locks and asks for a new sign-in, also after a restart, a crash or a keyring
  that did not answer. The offline copy stays until you sign out. The server does not say why it ended the session, and
  the app says so.
- When it is not certain that the account still stands, the app asks the server before it opens the offline copy.
- Items, folders, collections and organisations that cannot be read are counted and shown.
- The app shows its licence, and the package and the app carry the licence texts of everything in it.
