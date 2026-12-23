# Security

Please report a vulnerability privately through this repository's **Security > Report a vulnerability** page, not in
a public issue.

## What the app protects against

- **Someone reading the disk.** The offline copy is encrypted with a random key kept in the desktop keyring, and
  the items inside stay encrypted with the account's own keys, which need the master password.
  The copy is bound to its server and account, and it has a number that grows with every write. The app refuses a copy
  with a lower number than the one in the keyring, and accepts one with the same or a higher number.
- **Two copies of the app at once.** The app locks its data folder before it reads the offline copy or the keyring, and
  keeps the lock until it ends. A second one opens nothing. Where files cannot be locked, the app does not start.
- **Other users of the computer.** The app checks every folder on the way to its data. When somebody else could exchange
  one of them, it does not start and says which folder it is.
- **Other apps of the same user, in part.** Core dumps and debugger access are switched off. Copied secrets are marked
  for clipboard managers and cleared. The Flatpak has no access to your files.
- **The network.** HTTPS with the system's certificate authorities only. No redirects. Weak certificate keys are
  refused, answers have a size limit, and settings that would make the master password cheap to guess are refused before
  anything is derived from it.
- **A lost update.** An edit is refused when the item changed since you opened it. You see both versions.
- **An open vault behind a lock.** Locking ends work that waits for the network, and the app says "Locked" only when no
  running work has keys any more.
- **What the last account leaves behind.** Locking and signing out clear open pages, search, typed text and whatever the
  app put on the clipboard. An answer that arrives later is dropped. Signing out also deletes the offline copy and the
  keyring entry. When one of them cannot be deleted, it stays, and the app says so and tries again at its next start.
  Only the server's address stays filled in.
- **An ended session.** When the server ends it, because it expired, the password was changed elsewhere, or the account
  was switched off or removed, the vault locks and opens only after a new sign-in, also offline and after a restart.
  The app notices at the next sync; a computer that stays offline cannot know. The encrypted copy stays until you sign out.
  The refusal is on the disk before the keyring is told. After a crash, or when only one of the two could be written,
  the app asks the server before it opens the copy. Your files and your keyring decide this, see below.
- **The other app from this source.** Krotri Vault and KyVault have different IDs and share no folder, setting, keyring
  entry or D-Bus name. Installing, using, signing out of or removing one does not touch the other. In their Flatpaks
  neither can open the other's files.
- **A Krotri password in the wrong place.** The Krotri build refuses `krotri.app` and every name under it as a
  self-hosted address and locks the password field while one is entered.

## What it does not protect against

- A self-hosted server you choose. It cannot read your items, but it can withhold, delete or replay them.
  The app follows the server's word on what is new; it cannot tell an old vault from a current one. The app always
  shows which server the account belongs to; an address that only looks like one you know is yours to notice.
- Restoring an older state of your files and your keyring together, for example an old home folder from a backup, also
  brings back the old vault and the permission to open it offline, even if the server ended the session since. Opening
  it still needs your master password from that time.
- Somebody who can write to your files can put back the note that the copy may be opened offline. They still need the key
  from the keyring and your master password.
- The deleted offline copy may still be readable on the disk or in a backup. It is encrypted, see above.
- A program running as the same user outside a sandbox can read the keyring, the screen and, on X11, the keyboard.
  The keyring itself does not keep apps apart either: any app that may use it, this one's sibling too, could ask for
  another app's entry. Krotri Vault and KyVault ask only for their own.
- Memory is wiped where the SDK does so. Text that was shown on screen, typed or copied passes through Qt, which does not
  wipe its memory.
- On Wayland the compositor may refuse to let an app clear the clipboard while it is in the background.
