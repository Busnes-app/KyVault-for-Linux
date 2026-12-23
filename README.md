# Krotri Vault for Linux

A native password vault for Linux desktops and phones. Logins, cards, identities and notes are encrypted on
your device before they are sent. Built with Qt 6 and Rust; no browser inside.

The same source builds two separate apps:

| Build | Name | App ID | Sign-in |
| --- | --- | --- | --- |
| `KY_BRAND=krotri` (default) | Krotri Vault | `com.krotri.vault` | Your own server ("Use a self-hosted server"), or a demo. Krotri Account is not available on Linux yet |
| `KY_BRAND=ky` | KyVault | `com.kysecurity.vault` | Your own server, or a demo |

## What it does

- View, add, edit and delete logins, cards, identities and notes; view SSH keys
- Folders, shared collections, favourites, trash, search
- Verification codes, password and passphrase generator
- Clears copied secrets from the clipboard and asks clipboard managers not to keep them
- Locks after inactivity, before sleep, and when the screen locks
- Opens offline from an encrypted copy

It does **not** fill passwords into other apps or websites, and it will not: filling is planned for a separate
Krotri Vault browser extension. [docs/PARITY.md](docs/PARITY.md) lists what is missing compared with Android.

## Signing in to your own server

You need a KyVault server with an `https://` address and a certificate that your computer already trusts. Make the account in the server's web vault first; this app cannot create one.

1. In Krotri Vault, choose **Use a self-hosted server**. KyVault opens on that form.
2. Enter the server address, your email address and your master password.
3. If the account has a second step, enter the code.

The server's address then stays in view: in the menu, in Settings and on the lock screen. Krotri Vault refuses
`krotri.app` addresses in this form, so that nobody types a Krotri password into it.

## Build and install

There is no published package yet. You need [Flatpak](https://flatpak.org/setup/) and about 10 GB of free disk space.
The first build takes a while, because it compiles everything from source.

```
flatpak remote-add --user --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo
flatpak install --user flathub org.kde.Sdk//6.11 org.kde.Platform//6.11 \
  org.freedesktop.Sdk.Extension.rust-stable//25.08 org.flatpak.Builder

packaging/flatpak/build.sh krotri-vault.flatpak      # or: KY_BRAND=ky packaging/flatpak/build.sh kyvault.flatpak
flatpak install --user krotri-vault.flatpak
flatpak run com.krotri.vault                        # KyVault: com.kysecurity.vault
```

You can install both side by side. They share nothing: each has its own settings, offline copy and keyring entry, and
you sign in to each on its own.

Nothing in the build depends on the processor type. For development and tests see [CONTRIBUTING.md](CONTRIBUTING.md).
Report security problems as described in [SECURITY.md](SECURITY.md).

## Where things are kept

- The session and the key to the offline copy: your desktop's keyring. Without a keyring they stay in memory and
  you sign in again next time. The app tells you when that happens.
- The encrypted offline copy: `~/.var/app/com.krotri.vault/data/com.krotri.vault/vault.cache`.
  KyVault has `com.kysecurity.vault` in both places.
  `vault.offline` beside it says that it may be opened without asking the server first.
  Signing out deletes both, together with the keyring entry. The app says so when it cannot delete one of them.
- `vault.lock` in the same folder is empty. The running app keeps it locked, so that a second one cannot work with the
  same vault. It stays when you sign out.

The app does not start when other users of the computer could exchange one of the folders on the way there, for example
because a group with other people in it may write to your home folder. It then shows the folder and the command that
changes this. In the Flatpak it cannot see who is in a group, so there it refuses every folder that a group may write to.

## Licence

GPL-3.0-only. Cryptography comes from the GPL parts of the
[Bitwarden SDK](https://github.com/bitwarden/sdk-internal), built from source with its non-commercial guard on.
This project is not affiliated with or endorsed by Bitwarden, Inc.
Every other part and its licence is listed in [LICENSES](LICENSES/README.md). The app shows them under
**Settings, Licences**. The source of a release is the tag with its version in this repository.
