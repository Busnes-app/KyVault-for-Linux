# KyVault for Linux

Native Qt 6 / QML password vault for Linux desktops and phones: **Krotri Vault** and **KyVault** from one codebase. GPL-3.0-only. One Flatpak, `com.kysecurity.vault`, serves both screen sizes.

## Layout

- `core/`: Rust library with no UI. Sign-in, sync, crypto through the Bitwarden SDK, lock state, offline copy.
  Its only door is the JSON C interface in `src/ffi.rs`, mirrored by `app/kyvault_core.h`.
- `app/`: C++ glue and `qml/`. `VaultController` is the single object QML talks to.
- `packaging/brand/`: verbatim ky-ui files and `brand.cmake`. `packaging/flatpak/`: manifest, metadata, icons.
- `tests/`: Qt tests. `core/tests/`: core tests and vectors. `docs/PARITY.md`: what exists against Android.

## Rules

- **Licence.** Build the Bitwarden SDK from its pinned source with `--cfg bitwarden_ensure_non_commercial`
  (`core/.cargo/config.toml`; `core/src/lib.rs` refuses to compile without it). Never use prebuilt SDK
  binaries or anything under the SDK's `bitwarden_license/`; the Flatpak build deletes that folder.
- **No own cryptography.** Keys, KDFs and formats come from the SDK. The offline copy is an SDK `EncString`.
- **Vectors** in `core/tests/vectors` are copied byte for byte and pinned by hash. See the README there.
- **Brand.** `KY_BRAND=krotri|ky` changes names, icon, default theme, legal links and the sign-in screen. App ID,
  binary, D-Bus name, keyring service (`com.kysecurity.vault`), settings and data folder never change.
  No visible Bitwarden or Vaultwarden name. Theme values come only from `packaging/brand`.
- **Krotri sign-in.** Krotri Account comes first on the Krotri sign-in screen. Hosted sign-in on Linux has no approved
  design, so the screen says so and offers the demo. Do not add a loopback or custom-scheme route.
- **Self-hosted sign-in** is the same in both builds; in Krotri it sits behind a quieter second button. There,
  `net::parse_server` refuses `krotri.app` and every name under it, for typed and stored addresses alike, and the form
  locks its password field. Every request must resolve its address through `parse_server`. The account's server
  is always shown (menu, Settings, lock screen).
- **Loopback.** The `loopback-test` feature allows `http://` to this computer for tests only. It cannot be combined
  with Krotri (`lib.rs`, `CMakeLists.txt`, `check.sh`).
- **No autofill** and no control for it: owner decision, see `docs/PARITY.md`.
- **Offline copy.** `cache.rs` seals server, account and a version into it; the keyring holds the same three. Another
  server or account, or an older version, is refused. It opens no link and no file others could read. A failed deletion
  is reported (`copyRemains`). A new layout raises `FORMAT`; an old file then means signing in again.
- **What a server sends has limits.** Every answer is read through `Http::send` with a size limit. Password settings
  go through `data::parse_kdf`, before anything is derived. What does not parse or open is counted and shown, missing
  lists refuse the sync. `keys.rs` keeps the SDK's strict decryption on: without it a broken field looks empty and is
  saved that way. A server's own text is never shown or logged: known refusals get a code in `net::known_error`.
- **Sync.** Only the server's own revision number says what is new. An unlock checks that the vault it opened is still
  the newest. Other keys lock the vault.
- **Only the user's own sign-out erases** (owner decision). When the server ends the session or the security stamp
  changed, `Engine::end_session` locks and keeps the copy, and like the official apps nothing opens before a new
  sign-in, also after a restart (`Session::ended`). The same account's new copy then replaces the old one; for another
  account the old one is deleted at once. A keyring that refuses a write deletes nothing either. An account that is
  gone (negative revision) or switched off locks in `Engine::account_refused`. That is the one place where a confirmed
  answer plus a second route may erase later. Do not erase there yet.
- **Edits.** A form or page carries `item::base`, the version it shows. `save`, `trash`, `restore_item`, `delete` and
  `set_favorite` are refused as a `conflict` when the item is not that version any more. The editor then shows both. One
  change at a time (`Engine::turn`), so a save never overtakes a sync.
- **Protected items** (master password reprompt): before `verify`, `item::detail` returns only what the list shows.
- **Secrets.** The keyring is the only store; no keyring means memory only, and the app says so. List rows and
  item details never carry a secret: QML asks for one field when the user reveals it. Copies go through
  `ClipboardGuard`. Never log a request, a response or a field value.
- **Lock.** Anything that takes keys out of memory goes through `Engine::close`. Work with a password, keys or decrypted items
  carries a `Hold`; drop it before waiting for the network, or wait inside `until_locked`. `lock` returns when no `Hold` is
  left (`"wait": false`: at once, with `settling`). A lock during a running command
  wins: the command's result is dropped (`superseded`). `CoreClient` sends the epoch a command was given in as `at`.
  A command that unlocks, shows or changes something checks it with `State::in_time` or `opened`, and is refused without it.
- **One account at a time.** Signing out raises the engine's account number; every answer, save and write to disk
  checks it, so nothing late reaches the next account. Signing out never waits for the network.
- **Nothing left on screen.** A lock and a sign-out both go through `VaultController::forget`: it drops replies on their
  way, clears the search, empties the clipboard of anything this app put there and emits `forgotten`. A page or
  component that holds typed or decrypted text outside the shell must clear it on that signal.
- **Refuse early.** What is certain to fail (offline, locked, unknown folder, read-only collection) is refused before
  anything is sent.
- **TLS.** Only `https`, system CAs, TLS 1.2 or newer, no redirects, and `tls.rs` refuses weak certificate keys.
- **UI.** Must work at 360x720 and 720x360: 44 px targets, no sideways scrolling, nothing that needs hover,
  right click or a tray. Never show a control that does nothing. Use the `Kv*` components and `Theme` colours.
  `setupEngine` keeps Qt from caching compiled screens on disk: in a Flatpak they would survive an update.

## Checks

Everything runs in `org.kde.Sdk//6.11` with `org.freedesktop.Sdk.Extension.rust-stable//25.08`:

```
scripts/sdk.sh scripts/check.sh core     # licence guard, clippy, every core test that needs no server
scripts/sdk.sh scripts/check.sh app      # builds and tests both brands; or name one: krotri, ky
scripts/test-keyring.sh <cache>/build-ky      # the real keyring code on a private bus (outside the SDK)
KY_BRAND=ky|krotri KYVAULT_SERVER_BIN=... scripts/sdk.sh scripts/test-server.sh   # real server, disposable data; krotri over https
packaging/flatpak/build.sh               # offline bundle build, runs the app tests again
```

After changing `core/Cargo.lock`, run `scripts/cargo-sources.py` and `scripts/licences.py`. A new font, icon or library
needs a row and its notice in `LICENSES/`, and `app/Notices.cpp` shows it in the app. For pictures of every screen, run
`KY_SHOTS=<folder> QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software ./UiTest everyScreen` and look at them.
The version lives in `CMakeLists.txt`, `core/Cargo.toml` and the metainfo release; ctest `BrandIdentity` compares them,
and checks that both icons are exactly square.
