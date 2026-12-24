# KyVault for Linux

Native Qt 6 / QML password vault for Linux desktops and phones: **Krotri Vault** and **KyVault** from one codebase. GPL-3.0-only. Each is its own
Flatpak, `com.krotri.vault` and `com.kysecurity.vault`, and serves both screen sizes.

## Layout

- `core/`: Rust library with no UI. Sign-in, sync, crypto through the Bitwarden SDK, lock state, offline copy.
  Its only door is the JSON C interface in `src/ffi.rs`, mirrored by `app/kyvault_core.h`.
- `app/`: C++ glue and `qml/`. `VaultController` is the single object QML talks to.
- `packaging/app-id.json`: each app's ID, program name and the store's words on signing in. `packaging/brand/`: verbatim ky-ui files and `brand.cmake`.
  `packaging/flatpak/`: icons and the templates of manifest and metadata.
- `tests/`: Qt tests. `core/tests/`: core tests and vectors. `docs/PARITY.md`: what exists against Android.

## Rules

- **Licence.** Build the Bitwarden SDK from its pinned source with `--cfg bitwarden_ensure_non_commercial`
  (`core/.cargo/config.toml`; `core/src/lib.rs` refuses to compile without it). Never use prebuilt SDK
  binaries or anything under the SDK's `bitwarden_license/`; the Flatpak build deletes that folder.
- **No own cryptography.** Keys, KDFs and formats come from the SDK. The offline copy is an SDK `EncString`.
- **Vectors** in `core/tests/vectors` are copied byte for byte and pinned by hash. See the README there.
- **Two apps.** `KY_BRAND=krotri|ky` picks the app: names, icon, default theme, legal links, sign-in screen and ID. Both
  can be installed side by side and share nothing. `packaging/app-id.json` is the only place that says an ID; package,
  program, desktop, icon and D-Bus names, keyring service, settings, data, cache and licence folders are made from it
  (`KY_APP_ID`, `setIdentity`, `dataFolder`). Only tests write an ID out, to pin it: an ID is permanent once its app is
  released. Neither app opens, changes or deletes anything of the other, and there is no migration between them.
- **A package goes out only after `scripts/check-bundle.py`** passed on the finished file. `build.sh` builds in a folder of its
  own beside the output and renames after the check, so after a failure nothing is at the output path. One build at a time
  in a checkout, and one into a folder: a second is refused. It also refuses an output that is a link or a folder.
- **What that check compares.** Paths and link targets, exactly, for every file: one more or less is refused. Contents only of
  the launcher, the bus service, the store entry, the icons and the licences in `LICENSES/`, with what `manifest.py` makes of
  the templates and with the files here; the icons for shops are scaled by the tools, so they only have to look the same
  (`ICON_LIMIT`). Selected values in the head of the file, not all of it. What the program was built as (`kIdentity` in
  `app/main.cpp`, `BUILD` in `core/src/ffi.rs`), and every permission, with the manifest. A new file in the package needs a
  line in the check; a new permission only one in the manifest, unless it is of a new kind. Nothing in a package may hold
  the other app's ID. What cannot be read is refused.
- **What that check proves:** the file is ours by its own statements and holds what we expect. It is there against mistakes,
  not against somebody who wants to deceive it. It does not run the program, so it says nothing about how that behaves, and
  a string that is split or compressed is not found. How both programs behave is what `scripts/test-keyring.sh` tests.
- **Brand.** No visible Bitwarden or Vaultwarden name. Theme values come only from `packaging/brand`.
- **Krotri sign-in.** Krotri Account comes first on the Krotri sign-in screen. Hosted sign-in on Linux has no approved
  design, so the screen says so and offers the demo. Do not add a loopback or custom-scheme route.
- **Self-hosted sign-in** is the same in both builds; in Krotri it sits behind a quieter second button. There,
  `net::parse_server` refuses `krotri.app` and every name under it, for typed and stored addresses alike, and the form
  locks its password field. Every request must resolve its address through `parse_server`. The account's server
  is always shown (menu, Settings, lock screen).
- **Loopback.** The `loopback-test` feature allows `http://` to this computer for tests only. It cannot be combined
  with Krotri (`lib.rs`, `CMakeLists.txt`, `check.sh`).
- **No autofill** and no control for it: owner decision, see `docs/PARITY.md`.
- **One process per data folder.** `Engine::open` takes the lock on `vault.lock` through the folder's descriptor before
  anything there is read, and keeps it until it is dropped. No engine without it: `kv_new` gives the reason (`in_use`,
  `folder`) and the app shows `pages/Blocked.qml` without touching copy, keyring or bus name. The lock tests itself with a
  second try, because some file systems say yes to everybody. Never delete `vault.lock`. D-Bus only finds the window.
- **The way to the data folder** (`folder.rs`) is walked once from `/`, one descriptor per step, each checked after it was
  opened. Group write counts as safe only for the user's own group when the system's files prove that nobody else is
  in it (`only_mine`); in a sandbox they prove nothing. Otherwise the app refuses and names the folder and the command.
- **Offline copy.** `cache.rs` seals server, account, key ID and a version into it; the keyring holds the same. Another
  server or account, or a lower version, is refused. A failed deletion is reported (`copyRemains`), a failed write as well
  (`copyFailed`); it never fails the unlock or the save it belongs to. A new layout raises `FORMAT`; an old file then
  means signing in again. Every step on the disk goes through the `Store`'s descriptor. `Error::Unavailable` is about the
  disk, so it deletes nothing.
- **Two keys for a moment.** After a new sign-in `Session::old` carries the last session with its key until the new copy is
  on the disk. The first line of the copy names its key by an ID, and `restore` takes the session with that ID. The order is
  keyring with both, then the copy, then the keyring with one. `a_kill_during_a_new_sign_in…` stops the app in between.
- **Permission to open offline.** `vault.offline` beside the copy says that the password alone may open it. Only
  `write_cache` gives it, after the server answered. `Engine::close_offline` takes it back, down to the disk, before the
  host hears of a refusal and turns to the keyring. Missing, damaged or not writable means `unconfirmed`: `unlock` then
  runs `sync_now`, which compares stamp and keys before anything is decrypted. Keep it a permission, never a ban: a
  crash or a failed write must end in asking the server.
- **Keyring writes** go through `KeyringQueue`, one at a time and only the newest. `persist` names the account it is for.
  An entry the keyring did not delete is reported (`keyringRemains`), and the next start tries again. A request without an
  answer counts as failed after 30 seconds and the next one goes on; one that is made after all is overwritten by the
  newest. The entry's name has the data folder in it, so two folders never share one.
- **What a server sends has limits.** Every answer is read through `Http::send` with a size limit. Password settings
  go through `data::parse_kdf`, before anything is derived. A refusal names the kind (`kdf_argon2id`, `kdf_pbkdf2`), missing
  numbers included; its text is agreed with Vault for Android, and after a sync it stays (`syncProblem`). What does not parse or open is counted and shown, missing
  lists refuse the sync. `keys.rs` keeps the SDK's strict decryption on: without it a broken field looks empty and is
  saved that way. A server's own text is never shown or logged: known refusals get a code in `net::known_error`.
- **Sync.** Only the server's own revision number says what is new. An unlock checks that the vault it opened is still
  the newest. Other keys lock the vault.
- **Only the user's own sign-out erases** (owner decision). When the server ends the session or the security stamp
  changed, `Engine::end_session` locks and keeps the copy, and like the official apps nothing opens before a new
  sign-in, also after a restart (`Session::ended`). The same account's new copy then replaces the old one; for another
  account the old one is deleted at once. A keyring that refuses a write deletes nothing either.
- **The KyVault server gives no reason** when a session is over: expired, signed out, new password, switched off and
  removed all get the same 401 and `invalid_grant` (`answers` in `core/tests/common`, checked against a real server).
  Only a sign-in with the right password says "switched off". No text may claim more. Another compatible server can say
  it in words (a negative revision, "user has been disabled"): `Engine::account_refused` locks, keeps `Session::refused`,
  and the copy opens only after a whole sync. That is the one place where a confirmed answer plus a second route may
  erase later. Do not erase there yet.
- **Edits.** A form or page carries `item::base`, the version it shows. `save`, `trash`, `restore_item`, `delete` and
  `set_favorite` are refused as a `conflict` when the item is not that version any more. The editor then shows both. One
  change at a time (`Engine::turn`), so a save never overtakes a sync.
- **A change without an answer** is `unsure`, never "not done": `net.rs` gives it for a lost answer, 408 and 5xx. The engine
  then syncs and looks for the change by the encrypted name it sent (`Engine::look`). Until a sync worked nothing else is
  sent. A form for something new carries `draft`; sent again, it changes what arrived the first time (`State::drafts`).
- **Shared items: two requests.** No server saves an item and its collections in one. `move_item` keeps what was saved,
  looks at what became of the second request, and every error from there on says that the item was saved.
- **Server versions.** `net::PROTOCOL_VERSION` goes with every sign-in and refresh; the server refuses without it, and V2
  accounts need 2026.10.2. Raise it only after checking what a server changes for it. `invalid_client_version` and
  `version_header_missing` are `app_too_old`. The user agent has the app's own name; no server decides by it.
- **Protected items** (master password reprompt): before `verify`, `item::detail` returns only what the list shows, and
  `item::search_text` finds them only by that.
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
scripts/test-keyring.sh <cache>/build-krotri <cache>/build-ky   # outside the SDK: the real keyring code on a private
                                         # bus, then both programs side by side; CI does it with the builds of its app jobs
KY_BRAND=ky|krotri KYVAULT_SERVER_BIN=... scripts/sdk.sh scripts/test-server.sh   # real server, disposable data; krotri over https
packaging/flatpak/build.sh               # offline bundle build, runs the app tests again, checks the finished bundle
tests/wrong-bundle.sh krotri|ky <its bundle> <the other's>   # a real bundle with a second or longer launcher, or with the
                                         # other app's program, must be refused
```

After changing `core/Cargo.lock`, run `scripts/cargo-sources.py` and `scripts/licences.py`. A new font, icon or library
needs a row and its notice in `LICENSES/`, and `app/Notices.cpp` shows it in the app. For pictures of every screen, run
`KY_SHOTS=<folder> QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software ./UiTest everyScreen` and look at them.
The version lives in `CMakeLists.txt`, `core/Cargo.toml` and the metainfo release; ctest `BrandIdentity` compares them,
and checks that both icons are exactly square.
