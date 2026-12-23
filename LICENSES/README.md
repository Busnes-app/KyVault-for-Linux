# Third-party parts

The app as a whole is GPL-3.0-only ([LICENSE](../LICENSE)). It contains:

| Part | Licence | Notice |
| --- | --- | --- |
| Bitwarden SDK, built from source without its `bitwarden_license/` folder | GPL-3.0-only (of the two licences offered) | [LICENSE](../LICENSE), [upstream](https://github.com/bitwarden/sdk-internal/blob/main/LICENSE) |
| Word list for passphrases, inside the SDK: the EFF's long list, © Electronic Frontier Foundation | CC-BY-4.0 | [eff.org/dice](https://www.eff.org/dice), [licence](https://creativecommons.org/licenses/by/4.0/) |
| Other Rust crates | MIT, Apache-2.0, BSD, ISC, Unicode, Zlib, MPL-2.0 and similar | [docs/RUST-CRATES.md](../docs/RUST-CRATES.md); full texts in the Flatpak, `rust-crates.txt` |
| Rust standard library, linked in | MIT or Apache-2.0, with parts under similar licences | in the same `rust-crates.txt` |
| QtKeychain 0.18.0 | BSD-3-Clause | [QtKeychain-BSD-3-Clause.txt](QtKeychain-BSD-3-Clause.txt) |
| Space Grotesk font | OFL-1.1 | [SpaceGrotesk-OFL.txt](SpaceGrotesk-OFL.txt) |
| IBM Plex Mono font | OFL-1.1 | [IBMPlexMono-OFL.txt](IBMPlexMono-OFL.txt) |
| Lucide icons | ISC, partly MIT | [Lucide-ISC.md](Lucide-ISC.md) |
| Themes, brand data and app icons from ky-ui | MIT; names and logos are trademarks | [ky-ui-MIT.txt](ky-ui-MIT.txt) |

Qt 6 and KDE Frameworks 6 (LGPL) and libsecret (LGPL) are not in the package. The app uses the shared copies in
the `org.kde.Platform` runtime.

The app shows its licence and all of these under Settings, Licences. The package installs them in
`share/licenses/com.kysecurity.vault`.

The source of a released package is the tag with its version in the
[public repository](https://github.com/Busnes-app/KyVault-for-Linux). It has the build scripts, the pinned revision of the
SDK in `core/Cargo.lock`, and address and checksum of every other source in `packaging/flatpak/cargo-sources.json` and
the manifest beside it.

The test vectors in `core/tests/vectors` come from the Bitwarden SDK (GPL-3.0) and are not part of the app.

All of these can be combined into a GPL-3.0-only program. `scripts/licences.py` checks the crates on every CI run
and stops on a licence it does not know.
