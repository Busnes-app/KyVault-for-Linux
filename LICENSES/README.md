# Third-party parts

The app as a whole is GPL-3.0-only ([LICENSE](../LICENSE)). It contains:

| Part | Licence | Notice |
| --- | --- | --- |
| Bitwarden SDK, built from source without its `bitwarden_license/` folder | GPL-3.0-only (of the two licences offered) | [LICENSE](../LICENSE), [upstream](https://github.com/bitwarden/sdk-internal/blob/main/LICENSE) |
| Word list for passphrases, inside the SDK: the EFF's long list, © Electronic Frontier Foundation | CC-BY-4.0 | [eff.org/dice](https://www.eff.org/dice), [licence](https://creativecommons.org/licenses/by/4.0/) |
| Other Rust crates | MIT, Apache-2.0, BSD, ISC, Unicode, Zlib, MPL-2.0 and similar | [docs/RUST-CRATES.md](../docs/RUST-CRATES.md); full texts in the Flatpak, `rust-crates.txt` |
| Rust standard library, linked in | MIT or Apache-2.0, with parts under similar licences | in the same `rust-crates.txt` |

The test vectors in `core/tests/vectors` come from the Bitwarden SDK (GPL-3.0) and are not part of the app.

All of these can be combined into a GPL-3.0-only program. `scripts/licences.py` checks the crates on every CI run
and stops on a licence it does not know.
