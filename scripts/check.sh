#!/usr/bin/env bash
# Every check that needs no server. Run it inside the KDE SDK: scripts/sdk.sh scripts/check.sh [part]
set -euo pipefail
cd "$(dirname "$0")/.."
part="${1:-all}"
if [[ "$part" == all || "$part" == core ]]; then
  python3 scripts/licences.py --check
  (cd core
    if cargo tree --locked -e normal,build --prefix none | grep -iE 'commercial|bitwarden_license'; then
      echo "Bitwarden-Licensed code is in the dependency tree" >&2; exit 1; fi
    cargo fmt --check
    cargo clippy --locked --all-targets --features loopback-test -- -D warnings
    cargo test --locked --test network --test lock --test vectors --test items --test offline
    cargo test --locked --features loopback-test --test account --test sync
    cargo clippy --locked --all-targets --features krotri -- -D warnings
    cargo test --locked --features krotri --test network --test lock --test offline
    # The loopback test path must be impossible to build into the Krotri app.
    if out="$(cargo check --locked --features krotri,loopback-test 2>&1)" || [[ "$out" != *"must not contain the loopback test path"* ]]; then
      echo "$out" >&2; echo "the Krotri build accepted the loopback test path" >&2; exit 1; fi)
fi
