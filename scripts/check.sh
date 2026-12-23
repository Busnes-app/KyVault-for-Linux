#!/usr/bin/env bash
# Every check that needs no server. Run it inside the KDE SDK: scripts/sdk.sh scripts/check.sh [part]
# Parts: core, app (both brands), or one brand: krotri, ky. Without one, everything runs.
set -euo pipefail
cd "$(dirname "$0")/.."
part="${1:-all}"
cache="${KY_CACHE:-$PWD/build-check}"
brands=(krotri ky)
[[ "$part" == krotri || "$part" == ky ]] && brands=("$part")
if [[ "$part" == all || "$part" == core ]]; then
  python3 scripts/cargo-sources.py --check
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
if [[ "$part" != core ]]; then
  # The types registered at run time (Vault, Theme, brand, i18n) are unknown to the linter; UiTest covers them.
  qmllint --unqualified disable --import disable --unresolved-type disable --missing-property disable \
    --unused-imports warning --max-warnings 0 app/qml/*.qml app/qml/*/*.qml
  if [[ ! -d "$cache/deps/lib/cmake/Qt6Keychain" ]]; then
    mkdir -p "$cache/qtkeychain" && cd "$cache/qtkeychain"
    curl -fsSLo q.tar.gz https://github.com/frankosterfeld/qtkeychain/archive/refs/tags/0.18.0.tar.gz
    echo "837af59f2b950760a73eff81ccae817f7d3051183b447438dc610bb984a41691  q.tar.gz" | sha256sum -c
    tar xf q.tar.gz
    cmake -S qtkeychain-0.18.0 -B build -G Ninja -DBUILD_WITH_QT5=OFF -DBUILD_TEST_APPLICATION=OFF \
      -DBUILD_TRANSLATIONS=OFF -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_PREFIX="$cache/deps"
    cmake --build build && cmake --install build
    cd - >/dev/null
  fi
  for brand in "${brands[@]}"; do
    cmake -S . -B "$cache/build-$brand" -G Ninja -DCMAKE_BUILD_TYPE=Debug -DKY_BRAND=$brand \
      -DKYVAULT_LOOPBACK_TEST=$([[ $brand == ky ]] && echo ON || echo OFF) -DCMAKE_PREFIX_PATH="$cache/deps"
    cmake --build "$cache/build-$brand" -j6
    ctest --test-dir "$cache/build-$brand" -j3 --output-on-failure
  done
fi
