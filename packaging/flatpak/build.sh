#!/usr/bin/env bash
# Builds one Flatpak bundle: packaging/flatpak/build.sh [output.flatpak]
#   KY_BRAND=krotri|ky   the brand (default krotri)
# The file gets its name only after scripts/check-bundle.py passed. An older one is removed first, so after a failure or
# Ctrl-C there is none (ctest BuildScript).
# Uses FLATPAK_USER_DIR when set, and org.flatpak.Builder when flatpak-builder is not installed.
# Needs org.kde.Sdk//6.11, org.kde.Platform//6.11 and org.freedesktop.Sdk.Extension.rust-stable//25.08.
set -euo pipefail
cd "$(dirname "$0")/../.."
brand="${KY_BRAND:-krotri}"
arch="$(uname -m)"
out="$(realpath -m "${1:-build-flatpak/$brand-vault-$arch.flatpak}")"
unchecked="$(dirname "$out")/.$(basename "$out").unchecked"
work="$PWD/build-flatpak"
rm -f "$out"
[[ "$brand" == krotri || "$brand" == ky ]] || { echo "KY_BRAND must be krotri or ky" >&2; exit 1; }
# Beside its template, because the sources in it are relative paths.
manifest="packaging/flatpak/.$brand.yaml"
trap 'rm -f "$manifest" "$unchecked"' EXIT
# Also when the program that was running takes the signal for itself and ends well.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
python3 scripts/manifest.py "$brand" >"$manifest"
id="$(sed -n 's/^app-id: //p' "$manifest")"
python3 scripts/cargo-sources.py --check
builder=(flatpak-builder)
if ! command -v flatpak-builder >/dev/null; then
  # Not the image's default command: that one ignores FLATPAK_USER_DIR.
  installs="${FLATPAK_USER_DIR:-$HOME/.local/share/flatpak}"
  builder=(flatpak run --filesystem="$PWD" --filesystem="$installs" --env=FLATPAK_USER_DIR="$installs" \
    --command=flatpak-builder org.flatpak.Builder)
fi
mkdir -p "$(dirname "$out")" "$work"
"${builder[@]}" --user --force-clean --disable-rofiles-fuse --jobs=6 --state-dir="$work/state" \
  --repo="$work/repo" "$work/$brand" "$manifest"
flatpak build-bundle --runtime-repo=https://flathub.org/repo/flathub.flatpakrepo "$work/repo" "$unchecked" "$id" stable
python3 scripts/check-bundle.py "$brand" "$unchecked"
mv -T "$unchecked" "$out"
sha256sum "$out"
