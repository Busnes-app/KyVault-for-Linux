#!/usr/bin/env bash
# Builds one Flatpak bundle: packaging/flatpak/build.sh [output.flatpak]
#   KY_BRAND=krotri|ky   the brand (default krotri)
# Uses FLATPAK_USER_DIR when set, and org.flatpak.Builder when flatpak-builder is not installed.
# Needs org.kde.Sdk//6.11, org.kde.Platform//6.11 and org.freedesktop.Sdk.Extension.rust-stable//25.08.
set -euo pipefail
cd "$(dirname "$0")/../.."
brand="${KY_BRAND:-krotri}"
arch="$(uname -m)"
out="$(realpath -m "${1:-build-flatpak/$brand-vault-$arch.flatpak}")"
work="$PWD/build-flatpak"
manifest=packaging/flatpak/com.kysecurity.vault.yaml
case "$brand" in
  krotri) ;;
  ky) # flatpak-builder has no variables, so this brand builds from a changed copy beside the original.
    copy=packaging/flatpak/.ky.yaml
    trap 'rm -f "$copy"' EXIT
    sed 's/-DKY_BRAND=krotri/-DKY_BRAND=ky/' "$manifest" >"$copy"
    manifest="$copy" ;;
  *) echo "KY_BRAND must be krotri or ky" >&2; exit 1 ;;
esac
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
flatpak build-bundle --runtime-repo=https://flathub.org/repo/flathub.flatpakrepo "$work/repo" "$out" com.kysecurity.vault stable
sha256sum "$out"
