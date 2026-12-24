#!/usr/bin/env bash
# Builds one Flatpak bundle: packaging/flatpak/build.sh [output.flatpak]
#   KY_BRAND=krotri|ky   the brand (default krotri)
# The file gets its name only after scripts/check-bundle.py passed. An older one is removed first, so after a failure or
# Ctrl-C there is none. One build at a time in a checkout, and one into a folder: a second is refused at once and touches
# nothing (ctest BuildScript).
# Uses FLATPAK_USER_DIR when set, and org.flatpak.Builder when flatpak-builder is not installed.
# Needs org.kde.Sdk//6.11, org.kde.Platform//6.11 and org.freedesktop.Sdk.Extension.rust-stable//25.08.
set -euo pipefail
cd "$(dirname "$0")/../.."
brand="${KY_BRAND:-krotri}"
arch="$(uname -m)"
out="${1:-build-flatpak/$brand-vault-$arch.flatpak}"
work="$PWD/build-flatpak"
# Only the way to the folder may go through links. A link at the name itself would delete and replace what it points to.
name="$(basename -- "$out")"
folder="$(realpath -m -- "$(dirname -- "$out")")"
out="$folder/$name"
if [[ -L "$out" || ( -e "$out" && ! -f "$out" ) ]]; then
  echo "$out is not an ordinary file. Nothing was built or changed." >&2; exit 1
fi
mkdir -p "$folder" "$work"
# The kernel lets go of a lock when the last program of the build has ended, however it ended.
only_one() {
  local code=0
  flock -n -E 75 "$1" || code=$?
  if [[ $code == 75 ]]; then echo "Another build is using $2. Nothing was built or changed." >&2; exit 1; fi
  if [[ $code != 0 ]]; then echo "$2 cannot be locked, so two builds could mix. Nothing was built or changed." >&2; exit 1; fi
}
exec 8<"$work"
only_one 8 "$work"
if [[ ! "$folder" -ef "$work" ]]; then
  exec 9<"$folder"
  only_one 9 "$folder"
fi
rm -f "$out"
[[ "$brand" == krotri || "$brand" == ky ]] || { echo "KY_BRAND must be krotri or ky" >&2; exit 1; }
# Beside its template, because the sources in it are relative paths.
manifest="packaging/flatpak/.$brand.yaml"
unchecked=""
trap 'rm -f "$manifest"; rm -rf "$unchecked"' EXIT
# Also when the program that was running takes the signal for itself and ends well.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# A build that was killed (SIGKILL, power cut) leaves its folder. It is not cleared here: it could be somebody else's.
unchecked="$(mktemp -d "$folder/.$name.unchecked-XXXXXX")"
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
"${builder[@]}" --user --force-clean --disable-rofiles-fuse --jobs=6 --state-dir="$work/state" \
  --repo="$work/repo" "$work/$brand" "$manifest"
flatpak build-bundle --runtime-repo=https://flathub.org/repo/flathub.flatpakrepo "$work/repo" "$unchecked/$name" "$id" stable
python3 scripts/check-bundle.py "$brand" "$unchecked/$name"
sum="$(sha256sum <"$unchecked/$name")"
mv -fT "$unchecked/$name" "$out"
echo "${sum%% *}  $out"
