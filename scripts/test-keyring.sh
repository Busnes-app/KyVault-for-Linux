#!/usr/bin/env bash
# Runs KeyringTest against a throwaway Secret Service on a private D-Bus, then without any service.
#   scripts/test-keyring.sh <build folder made by scripts/check.sh app> [<the other app's>]
# With both build folders it also starts both programs side by side, see tests/app/two-apps.py.
# Run it outside the SDK. Needs dbus-daemon or dbus-broker, and python3-gi. The desktop's own keyring is never contacted.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
builds=()
for b in "$@"; do builds+=("$(realpath "$b")"); done
[[ ${#builds[@]} == [12] ]] || { sed -n 2,6p "$0"; exit 1; }
cache="${KY_CACHE:-$HOME/.cache/kyvault-dev}"
mkdir -p "$cache"
dir="$(mktemp -d -p "$cache")"
trap 'kill $(jobs -p) 2>/dev/null || true; wait; rm -rf "$dir"' EXIT
real_bus="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"
export KY_PRIVATE_BUS=1 DBUS_SESSION_BUS_ADDRESS="unix:path=$dir/bus"
# Its own configuration, without service folders: nothing on this bus can start a real keyring.
cat >"$dir/bus.conf" <<X
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:path=$dir/bus</listen>
<policy context="default"><allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/></policy></busconfig>
X
if dbus-daemon --version >/dev/null 2>&1; then
  dbus-daemon --config-file="$dir/bus.conf" --nofork &
else # dbus-broker needs its socket handed over, and the real bus to find systemd
  systemd-socket-activate -E XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" -E DBUS_SESSION_BUS_ADDRESS="$real_bus" \
    -l "$dir/bus" dbus-broker-launch --scope user --config-file "$dir/bus.conf" 2>/dev/null &
fi
until [[ -S "$dir/bus" ]]; do sleep 0.1; done
mounts=()
for b in "${builds[@]}"; do mounts+=(--filesystem="$b":ro); done
# flatpak itself needs the real bus; only the test gets the private one
inside=(env DBUS_SESSION_BUS_ADDRESS="$real_bus" flatpak run --devel --die-with-parent --unshare=network "${mounts[@]}"
  --filesystem="$cache" --command=env org.kde.Sdk//6.11 DBUS_SESSION_BUS_ADDRESS="unix:path=$dir/bus" KY_PRIVATE_BUS=1
  QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software)
for b in "${builds[@]}"; do "${inside[@]}" KY_NO_SERVICE=1 "$b/tests/KeyringTest"; done
python3 "$repo/tests/app/secret-service.py" >"$dir/asked" &
sleep 1
for b in "${builds[@]}"; do "${inside[@]}" "$b/tests/KeyringTest"; done
if [[ ${#builds[@]} == 2 ]]; then
  python3 "$repo/tests/app/two-apps.py" "$dir" "${builds[@]}" -- "${inside[@]}"
fi
