#!/usr/bin/env bash
# Runs KeyringTest against a throwaway Secret Service on a private D-Bus, then without any service.
#   scripts/test-keyring.sh <build folder made by scripts/check.sh app> [<the other app's>]
# With both build folders it also starts both programs side by side, see tests/app/two-apps.py.
# Run it outside the SDK. Needs dbus-daemon or dbus-broker, and python3-gi. The desktop's own keyring is never contacted.
# CI runs it with both (job "Keyring"). A test that is missing or skipped, or a keyring that does not start, is a failure.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
builds=()
for b in "$@"; do builds+=("$(realpath "$b")"); done
[[ ${#builds[@]} == [12] ]] || { sed -n 2,7p "$0"; exit 1; }
for b in "${builds[@]}"; do
  for f in "$b"/CMakeCache.txt "$b"/app/k*vault "$b/tests/KeyringTest"; do
    [[ -f "$f" ]] || { echo "FAILED: $f is missing" >&2; exit 1; }
  done
done
cache="${KY_CACHE:-$HOME/.cache/kyvault-dev}"
mkdir -p "$cache"
dir="$(mktemp -d -p "$cache")"
# D-Bus takes no socket with a longer path than 99.
[[ ${#dir} -le 95 ]] || { rmdir "$dir"; echo "FAILED: the path of KY_CACHE is too long for a socket: $cache" >&2; exit 1; }
trap 'kill $(jobs -p) 2>/dev/null || true; wait; rm -rf "$dir"' EXIT
# For flatpak itself: the two as they are, also when there is none, as on CI.
real=(env)
for v in XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS; do [[ -n "${!v:-}" ]] || real+=(-u "$v"); done
for v in XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS; do [[ -z "${!v:-}" ]] || real+=("$v=${!v}"); done
real_runtime="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
real_bus="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$real_runtime/bus}"
# What runs on the private bus gets a runtime folder of its own, so that nothing of it can stand in for the desktop's. In
# the SDK as well: flatpak sets /run/user/<number> there, with a way to the desktop's bus in it.
mkdir -m 700 "$dir/run"
export XDG_RUNTIME_DIR="$dir/run"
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
  systemd-socket-activate -E XDG_RUNTIME_DIR="$real_runtime" -E DBUS_SESSION_BUS_ADDRESS="$real_bus" \
    -l "$dir/bus" dbus-broker-launch --scope user --config-file "$dir/bus.conf" 2>/dev/null &
fi
until_true() { # <what> <command>: at most 20 seconds
  local what="$1" n
  shift
  for ((n = 0; n < 200; n++)); do
    if "$@"; then return; fi
    sleep 0.1
  done
  echo "FAILED: $what" >&2
  exit 1
}
until_true "the private bus did not start" test -S "$dir/bus"
mounts=()
for b in "${builds[@]}"; do mounts+=(--filesystem="$b":ro); done
# flatpak itself needs the real bus; only the test gets the private one. The builds may come from another folder, where
# check.sh put the keychain library: CI hands them from job to job.
inside=("${real[@]}" flatpak run --devel --die-with-parent --unshare=network "${mounts[@]}"
  --filesystem="$cache" --command=env org.kde.Sdk//6.11 DBUS_SESSION_BUS_ADDRESS="unix:path=$dir/bus" KY_PRIVATE_BUS=1
  XDG_RUNTIME_DIR="$dir/run" LD_LIBRARY_PATH="$cache/deps/lib" QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software)
keyring_test() { # <how many must pass, with Qt's own first and last> <build folder> <arguments>: none may be skipped
  local want="Totals: $1 passed, 0 failed, 0 skipped, 0 blacklisted," program="$2/tests/KeyringTest"
  shift 2
  "${inside[@]}" "KY_NO_SERVICE=$no_service" "$program" "$@" 2>&1 | tee "$dir/said"
  grep -qF "$want" "$dir/said" || { echo "FAILED: $program: not '$want'" >&2; exit 1; }
}
no_service=1
for b in "${builds[@]}"; do keyring_test 3 "$b" keepsAndForgetsTheSession; done
no_service=0
python3 "$repo/tests/app/secret-service.py" >"$dir/asked" &
service=$!
keyring_is_there() {
  kill -0 "$service" 2>/dev/null || { echo "FAILED: the throwaway keyring ended" >&2; exit 1; }
  grep -q '^ready$' "$dir/asked"
}
until_true "the throwaway keyring did not start" keyring_is_there
for b in "${builds[@]}"; do keyring_test 6 "$b"; done
if [[ ${#builds[@]} == 2 ]]; then
  python3 "$repo/tests/app/two-apps.py" "$dir" "${builds[@]}" -- "${inside[@]}"
  echo "ok: the keyring tests of both apps, and both side by side"
else
  echo "ok: the keyring tests of one app; two builds are needed to start both side by side"
fi
