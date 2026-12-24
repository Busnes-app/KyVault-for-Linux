#!/usr/bin/env bash
# scripts/test-keyring.sh must fail when anything it needs is missing or skipped: tests/keyring_script_test.sh <work folder>
# The real script with a real private bus and keyring, and stand-ins for flatpak and KeyringTest. No SDK, a few seconds.
set -uo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "${1:?}"
work="$(mktemp -d "$(realpath "$1")/t.XXXX")" # short names: a socket's path has a limit, and CI's folder is long
trap 'rm -rf "$work"' EXIT
cd "$work" || exit 1
mkdir bin
cat >bin/flatpak <<'X'
#!/usr/bin/env bash
while [[ "$1" != org.kde.Sdk//6.11 ]]; do shift; done
shift
exec env "$@"
X
chmod +x bin/flatpak
export PATH="$work/bin:$PATH" KY_CACHE="$work/c"
fresh() {
  rm -rf repo build c
  mkdir -p repo/tests/app build/app build/tests
  cp -r "$repo/scripts" repo/
  cp "$repo"/tests/app/*.py repo/tests/app/
  touch build/CMakeCache.txt build/app/kyvault
  cat >build/tests/KeyringTest <<'X'
#!/usr/bin/env bash
# The runtime folder beside the private bus, and only ours.
[[ "$XDG_RUNTIME_DIR" == "$(dirname "${DBUS_SESSION_BUS_ADDRESS#unix:path=}")/run" && "$(stat -c %a "$XDG_RUNTIME_DIR")" == 700 ]] || exit 1
[[ "$KY_NO_SERVICE" == 1 ]] && passed=3 || passed="${PASSED:-6}"
echo "Totals: $passed passed, 0 failed, ${SKIPPED:-0} skipped, 0 blacklisted, 1ms"
X
  chmod +x build/tests/KeyringTest
}
bad=0
want() { # <what> <0 or 1> <the words that say why>
  local said code
  said="$(timeout 60 bash repo/scripts/test-keyring.sh build 2>&1)"
  code=$?
  if [[ $((!!code)) == "$2" && $code != 124 && "$said" == *"$3"* ]]; then
    echo "ok: $1"
  else
    echo "FAILED: $1: $code: $said"
    bad=1
  fi
  fresh
}
fresh
want "everything is there" 0 "ok: the keyring tests of one app"
[[ $bad == 0 ]] || exit 1 # nothing below would mean anything
SKIPPED=1 want "a skipped test" 1 "not 'Totals: 3 passed, 0 failed, 0 skipped"
PASSED=5 want "a test less" 1 "not 'Totals: 6 passed"
rm build/tests/KeyringTest
want "no KeyringTest" 1 "KeyringTest is missing"
rm build/app/kyvault
want "no program" 1 "is missing"
rm repo/tests/app/secret-service.py
want "no keyring" 1 "the throwaway keyring ended"
echo 'import time; time.sleep(60)' >repo/tests/app/secret-service.py
sed -i 's/n < 200/n < 20/' repo/scripts/test-keyring.sh
want "a keyring that never gets ready" 1 "the throwaway keyring did not start"
# shellcheck disable=SC2016
sed -i 's/n < 200/n < 20/; s|<listen>unix:path=$dir/bus|<listen>unix:path=$dir/x|; s|-l "$dir/bus"|-l "$dir/x"|' repo/scripts/test-keyring.sh
want "no bus" 1 "the private bus did not start"
long="$work/$(printf '%090d' 0)"
KY_CACHE="$long" want "a path too long for a socket" 1 "too long for a socket"
exit $bad
