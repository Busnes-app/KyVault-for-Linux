#!/usr/bin/env bash
# Runs the app against a real KyVault server on this computer with disposable data.
#   KYVAULT_SERVER_BIN=/path/to/server [KY_BRAND=ky|krotri] [KYVAULT_UI_BUILD=/path/to/build] scripts/test-server.sh [cargo test args]
# Build the binary from a KyVault server checkout: cargo build --locked --features sqlite
#   ky      plain http on loopback; core and UI builds need the loopback test switch
#   krotri  the build that ships: https with a throwaway authority that only this script's processes trust
# KY_TEST_V2=1 insists on a server that has V2 accounts (1.38 or newer). Without it their test ends at once on an older one.
# The server, its data and the authority are removed when the script ends. All push relays stay off.
set -euo pipefail
bin="${KYVAULT_SERVER_BIN:?set KYVAULT_SERVER_BIN to a KyVault server binary}"
brand="${KY_BRAND:-ky}"
repo="$(cd "$(dirname "$0")/.." && pwd)"
# Not /tmp: the server's data holds accounts and keys, so no folder above it may be open to other users.
cache="${KY_CACHE:-$HOME/.cache/kyvault-dev}"
mkdir -p "$cache"
data="$(mktemp -d -p "$cache" server.XXXXXX)"
if [[ -n "$(find "$cache" "$data" -maxdepth 0 -perm /022)" ]]; then rm -rf "$data"; echo "$cache is writable by others" >&2; exit 1; fi
trap 'rm -rf "$data"' EXIT
# For the tests that switch an account off or remove it. Only this server knows it, and it ends with it.
KY_TEST_ADMIN="$(openssl rand -hex 24)"
export KY_TEST_ADMIN
port="${KY_TEST_PORT:-$((20000 + RANDOM % 20000))}"
if [[ "$brand" == krotri ]]; then
  export KY_TEST_SERVER="https://localhost:$port"
  features=krotri
  mkdir "$data/tls"
  ec=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2)
  openssl req -x509 "${ec[@]}" -keyout "$data/tls/ca.key" -out "$data/tls/ca.pem" -subj "/CN=KyVault test" \
    -addext basicConstraints=critical,CA:TRUE 2>/dev/null
  openssl req -x509 "${ec[@]}" -CA "$data/tls/ca.pem" -CAkey "$data/tls/ca.key" -keyout "$data/tls/key.pem" \
    -out "$data/tls/cert.pem" -subj "/CN=localhost" -addext subjectAltName=DNS:localhost \
    -addext basicConstraints=critical,CA:FALSE 2>/dev/null
  tls="{certs=\"$data/tls/cert.pem\",key=\"$data/tls/key.pem\"}"
else
  export KY_TEST_SERVER="http://127.0.0.1:$port"
  features=loopback-test
fi
(
  cd "$data"
  exec env DATA_FOLDER="$data" ROCKET_ADDRESS=127.0.0.1 ROCKET_PORT="$port" DOMAIN="$KY_TEST_SERVER" ${tls:+ROCKET_TLS="$tls"} \
    WEB_VAULT_ENABLED=false SIGNUPS_ALLOWED=true I_REALLY_WANT_VOLATILE_STORAGE=true \
    PUSH_ENABLED=false PUSH_RELAY_URL= APNS_RELAY_URL= ICON_SERVICE=none DISABLE_ICON_DOWNLOAD=true \
    LOGIN_RATELIMIT_MAX_BURST=1000 LOGIN_RATELIMIT_SECONDS=1 \
    UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000 UNAUTHENTICATED_RATELIMIT_SECONDS=1 \
    ADMIN_TOKEN="$KY_TEST_ADMIN" ADMIN_RATELIMIT_MAX_BURST=1000 ADMIN_RATELIMIT_SECONDS=1 "$bin"
) >"$data/server.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; rm -rf "$data"' EXIT
for _ in $(seq 100); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then ready=1; break; fi
  kill -0 "$server" 2>/dev/null || break
  sleep 0.1
done
if [[ -z "${ready:-}" ]]; then cat "$data/server.log" >&2; echo "server did not start" >&2; exit 1; fi
cd "$repo/core"
fail() { tail -40 "$data/server.log" >&2; exit 1; }
live() { cargo test --locked --features "$features" --test server "$@"; }
if [[ "$brand" == krotri ]]; then
  live untrusted_certificate_is_refused -- --ignored || fail
  export SSL_CERT_FILE="$data/tls/ca.pem"
fi
live "$@" || fail
# The same server, now through the app's real screens. A ky build needs -DKYVAULT_LOOPBACK_TEST=ON.
if [[ -n "${KYVAULT_UI_BUILD:-}" ]]; then
  live register_for_ui -- --ignored || fail
  ctest --test-dir "$KYVAULT_UI_BUILD" -R LiveTest --output-on-failure --no-tests=error || fail
fi
