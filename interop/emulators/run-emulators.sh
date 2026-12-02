#!/usr/bin/env bash
# Starts (or stops) the cloud emulators used by the emulator-backed backend tests:
#   - moto (AWS KMS and Secrets Manager), plain HTTP;
#   - Lowkey Vault (Azure Key Vault keys and secrets), HTTPS with a certificate from a throw-away test CA that this
#     script creates. The tests trust exactly that CA; certificate validation is never disabled.
#
#   run-emulators.sh start     start both containers and write the test environment to $KG_EMU_DIR/env.sh
#   run-emulators.sh stop      remove both containers
#
# Settings (environment):
#   KG_EMU_HOST     host name of the Docker host whose published ports are reachable from here (default: localhost)
#   KG_EMU_DIR      working directory for the test CA and env.sh (default: ./.emulators)
#   KG_EMU_DOCKER   docker CLI (default: docker, or the per-user docker-cli install on Windows)
#   KG_MOTO_PORT, KG_LOWKEY_PORT, KG_LOWKEY_KEYS_PORT, KG_LOWKEY_HTTP_PORT
#                   published ports (defaults 15000, 18443, 18444 and 18080)
#   KG_MOTO_IMAGE, KG_LOWKEY_IMAGE images (defaults motoserver/moto:5.2.5 and nagyesta/lowkey-vault:7.4.0)
#
# Then:  . "$KG_EMU_DIR/env.sh" && dotnet test --solution KeysGateway.slnx
# Requirements: bash, openssl, curl, a docker CLI. Test tools only; nothing here is part of the gateway.
set -euo pipefail
export MSYS_NO_PATHCONV=1

HOST="${KG_EMU_HOST:-localhost}"
DIR="${KG_EMU_DIR:-$PWD/.emulators}"
MOTO_PORT="${KG_MOTO_PORT:-15000}"
LOWKEY_PORT="${KG_LOWKEY_PORT:-18443}"
LOWKEY_HTTP_PORT="${KG_LOWKEY_HTTP_PORT:-18080}"
LOWKEY_KEYS_PORT="${KG_LOWKEY_KEYS_PORT:-18444}"
MOTO_IMAGE="${KG_MOTO_IMAGE:-motoserver/moto:5.2.5}"
LOWKEY_IMAGE="${KG_LOWKEY_IMAGE:-nagyesta/lowkey-vault:7.4.0}"
DOCKER="${KG_EMU_DOCKER:-docker}"
if ! command -v "$DOCKER" >/dev/null 2>&1 && [ -x "${LOCALAPPDATA:-}/Programs/docker-cli/docker.exe" ]; then
  DOCKER="$LOCALAPPDATA/Programs/docker-cli/docker.exe"
fi
MOTO=kg-emu-moto
LOWKEY=kg-emu-lowkey

stop() {
  "$DOCKER" rm -f "$MOTO" "$LOWKEY" >/dev/null 2>&1 || true
}

wait_for() { # url, curl args...
  local url="$1"; shift
  for _ in $(seq 1 60); do
    if curl -s -f -m 5 "$@" "$url" >/dev/null; then return 0; fi
    sleep 1
  done
  echo "run-emulators: $url did not answer" >&2
  return 1
}

start() {
  stop
  mkdir -p "$DIR"
  # Native Windows tools (openssl, docker) do not understand MSYS paths, so work inside the directory.
  cd "$DIR"
  # Throw-away test CA and an RSA server certificate for Lowkey Vault (its Tomcat connector needs an RSA key).
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "ca.key" -out "ca.pem" -days 2 \
    -subj "/CN=KeysGateway emulator test CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "server.key" -out "server.csr" -subj "/CN=$HOST" 2>/dev/null
  san="DNS:$HOST,DNS:localhost,IP:127.0.0.1"
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$san" > "server.ext"
  openssl x509 -req -in "server.csr" -CA "ca.pem" -CAkey "ca.key" -CAcreateserial -days 2 \
    -extfile "server.ext" -out "server.pem" 2>/dev/null
  # The keystore password only protects a throw-away emulator key.
  openssl pkcs12 -export -inkey "server.key" -in "server.pem" -certfile "ca.pem" -name lowkey \
    -passout pass:emulator -out "server.p12"
  rm -f "ca.key" "server.key" "server.csr"

  "$DOCKER" run -d --name "$MOTO" -p "$MOTO_PORT:5000" "$MOTO_IMAGE" >/dev/null

  "$DOCKER" create --name "$LOWKEY" -p "$LOWKEY_PORT:8443" -p "$LOWKEY_KEYS_PORT:8443" -p "$LOWKEY_HTTP_PORT:8080" \
    -e LOWKEY_ARGS="--LOWKEY_VAULT_NAMES=- --server.ssl.key-store=/config/server.p12 --server.ssl.key-store-type=PKCS12 --server.ssl.key-store-password=emulator --server.ssl.key-alias=lowkey" \
    "$LOWKEY_IMAGE" >/dev/null
  "$DOCKER" cp "server.p12" "$LOWKEY:/config/server.p12"
  "$DOCKER" start "$LOWKEY" >/dev/null

  wait_for "http://$HOST:$MOTO_PORT/moto-api/"
  # Readiness over Lowkey Vault's plain-HTTP metadata port; the tests check the HTTPS endpoint and its certificate.
  wait_for "http://$HOST:$LOWKEY_HTTP_PORT/ping"

  # Two vaults, told apart by port: a purgeable one for the secrets store (like the test vaults in Azure) and a
  # purge-protected one for the KEK, which the key protector requires. --ssl-no-revoke only matters for Windows curl:
  # the test CA has no revocation list.
  create_vault() { # port, recovery level
    curl -s -f -m 10 --cacert ca.pem --ssl-no-revoke -X POST -H "Content-Type: application/json" \
      -d "{\"baseUri\":\"https://$HOST:$1\",\"recoveryLevel\":\"$2\",\"recoverableDays\":90}" \
      "https://$HOST:$1/management/vault" >/dev/null
  }
  create_vault "$LOWKEY_PORT" "Recoverable+Purgeable"
  create_vault "$LOWKEY_KEYS_PORT" "Recoverable"

  ca="$PWD/ca.pem"
  if command -v cygpath >/dev/null 2>&1; then ca="$(cygpath -m "$ca")"; fi
  cat > "env.sh" <<EOF
export KEYSGATEWAY_AWS_EMULATOR_URL='http://$HOST:$MOTO_PORT'
export KEYSGATEWAY_AZURE_EMULATOR_VAULT_URI='https://$HOST:$LOWKEY_PORT'
export KEYSGATEWAY_AZURE_EMULATOR_KEY_VAULT_URI='https://$HOST:$LOWKEY_KEYS_PORT'
export KEYSGATEWAY_AZURE_EMULATOR_CA='$ca'
EOF
  echo "emulators running; environment in $DIR/env.sh"
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  *) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
