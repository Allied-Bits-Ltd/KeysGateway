#!/usr/bin/env bash
# Container smoke test for the KeysGateway server image.
#
# Builds src/KeysGateway.Server/Dockerfile on the Docker host, runs the gateway hardened (read-only root file system,
# no capabilities, non-root; no-new-privileges with KG_SMOKE_NNP=1) on a private network with SQLite stores in a volume, and drives it
# with pg_tde over KMIP and the Vault API:
#   - health endpoints, the image user, the root-key check warning;
#   - pg_tde: KMIP and Vault providers, principal keys, encrypted tables, restart of postgres and of the gateway;
#   - admin check (same image, same volume), owner-only data files, log hygiene.
#
# Requirements: bash, openssl, curl, a docker CLI whose current (or KG_SMOKE_CONTEXT) context reaches a Linux engine,
# and the pg_tde image (KG_SMOKE_PG_IMAGE, default percona/percona-distribution-postgresql:18.7) on that engine.
# KG_SMOKE_HOST is the Docker host whose published ports are reachable from here (default: localhost; set it when the
# engine runs on another machine).
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
DOCKER="${KG_SMOKE_DOCKER:-docker}"
if ! command -v "$DOCKER" >/dev/null 2>&1 && [ -x "${LOCALAPPDATA:-}/Programs/docker-cli/docker.exe" ]; then
  DOCKER="$LOCALAPPDATA/Programs/docker-cli/docker.exe"
fi
[ -n "${KG_SMOKE_CONTEXT:-}" ] && DOCKER_ARGS=(--context "$KG_SMOKE_CONTEXT") || DOCKER_ARGS=()
d() { "$DOCKER" "${DOCKER_ARGS[@]}" "$@"; }
HOST="${KG_SMOKE_HOST:-localhost}"
IMAGE="${KG_SMOKE_IMAGE:-keysgateway:1.0.0}"
PG_IMAGE="${KG_SMOKE_PG_IMAGE:-percona/percona-distribution-postgresql:18.7}"
NET=kg-smoke-net; GW=kg-smoke-gw; PG=kg-smoke-pg; CONF=kg-smoke-conf; DATA=kg-smoke-data
VAULT_PORT=18200; HEALTH_PORT=18201
WORK="$(mktemp -d "${TMPDIR:-/tmp}/kg-smoke.XXXXXX")"
PASS=0; FAIL=0
export MSYS_NO_PATHCONV=1

win() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
note() { printf '\n== %s\n' "$*"; }
pass() { PASS=$((PASS+1)); printf 'PASS  %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); printf 'FAIL  %s\n' "$*"; }
check() { local name="$1"; shift; if "$@" >"$WORK/last.out" 2>&1; then pass "$name"; else fail "$name"; sed 's/^/      /' "$WORK/last.out" | head -12; fi; }
wait_for() { local tries="$1"; shift; for _ in $(seq 1 "$tries"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
sql() { local db="$1"; shift; d exec -u postgres "$PG" psql -X -v ON_ERROR_STOP=1 -At -d "$db" -c "$*"; }
sql_equals() { local got; got="$(sql "$1" "$3")" || return 1; [ "$got" = "$2" ] || { echo "expected [$2] got [$got]"; return 1; }; }
pg_ready() { d exec "$PG" pg_isready -U postgres -q; }
http_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@"; }
health_live() { [ "$(http_code "http://$HOST:$HEALTH_PORT/health/live")" = 200 ]; }
health_ready() { [ "$(http_code "http://$HOST:$HEALTH_PORT/health/ready")" = 200 ]; }

cleanup() {
  if [ "${KG_SMOKE_KEEP:-0}" != "1" ]; then
    d rm -f "$GW" "$PG" >/dev/null 2>&1; d volume rm "$CONF" "$DATA" >/dev/null 2>&1; d network rm "$NET" >/dev/null 2>&1; rm -rf "$WORK"
  else echo "kept: $WORK, containers $GW $PG, volumes $CONF $DATA"; fi
}
trap cleanup EXIT
d rm -f "$GW" "$PG" >/dev/null 2>&1; d volume rm "$CONF" "$DATA" >/dev/null 2>&1; d network rm "$NET" >/dev/null 2>&1

note "Build the image ($IMAGE)"
if [ "${KG_SMOKE_NO_BUILD:-0}" != "1" ]; then
  RELEASE_DATE="$(TZ=UTC git -C "$REPO" log -1 --format=%cd --date=format-local:%Y-%m-%d)"
  check "docker build" d build -q -f "$(win "$REPO/src/KeysGateway.Server/Dockerfile")" --build-arg "RELEASE_DATE=$RELEASE_DATE" -t "$IMAGE" "$(win "$REPO")"
fi
image_user_is_app() { [ "$(d image inspect "$IMAGE" --format '{{.Config.User}}')" = app ]; }
image_has_no_shell() { ! d run --rm --entrypoint /bin/sh "$IMAGE" -c true; }
check "image runs as the non-root app user" image_user_is_app
check "image has no shell" image_has_no_shell

note "PKI, secrets and configuration (work dir $WORK)"
cd "$WORK"
mkcert() { # name cn ext-lines
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$2" 2>/dev/null &&
  printf '%b' "$3" > "$1.ext" &&
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -out "$1.pem" -days 2 -extfile "$1.ext" 2>/dev/null
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=KG smoke CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
mkcert server "$GW" "subjectAltName=DNS:$GW,DNS:$HOST,DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n"
mkcert client pg-tde-1 "extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n"
[ -s server.pem ] && [ -s client.pem ] || { echo "PKI generation failed"; exit 2; }

# The image's own commands make the pepper and the token, so the secrets never need the local build.
d run --rm "$IMAGE" pepper create | tr -d '\r' | awk 'NF{print $NF}' | tail -1 > pepper
openssl rand -base64 32 > devkey
d run --rm -e KEYSGATEWAY_TOKEN_PEPPER="$(cat pepper)" "$IMAGE" token create | tr -d '\r' > token.out
grep '^Token ' token.out | awk '{print $NF}' > token
TOKEN_HASH="$(grep '^TokenHash' token.out | awk '{print $NF}')"; rm -f token.out
secrets_made() { [ -s pepper ] && [ -s token ] && [ -n "$TOKEN_HASH" ]; }
check "pepper and token from the image" secrets_made
cat > appsettings.json <<EOF
{
  "Logging": { "LogLevel": { "Default": "Information", "Microsoft.AspNetCore": "Warning" } },
  "KeysGateway": {
    "Mode": "Development",
    "MetadataStores": { "primary": { "Type": "Sqlite", "Path": "/var/lib/keysgateway/meta.db" } },
    "Backends": {
      "local": {
        "Store": { "Type": "SqliteMaterial", "Path": "/var/lib/keysgateway/material.db", "AcknowledgeSingleCopy": true, "BackupDirectory": "/var/lib/keysgateway/backups" },
        "Protector": { "Type": "Development", "DevelopmentKeyEnvironmentVariable": "KG_SMOKE_DEV_KEY" }
      }
    },
    "Namespaces": { "pg-a": { "Backend": "local", "MetadataStore": "primary" } },
    "Kmip": {
      "Address": "0.0.0.0", "Port": 5696,
      "CertificatePath": "/etc/keysgateway/server.pem", "CertificateKeyPath": "/etc/keysgateway/server.key",
      "TrustedClientCaPaths": [ "/etc/keysgateway/ca.pem" ],
      "ClientRules": [ { "Name": "pg-tde-1", "Namespace": "pg-a", "SubjectCommonName": "pg-tde-1" } ]
    },
    "Vault": {
      "Url": "https://0.0.0.0:8200",
      "CertificatePath": "/etc/keysgateway/server.pem", "CertificateKeyPath": "/etc/keysgateway/server.key",
      "Mounts": [ { "Path": "tde", "Namespace": "pg-a", "WritePolicy": "WriteOnce" } ],
      "Tokens": [ { "Name": "pg-tde-1", "Namespace": "pg-a", "TokenHash": "$TOKEN_HASH" } ]
    },
    "Health": { "Enabled": true, "Url": "http://0.0.0.0:8201", "Interval": "00:00:05" }
  }
}
EOF

# The configuration volume is filled through a helper container from the pg_tde image (it has a shell), then
# mounted read-only into the gateway: owner app (1654), keys and configuration 0600.
d network create "$NET" >/dev/null
d volume create "$CONF" >/dev/null; d volume create "$DATA" >/dev/null
d create --name kg-smoke-helper -v "$CONF:/conf" "$PG_IMAGE" >/dev/null
for f in appsettings.json server.pem server.key ca.pem; do d cp "$(win "$WORK/$f")" "kg-smoke-helper:/conf/$f" >/dev/null; done
d rm kg-smoke-helper >/dev/null
check "configuration volume prepared" d run --rm -u root -v "$CONF:/conf" --entrypoint sh "$PG_IMAGE" -c \
  'chown -R 1654:1654 /conf && chmod 700 /conf && chmod 600 /conf/appsettings.json /conf/server.key && chmod 644 /conf/server.pem /conf/ca.pem'

# --security-opt no-new-privileges is opt-in (KG_SMOKE_NNP=1): the snap-packaged Docker on the test host refuses exec
# for every image under it (an AppArmor profile-transition limitation of that host, not of this image).
NNP=(); [ "${KG_SMOKE_NNP:-0}" = 1 ] && NNP=(--security-opt no-new-privileges)
gateway_run() {
  d run -d --name "$GW" --network "$NET" \
    --read-only --tmpfs /tmp --cap-drop ALL "${NNP[@]}" \
    -v "$CONF:/etc/keysgateway:ro" -v "$DATA:/var/lib/keysgateway" \
    -e KEYSGATEWAY_TOKEN_PEPPER="$(cat "$WORK/pepper")" -e KG_SMOKE_DEV_KEY="$(cat "$WORK/devkey")" \
    -p "$VAULT_PORT:8200" -p "$HEALTH_PORT:8201" "$IMAGE" >/dev/null
}

note "Gateway container"
check "gateway starts (read-only root, no capabilities)" gateway_run
check "health/live answers" wait_for 60 health_live
check "health/ready answers" wait_for 30 health_ready
runs_as_1654() { d top "$GW" -o pid,uid,comm | awk 'NR>1{print $2}' | grep -qx 1654; }
vault_tls_ok() { [ "$(http_code --ssl-no-revoke --cacert "$(win "$WORK/ca.pem")" "https://$HOST:$VAULT_PORT/v1/sys/health")" = 200 ]; }
health_port_no_vault() { [ "$(http_code "http://$HOST:$HEALTH_PORT/v1/sys/health")" = 404 ]; }
check "process runs as UID 1654" runs_as_1654
check "Vault API on its own port (TLS, CA-verified)" vault_tls_ok
check "health port does not serve the Vault API" health_port_no_vault

note "pg_tde against the container (KMIP and Vault over the private network)"
d run -d --name "$PG" --network "$NET" -e POSTGRES_PASSWORD=smoke "$PG_IMAGE" postgres -c shared_preload_libraries=pg_tde >/dev/null
check "postgres ready" wait_for 90 pg_ready
sleep 3; wait_for 30 pg_ready
d exec -u root "$PG" mkdir -p /tmp/kg
for f in ca.pem client.pem client.key token; do d cp "$(win "$WORK/$f")" "$PG:/tmp/kg/$f" >/dev/null; done
d exec -u root "$PG" chown -R postgres /tmp/kg
create_dbs() { sql postgres 'CREATE DATABASE kmipdb' && sql postgres 'CREATE DATABASE vaultdb'; }
check "create databases" create_dbs
check "KMIP provider, key and encrypted table" sql kmipdb "CREATE EXTENSION pg_tde; SELECT pg_tde_add_database_key_provider_kmip('kmip','$GW',5696,'/tmp/kg/client.pem','/tmp/kg/client.key','/tmp/kg/ca.pem'); SELECT pg_tde_create_key_using_database_key_provider('kmip-key-1','kmip'); SELECT pg_tde_set_key_using_database_key_provider('kmip-key-1','kmip'); CREATE TABLE secrets (id int primary key, v text) USING tde_heap; INSERT INTO secrets SELECT g, 'kmip-'||g FROM generate_series(1,500) g"
check "Vault provider, key and encrypted table" sql vaultdb "CREATE EXTENSION pg_tde; SELECT pg_tde_add_database_key_provider_vault_v2('vault','https://$GW:8200','tde','/tmp/kg/token','/tmp/kg/ca.pem'); SELECT pg_tde_create_key_using_database_key_provider('vault-key-1','vault'); SELECT pg_tde_set_key_using_database_key_provider('vault-key-1','vault'); CREATE TABLE secrets (id int primary key, v text) USING tde_heap; INSERT INTO secrets SELECT g, 'vault-'||g FROM generate_series(1,300) g"
tables_encrypted() { sql_equals kmipdb t "SELECT pg_tde_is_encrypted('secrets')" && sql_equals vaultdb t "SELECT pg_tde_is_encrypted('secrets')"; }
check "tables are encrypted" tables_encrypted

note "Restarts (keys persisted in the data volume)"
check "gateway container restarts" d restart -t 20 "$GW"
check "gateway ready after restart" wait_for 60 health_ready
check "postgres restarts" d restart -t 20 "$PG"
check "postgres ready" wait_for 90 pg_ready
check "KMIP data readable after both restarts" sql_equals kmipdb 500 "SELECT count(*) FROM secrets"
check "Vault data readable after both restarts" sql_equals vaultdb 300 "SELECT count(*) FROM secrets"

note "Admin commands in the same image"
check "admin check --deep on the live volume" d run --rm --read-only --cap-drop ALL -v "$CONF:/etc/keysgateway:ro" -v "$DATA:/var/lib/keysgateway" \
  -e KEYSGATEWAY_TOKEN_PEPPER="$(cat "$WORK/pepper")" -e KG_SMOKE_DEV_KEY="$(cat "$WORK/devkey")" "$IMAGE" admin check --deep
d run --rm -v "$CONF:/etc/keysgateway:ro" -v "$DATA:/var/lib/keysgateway" -e KEYSGATEWAY_TOKEN_PEPPER="$(cat "$WORK/pepper")" -e KG_SMOKE_DEV_KEY="$(cat "$WORK/devkey")" "$IMAGE" admin check 2>&1 | sed 's/^/      /' | head -4

note "Data files and logs"
d run --rm -v "$DATA:/d:ro" --entrypoint sh "$PG_IMAGE" -c 'ls -ln /d /d/backups 2>/dev/null' > files.txt
sed 's/^/      /' files.txt | head -12
db_files_owner_only() { grep -q 'meta.db' files.txt && ! awk '$NF ~ /\.db$/ {print $1, $3}' files.txt | grep -qv '^-rw------- 1654$'; }
check "data files are owned by 1654 and owner-only" db_files_owner_only
d logs "$GW" > gateway.log 2>&1
check "root-key check value is logged while unpinned" grep -q "set RootKeyCheck of this namespace to [0-9a-f]\{32\}" gateway.log
log_clean() { ! grep -qF -e "$(cat token)" -e "$(cat pepper)" -e "$(cat devkey)" gateway.log; }
no_override_warning() { ! grep -qi 'overriding' gateway.log; }
check "no token, pepper or development key in the log" log_clean
check "no overriding-address warning" no_override_warning

printf '\n== Summary: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
