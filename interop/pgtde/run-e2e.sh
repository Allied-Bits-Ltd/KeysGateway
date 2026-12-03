#!/usr/bin/env bash
# pg_tde end-to-end test against a real KeysGateway.Server.
#
# Runs the gateway on this machine and Percona Distribution for PostgreSQL 18 (with pg_tde) in Docker, then drives
# pg_tde through the KMIP and Vault v2 key providers: keys, encrypted tables, WAL encryption, restarts, principal key
# rotation, a streaming standby built with pg_tde_basebackup (with its own certificate and token), gateway restart,
# gateway outage and authentication failures.
#
# Requirements: bash (Git Bash on Windows), openssl, a Docker CLI whose current context can run Linux containers that
# can reach this machine on the KMIP and Vault ports, and a built KeysGateway.Server (dotnet build).
#
# Environment (all optional):
#   KG_E2E_HOST_IP   IP address of this machine as seen from the containers (default: first IPv4 from ipconfig/hostname)
#   KG_E2E_IMAGE     pg_tde image (default percona/percona-distribution-postgresql:18.7, pg_tde 2.2.2; for 2.3.0 build
#                    kg-pgtde:18.7-pgtde2.3.0 with pg_tde-2.3.0/build-image.sh)
#   KG_E2E_DOCKER    docker CLI (default: docker, or %LOCALAPPDATA%/Programs/docker-cli/docker.exe if present)
#   KG_E2E_KEEP      1 = keep the work directory and container for inspection
#   KG_E2E_BACKEND   local (default): SQLite material store and the development key protector;
#                    aws: Secrets Manager material store and KMS key protector, with
#     KG_E2E_AWS_REGION      the AWS Region
#     KG_E2E_AWS_KMS_KEY_ID  a symmetric test KMS key (ARN, key id or alias)
#     KG_E2E_AWS_PREFIX      the name prefix of the secrets the run creates (remove them afterwards; see README.md)
#                    and credentials from the AWS SDK default chain (for example AWS_* environment variables);
#                    azure: Key Vault secrets material store and Key Vault key protector, as a service principal with a
#                    certificate, with
#     KG_E2E_AZURE_VAULT_URI    the vault for the secrets the run creates (remove them afterwards; see README.md)
#     KG_E2E_AZURE_PREFIX       the name prefix of those secrets (letters and digits)
#     KG_E2E_AZURE_KEY_ID       the versionless identifier of the RSA key-encryption key
#     KG_E2E_AZURE_TENANT_ID    the tenant of the service principal
#     KG_E2E_AZURE_CLIENT_ID    the client (application) id of the service principal
#     KG_E2E_AZURE_CERTIFICATE  its certificate and private key (PEM)
#
# Output: one PASS/FAIL line per check and a summary; exit code 0 only if every check passed. Secrets are generated per
# run, never printed, and the gateway log is scanned for them at the end.

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/../.." && pwd)"
IMAGE="${KG_E2E_IMAGE:-percona/percona-distribution-postgresql:18.7}"
DOCKER="${KG_E2E_DOCKER:-docker}"
if ! command -v "$DOCKER" >/dev/null 2>&1 && [ -x "${LOCALAPPDATA:-}/Programs/docker-cli/docker.exe" ]; then
  DOCKER="$LOCALAPPDATA/Programs/docker-cli/docker.exe"
fi
HOST_IP="${KG_E2E_HOST_IP:-$( (ipconfig 2>/dev/null | grep -m1 'IPv4' | sed -E 's/.*: //' | tr -d '\r') || hostname -I | awk '{print $1}')}"
KMIP_PORT=5696
VAULT_PORT=8200
CONTAINER=kg-e2e-pg
STANDBY=kg-e2e-standby
NETWORK=kg-e2e-net
BACKEND="${KG_E2E_BACKEND:-local}"
case "$BACKEND" in
  local) ;;
  aws)
    for v in KG_E2E_AWS_REGION KG_E2E_AWS_KMS_KEY_ID KG_E2E_AWS_PREFIX; do
      [ -n "${!v:-}" ] || { echo "KG_E2E_BACKEND=aws needs $v" >&2; exit 2; }
    done ;;
  azure)
    for v in KG_E2E_AZURE_VAULT_URI KG_E2E_AZURE_PREFIX KG_E2E_AZURE_KEY_ID KG_E2E_AZURE_TENANT_ID KG_E2E_AZURE_CLIENT_ID KG_E2E_AZURE_CERTIFICATE; do
      [ -n "${!v:-}" ] || { echo "KG_E2E_BACKEND=azure needs $v" >&2; exit 2; }
    done
    [ -r "$KG_E2E_AZURE_CERTIFICATE" ] || { echo "KG_E2E_AZURE_CERTIFICATE is not readable" >&2; exit 2; } ;;
  *) echo "Unknown KG_E2E_BACKEND '$BACKEND' (local, aws or azure)" >&2; exit 2 ;;
esac
WORK="$(mktemp -d "${TMPDIR:-/tmp}/kg-e2e.XXXXXX")"
EXE="$REPO/src/KeysGateway.Server/bin/Debug/net10.0/KeysGateway.Server.exe"
[ -x "$EXE" ] || EXE="$REPO/src/KeysGateway.Server/bin/Debug/net10.0/KeysGateway.Server"
PASS=0; FAIL=0; RESULTS=()

win() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
note() { printf '\n== %s\n' "$*"; }
pass() { PASS=$((PASS+1)); RESULTS+=("PASS  $*"); printf 'PASS  %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); RESULTS+=("FAIL  $*"); printf 'FAIL  %s\n' "$*"; }
check() { local name="$1"; shift; if "$@" >"$WORK/last.out" 2>&1; then pass "$name"; else fail "$name"; sed 's/^/      /' "$WORK/last.out" | head -12; fi; }
# check_fails NAME PATTERN CMD...: the command must fail AND its output must match PATTERN (an extended regex), so an
# unrelated failure (for example a Docker error) is not mistaken for the expected one.
check_fails() {
  local name="$1" pattern="$2"; shift 2
  if "$@" >"$WORK/last.out" 2>&1; then fail "$name (unexpectedly succeeded)"
  elif grep -Eqi "$pattern" "$WORK/last.out"; then pass "$name"; sed 's/^/      /' "$WORK/last.out" | head -2
  else fail "$name (failed for an unexpected reason)"; sed 's/^/      /' "$WORK/last.out" | head -6; fi
}
wait_for() { local tries="$1"; shift; for _ in $(seq 1 "$tries"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

sql() { local db="$1"; shift; "$DOCKER" exec -u postgres "$CONTAINER" psql -X -v ON_ERROR_STOP=1 -At -d "$db" -c "$*"; }
sql_equals() { local db="$1" expected="$2" query="$3"; local got; got="$(sql "$db" "$query")" || return 1; [ "$got" = "$expected" ] || { echo "expected [$expected] got [$got]"; return 1; }; }
pg_ready() { "$DOCKER" exec "$CONTAINER" pg_isready -U postgres -q; }
pg_restart() { "$DOCKER" restart -t 20 "$CONTAINER" >/dev/null && wait_for 60 pg_ready; }

gateway_start() {
  ( cd "$WORK" && KEYSGATEWAY_TOKEN_PEPPER="$(cat "$WORK/pepper")" KG_E2E_DEV_KEY="$(cat "$WORK/devkey")" \
      "$EXE" --contentRoot "$(win "$WORK")" >>"$WORK/gateway.log" 2>&1 & )
  wait_for 60 curl -sf --ssl-no-revoke --cacert "$(win "$WORK/ca.pem")" "https://localhost:$VAULT_PORT/v1/sys/health"
}
gateway_stop() {
  # MSYS_NO_PATHCONV=1 is exported below, so Windows switches are written with a single slash.
  if command -v taskkill >/dev/null 2>&1; then MSYS_NO_PATHCONV=1 taskkill /F /IM KeysGateway.Server.exe >/dev/null 2>&1; else pkill -f KeysGateway.Server; fi
  sleep 2
  ! curl -s --max-time 3 -k "https://localhost:$VAULT_PORT/v1/sys/health" >/dev/null 2>&1
}

cleanup() {
  gateway_stop
  if [ "${KG_E2E_KEEP:-0}" != "1" ]; then "$DOCKER" rm -f "$CONTAINER" "$STANDBY" >/dev/null 2>&1; "$DOCKER" network rm "$NETWORK" >/dev/null 2>&1; rm -rf "$WORK"; else echo "kept: $WORK, containers $CONTAINER $STANDBY"; fi
}
trap cleanup EXIT

# ---------------------------------------------------------------------------------------------------------------
note "Setup: PKI, secrets, gateway configuration (work dir $WORK, host IP $HOST_IP)"
cd "$WORK"
export MSYS_NO_PATHCONV=1
mkcert() { # name cn ext-lines ca-prefix
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$2" 2>/dev/null &&
  printf '%b' "$3" > "$1.ext" &&
  openssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" -CAcreateserial -out "$1.pem" -days 2 -extfile "$1.ext" 2>/dev/null
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=KG E2E CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout rogue-ca.key -out rogue-ca.pem -days 2 -subj "/CN=Rogue CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
mkcert server localhost "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:$HOST_IP\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n" ca
mkcert client pg-tde-1 "extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n" ca
mkcert standby pg-tde-2 "extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n" ca
mkcert unknown someone-else "extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n" ca
mkcert rogue pg-tde-1 "extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n" rogue-ca
[ -s server.pem ] && [ -s client.pem ] && [ -s standby.pem ] && [ -s rogue.pem ] || { echo "PKI generation failed"; exit 2; }

"$EXE" pepper create > pepper 2>/dev/null
openssl rand -base64 32 > devkey
KEYSGATEWAY_TOKEN_PEPPER="$(cat pepper)" "$EXE" token create > token.out 2>/dev/null
grep '^Token' token.out | awk '{print $NF}' > token
TOKEN_HASH="$(grep '^TokenHash' token.out | awk '{print $NF}')"; rm -f token.out
KEYSGATEWAY_TOKEN_PEPPER="$(cat pepper)" "$EXE" token create > token.out 2>/dev/null   # the standby's own token
grep '^Token' token.out | awk '{print $NF}' > token2
TOKEN2_HASH="$(grep '^TokenHash' token.out | awk '{print $NF}')"; rm -f token.out
printf 'kgt.thisisnotavalidtokenthisisnotavalidtokenxx\n' > badtoken
W="$(win "$WORK")"
if [ "$BACKEND" = aws ]; then
  BACKEND_JSON='"Store": { "Type": "AwsSecretsManager", "Region": "'"$KG_E2E_AWS_REGION"'", "Prefix": "'"$KG_E2E_AWS_PREFIX"'" },
        "Protector": { "Type": "AwsKms", "Region": "'"$KG_E2E_AWS_REGION"'", "KeyId": "'"$KG_E2E_AWS_KMS_KEY_ID"'" }'
elif [ "$BACKEND" = azure ]; then
  BACKEND_JSON='"Store": { "Type": "AzureKeyVaultSecrets", "VaultUri": "'"$KG_E2E_AZURE_VAULT_URI"'", "Prefix": "'"$KG_E2E_AZURE_PREFIX"'" },
        "Protector": { "Type": "AzureKeyVaultKey", "KeyId": "'"$KG_E2E_AZURE_KEY_ID"'", "Algorithm": "RSA-OAEP-256" },
        "AzureCredential": { "Kind": "ClientCertificate", "TenantId": "'"$KG_E2E_AZURE_TENANT_ID"'", "ClientId": "'"$KG_E2E_AZURE_CLIENT_ID"'", "CertificatePath": "'"$(win "$KG_E2E_AZURE_CERTIFICATE")"'" }'
else
  BACKEND_JSON='"Store": { "Type": "SqliteMaterial", "Path": "'"$W"'/material/material.db", "AcknowledgeSingleCopy": true, "BackupDirectory": "'"$W"'/backups" },
        "Protector": { "Type": "Development", "DevelopmentKeyEnvironmentVariable": "KG_E2E_DEV_KEY" }'
fi
cat > appsettings.json <<EOF
{
  "Logging": { "LogLevel": { "Default": "Information", "Microsoft.AspNetCore": "Warning" } },
  "KeysGateway": {
    "Mode": "Development",
    "MetadataStores": { "primary": { "Type": "Sqlite", "Path": "$W/meta.db" } },
    "Backends": {
      "local": {
        $BACKEND_JSON
      }
    },
    "Namespaces": { "pg-a": { "Backend": "local", "MetadataStore": "primary" } },
    "Kmip": {
      "Address": "0.0.0.0", "Port": $KMIP_PORT,
      "CertificatePath": "$W/server.pem", "CertificateKeyPath": "$W/server.key",
      "TrustedClientCaPaths": [ "$W/ca.pem" ],
      "ClientRules": [
        { "Name": "pg-tde-1", "Namespace": "pg-a", "SubjectCommonName": "pg-tde-1" },
        { "Name": "pg-tde-2", "Namespace": "pg-a", "SubjectCommonName": "pg-tde-2" }
      ]
    },
    "Vault": {
      "Url": "https://0.0.0.0:$VAULT_PORT",
      "CertificatePath": "$W/server.pem", "CertificateKeyPath": "$W/server.key",
      "Mounts": [ { "Path": "tde", "Namespace": "pg-a", "WritePolicy": "WriteOnce" } ],
      "Tokens": [
        { "Name": "pg-tde-1", "Namespace": "pg-a", "TokenHash": "$TOKEN_HASH" },
        { "Name": "pg-tde-2-vault", "Namespace": "pg-a", "TokenHash": "$TOKEN2_HASH" }
      ]
    }
  }
}
EOF
mkdir -p material backups
check "gateway starts (KMIP :$KMIP_PORT, Vault :$VAULT_PORT)" gateway_start

note "Setup: PostgreSQL 18 + pg_tde container ($IMAGE)"
"$DOCKER" rm -f "$CONTAINER" "$STANDBY" >/dev/null 2>&1
"$DOCKER" network rm "$NETWORK" >/dev/null 2>&1
"$DOCKER" network create "$NETWORK" >/dev/null
check "container starts" "$DOCKER" run -d --name "$CONTAINER" --network "$NETWORK" -e POSTGRES_PASSWORD="$(openssl rand -hex 12)" "$IMAGE" postgres -c shared_preload_libraries=pg_tde
check "postgres ready" wait_for 90 pg_ready
"$DOCKER" exec -u root "$CONTAINER" mkdir -p /tmp/kg
for f in ca.pem client.pem client.key unknown.pem unknown.key rogue.pem rogue.key token badtoken; do "$DOCKER" cp "$(win "$WORK/$f")" "$CONTAINER:/tmp/kg/$f" >/dev/null; done
"$DOCKER" exec -u root "$CONTAINER" sh -c 'chown -R postgres /tmp/kg && chmod 600 /tmp/kg/*.key /tmp/kg/*token'
sql postgres "SELECT default_version FROM pg_available_extensions WHERE name='pg_tde'" | sed 's/^/      pg_tde version: /'

# ---------------------------------------------------------------------------------------------------------------
note "KMIP key provider (database scope)"
check "create database kmipdb" sql postgres "CREATE DATABASE kmipdb"
check "create extension" sql kmipdb "CREATE EXTENSION pg_tde"
check "add KMIP provider" sql kmipdb "SELECT pg_tde_add_database_key_provider_kmip('kmip','$HOST_IP',$KMIP_PORT,'/tmp/kg/client.pem','/tmp/kg/client.key','/tmp/kg/ca.pem')"
check "create principal key via KMIP Register" sql kmipdb "SELECT pg_tde_create_key_using_database_key_provider('kmip-key-1','kmip')"
check "set principal key (Locate + Get)" sql kmipdb "SELECT pg_tde_set_key_using_database_key_provider('kmip-key-1','kmip')"
check "create encrypted table" sql kmipdb "CREATE TABLE secrets (id int primary key, v text) USING tde_heap; INSERT INTO secrets SELECT g, 'kmip-row-'||g FROM generate_series(1,1000) g"
check "table is encrypted" sql_equals kmipdb t "SELECT pg_tde_is_encrypted('secrets')"
check "data readable" sql_equals kmipdb 1000 "SELECT count(*) FROM secrets WHERE v LIKE 'kmip-row-%'"
check_fails "duplicate key name refused" "already exists|exist" sql kmipdb "SELECT pg_tde_create_key_using_database_key_provider('kmip-key-1','kmip')"

note "Vault v2 key provider (database scope)"
check "create database vaultdb" sql postgres "CREATE DATABASE vaultdb"
check "create extension" sql vaultdb "CREATE EXTENSION pg_tde"
check "add Vault provider (sys/mounts + list validation)" sql vaultdb "SELECT pg_tde_add_database_key_provider_vault_v2('vault','https://$HOST_IP:$VAULT_PORT','tde','/tmp/kg/token','/tmp/kg/ca.pem')"
check "create principal key via KV write" sql vaultdb "SELECT pg_tde_create_key_using_database_key_provider('vault-key-1','vault')"
check "set principal key (KV read)" sql vaultdb "SELECT pg_tde_set_key_using_database_key_provider('vault-key-1','vault')"
check "create encrypted table" sql vaultdb "CREATE TABLE secrets (id int primary key, v text) USING tde_heap; INSERT INTO secrets SELECT g, 'vault-row-'||g FROM generate_series(1,1000) g"
check "data readable" sql_equals vaultdb 1000 "SELECT count(*) FROM secrets WHERE v LIKE 'vault-row-%'"

note "Global KMIP provider, server key and WAL encryption"
check "add global KMIP provider" sql postgres "CREATE EXTENSION IF NOT EXISTS pg_tde; SELECT pg_tde_add_global_key_provider_kmip('kmip-global','$HOST_IP',$KMIP_PORT,'/tmp/kg/client.pem','/tmp/kg/client.key','/tmp/kg/ca.pem')"
check "create and set server key" sql postgres "SELECT pg_tde_create_key_using_global_key_provider('server-key-1','kmip-global'); SELECT pg_tde_set_server_key_using_global_key_provider('server-key-1','kmip-global')"
check "enable WAL encryption" sql postgres "ALTER SYSTEM SET pg_tde.wal_encrypt = on"
check "restart postgres (fetches server key at startup)" pg_restart
check "WAL encryption on" sql_equals postgres on "SHOW pg_tde.wal_encrypt"
check "kmipdb readable after restart" sql_equals kmipdb 1000 "SELECT count(*) FROM secrets"
check "vaultdb readable after restart" sql_equals vaultdb 1000 "SELECT count(*) FROM secrets"

note "Principal key rotation"
check "rotate KMIP principal key" sql kmipdb "SELECT pg_tde_create_key_using_database_key_provider('kmip-key-2','kmip'); SELECT pg_tde_set_key_using_database_key_provider('kmip-key-2','kmip')"
check "rotate Vault principal key" sql vaultdb "SELECT pg_tde_create_key_using_database_key_provider('vault-key-2','vault'); SELECT pg_tde_set_key_using_database_key_provider('vault-key-2','vault')"
check "restart postgres after rotation" pg_restart
check "kmipdb readable after rotation + restart" sql_equals kmipdb 1000 "SELECT count(*) FROM secrets"
check "vaultdb readable after rotation + restart" sql_equals vaultdb 1000 "SELECT count(*) FROM secrets"

note "Standby replication and pg_tde_basebackup (standby has its own certificate and Vault token)"
# pg_tde requires the key-provider files at the same paths on the standby; here they hold the standby's own identity
# (certificate CN pg-tde-2, its own Vault token), so the gateway sees a second, separately mapped host.
REPL_PW="$(openssl rand -hex 12)"; printf '%s' "$REPL_PW" > "$WORK/replpw"
ssql() { local db="$1"; shift; "$DOCKER" exec -u postgres "$STANDBY" psql -X -v ON_ERROR_STOP=1 -At -d "$db" -c "$*"; }
ssql_equals() { local db="$1" expected="$2" query="$3"; local got; got="$(ssql "$db" "$query")" || return 1; [ "$got" = "$expected" ] || { echo "expected [$expected] got [$got]"; return 1; }; }
standby_ready() { "$DOCKER" exec "$STANDBY" pg_isready -U postgres -q; }
standby_start() {
  "$DOCKER" exec -d -u postgres "$STANDBY" sh -c 'exec postgres -D /data/db -c shared_preload_libraries=pg_tde >>/tmp/standby.log 2>&1'
  wait_for 60 standby_ready || { "$DOCKER" exec "$STANDBY" tail -15 /tmp/standby.log; return 1; }
}
standby_stop() { "$DOCKER" exec -u postgres "$STANDBY" pg_ctl -D /data/db -m fast -w stop; }
standby_restart() { standby_stop && standby_start; }
standby_has() { wait_for 60 ssql_equals "$1" "$2" "$3"; }

check "create replication role" sql postgres "CREATE ROLE replicator WITH REPLICATION LOGIN PASSWORD '$REPL_PW'"
check "allow replication connections" "$DOCKER" exec -u postgres "$CONTAINER" sh -c 'sed -i "1i host replication replicator all scram-sha-256" "$PGDATA/pg_hba.conf"'
check "reload primary configuration" sql postgres "SELECT pg_reload_conf()"
"$DOCKER" rm -f "$STANDBY" >/dev/null 2>&1
check "standby container starts" "$DOCKER" run -d --name "$STANDBY" --network "$NETWORK" --entrypoint sleep "$IMAGE" infinity
"$DOCKER" exec -u root "$STANDBY" sh -c 'mkdir -p /tmp/kg && rm -rf /data/db && mkdir -p /data/db && chown postgres /data/db && chmod 700 /data/db'
"$DOCKER" cp "$(win "$WORK/ca.pem")" "$STANDBY:/tmp/kg/ca.pem" >/dev/null
"$DOCKER" cp "$(win "$WORK/standby.pem")" "$STANDBY:/tmp/kg/client.pem" >/dev/null
"$DOCKER" cp "$(win "$WORK/standby.key")" "$STANDBY:/tmp/kg/client.key" >/dev/null
"$DOCKER" cp "$(win "$WORK/token2")" "$STANDBY:/tmp/kg/token" >/dev/null
"$DOCKER" exec -u root "$STANDBY" sh -c 'chown -R postgres /tmp/kg && chmod 600 /tmp/kg/*.key /tmp/kg/token'
# pg_tde_basebackup -E needs the primary's pg_tde directory (WAL keys, provider configuration) in the target first.
rm -rf "$WORK/pg_tde_dir"
check "copy the pg_tde directory to the standby" sh -c "\"$DOCKER\" cp \"$CONTAINER:/data/db/pg_tde\" \"$(win "$WORK/pg_tde_dir")\" >/dev/null && \"$DOCKER\" cp \"$(win "$WORK/pg_tde_dir")\" \"$STANDBY:/data/db/pg_tde\" >/dev/null && \"$DOCKER\" exec -u root \"$STANDBY\" chown -R postgres /data/db/pg_tde"
check "pg_tde_basebackup -E (encrypted WAL streaming; checks the server key through the gateway)" \
  "$DOCKER" exec -u postgres -e PGPASSWORD="$REPL_PW" "$STANDBY" pg_tde_basebackup -h "$CONTAINER" -U replicator -D /data/db -X stream -E -R -C -S tde_slot -c fast
"$DOCKER" exec -u root "$STANDBY" chmod 700 /data/db   # docker cp leaves the directory group/world-accessible
check "standby starts (fetches the server key with its own identity)" standby_start
check "standby is in recovery" ssql_equals postgres t "SELECT pg_is_in_recovery()"
check "primary streams to the standby" wait_for 30 sql_equals postgres streaming "SELECT state FROM pg_stat_replication LIMIT 1"
check "WAL encryption on (standby)" ssql_equals postgres on "SHOW pg_tde.wal_encrypt"
check "kmipdb readable on standby (KMIP key via pg-tde-2)" ssql_equals kmipdb 1000 "SELECT count(*) FROM secrets"
check "vaultdb readable on standby (Vault key via the standby token)" ssql_equals vaultdb 1000 "SELECT count(*) FROM secrets"
check "table encrypted on standby" ssql_equals kmipdb t "SELECT pg_tde_is_encrypted('secrets')"
check "new rows on primary" sql kmipdb "INSERT INTO secrets SELECT g, 'kmip-row-'||g FROM generate_series(1001,1500) g"
check "new rows replicated" standby_has kmipdb 1500 "SELECT count(*) FROM secrets"
check "rotate KMIP principal key while streaming" sql kmipdb "SELECT pg_tde_create_key_using_database_key_provider('kmip-key-3','kmip'); SELECT pg_tde_set_key_using_database_key_provider('kmip-key-3','kmip'); INSERT INTO secrets SELECT g, 'kmip-row-'||g FROM generate_series(1501,2000) g"
check "rotated key and new rows replayed on standby" standby_has kmipdb 2000 "SELECT count(*) FROM secrets"
check "rotate Vault principal key while streaming" sql vaultdb "SELECT pg_tde_create_key_using_database_key_provider('vault-key-3','vault'); SELECT pg_tde_set_key_using_database_key_provider('vault-key-3','vault'); INSERT INTO secrets SELECT g, 'vault-row-'||g FROM generate_series(1001,1200) g"
check "rotated Vault key replayed on standby" standby_has vaultdb 1200 "SELECT count(*) FROM secrets"
check "standby restarts" standby_restart
check "standby data readable after restart" ssql_equals kmipdb 2000 "SELECT count(*) FROM secrets"
check "gateway served the standby's own KMIP identity" grep -Eq "KMIP connection from .* as .*pg-tde-2" "$WORK/gateway.log"
check "gateway served the standby's own Vault token" grep -Eq "KV read .* by .*pg-tde-2-vault" "$WORK/gateway.log"

note "Gateway restart (keys persisted in the metadata and material stores; backend: $BACKEND)"
check "gateway stops" gateway_stop
check "gateway restarts" gateway_start
check "restart postgres against restarted gateway" pg_restart
check "kmipdb readable" sql_equals kmipdb 2000 "SELECT count(*) FROM secrets"
check "vaultdb readable" sql_equals vaultdb 1200 "SELECT count(*) FROM secrets"

note "Gateway outage"
check "gateway stops" gateway_stop
"$DOCKER" restart -t 20 "$CONTAINER" >/dev/null 2>&1
if ! "$DOCKER" inspect "$CONTAINER" >/dev/null 2>&1; then
  fail "outage check could not run (container missing)"
elif wait_for 25 pg_ready && sql_equals kmipdb 2000 "SELECT count(*) FROM secrets" >/dev/null 2>&1; then
  fail "postgres must not decrypt while the gateway is down"
else
  pass "postgres cannot start/decrypt while the gateway is down"
  "$DOCKER" logs --tail 5 "$CONTAINER" 2>&1 | sed 's/^/      /'
fi
check "gateway back" gateway_start
check "postgres recovers after the gateway returns" pg_restart
check "data intact after outage" sql_equals kmipdb 2000 "SELECT count(*) FROM secrets"

note "Authentication failures"
check "create database authdb" sql postgres "CREATE DATABASE authdb"
check "create extension" sql authdb "CREATE EXTENSION pg_tde"
check_fails "wrong Vault token is refused when the provider is added (list 403)" "Listing secrets|403" sql authdb "SELECT pg_tde_add_database_key_provider_vault_v2('vault-bad','https://$HOST_IP:$VAULT_PORT','tde','/tmp/kg/badtoken','/tmp/kg/ca.pem')"
check "add KMIP provider with an untrusted client certificate" sql authdb "SELECT pg_tde_add_database_key_provider_kmip('kmip-rogue','$HOST_IP',$KMIP_PORT,'/tmp/kg/rogue.pem','/tmp/kg/rogue.key','/tmp/kg/ca.pem')"
check_fails "untrusted client certificate cannot create a key" "KMIP|SSL|TLS|handshake|certificate|connect" sql authdb "SELECT pg_tde_create_key_using_database_key_provider('rogue-key','kmip-rogue')"
check "add KMIP provider with a valid but unmapped certificate" sql authdb "SELECT pg_tde_add_database_key_provider_kmip('kmip-unknown','$HOST_IP',$KMIP_PORT,'/tmp/kg/unknown.pem','/tmp/kg/unknown.key','/tmp/kg/ca.pem')"
check_fails "unmapped client certificate is denied" "KMIP|permission|denied|failed" sql authdb "SELECT pg_tde_create_key_using_database_key_provider('unknown-key','kmip-unknown')"

note "Gateway log hygiene"
leak=0
for secret in "$(cat "$WORK/token")" "$(cat "$WORK/token2")" "$(cat "$WORK/pepper")" "$(cat "$WORK/devkey")" "$(cat "$WORK/replpw")" \
    "${AWS_SECRET_ACCESS_KEY:-}" "${AWS_SESSION_TOKEN:-}"; do
  [ -n "$secret" ] && grep -qF "$secret" "$WORK/gateway.log" && leak=1
done
if [ "$BACKEND" = azure ]; then
  # Every base64 line of the certificate's private key.
  while IFS= read -r line; do
    [ -n "$line" ] && grep -qF "$line" "$WORK/gateway.log" && leak=1
  done < <(sed -n '/BEGIN.*PRIVATE KEY/,/END.*PRIVATE KEY/p' "$KG_E2E_AZURE_CERTIFICATE" | grep -v -- '-----' | tr -d '')
fi
if [ $leak -eq 0 ]; then pass "gateway log contains no token, pepper, development key or cloud credential"; else fail "secret found in gateway log"; fi
if [ "$BACKEND" = local ]; then
  check "a material backup was written" sh -c "ls '$WORK/backups'/material-*.db >/dev/null 2>&1"
fi

# ---------------------------------------------------------------------------------------------------------------
printf '\n== Summary: %d passed, %d failed\n' "$PASS" "$FAIL"
printf '%s\n' "${RESULTS[@]}" > "$SCRIPT_DIR/last-run.txt"
[ "$FAIL" -eq 0 ]
