#!/usr/bin/env bash
# MariaDB hashicorp_key_management end-to-end test against a real KeysGateway.Server.
#
# Runs the gateway on this machine and MariaDB in Docker, and uses the gateway as the Vault KV v2 server of MariaDB's
# hashicorp_key_management encryption plugin. The test writes the data encryption keys (key ids 1 and 2) the way an
# administrator does (`vault kv put`), and checks start-up with the plugin, encrypted tables, redo log, Aria tables and
# binary log, key rotation (a new KV version of a key), a MariaDB restart, a gateway restart, a gateway outage and wrong
# credentials. The plugin's token can only read.
#
# Requirements: bash (Git Bash on Windows), openssl, curl, a Docker CLI whose current context can run Linux containers
# that can reach this machine on the Vault port, and a built KeysGateway.Server (dotnet build).
#
# Environment (all optional):
#   KG_E2E_HOST_IP   IP address of this machine as seen from the containers (default: first IPv4 from ipconfig)
#   KG_E2E_IMAGE     MariaDB image with the plugin (default kg-mariadb:11.8-hkm, built from interop/mariadb/Dockerfile)
#   KG_E2E_DOCKER    docker CLI (default: docker, or %LOCALAPPDATA%/Programs/docker-cli/docker.exe if present)
#   KG_E2E_KEEP      1 = keep the work directory and containers for inspection
#
# Output: one PASS/FAIL line per check, the Vault calls the plugin made (calls.txt), and a summary in last-run.txt;
# exit code 0 only if every check passed.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
E2E_NAME=mariadb
IMAGE="${KG_E2E_IMAGE:-kg-mariadb:11.8-hkm}"
E2E_TITLE="MariaDB hashicorp_key_management ($IMAGE)"
. "$SCRIPT_DIR/../common/e2e-lib.sh"
DATADIR=/var/lib/mysql
MARKER="kg-e2e-plaintext-marker"

# ---------------------------------------------------------------------------------------------------------------
note "Setup: PKI, secrets, gateway configuration (work dir $WORK, host IP $HOST_IP, image $IMAGE)"
if ! "$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "building $IMAGE"; "$DOCKER" build -t "$IMAGE" "$(win "$SCRIPT_DIR")" >"$WORK/build.log" 2>&1 || { tail -5 "$WORK/build.log"; exit 1; }
fi
check "test PKI" make_pki unused-kmip-client
check "pepper, development key and tokens" make_secrets mariadb-token mariadb-admin
openssl rand -hex 12 > "$WORK/rootpw"
# The plugin's token reads only. The administrator's token writes the keys. The mount is Versioned: a rotation is a new
# KV version of the same path.
write_config '"mariadb": { "Backend": "local", "MetadataStore": "primary" }' \
  '{ "Name": "unused", "Namespace": "mariadb", "SubjectCommonName": "unused-kmip-client" }' \
  '{ "Path": "mariadb", "Namespace": "mariadb", "WritePolicy": "Versioned" }' \
  '{ "Name": "mariadb-plugin", "Namespace": "mariadb", "TokenHash": "'"$(cat "$WORK/mariadb-token.hash")"'", "Permissions": [ "Read", "ReadMetadata", "Locate" ] },
   { "Name": "mariadb-admin", "Namespace": "mariadb", "TokenHash": "'"$(cat "$WORK/mariadb-admin.hash")"'", "Permissions": [ "DatabaseClient" ] }'
set_log_level Trace
check "gateway starts (Vault :$VAULT_PORT)" gateway_start

# The data encryption keys: 32 random bytes as 64 hex characters, in the secret's `data` field.
# Each version is kept in a file (dekN.vM) so that the log scan can look for all of them.
new_keys() { local v="$1" id; for id in 1 2; do openssl rand -hex 32 > "$WORK/dek$id.v$v"; done; }
put_keys() { local v="$1" id; for id in 1 2; do vault_put mariadb-admin "mariadb/data/$id" '{"data":{"data":"'"$(cat "$WORK/dek$id.v$v")"'"}}' >/dev/null || return 1; done; }
key_version_is() { vault_api GET "mariadb/metadata/$1" mariadb-admin | grep -q "\"current_version\":$2"; }
new_keys 1
check "keys 1 and 2 written as KV v2 secrets" put_keys 1

# MariaDB configuration, one file per variant. The mount is part of the URL; the plugin reads <url>/data/<key id>.
mkdir -p "$WORK/cnf-good" "$WORK/cnf-badtoken" "$WORK/cnf-wrongca" "$WORK/kg"
cp "$WORK/ca.pem" "$WORK/rogue-ca.pem" "$WORK/kg/"
mdb_cnf() { # token-file ca-basename
  cat <<EOF
[mariadbd]
plugin_load_add = hashicorp_key_management
hashicorp_key_management_vault_url = https://$HOST_IP:$VAULT_PORT/v1/mariadb
hashicorp_key_management_token = $(cat "$WORK/$1")
hashicorp_key_management_vault_ca = /etc/kg/$2.pem
hashicorp_key_management_timeout = 10
hashicorp_key_management_max_retries = 1
hashicorp_key_management_cache_version_timeout = 1000
innodb_encrypt_tables = ON
innodb_encrypt_log = ON
innodb_encryption_threads = 4
innodb_encryption_rotate_key_age = 1
aria_encrypt_tables = ON
encrypt_tmp_disk_tables = ON
encrypt_tmp_files = ON
encrypt_binlog = ON
log_bin = binlog
server_id = 1
EOF
}
mdb_cnf mariadb-token ca > "$WORK/cnf-good/kg.cnf"
mdb_cnf badtoken ca > "$WORK/cnf-badtoken/kg.cnf"
mdb_cnf mariadb-token rogue-ca > "$WORK/cnf-wrongca/kg.cnf"

# ---------------------------------------------------------------------------------------------------------------
C="kg-e2e-mariadb"
CONTAINERS+=("$C")
sql() { "$DOCKER" exec -e MYSQL_PWD="$(cat "$WORK/rootpw")" "$C" mariadb -uroot -N -B -e "$*"; }
sql_equals() { local expected="$1" got; shift; got="$(sql "$*")" || return 1; [ "$got" = "$expected" ] || { echo "expected [$expected] got [$got]"; return 1; }; }
mdb_ready() { sql "SELECT 1" >/dev/null 2>&1; }
running() { [ "$("$DOCKER" inspect -f '{{.State.Running}}' "$C" 2>/dev/null)" = true ]; }
# The server must be up and past the entrypoint's initialisation (it starts a temporary server first).
mdb_up() { wait_for 180 sh -c "\"$DOCKER\" logs \"$C\" 2>&1 | grep -q 'port: 3306'" && wait_for 60 mdb_ready; }
mdb_restart() { "$DOCKER" restart -t 60 "$C" >/dev/null && sleep 3 && wait_for 120 mdb_ready; }
install_all() { "$DOCKER" cp "$(win "$WORK/kg")" "$C:/etc/kg" >/dev/null && install_cnf cnf-good; }
install_cnf() { "$DOCKER" cp "$(win "$WORK/$1/kg.cnf")" "$C:/etc/mysql/conf.d/kg.cnf" >/dev/null; }
no_plaintext() { if "$DOCKER" exec "$C" sh -c "grep -l '$MARKER' $1"; then echo "plaintext found"; return 1; fi; return 0; }
has_plaintext() { "$DOCKER" exec "$C" sh -c "grep -q '$MARKER' $1"; }
rows() { sql_equals "$1" "SELECT count(*) FROM e2e.secrets WHERE v LIKE '$MARKER%'"; }
# tsenc TABLESPACE COLUMN: a column of information_schema.innodb_tablespaces_encryption.
tsenc() { sql "SELECT $2 FROM information_schema.innodb_tablespaces_encryption WHERE NAME='e2e/$1'"; }
tsenc_equals() { local got; got="$(tsenc "$1" "$2")"; [ "$got" = "$3" ] || { echo "$1 $2: expected [$3] got [$got]"; return 1; }; }
tsenc_version_at_least() { local got; got="$(tsenc "$1" CURRENT_KEY_VERSION)"; [ -n "$got" ] && [ "$got" -ge "$2" ] || { echo "$1 CURRENT_KEY_VERSION: expected at least $2, got [$got]"; return 1; }; }
plugin_active() { sql_equals ACTIVE "SELECT PLUGIN_STATUS FROM information_schema.plugins WHERE PLUGIN_NAME='hashicorp_key_management'"; }
decrypt_refused() { # output must show that the encrypted table cannot be used
  if ! running || ! mdb_ready; then echo "mariadbd not available"; "$DOCKER" logs --tail 40 "$C" 2>&1 | grep -Ei 'hashicorp|encrypt|key|error' | tail -6 | cut -c1-220; return 1; fi
  sql "SELECT count(*) FROM e2e.secrets"
}
ERRPAT="hashicorp|encrypt|decrypt|tablespace|not available|Can't|ERROR|missing|key"

note "MariaDB: start-up with the plugin"
"$DOCKER" rm -f "$C" >/dev/null 2>&1
check "container created" "$DOCKER" create --name "$C" -e MARIADB_ROOT_PASSWORD="$(cat "$WORK/rootpw")" "$IMAGE"
check "plugin configuration and CA installed" install_all
check "mariadbd initialises and starts with the plugin" "$DOCKER" start "$C"
check "mariadbd ready" mdb_up || { "$DOCKER" logs "$C" 2>&1 | grep -Ei "hashicorp|ERROR" | tail -8 | cut -c1-250; }
check "hashicorp_key_management plugin is ACTIVE" plugin_active
sql "SELECT VARIABLE_NAME, IF(VARIABLE_NAME LIKE '%token%', '(set)', VARIABLE_VALUE) FROM information_schema.global_variables WHERE VARIABLE_NAME LIKE 'HASHICORP%' OR VARIABLE_NAME LIKE 'INNODB_ENCRYPT%'" 2>/dev/null | sed 's/^/      /'

note "MariaDB: encrypted data"
check "create encrypted table (innodb_encrypt_tables, key 1)" sql "CREATE DATABASE e2e; CREATE TABLE e2e.secrets (id int primary key, v varchar(200)); INSERT INTO e2e.secrets WITH RECURSIVE s(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM s WHERE n < 1000) SELECT n, CONCAT('$MARKER-', n) FROM s"
check "table is encrypted with key id 1" tsenc_equals secrets CURRENT_KEY_ID 1
check "table uses key version 1" tsenc_equals secrets CURRENT_KEY_VERSION 1
check "table with ENCRYPTION_KEY_ID=2" sql "CREATE TABLE e2e.second (id int primary key, v varchar(200)) ENCRYPTED=YES ENCRYPTION_KEY_ID=2; INSERT INTO e2e.second VALUES (1, '$MARKER-second')"
check "second table is encrypted with key id 2" tsenc_equals second CURRENT_KEY_ID 2
check "unencrypted control table" sql "CREATE TABLE e2e.plain (id int primary key, v varchar(200)) ENCRYPTED=NO; INSERT INTO e2e.plain VALUES (1, '$MARKER-plain')"
check "Aria table is encrypted" sql "CREATE TABLE e2e.aria_t (id int primary key, v varchar(200)) ENGINE=Aria TRANSACTIONAL=1; INSERT INTO e2e.aria_t VALUES (1, '$MARKER-aria')"
check "redo log encryption on" sql_equals 1 "SELECT @@innodb_encrypt_log"
check "binary log encryption on" sql_equals 1 "SELECT @@encrypt_binlog"
check "data readable" rows 1000
check "flush so the files are on disk" sql "FLUSH TABLES; FLUSH BINARY LOGS; SET GLOBAL innodb_fast_shutdown=0"

note "MariaDB: key rotation (a new KV version of keys 1 and 2)"
new_keys 2
check "new versions of keys 1 and 2 written to the gateway" put_keys 2
check "the gateway holds version 2 of key 1" key_version_is 1 2
check "background threads rotate secrets to key version 2" wait_for 120 tsenc_version_at_least secrets 2
check "background threads rotate second to key version 2" wait_for 120 tsenc_version_at_least second 2
check "data readable after rotation" rows 1000
check "new rows after rotation" sql "INSERT INTO e2e.secrets WITH RECURSIVE s(n) AS (SELECT 1001 UNION ALL SELECT n+1 FROM s WHERE n < 1500) SELECT n, CONCAT('$MARKER-', n) FROM s; FLUSH BINARY LOGS"

note "MariaDB: restart reads the keys back from the gateway"
check "mariadbd restarts" mdb_restart
check "plugin is ACTIVE after restart" plugin_active
check "data readable after restart" rows 1500
check "second table readable" sql_equals 1 "SELECT count(*) FROM e2e.second"
check "Aria table readable" sql_equals 1 "SELECT count(*) FROM e2e.aria_t"
check "no plaintext in the encrypted InnoDB files" no_plaintext "$DATADIR/e2e/secrets.ibd $DATADIR/e2e/second.ibd"
check "no plaintext in the encrypted Aria files" no_plaintext "$DATADIR/e2e/aria_t.MAD"
check "plaintext visible in the unencrypted control table (the file check works)" has_plaintext "$DATADIR/e2e/plain.ibd"
check "no plaintext in the redo log" no_plaintext "$DATADIR/ib_logfile0"
check "no plaintext in the binary logs (written with key versions 1 and 2)" no_plaintext "$DATADIR/binlog.0*"

note "MariaDB: gateway restart"
check "gateway stops" gateway_stop
check "gateway restarts" gateway_start
check "mariadbd restarts against the restarted gateway" mdb_restart
check "plugin is ACTIVE" plugin_active
check "data readable" rows 1500

note "MariaDB: gateway outage"
check "gateway stops" gateway_stop
"$DOCKER" restart -t 60 "$C" >/dev/null 2>&1; sleep 20
check_fails "encrypted data cannot be read while the gateway is down" "$ERRPAT" decrypt_refused
"$DOCKER" logs --since 2m "$C" 2>&1 | grep -Ei 'hashicorp|vault|encrypt' | tail -3 | cut -c1-220 | sed 's/^/      /'
check "gateway back" gateway_start
check "mariadbd recovers after the gateway returns" sh -c "\"$DOCKER\" restart -t 60 \"$C\" >/dev/null"
check "mariadbd ready" wait_for 120 mdb_ready
check "plugin is ACTIVE" plugin_active
check "data intact after the outage" rows 1500

note "MariaDB: wrong credential"
install_cnf cnf-badtoken
"$DOCKER" restart -t 60 "$C" >/dev/null 2>&1; sleep 20
check_fails "wrong Vault token: encrypted data refused" "$ERRPAT" decrypt_refused
install_cnf cnf-wrongca
"$DOCKER" restart -t 60 "$C" >/dev/null 2>&1; sleep 20
check_fails "gateway certificate not issued by the configured vault_ca: refused" "$ERRPAT" decrypt_refused
install_cnf cnf-good
check "correct credential restored: mariadbd restarts" sh -c "\"$DOCKER\" restart -t 60 \"$C\" >/dev/null"
check "mariadbd ready" wait_for 120 mdb_ready
check "plugin is ACTIVE" plugin_active
check "data readable" rows 1500
[ "${KG_E2E_KEEP:-0}" = 1 ] || "$DOCKER" stop -t 60 "$C" >/dev/null 2>&1

note "Vault calls the plugin made (from the gateway log)"
{ echo "# Vault calls made by hashicorp_key_management against the gateway, $(date -u '+%Y-%m-%d')"; echo "# count method path -> status (gateway operation)"; vault_calls mariadb-plugin; echo; echo "# requests the gateway refused or has no endpoint for"; vault_refusals; } > "$WORK/calls.txt"
sed 's/^/      /' "$WORK/calls.txt"
cp "$WORK/calls.txt" "$SCRIPT_DIR/calls.txt"

note "Gateway log hygiene"
check "gateway log contains no token, pepper, development key or data encryption key" scan_log mariadb-token mariadb-admin rootpw dek1.v1 dek2.v1 dek1.v2 dek2.v2
finish
