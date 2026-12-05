#!/usr/bin/env bash
# Percona Server for MySQL end-to-end test against a real KeysGateway.Server.
#
# Runs the gateway on this machine and Percona Server for MySQL 8.4 in Docker, and uses the gateway as the server's
# keyring twice: once through component_keyring_kmip (KMIP) and once through component_keyring_vault (Vault KV v2).
# Each pass checks start-up with the keyring, encrypted tables, system tablespace, redo, undo and binary logs, InnoDB and
# binary log master key rotation, a MySQL restart, a gateway restart, a gateway outage and a wrong credential.
#
# Requirements: bash (Git Bash on Windows), openssl, curl, a Docker CLI whose current context can run Linux containers
# that can reach this machine on the KMIP and Vault ports, and a built KeysGateway.Server (dotnet build).
#
# Environment (all optional):
#   KG_E2E_HOST_IP   IP address of this machine as seen from the containers (default: first IPv4 from ipconfig)
#   KG_E2E_IMAGE     MySQL image (default percona/percona-server:8.4.11-12)
#   KG_E2E_DOCKER    docker CLI (default: docker, or %LOCALAPPDATA%/Programs/docker-cli/docker.exe if present)
#   KG_E2E_KEEP      1 = keep the work directory and containers for inspection
#   KG_E2E_ONLY      kmip or vault = run one pass only
#
# Output: one PASS/FAIL line per check and a summary in last-run.txt; exit code 0 only if every check passed.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
E2E_NAME=mysql
IMAGE="${KG_E2E_IMAGE:-percona/percona-server:8.4.11-12}"
E2E_TITLE="Percona Server for MySQL ($IMAGE)"
. "$SCRIPT_DIR/../common/e2e-lib.sh"
PLUGIN_DIR=/usr/lib64/mysql/plugin
MYSQLD_DIR=/usr/sbin
DATADIR=/var/lib/mysql
MARKER="kg-e2e-plaintext-marker"

# ---------------------------------------------------------------------------------------------------------------
note "Setup: PKI, secrets, gateway configuration (work dir $WORK, host IP $HOST_IP, image $IMAGE)"
check "test PKI" make_pki mysql-1
check "pepper, development key and tokens" make_secrets mysql-token
openssl rand -hex 12 > "$WORK/rootpw"
# The KMIP keyring registers and then activates each key (Lifecycle). Binary log master key rotation removes keys
# (KMIP Revoke and Destroy; Vault soft delete) and stores a key under a removed name again, so the client may destroy
# (Destroy and AllowDestroy) and the Vault mount is Versioned. The keyring keeps its KMIP connection open between
# operations and does not reconnect before a request, so the idle timeout is off.
write_config '"mysql": { "Backend": "local", "MetadataStore": "primary", "AllowDestroy": true }' \
  '{ "Name": "mysql-1", "Namespace": "mysql", "SubjectCommonName": "mysql-1", "Permissions": [ "DatabaseClient", "Lifecycle", "Destroy" ] }' \
  '{ "Path": "mysql", "Namespace": "mysql", "WritePolicy": "Versioned" }' \
  '{ "Name": "mysql-1-vault", "Namespace": "mysql", "TokenHash": "'"$(cat "$WORK/mysql-token.hash")"'", "Permissions": [ "DatabaseClient", "Lifecycle" ] }' \
  '"IdleTimeoutSeconds": 0,'
check "gateway starts (KMIP :$KMIP_PORT, Vault :$VAULT_PORT)" gateway_start

# Keyring configuration files, one directory per variant. The global manifest goes next to mysqld; the component's
# global configuration goes into the plugin directory.
mkdir -p "$WORK/kmip" "$WORK/vault" "$WORK/kmip-bad" "$WORK/kmip-rogue" "$WORK/kmip-wrongca" "$WORK/vault-bad" "$WORK/vault-wrongca" "$WORK/kg/certs"
cp "$WORK/ca.pem" "$WORK/mysql-1.pem" "$WORK/mysql-1.key" "$WORK/unknown.pem" "$WORK/unknown.key" "$WORK/rogue.pem" "$WORK/rogue.key" "$WORK/rogue-ca.pem" "$WORK/kg/certs/"
# Peer and host name verification are off by default in the component; the test turns both on.
kmip_cnf() { # client-cert-basename [server-ca-basename]
  printf '{ "server_addr": "%s", "server_port": "%s", "client_ca": "/etc/kg/certs/%s.pem", "client_key": "/etc/kg/certs/%s.key", "server_ca": "/etc/kg/certs/%s.pem", "tls_peer_verification": true, "tls_hostname_verification": true }\n' \
    "$HOST_IP" "$KMIP_PORT" "$1" "$1" "${2:-ca}"
}
vault_cnf() { # token-file [server-ca-basename]
  printf '{ "timeout": 15, "vault_url": "https://%s:%s", "secret_mount_point": "mysql", "secret_mount_point_version": "AUTO", "token": "%s", "vault_ca": "/etc/kg/certs/%s.pem" }\n' \
    "$HOST_IP" "$VAULT_PORT" "$(cat "$WORK/$1")" "${2:-ca}"
}
kmip_cnf mysql-1 > "$WORK/kmip/component_keyring_kmip.cnf"
kmip_cnf unknown > "$WORK/kmip-bad/component_keyring_kmip.cnf"
kmip_cnf rogue > "$WORK/kmip-rogue/component_keyring_kmip.cnf"
kmip_cnf mysql-1 rogue-ca > "$WORK/kmip-wrongca/component_keyring_kmip.cnf"
vault_cnf mysql-token > "$WORK/vault/component_keyring_vault.cnf"
vault_cnf badtoken > "$WORK/vault-bad/component_keyring_vault.cnf"
vault_cnf mysql-token rogue-ca > "$WORK/vault-wrongca/component_keyring_vault.cnf"
printf '{ "components": "file://component_keyring_kmip" }\n' > "$WORK/kmip/mysqld.my"
printf '{ "components": "file://component_keyring_vault" }\n' > "$WORK/vault/mysqld.my"

# ---------------------------------------------------------------------------------------------------------------
C=""   # the container of the current pass
sql() { "$DOCKER" exec -e MYSQL_PWD="$(cat "$WORK/rootpw")" "$C" mysql -uroot -N -B -e "$*"; }
sql_equals() { local expected="$1" got; shift; got="$(sql "$*")" || return 1; [ "$got" = "$expected" ] || { echo "expected [$expected] got [$got]"; return 1; }; }
mysql_ready() { sql "SELECT 1" >/dev/null 2>&1; }
running() { [ "$("$DOCKER" inspect -f '{{.State.Running}}' "$C" 2>/dev/null)" = true ]; }
# The server must be up, accepting connections, and past the entrypoint's initialisation (it restarts mysqld once).
mysql_up() { wait_for 180 sh -c "\"$DOCKER\" logs \"$C\" 2>&1 | grep -q 'ready for connections.*port: 3306'" && wait_for 60 mysql_ready; }
mysql_restart() { "$DOCKER" restart -t 60 "$C" >/dev/null && sleep 3 && wait_for 120 mysql_ready; }
keyring_active() { sql_equals Active "SELECT STATUS_VALUE FROM performance_schema.keyring_component_status WHERE STATUS_KEY='Component_status'"; }
# no_plaintext FILE-GLOB: the marker is not in any matching file inside the container.
no_plaintext() { if "$DOCKER" exec "$C" sh -c "grep -l '$MARKER' $1"; then echo "plaintext found"; return 1; fi; return 0; }
has_plaintext() { "$DOCKER" exec "$C" sh -c "grep -q '$MARKER' $1"; }
rows() { sql_equals "$1" "SELECT count(*) FROM e2e.secrets WHERE v LIKE '$MARKER%'"; }
install_cnf() { # variant-dir component
  "$DOCKER" cp "$(win "$WORK/$1/component_keyring_$2.cnf")" "$C:$PLUGIN_DIR/component_keyring_$2.cnf" >/dev/null
}
install_files() { # kind
  "$DOCKER" cp "$(win "$WORK/kg")" "$C:/etc/kg" >/dev/null &&
  "$DOCKER" cp "$(win "$WORK/$1/mysqld.my")" "$C:$MYSQLD_DIR/mysqld.my" >/dev/null &&
  install_cnf "$1" "$1"
}
# vault_keys: the number of entries the gateway lists at the top of the mysql mount.
vault_keys() { vault_api LIST 'mysql/metadata/' mysql-token | tr ',' '\n' | grep -c '"[^"]*"' || true; }
vault_keys_grew() { local now; now="$(vault_keys)"; [ "$now" -gt "$1" ] || { echo "expected more than $1 entries, got $now"; vault_api LIST 'mysql/metadata/' mysql-token; return 1; }; }
decrypt_refused() { # output must show that an encrypted table cannot be opened
  if ! running || ! mysql_ready; then echo "mysqld not available"; "$DOCKER" logs --tail 40 "$C" 2>&1 | grep -Ei 'keyring|encrypt|error' | tail -6; return 1; fi
  sql "SELECT count(*) FROM e2e.secrets"
}

run_pass() { # kmip|vault
  local kind="$1" MOUNT_LIST
  C="kg-e2e-mysql-$kind"
  CONTAINERS+=("$C")
  "$DOCKER" rm -f "$C" >/dev/null 2>&1

  note "MySQL with component_keyring_$kind: start-up with the keyring"
  local before_kmip_reg before_writes
  check "container created" "$DOCKER" create --name "$C" -e MYSQL_ROOT_PASSWORD="$(cat "$WORK/rootpw")" "$IMAGE" \
    --default-table-encryption=ON --innodb-redo-log-encrypt=ON --innodb-undo-log-encrypt=ON --binlog-encryption=ON \
    --log-bin=binlog --server-id=1
  check "keyring manifest and configuration installed" install_files "$kind"
  check "mysqld initialises and starts with the keyring" "$DOCKER" start "$C"
  check "mysqld ready" mysql_up || { "$DOCKER" logs "$C" 2>&1 | grep -E "ERROR" | tail -8 | cut -c1-250; return 1; }
  check "keyring component is Active" keyring_active
  sql "SELECT COMPONENT_ID, COMPONENT_URN FROM mysql.component" 2>/dev/null | sed 's/^/      /'
  sql "SELECT STATUS_KEY, STATUS_VALUE FROM performance_schema.keyring_component_status" 2>/dev/null | grep -v -i 'token\|key_file' | sed 's/^/      /'

  note "MySQL ($kind): encrypted data"
  check "create encrypted table (default_table_encryption)" sql "CREATE DATABASE e2e; CREATE TABLE e2e.secrets (id int primary key, v varchar(200)); INSERT INTO e2e.secrets WITH RECURSIVE s(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM s WHERE n < 1000) SELECT n, CONCAT('$MARKER-', n) FROM s"
  check "table is encrypted" sql_equals Y "SELECT ENCRYPTION FROM INFORMATION_SCHEMA.INNODB_TABLESPACES WHERE NAME='e2e/secrets'"
  check "explicitly encrypted table" sql "CREATE TABLE e2e.explicit (id int primary key, v varchar(200)) ENCRYPTION='Y'; INSERT INTO e2e.explicit VALUES (1, '$MARKER-explicit')"
  check "unencrypted control table" sql "CREATE TABLE e2e.plain (id int primary key, v varchar(200)) ENCRYPTION='N'; INSERT INTO e2e.plain VALUES (1, '$MARKER-plain')"
  check "encrypt the mysql system tablespace" sql "ALTER TABLESPACE mysql ENCRYPTION='Y'"
  check "mysql system tablespace is encrypted" sql_equals Y "SELECT ENCRYPTION FROM INFORMATION_SCHEMA.INNODB_TABLESPACES WHERE NAME='mysql'"
  check "redo log encryption on" sql_equals 1 "SELECT @@innodb_redo_log_encrypt"
  check "undo tablespaces encrypted" sql_equals 0 "SELECT count(*) FROM INFORMATION_SCHEMA.INNODB_TABLESPACES WHERE SPACE_TYPE='Undo' AND ENCRYPTION<>'Y'"
  check "binary log encrypted" sql_equals Yes "SELECT 'Yes' FROM performance_schema.global_variables WHERE VARIABLE_NAME='binlog_encryption' AND VARIABLE_VALUE='ON'"
  check "data readable" rows 1000

  note "MySQL ($kind): master key rotation"
  if [ "$kind" = kmip ]; then before_kmip_reg="$(log_count "operation=Register .*outcome=success")"; else before_writes="$(vault_keys)"; fi
  check "ALTER INSTANCE ROTATE INNODB MASTER KEY" sql "ALTER INSTANCE ROTATE INNODB MASTER KEY"
  check "rotate again" sql "ALTER INSTANCE ROTATE INNODB MASTER KEY"
  check "ALTER INSTANCE ROTATE BINLOG MASTER KEY" sql "ALTER INSTANCE ROTATE BINLOG MASTER KEY"
  if [ "$kind" = kmip ]; then
    check "the new master keys were registered at the gateway" log_grew "operation=Register .*outcome=success" "$before_kmip_reg"
  else
    check "the new master keys were written to the gateway" vault_keys_grew "$before_writes"
  fi
  check "data readable after rotation" rows 1000
  # The keyring keeps its KMIP connection open between operations (the gateway's idle timeout is off here).
  sleep 130
  check "rotation after the connection was idle for 130 s" sql "ALTER INSTANCE ROTATE INNODB MASTER KEY"
  check "new rows after rotation" sql "INSERT INTO e2e.secrets WITH RECURSIVE s(n) AS (SELECT 1001 UNION ALL SELECT n+1 FROM s WHERE n < 1500) SELECT n, CONCAT('$MARKER-', n) FROM s"

  note "MySQL ($kind): restart reads the keys back from the gateway"
  check "mysqld restarts" mysql_restart
  check "keyring component is Active after restart" keyring_active
  check "data readable after restart" rows 1500
  check "explicitly encrypted table readable" sql_equals 1 "SELECT count(*) FROM e2e.explicit"
  check "no plaintext in the encrypted table files" no_plaintext "$DATADIR/e2e/secrets.ibd $DATADIR/e2e/explicit.ibd"
  check "plaintext visible in the unencrypted control table (the file check works)" has_plaintext "$DATADIR/e2e/plain.ibd"
  check "no plaintext in the redo log" no_plaintext "'$DATADIR/#innodb_redo/'*"
  check "no plaintext in the binary logs" no_plaintext "$DATADIR/binlog.0*"
  check "no plaintext in the undo tablespaces" no_plaintext "$DATADIR/undo_*"

  note "MySQL ($kind): gateway restart"
  check "gateway stops" gateway_stop
  check "gateway restarts" gateway_start
  check "mysqld restarts against the restarted gateway" mysql_restart
  check "keyring component is Active" keyring_active
  check "data readable" rows 1500

  note "MySQL ($kind): gateway outage"
  check "gateway stops" gateway_stop
  "$DOCKER" restart -t 60 "$C" >/dev/null 2>&1; sleep 15
  check_fails "encrypted data cannot be read while the gateway is down" "keyring|encrypt|decrypt|tablespace|not available|Can't|ERROR|missing" decrypt_refused
  "$DOCKER" logs --since 2m "$C" 2>&1 | grep -Ei 'keyring|kmip|vault|master key' | tail -3 | cut -c1-220 | sed 's/^/      /'
  check "gateway back" gateway_start
  check "mysqld recovers after the gateway returns" sh -c "\"$DOCKER\" restart -t 60 \"$C\" >/dev/null"
  check "mysqld ready" wait_for 120 mysql_ready
  check "keyring component is Active" keyring_active
  check "data intact after the outage" rows 1500

  note "MySQL ($kind): wrong credential"
  if [ "$kind" = kmip ]; then
    install_cnf kmip-bad kmip
    "$DOCKER" restart -t 60 "$C" >/dev/null 2>&1; sleep 15
    check_fails "valid but unmapped client certificate: encrypted data refused" "keyring|encrypt|decrypt|tablespace|not available|Can't|ERROR|missing" decrypt_refused
    install_cnf kmip-rogue kmip
    "$DOCKER" restart -t 60 "$C" >/dev/null 2>&1; sleep 15
    check_fails "client certificate from an untrusted CA: encrypted data refused" "keyring|encrypt|decrypt|tablespace|not available|Can't|ERROR|missing" decrypt_refused
    install_cnf kmip-wrongca kmip
    "$DOCKER" restart -t 60 "$C" >/dev/null 2>&1; sleep 15
    check_fails "gateway certificate not issued by the configured server CA: keyring refuses it" "keyring|encrypt|decrypt|tablespace|not available|Can't|ERROR|missing" decrypt_refused
    install_cnf kmip kmip
  else
    install_cnf vault-bad vault
    "$DOCKER" restart -t 60 "$C" >/dev/null 2>&1; sleep 15
    check_fails "wrong Vault token: encrypted data refused" "keyring|encrypt|decrypt|tablespace|not available|Can't|ERROR|missing" decrypt_refused
    install_cnf vault-wrongca vault
    "$DOCKER" restart -t 60 "$C" >/dev/null 2>&1; sleep 15
    check_fails "gateway certificate not issued by the configured vault_ca: keyring refuses it" "keyring|encrypt|decrypt|tablespace|not available|Can't|ERROR|missing" decrypt_refused
    install_cnf vault vault
  fi
  check "correct credential restored: mysqld restarts" sh -c "\"$DOCKER\" restart -t 60 \"$C\" >/dev/null"
  check "mysqld ready" wait_for 120 mysql_ready
  check "keyring component is Active" keyring_active
  check "data readable" rows 1500
  [ "${KG_E2E_KEEP:-0}" = 1 ] || "$DOCKER" stop -t 60 "$C" >/dev/null 2>&1
}

[ "${KG_E2E_ONLY:-kmip}" = vault ] || run_pass kmip
[ "${KG_E2E_ONLY:-vault}" = kmip ] || run_pass vault

note "Gateway log hygiene"
check "gateway log contains no token, pepper or development key" scan_log mysql-token rootpw
check "a material backup was written" sh -c "ls '$WORK/backups'/material-*.db >/dev/null 2>&1"
finish
