#!/usr/bin/env bash
# Percona Server for MongoDB end-to-end test against a real KeysGateway.Server.
#
# Runs the gateway on this machine and Percona Server for MongoDB 8.0 in Docker, and uses the gateway as the master key
# store of WiredTiger encryption at rest twice: once as the KMIP server and once as the Vault (KV v2) server. Each pass
# checks start-up, encrypted collections, master key rotation, a mongod restart, a gateway restart, a gateway outage and
# wrong credentials.
#
# Requirements: bash (Git Bash on Windows), openssl, curl, a Docker CLI whose current context can run Linux containers
# that can reach this machine on the KMIP and Vault ports, and a built KeysGateway.Server (dotnet build).
#
# Environment (all optional):
#   KG_E2E_HOST_IP   IP address of this machine as seen from the containers (default: first IPv4 from ipconfig)
#   KG_E2E_IMAGE     MongoDB image (default percona/percona-server-mongodb:8.0.38-16)
#   KG_E2E_DOCKER    docker CLI (default: docker, or %LOCALAPPDATA%/Programs/docker-cli/docker.exe if present)
#   KG_E2E_KEEP      1 = keep the work directory, containers and volumes for inspection
#   KG_E2E_ONLY      kmip or vault = run one pass only
#
# Output: one PASS/FAIL line per check and a summary in last-run.txt; exit code 0 only if every check passed.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
E2E_NAME=mongodb
IMAGE="${KG_E2E_IMAGE:-percona/percona-server-mongodb:8.0.38-16}"
E2E_TITLE="Percona Server for MongoDB ($IMAGE)"
. "$SCRIPT_DIR/../common/e2e-lib.sh"
MARKER="kg-e2e-plaintext-marker"
VOLUMES=()
trap 'cleanup; [ "${KG_E2E_KEEP:-0}" = 1 ] || [ ${#VOLUMES[@]} -eq 0 ] || "$DOCKER" volume rm "${VOLUMES[@]}" >/dev/null 2>&1' EXIT

# ---------------------------------------------------------------------------------------------------------------
note "Setup: PKI, secrets, gateway configuration (work dir $WORK, host IP $HOST_IP, image $IMAGE)"
check "test PKI" make_pki mongo-1
check "pepper, development key and tokens" make_secrets mongo-token
# mongod reads the client certificate and its key from one PEM file.
for n in mongo-1 unknown rogue; do cat "$WORK/$n.pem" "$WORK/$n.key" > "$WORK/$n-bundle.pem"; done
# The KMIP client registers and then activates each master key (Activate needs Lifecycle). Master key rotation over
# Vault writes a new version of the same secret, so that mount is Versioned.
write_config '"mongo": { "Backend": "local", "MetadataStore": "primary" }' \
  '{ "Name": "mongo-1", "Namespace": "mongo", "SubjectCommonName": "mongo-1", "Permissions": [ "DatabaseClient", "Lifecycle" ] }' \
  '{ "Path": "mongo", "Namespace": "mongo", "WritePolicy": "Versioned" }' \
  '{ "Name": "mongo-1-vault", "Namespace": "mongo", "TokenHash": "'"$(cat "$WORK/mongo-token.hash")"'" }'
check "gateway starts (KMIP :$KMIP_PORT, Vault :$VAULT_PORT)" gateway_start

mkdir -p "$WORK/kg"
cp "$WORK/ca.pem" "$WORK/mongo-1-bundle.pem" "$WORK/unknown-bundle.pem" "$WORK/rogue-bundle.pem" "$WORK/rogue-ca.pem" "$WORK/kg/"
cp "$WORK/mongo-token" "$WORK/kg/token"; cp "$WORK/badtoken" "$WORK/kg/badtoken"

# ---------------------------------------------------------------------------------------------------------------
C=""; KIND=""; KEYARGS=()
js() { "$DOCKER" exec "$C" mongosh --quiet --norc --eval "$*" mongodb://localhost/e2e; }
js_equals() { local expected="$1" got; shift; got="$(js "$*" | tr -d '\r')" || return 1; [ "$got" = "$expected" ] || { echo "expected [$expected] got [$got]"; return 1; }; }
mongo_ready() { js 'db.runCommand({ping:1}).ok' 2>/dev/null | grep -q 1; }
running() { [ "$("$DOCKER" inspect -f '{{.State.Running}}' "$C" 2>/dev/null)" = true ]; }
rows() { js_equals "$1" "db.secrets.countDocuments({v: /^$MARKER/})"; }

kmip_args() { # bundle-basename [server-ca-basename]
  KEYARGS=(--kmipServerName "$HOST_IP" --kmipPort "$KMIP_PORT" --kmipServerCAFile "/etc/kg/${2:-ca}.pem" --kmipClientCertificateFile "/etc/kg/$1-bundle.pem")
}
vault_args() { # token-file [server-ca-basename]
  KEYARGS=(--vaultServerName "$HOST_IP" --vaultPort "$VAULT_PORT" --vaultServerCAFile "/etc/kg/${2:-ca}.pem" --vaultTokenFile "/etc/kg/$1" --vaultSecret mongo/data/psmdb-1)
}
set_args() { # good|unknown|rogue|badtoken|wrongca
  case "$KIND:$1" in
    kmip:wrongca) kmip_args mongo-1 rogue-ca ;; vault:wrongca) vault_args token rogue-ca ;;
    kmip:good) kmip_args mongo-1 ;; kmip:*) kmip_args "$1" ;;
    vault:good) vault_args token ;; vault:*) vault_args "$1" ;;
  esac
}
# mongod_container NAME [extra mongod args...]: create and start a mongod container on the pass's volumes.
mongod_run() { # detach|once  extra-args...
  local mode="$1"; shift
  local name="$C"; [ "$mode" = once ] && name="$C-once"
  "$DOCKER" rm -f "$name" >/dev/null 2>&1
  local d=(-d); [ "$mode" = once ] && d=()
  "$DOCKER" run "${d[@]}" --name "$name" -v "$C-data:/data/db" -v "$C-kg:/etc/kg" "$IMAGE" \
    mongod --bind_ip_all --enableEncryption --wiredTigerCollectionBlockCompressor none --wiredTigerJournalCompressor none "${KEYARGS[@]}" "$@"
}
mongod_start() { mongod_run detach "$@" >/dev/null && wait_for 90 mongo_ready; }
mongod_stop() { "$DOCKER" stop -t 60 "$C" >/dev/null && "$DOCKER" rm -f "$C" >/dev/null; }
mongod_restart() { mongod_stop; set_args good; mongod_start; }
# mongod_refused PATTERN: mongod (with the current KEYARGS) must not come up; its log must match PATTERN.
mongod_refused() {
  mongod_run detach >/dev/null
  local i
  for i in $(seq 1 90); do
    running || break
    if mongo_ready && js "db.secrets.countDocuments({})" >/dev/null 2>&1; then echo "mongod started and served data"; return 0; fi
    sleep 1
  done
  running && echo "mongod still running but not serving data"
  # mongod's own error and fatal log lines (structured JSON: severity E or F).
  "$DOCKER" logs "$C" 2>&1 | grep -E '"s":"(E|F)"' | sed -E 's/.*"msg":"([^"]*)",?("attr":)?/\1 /' | tr -d '{}"' | head -3 | cut -c1-400
  return 1
}
no_plaintext() { js 'db.adminCommand({fsync: 1}).ok' >/dev/null; if "$DOCKER" exec "$C" sh -c "grep -rl '$MARKER' /data/db"; then echo "plaintext found"; return 1; fi; return 0; }
encryption_on() { js_equals true 'db.adminCommand({getCmdLineOpts: 1}).parsed.security.enableEncryption'; }

run_pass() { # kmip|vault
  KIND="$1"; C="kg-e2e-mongo-$KIND"
  CONTAINERS+=("$C" "$C-once"); VOLUMES+=("$C-data" "$C-kg")
  "$DOCKER" rm -f "$C" "$C-once" >/dev/null 2>&1; "$DOCKER" volume rm "$C-data" "$C-kg" >/dev/null 2>&1

  note "MongoDB with the $KIND key store: start-up"
  # The certificates and token go into a volume shared by the containers of this pass, owned by mongod's user.
  check "key-store files installed" sh -c "\"$DOCKER\" volume create \"$C-kg\" >/dev/null && \"$DOCKER\" volume create \"$C-data\" >/dev/null &&
    \"$DOCKER\" create --name \"$C-once\" -u root -v \"$C-kg:/etc/kg\" --entrypoint sh \"$IMAGE\" -c 'chown -R 1001 /etc/kg && chmod 600 /etc/kg/*' >/dev/null &&
    \"$DOCKER\" cp \"$(win "$WORK/kg")/.\" \"$C-once:/etc/kg\" >/dev/null && \"$DOCKER\" start -a \"$C-once\" && \"$DOCKER\" rm \"$C-once\" >/dev/null"
  set_args good
  check "mongod starts with encryption at rest" mongod_start || { "$DOCKER" logs "$C" 2>&1 | tail -15 | cut -c1-300; return 1; }
  check "encryption at rest enabled" encryption_on
  "$DOCKER" logs "$C" 2>&1 | grep -Ei 'master key|kmip|vault|encryption key' | head -4 | cut -c1-300 | sed 's/^/      /'

  note "MongoDB ($KIND): encrypted collections"
  check "insert documents" js "db.secrets.insertMany(Array.from({length: 1000}, (_, i) => ({_id: i, v: '$MARKER-' + i}))).acknowledged"
  check "second collection" js "db.more.insertOne({v: '$MARKER-more'}).acknowledged"
  check "data readable" rows 1000

  note "MongoDB ($KIND): master key rotation"
  local before
  if [ "$KIND" = kmip ]; then before="$(log_count 'operation=Register .*outcome=success')"; fi
  check "mongod stops" mongod_stop
  if [ "$KIND" = kmip ]; then
    check "mongod --kmipRotateMasterKey (registers a new key, re-encrypts the key database, exits)" mongod_run once --kmipRotateMasterKey
    check "the new master key was registered at the gateway" log_grew 'operation=Register .*outcome=success' "$before"
  else
    check "mongod --vaultRotateMasterKey (writes a new secret version, re-encrypts the key database, exits)" mongod_run once --vaultRotateMasterKey
    check "the secret now has version 2" sh -c "\"\$0\" | grep -q '\"current_version\":2'" "$WORK/vault-meta.sh"
  fi
  "$DOCKER" logs "$C-once" 2>&1 | grep -Ei 'rotat|master key' | tail -3 | cut -c1-300 | sed 's/^/      /'
  check "mongod starts with the rotated master key" mongod_start
  check "data readable after rotation" rows 1000
  check "new documents after rotation" js "db.secrets.insertMany(Array.from({length: 500}, (_, i) => ({_id: 1000 + i, v: '$MARKER-' + (1000 + i)}))).acknowledged"

  note "MongoDB ($KIND): restart"
  check "mongod restarts" mongod_restart
  check "data readable after restart" rows 1500
  check "no plaintext in the data files and journal" no_plaintext

  note "MongoDB ($KIND): gateway restart"
  check "gateway stops" gateway_stop
  check "gateway restarts" gateway_start
  check "mongod restarts against the restarted gateway" mongod_restart
  check "data readable" rows 1500

  note "MongoDB ($KIND): gateway outage"
  mongod_stop
  check "gateway stops" gateway_stop
  check_fails "mongod refuses to start while the gateway is down" "connect|refused|unreachable|failed" mongod_refused
  check "gateway back" gateway_start
  mongod_stop >/dev/null 2>&1
  check "mongod starts after the gateway returns" mongod_restart
  check "data intact after the outage" rows 1500

  note "MongoDB ($KIND): wrong credentials"
  mongod_stop
  if [ "$KIND" = kmip ]; then
    set_args unknown
    check_fails "valid but unmapped client certificate is refused" "permission|denied|not permitted|failed" mongod_refused
    mongod_stop >/dev/null 2>&1
    set_args rogue
    check_fails "client certificate from an untrusted CA is refused" "ssl|tls|handshake|certificate|connect|closed|failed" mongod_refused
  else
    set_args badtoken
    check_fails "wrong Vault token is refused" "403|permission denied|forbidden|failed" mongod_refused
  fi
  mongod_stop >/dev/null 2>&1
  set_args wrongca
  check_fails "gateway certificate not issued by the configured server CA is refused" "ssl|tls|certificate|verify|handshake|failed" mongod_refused
  mongod_stop >/dev/null 2>&1
  check "correct credential: mongod starts" mongod_restart
  check "data readable" rows 1500
  [ "${KG_E2E_KEEP:-0}" = 1 ] || mongod_stop >/dev/null 2>&1
}

# A helper for the Vault metadata check (the token stays in a file).
printf '#!/usr/bin/env bash\ncurl -sf --ssl-no-revoke --cacert "%s" -H "X-Vault-Token: $(cat "%s")" "https://localhost:%s/v1/mongo/metadata/psmdb-1"\n' \
  "$(win "$WORK/ca.pem")" "$WORK/mongo-token" "$VAULT_PORT" > "$WORK/vault-meta.sh"
chmod +x "$WORK/vault-meta.sh"

[ "${KG_E2E_ONLY:-kmip}" = vault ] || run_pass kmip
[ "${KG_E2E_ONLY:-vault}" = kmip ] || run_pass vault

note "Gateway log hygiene"
check "gateway log contains no token, pepper or development key" scan_log mongo-token
check "a material backup was written" sh -c "ls '$WORK/backups'/material-*.db >/dev/null 2>&1"
finish
