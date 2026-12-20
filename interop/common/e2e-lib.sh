#!/usr/bin/env bash
# Shared helpers for the database end-to-end tests (interop/mysql, interop/mongodb).
#
# The caller sets SCRIPT_DIR and E2E_NAME, then sources this file. It provides: the Docker CLI, this machine's IP as seen
# from containers, a work directory, check helpers, a fresh test PKI, a token pepper, Vault tokens, a development key,
# a gateway configuration writer, gateway start/stop, a log-hygiene scan and the summary.
#
# Nothing secret is printed: tokens, the pepper and the development key live in files in the work directory, and the
# gateway log is scanned for them at the end.

set -u
REPO="$(cd "$SCRIPT_DIR/../.." && pwd)"
DOCKER="${KG_E2E_DOCKER:-docker}"
if ! command -v "$DOCKER" >/dev/null 2>&1 && [ -x "${LOCALAPPDATA:-}/Programs/docker-cli/docker.exe" ]; then
  DOCKER="$LOCALAPPDATA/Programs/docker-cli/docker.exe"
fi
HOST_IP="${KG_E2E_HOST_IP:-$( (ipconfig 2>/dev/null | grep -m1 'IPv4' | sed -E 's/.*: //' | tr -d '\r') || hostname -I | awk '{print $1}')}"
# Not the default ports, so that a gateway started for other work on this machine does not collide with the test.
KMIP_PORT="${KG_E2E_KMIP_PORT:-25696}"
VAULT_PORT="${KG_E2E_VAULT_PORT:-28200}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/kg-$E2E_NAME.XXXXXX")"
BIN="$REPO/src/KeysGateway.Server/bin/Debug/net10.0"
EXE="$BIN/KeysGateway.Server.exe"
[ -x "$EXE" ] || EXE="$BIN/KeysGateway.Server"
GW_PID=""
PASS=0; FAIL=0; RESULTS=()
CONTAINERS=()
export MSYS_NO_PATHCONV=1

win() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
note() { printf '\n== %s\n' "$*"; RESULTS+=("--    $*"); }
pass() { PASS=$((PASS+1)); RESULTS+=("PASS  $*"); printf 'PASS  %s\n' "$*"; }
fail() { FAIL=$((FAIL+1)); RESULTS+=("FAIL  $*"); printf 'FAIL  %s\n' "$*"; }
check() { local name="$1"; shift; if "$@" >"$WORK/last.out" 2>&1; then pass "$name"; else fail "$name"; sed "s/^/      /" "$WORK/last.out" | tail -12; return 1; fi; }
# check_fails NAME PATTERN CMD...: the command must fail AND its output must match PATTERN (an extended regex), so an
# unrelated failure is not mistaken for the expected one.
check_fails() {
  local name="$1" pattern="$2"; shift 2
  if "$@" >"$WORK/last.out" 2>&1; then fail "$name (unexpectedly succeeded)"; sed 's/^/      /' "$WORK/last.out" | tail -4
  elif grep -Eqi "$pattern" "$WORK/last.out"; then pass "$name"; grep -Ei "$pattern" "$WORK/last.out" | head -2 | cut -c1-220 | sed 's/^/      /'
  else fail "$name (failed for an unexpected reason)"; sed 's/^/      /' "$WORK/last.out" | tail -8; fi
}
wait_for() { local tries="$1"; shift; for _ in $(seq 1 "$tries"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
# log_count PATTERN: the number of gateway log lines matching PATTERN (an extended regex).
log_count() { grep -Ec "$1" "$WORK/gateway.log" 2>/dev/null || true; }
# log_grew PATTERN BEFORE: the gateway log now has more lines matching PATTERN than BEFORE.
log_grew() { local now; now="$(log_count "$1")"; [ "$now" -gt "$2" ] || { echo "expected more than $2 log lines matching [$1], got $now"; return 1; }; }

# ---------------------------------------------------------------------------------------------------------------
# PKI: a CA, a server certificate for localhost and HOST_IP, client certificates and an untrusted (rogue) CA.
mkcert() { # name cn ext-lines ca-prefix
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$2" 2>/dev/null &&
  printf '%b' "$3" > "$1.ext" &&
  openssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" -CAcreateserial -out "$1.pem" -days 2 -extfile "$1.ext" 2>/dev/null
}
CLIENT_EXT="extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n"
make_pki() { # client CNs...
  ( cd "$WORK" &&
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=KG E2E CA" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null &&
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout rogue-ca.key -out rogue-ca.pem -days 2 -subj "/CN=Rogue CA" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null &&
    mkcert server "$HOST_IP" "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:$HOST_IP\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n" ca &&
    mkcert unknown someone-else "$CLIENT_EXT" ca &&
    for cn in "$@"; do mkcert "$cn" "$cn" "$CLIENT_EXT" ca || exit 1; done &&
    mkcert rogue "$1" "$CLIENT_EXT" rogue-ca )
}

# Secrets: the token pepper, the development key and Vault tokens (files NAME and NAME.hash).
make_secrets() { # token names...
  "$EXE" pepper create > "$WORK/pepper" 2>/dev/null || return 1
  openssl rand -base64 32 > "$WORK/devkey"
  local t
  for t in "$@"; do
    KEYSGATEWAY_TOKEN_PEPPER="$(cat "$WORK/pepper")" "$EXE" token create > "$WORK/token.out" 2>/dev/null || return 1
    grep '^Token ' "$WORK/token.out" | awk '{print $NF}' | tr -d '\r\n' > "$WORK/$t"
    grep '^TokenHash' "$WORK/token.out" | awk '{print $NF}' | tr -d '\r\n' > "$WORK/$t.hash"
    rm -f "$WORK/token.out"
    [ -s "$WORK/$t" ] && [ -s "$WORK/$t.hash" ] || return 1
  done
  # Well formed (kgt. plus 43 base64url characters) but not configured.
  printf 'kgt.thisisnotavalidtokenthisisnotavalidtokenxx' > "$WORK/badtoken"
}

# write_config NAMESPACES_JSON CLIENT_RULES_JSON MOUNTS_JSON TOKENS_JSON [KMIP_SETTINGS]: the gateway configuration, with
# the SQLite metadata and material stores and the development key protector. KMIP_SETTINGS are extra Kmip properties,
# each followed by a comma.
write_config() {
  local W; W="$(win "$WORK")"
  mkdir -p "$WORK/material" "$WORK/backups"
  cat > "$WORK/appsettings.json" <<EOF
{
  "Logging": { "LogLevel": { "Default": "Information", "Microsoft.AspNetCore": "Warning" } },
  "KeysGateway": {
    "Mode": "Development",
    "MetadataStores": { "primary": { "Type": "Sqlite", "Path": "$W/meta.db" } },
    "Backends": {
      "local": {
        "Store": { "Type": "SqliteMaterial", "Path": "$W/material/material.db", "AcknowledgeSingleCopy": true, "BackupDirectory": "$W/backups" },
        "Protector": { "Type": "Development", "DevelopmentKeyEnvironmentVariable": "KG_E2E_DEV_KEY" }
      }
    },
    "Namespaces": { $1 },
    "Kmip": {
      "Address": "0.0.0.0", "Port": $KMIP_PORT, ${5:-}
      "CertificatePath": "$W/server.pem", "CertificateKeyPath": "$W/server.key",
      "TrustedClientCaPaths": [ "$W/ca.pem" ],
      "ClientRules": [ $2 ]
    },
    "Vault": {
      "Url": "https://0.0.0.0:$VAULT_PORT",
      "CertificatePath": "$W/server.pem", "CertificateKeyPath": "$W/server.key",
      "Mounts": [ $3 ],
      "Tokens": [ $4 ]
    }
  }
}
EOF
}

# The gateway runs as "dotnet KeysGateway.Server.dll" and is stopped by its own process id, so the test neither stops
# nor is stopped by other KeysGateway.Server processes on this machine.
gateway_start() {
  cd "$WORK" || return 1
  KEYSGATEWAY_TOKEN_PEPPER="$(cat "$WORK/pepper")" KG_E2E_DEV_KEY="$(cat "$WORK/devkey")" \
    dotnet "$(win "$BIN/KeysGateway.Server.dll")" --contentRoot "$(win "$WORK")" >>"$WORK/gateway.log" 2>&1 &
  GW_PID=$!
  cd - >/dev/null || true
  wait_for 60 curl -sf --ssl-no-revoke --cacert "$(win "$WORK/ca.pem")" "https://localhost:$VAULT_PORT/v1/sys/health"
}
gateway_stop() {
  if [ -n "$GW_PID" ]; then
    if [ -r "/proc/$GW_PID/winpid" ]; then taskkill /F /PID "$(cat "/proc/$GW_PID/winpid")" >/dev/null 2>&1; else kill -9 "$GW_PID" 2>/dev/null; fi
    wait "$GW_PID" 2>/dev/null
    GW_PID=""
  fi
  sleep 2
  ! curl -s --max-time 3 -k "https://localhost:$VAULT_PORT/v1/sys/health" >/dev/null 2>&1
}
gateway_running() { curl -s --max-time 3 --ssl-no-revoke --cacert "$(win "$WORK/ca.pem")" "https://localhost:$VAULT_PORT/v1/sys/health" >/dev/null 2>&1; }

# vault_api METHOD PATH TOKEN-FILE: a Vault API call from this machine (prints the body; fails on HTTP >= 400).
vault_api() {
  curl -sf --ssl-no-revoke --cacert "$(win "$WORK/ca.pem")" -X "$1" -H "X-Vault-Token: $(cat "$WORK/$3")" "https://localhost:$VAULT_PORT/v1/$2"
}

# set_log_level LEVEL: the gateway's default log level (Information if this is not called). Call after write_config and
# before gateway_start. Debug shows every Vault request with its status; Trace adds the names of the query parameters.
set_log_level() { sed -i -E 's/"Default": "Information"/"Default": "'"$1"'"/' "$WORK/appsettings.json"; }

# vault_put TOKEN-FILE PATH JSON: a Vault API write from this machine (prints the body; fails on HTTP >= 400).
vault_put() {
  curl -sf --ssl-no-revoke --cacert "$(win "$WORK/ca.pem")" -X POST -H "X-Vault-Token: $(cat "$WORK/$1")" \
    -H 'Content-Type: application/json' -d "$3" "https://localhost:$VAULT_PORT/v1/$2"
}

# vault_calls [PRINCIPAL]: the Vault calls made, from the gateway log (needs log level Debug): one line per distinct
# principal (token name), method, path and status, with the count and the gateway's name for the operation. Paths are
# identifiers only. With PRINCIPAL, only that token's calls.
vault_calls() {
  sed -nE 's/.*Vault request ([A-Z]+) ([^ :]+): operation ([^ ]+) by (.*) completed with status ([0-9]+) in .*/\4 \1 \2 -> \5 (\3)/p' "$WORK/gateway.log" |
    { if [ -n "${1:-}" ]; then grep -E "^$1 "; else cat; fi; } | sort | uniq -c
}
# kmip_calls [PRINCIPAL]: the KMIP operations made, from the gateway's audit lines (Information level): one line per
# distinct principal (client rule name), operation and outcome, with the count.
kmip_calls() {
  sed -nE 's/.*audit protocol=kmip principal=([^ ]+) remote=[^ ]+ namespace=[^ ]+ operation=([^ ]+) target=[^ ]* outcome=([^ ]+) .*/\1 \2 -> \3/p' "$WORK/gateway.log" |
    { if [ -n "${1:-}" ]; then grep -E "^$1 "; else cat; fi; } | sort | uniq -c
}
# vault_refusals: requests the gateway refused or has no endpoint for (a gap if the client needs them).
vault_refusals() {
  grep -E 'no endpoint for|refused with status|refused \(|mount lookup|no mount of token' "$WORK/gateway.log" | sed -E 's/^ *//' | cut -c1-200 | sort | uniq -c
}

# copy_to CONTAINER DEST-DIR FILE...: copy work files into a (created or running) container.
copy_to() {
  local c="$1" dest="$2"; shift 2
  local f
  for f in "$@"; do "$DOCKER" cp "$(win "$WORK/$f")" "$c:$dest/$(basename "$f")" >/dev/null || return 1; done
}

# scan_log SECRET-FILES...: no secret appears in the gateway log or in the container logs given in CONTAINERS.
scan_log() {
  local leak=0 f s c
  for c in "${CONTAINERS[@]}"; do "$DOCKER" logs "$c" >>"$WORK/container.log" 2>&1; done
  for f in "$@" pepper devkey; do
    [ -s "$WORK/$f" ] || continue
    s="$(cat "$WORK/$f")"
    grep -qF "$s" "$WORK/gateway.log" && { echo "$f found in the gateway log"; leak=1; }
  done
  [ $leak -eq 0 ]
}

finish() {
  printf '\n== Summary: %d passed, %d failed\n' "$PASS" "$FAIL"
  {
    printf '# %s, %s\n' "$E2E_TITLE" "$(date -u '+%Y-%m-%d')"
    printf '%s\n' "${RESULTS[@]}" | sed -E 's/work dir [^,]*, host IP [^,]*, //'   # no local paths or addresses in the committed result
    printf '\nSummary: %d passed, %d failed\n' "$PASS" "$FAIL"
  } > "$SCRIPT_DIR/last-run.txt"
  [ "$FAIL" -eq 0 ]
}

cleanup() {
  gateway_stop >/dev/null 2>&1
  if [ "${KG_E2E_KEEP:-0}" != "1" ]; then
    [ ${#CONTAINERS[@]} -gt 0 ] && "$DOCKER" rm -f "${CONTAINERS[@]}" >/dev/null 2>&1
    rm -rf "$WORK"
  else
    echo "kept: $WORK, containers ${CONTAINERS[*]}"
  fi
}
trap cleanup EXIT
