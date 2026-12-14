#!/usr/bin/env bash
# MinIO KES with the Vault keystore against a real KeysGateway.Server: a probe that records WHY it cannot work.
#
# KES (minio/kes, image quay.io/minio/kes) authenticates to Vault with AppRole or Kubernetes only; its configuration has
# no static-token option. KeysGateway implements neither, so KES cannot start with the gateway as its keystore. This
# script proves that with the real KES image: it starts KES with the Vault keystore pointed at the gateway, with
# AppRole credentials, and checks that KES fails on its login call (auth/approle/login) and that the gateway answered
# it with an error and did not invent a success. It also checks the KES configuration schema for a token option.
#
# The PASS lines mean "the blocker was reproduced as described", not "KES works". See README.md.
#
# Environment (all optional): KG_E2E_HOST_IP, KG_E2E_IMAGE (default quay.io/minio/kes:latest), KG_E2E_DOCKER, KG_E2E_KEEP.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
E2E_NAME=minio-kes
IMAGE="${KG_E2E_IMAGE:-quay.io/minio/kes:latest}"
E2E_TITLE="MinIO KES with the Vault keystore ($IMAGE): blocker probe"
. "$SCRIPT_DIR/../common/e2e-lib.sh"
C=kg-e2e-kes
CONTAINERS+=("$C")

note "Setup: PKI, secrets, gateway configuration (work dir $WORK, host IP $HOST_IP, image $IMAGE)"
check "test PKI" make_pki unused-kmip-client
check "pepper, development key and tokens" make_secrets kes-token
write_config '"kes": { "Backend": "local", "MetadataStore": "primary" }' \
  '{ "Name": "unused", "Namespace": "kes", "SubjectCommonName": "unused-kmip-client" }' \
  '{ "Path": "kv", "Namespace": "kes", "WritePolicy": "Versioned" }' \
  '{ "Name": "kes", "Namespace": "kes", "TokenHash": "'"$(cat "$WORK/kes-token.hash")"'", "Permissions": [ "DatabaseClient", "Lifecycle" ] }'
set_log_level Debug
check "gateway starts (Vault :$VAULT_PORT)" gateway_start

# A server certificate for KES itself (the Vault test server certificate is reused: it only needs to exist).
cat > "$WORK/kes.yml" <<EOT
address: 0.0.0.0:7373
admin:
  identity: disabled
tls:
  key: /etc/kes/server.key
  cert: /etc/kes/server.pem
keystore:
  vault:
    endpoint: https://$HOST_IP:$VAULT_PORT
    engine: kv
    version: v2
    prefix: kes
    approle:
      id: 00000000-0000-0000-0000-000000000000
      secret: 00000000-0000-0000-0000-000000000000
    tls:
      ca: /etc/kes/ca.pem
EOT
cat > "$WORK/kes-token.yml" <<EOT
address: 0.0.0.0:7373
admin:
  identity: disabled
tls:
  key: /etc/kes/server.key
  cert: /etc/kes/server.pem
keystore:
  vault:
    endpoint: https://$HOST_IP:$VAULT_PORT
    engine: kv
    version: v2
    prefix: kes
    token: "not-a-real-token"
    tls:
      ca: /etc/kes/ca.pem
EOT

kes_try() { # config-file
  "$DOCKER" rm -f "$C" >/dev/null 2>&1
  rm -rf "$WORK/kesdir"; mkdir -p "$WORK/kesdir"
  cp "$WORK/$1" "$WORK/kesdir/kes.yml"; cp "$WORK/server.pem" "$WORK/server.key" "$WORK/ca.pem" "$WORK/kesdir/"
  "$DOCKER" create --name "$C" "$IMAGE" server --config /etc/kes/kes.yml --auth off >/dev/null || return 1
  "$DOCKER" cp "$(win "$WORK/kesdir")" "$C:/etc/kes" >/dev/null || return 1
  timeout 60 "$DOCKER" start -a "$C" 2>&1 | head -30 > "$WORK/kes.out"
  cat "$WORK/kes.out"
  # KES must have stopped on its own (it cannot reach its keystore); if it is still running it started successfully.
  [ "$("$DOCKER" inspect -f '{{.State.Running}}' "$C")" = false ]
}
# kes_exits_with_error CONFIG: prints KES's output and fails only if KES is still running (it started), so that
# check_fails can match the reason in the output. Succeeds (so check_fails sees "unexpectedly succeeded") when KES runs.
kes_exits_with_error() { kes_try "$1" >/dev/null 2>&1; cat "$WORK/kes.out"; [ "$("$DOCKER" inspect -f '{{.State.Running}}' "$C")" = true ]; }

note "KES: Vault keystore with AppRole"
check "image version" "$DOCKER" run --rm "$IMAGE" --version
check_fails "KES with AppRole credentials does not start against the gateway" "approle|login|vault|keystore|authenticate|404|403|unsupported" kes_exits_with_error kes.yml

note "KES: Vault keystore with a static token"
check_fails "KES configuration with a token option is rejected" "token|unknown|field|yaml|unmarshal|config" kes_exits_with_error kes-token.yml

note "Vault calls KES made (from the gateway log)"
{ echo "# Vault calls made by KES against the gateway, $(date -u '+%Y-%m-%d')"; vault_calls; echo; echo "# requests the gateway refused or has no endpoint for"; vault_refusals; } > "$WORK/calls.txt"
sed 's/^/      /' "$WORK/calls.txt"; cp "$WORK/calls.txt" "$SCRIPT_DIR/calls.txt"
check "the gateway answered KES's AppRole login with an error" grep -Eq "auth/approle/login" "$WORK/calls.txt"

note "Gateway log hygiene"
check "gateway log contains no token, pepper or development key" scan_log kes-token
finish
