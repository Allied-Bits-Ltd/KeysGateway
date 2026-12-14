#!/usr/bin/env bash
# Argo CD Vault Plugin end-to-end test against a real KeysGateway.Server.
#
# Runs the gateway on this machine and argocd-vault-plugin in Docker, with a static Vault token (AVP_AUTH_TYPE=token) and
# KV v2 (AVP_KV_VERSION=2). `argocd-vault-plugin generate` replaces placeholders in a manifest with secret values, the
# way Argo CD calls it: annotation paths, inline <path:...#key> placeholders and a pinned secret version.
#
# Environment (all optional): KG_E2E_HOST_IP, KG_E2E_IMAGE (default kg-avp:e2e, built from interop/argocd-vault-plugin/
# Dockerfile), KG_E2E_DOCKER, KG_E2E_KEEP. Output: PASS/FAIL lines, calls.txt and last-run.txt; exit code 0 only if all passed.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
E2E_NAME=argocd-vault-plugin
IMAGE="${KG_E2E_IMAGE:-kg-avp:e2e}"
E2E_TITLE="Argo CD Vault Plugin ($IMAGE)"
. "$SCRIPT_DIR/../common/e2e-lib.sh"
C=kg-e2e-avp
CONTAINERS+=("$C")

note "Setup: PKI, secrets, gateway configuration (work dir $WORK, host IP $HOST_IP, image $IMAGE)"
if ! "$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "building $IMAGE"; "$DOCKER" build -t "$IMAGE" "$(win "$SCRIPT_DIR")" >"$WORK/build.log" 2>&1 || { tail -8 "$WORK/build.log"; exit 1; }
fi
check "test PKI" make_pki unused-kmip-client
check "pepper, development key and tokens" make_secrets avp-token
write_config '"gitops": { "Backend": "local", "MetadataStore": "primary" }' \
  '{ "Name": "unused", "Namespace": "gitops", "SubjectCommonName": "unused-kmip-client" }' \
  '{ "Path": "kv", "Namespace": "gitops", "WritePolicy": "Versioned" }' \
  '{ "Name": "avp", "Namespace": "gitops", "TokenHash": "'"$(cat "$WORK/avp-token.hash")"'", "Permissions": [ "Read", "ReadMetadata", "Locate", "Create" ] }'
set_log_level Debug
check "gateway starts (Vault :$VAULT_PORT)" gateway_start
check "kv/app version 1 written" vault_put avp-token kv/data/app '{"data":{"username":"alice","password":"avp-e2e-secret-value-1"}}'
check "kv/app version 2 written" vault_put avp-token kv/data/app '{"data":{"username":"alice","password":"avp-e2e-secret-value-2"}}'
check "kv/other/db written" vault_put avp-token kv/data/other/db '{"data":{"host":"db1.example.test"}}'

avp() { # token-file args...
  "$DOCKER" exec -e AVP_TYPE=vault -e AVP_AUTH_TYPE=token -e AVP_KV_VERSION=2 -e VAULT_ADDR="https://$HOST_IP:$VAULT_PORT" \
    -e VAULT_TOKEN="$(cat "$WORK/$1")" -e VAULT_CACERT=/work/ca.pem -w /work "$C" argocd-vault-plugin "${@:2}"
}
generate() { avp "$1" generate manifests > "$WORK/generated.yaml"; }
has() { grep -q "$1" "$WORK/generated.yaml"; }

note "argocd-vault-plugin: generate"
"$DOCKER" rm -f "$C" >/dev/null 2>&1
check "container created" "$DOCKER" create --name "$C" "$IMAGE" sleep 3600
check "container started" "$DOCKER" start "$C"
check "manifests and CA copied" sh -c "'$DOCKER' exec '$C' mkdir -p /work && '$DOCKER' cp '$(win "$SCRIPT_DIR/manifests")' '$C:/work/manifests' && '$DOCKER' cp '$(win "$WORK/ca.pem")' '$C:/work/ca.pem'"
"$DOCKER" exec "$C" argocd-vault-plugin version | sed 's/^/      /'
check "generate with the annotation path and inline placeholders" generate avp-token
check "username replaced" has "username: alice"
check "password: latest version (2) from the annotation path" has "password: avp-e2e-secret-value-2"
check "pinned version 1 from <path:...#key#1>" has "first-password: avp-e2e-secret-value-1"
check "other path read" has "other-host: db1.example.test"
check "no placeholder left" sh -c "! grep -q '<' '$WORK/generated.yaml'"
check_fails "wrong token: refused (403)" "permission denied|403|forbidden" generate badtoken

note "Vault calls argocd-vault-plugin made (from the gateway log)"
{ echo "# Vault calls made by argocd-vault-plugin against the gateway, $(date -u '+%Y-%m-%d')"; vault_calls avp; echo; echo "# requests the gateway refused or has no endpoint for"; vault_refusals; } > "$WORK/calls.txt"
sed 's/^/      /' "$WORK/calls.txt"; cp "$WORK/calls.txt" "$SCRIPT_DIR/calls.txt"

note "Gateway log hygiene"
check "gateway log contains no token, pepper or development key" scan_log avp-token
finish
