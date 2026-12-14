#!/usr/bin/env bash
# Ansible community.hashi_vault end-to-end test against a real KeysGateway.Server.
#
# Runs the gateway on this machine and Ansible (with the community.hashi_vault collection and hvac) in Docker, with a
# static Vault token: the kv2_get, read, list and legacy hashi_vault lookups, and the kv2_write and kv2_delete modules.
#
# Environment (all optional): KG_E2E_HOST_IP, KG_E2E_IMAGE (default kg-ansible:e2e, built from interop/ansible/Dockerfile),
# KG_E2E_DOCKER, KG_E2E_KEEP. Output: PASS/FAIL lines, calls.txt and last-run.txt; exit code 0 only if all passed.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
E2E_NAME=ansible
IMAGE="${KG_E2E_IMAGE:-kg-ansible:e2e}"
E2E_TITLE="Ansible community.hashi_vault ($IMAGE)"
. "$SCRIPT_DIR/../common/e2e-lib.sh"
C=kg-e2e-ansible
CONTAINERS+=("$C")

note "Setup: PKI, secrets, gateway configuration (work dir $WORK, host IP $HOST_IP, image $IMAGE)"
if ! "$DOCKER" image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "building $IMAGE"; "$DOCKER" build -t "$IMAGE" "$(win "$SCRIPT_DIR")" >"$WORK/build.log" 2>&1 || { tail -5 "$WORK/build.log"; exit 1; }
fi
check "test PKI" make_pki unused-kmip-client
check "pepper, development key and tokens" make_secrets ans-token
write_config '"ops": { "Backend": "local", "MetadataStore": "primary" }' \
  '{ "Name": "unused", "Namespace": "ops", "SubjectCommonName": "unused-kmip-client" }' \
  '{ "Path": "kv", "Namespace": "ops", "WritePolicy": "Versioned" }' \
  '{ "Name": "ansible", "Namespace": "ops", "TokenHash": "'"$(cat "$WORK/ans-token.hash")"'", "Permissions": [ "DatabaseClient", "Lifecycle" ] }'
set_log_level Debug
check "gateway starts (Vault :$VAULT_PORT)" gateway_start
check "secret kv/app written" vault_put ans-token kv/data/app '{"data":{"username":"alice","password":"ansible-e2e-secret-value-1"}}'
check "secret kv/other/db written" vault_put ans-token kv/data/other/db '{"data":{"host":"db1"}}'

ans() { # token-file args...
  "$DOCKER" exec -e ANSIBLE_HASHI_VAULT_ADDR="https://$HOST_IP:$VAULT_PORT" -e ANSIBLE_HASHI_VAULT_TOKEN="$(cat "$WORK/$1")" \
    -e ANSIBLE_HASHI_VAULT_CA_CERT=/work/ca.pem -e ANSIBLE_HASHI_VAULT_AUTH_METHOD=token -e ANSIBLE_NOCOLOR=1 -w /work "$C" "${@:2}"
}
gw_has() { vault_api GET "$1" ans-token | grep -q "$2"; }
gw_missing() { ! vault_api GET "$1" ans-token >/dev/null 2>&1; }

note "Ansible: start"
"$DOCKER" rm -f "$C" >/dev/null 2>&1
check "container created" "$DOCKER" create --name "$C" "$IMAGE" sleep 3600
check "container started" "$DOCKER" start "$C"
check "playbook and CA copied" sh -c "'$DOCKER' exec '$C' mkdir -p /work && '$DOCKER' cp '$(win "$SCRIPT_DIR/playbook.yml")' '$C:/work/playbook.yml' && '$DOCKER' cp '$(win "$WORK/ca.pem")' '$C:/work/ca.pem'"
"$DOCKER" exec "$C" sh -c 'ansible --version | head -1; pip show hvac | grep ^Version; ansible-galaxy collection list community.hashi_vault 2>/dev/null | tail -1' | sed 's/^/      /'

note "Ansible: lookups and modules with a static token"
check "playbook runs: lookups, kv2_write, kv2_delete" ans ans-token ansible-playbook playbook.yml
check "the gateway holds version 2 of the written secret" gw_has kv/metadata/written-by-ansible '"current_version":2'
check "the written secret was soft-deleted" gw_missing kv/data/written-by-ansible
check_fails "wrong token: refused (403)" "permission denied|403|forbidden" ans badtoken ansible-playbook playbook.yml

note "Vault calls Ansible made (from the gateway log)"
{ echo "# Vault calls made by community.hashi_vault against the gateway, $(date -u '+%Y-%m-%d')"; vault_calls ansible; echo; echo "# requests the gateway refused or has no endpoint for"; vault_refusals; } > "$WORK/calls.txt"
sed 's/^/      /' "$WORK/calls.txt"; cp "$WORK/calls.txt" "$SCRIPT_DIR/calls.txt"

note "Gateway log hygiene"
check "gateway log contains no token, pepper or development key" scan_log ans-token
finish
