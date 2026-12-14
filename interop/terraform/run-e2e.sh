#!/usr/bin/env bash
# Terraform Vault provider end-to-end test against a real KeysGateway.Server.
#
# Runs the gateway on this machine and Terraform in Docker. Terraform reads a KV v2 secret (data source), writes a
# secret (resource), changes it (a new KV version), plans again with no changes, and destroys it. The provider is
# configured with a static token and skip_child_token = true. A second run without skip_child_token records what the
# provider does by default (it creates a child token, which the gateway does not implement).
#
# Environment (all optional): KG_E2E_HOST_IP, KG_E2E_IMAGE (default hashicorp/terraform:1.13), KG_E2E_DOCKER, KG_E2E_KEEP.
# Output: PASS/FAIL lines, the Vault calls Terraform made (calls.txt) and last-run.txt; exit code 0 only if all passed.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
E2E_NAME=terraform
IMAGE="${KG_E2E_IMAGE:-hashicorp/terraform:1.13}"
E2E_TITLE="Terraform Vault provider ($IMAGE)"
. "$SCRIPT_DIR/../common/e2e-lib.sh"
C=kg-e2e-terraform
CONTAINERS+=("$C")

note "Setup: PKI, secrets, gateway configuration (work dir $WORK, host IP $HOST_IP, image $IMAGE)"
check "test PKI" make_pki unused-kmip-client
check "pepper, development key and tokens" make_secrets tf-token
write_config '"infra": { "Backend": "local", "MetadataStore": "primary" }' \
  '{ "Name": "unused", "Namespace": "infra", "SubjectCommonName": "unused-kmip-client" }' \
  '{ "Path": "kv", "Namespace": "infra", "WritePolicy": "Versioned" }' \
  '{ "Name": "terraform", "Namespace": "infra", "TokenHash": "'"$(cat "$WORK/tf-token.hash")"'", "Permissions": [ "DatabaseClient", "Lifecycle", "ModifyAttributes" ] }'
set_log_level Debug
check "gateway starts (Vault :$VAULT_PORT)" gateway_start
check "secret kv/app written" vault_put tf-token kv/data/app '{"data":{"username":"alice","password":"tf-e2e-secret-value-1"}}'

tf() { "$DOCKER" exec -e TF_IN_AUTOMATION=1 -e TF_CLI_ARGS=-no-color -e TF_VAR_token="$(cat "$WORK/tf-token")" -e TF_VAR_address="https://$HOST_IP:$VAULT_PORT" -w /work "$C" terraform "$@"; }
install_files() { "$DOCKER" exec "$C" mkdir -p /work && "$DOCKER" cp "$(win "$SCRIPT_DIR/main.tf")" "$C:/work/main.tf" && "$DOCKER" cp "$(win "$WORK/ca.pem")" "$C:/work/ca.pem"; }
gw_get() { vault_api GET "$1" tf-token; }
tf_output_username() { "$DOCKER" exec -e TF_VAR_token=x -e TF_VAR_address=x -e TF_VAR_skip_child_token=true -w /work "$C" terraform output -no-color -raw username; }
tf_username_is_alice() { tf_output_username | grep -qx alice; }
gw_has() { gw_get "$1" | grep -q "$2"; }
gw_missing() { ! gw_get "$1" >/dev/null 2>&1; }
tf_bad() { "$DOCKER" exec -e TF_IN_AUTOMATION=1 -e TF_CLI_ARGS=-no-color -e TF_VAR_token="$(cat "$WORK/badtoken")" -e TF_VAR_address="https://$HOST_IP:$VAULT_PORT" -w /work "$C" terraform "$@"; }

note "Terraform: start"
"$DOCKER" rm -f "$C" >/dev/null 2>&1
check "container created" "$DOCKER" create --name "$C" --entrypoint sleep "$IMAGE" 3600
check "container started" "$DOCKER" start "$C"
check "work directory with main.tf and the CA" install_files
check "terraform version" "$DOCKER" exec "$C" terraform version
check "terraform init (downloads the vault provider)" tf init -input=false
tf version 2>&1 | grep -v "^$" | sed 's/^/      /'

note "Terraform: with skip_child_token = true"
check "apply: read kv/app, write kv/written-by-terraform" tf apply -auto-approve -input=false -var skip_child_token=true
check "output shows the value read through the gateway" tf_username_is_alice
check "the gateway holds the written secret (version 1)" gw_has kv/data/written-by-terraform '"copied":"alice"'
check "plan again: no changes" tf plan -input=false -detailed-exitcode -var skip_child_token=true
check "apply a change: a new KV version" tf apply -auto-approve -input=false -var skip_child_token=true -var revision=two
check "the gateway holds version 2" gw_has kv/metadata/written-by-terraform '"current_version":2'
check "destroy: the secret is deleted" tf destroy -auto-approve -input=false -var skip_child_token=true
check "the gateway no longer returns the destroyed secret" gw_missing kv/data/written-by-terraform

note "Terraform: wrong token and the provider's default (child token)"
check_fails "wrong token: refused with 403" "permission denied|403" tf_bad plan -input=false -var skip_child_token=true
check_fails "default skip_child_token = false: the provider asks for a child token" "child token|auth/token/create|unsupported|404" tf plan -input=false -var skip_child_token=false

note "Vault calls Terraform made (from the gateway log)"
{ echo "# Vault calls made by the Terraform Vault provider against the gateway, $(date -u '+%Y-%m-%d')"; vault_calls terraform; echo; echo "# requests the gateway refused or has no endpoint for"; vault_refusals; } > "$WORK/calls.txt"
sed 's/^/      /' "$WORK/calls.txt"; cp "$WORK/calls.txt" "$SCRIPT_DIR/calls.txt"

note "Gateway log hygiene"
check "gateway log contains no token, pepper or development key" scan_log tf-token
finish
