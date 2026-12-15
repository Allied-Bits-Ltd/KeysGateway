#!/usr/bin/env bash
# consul-template end-to-end test against a real KeysGateway.Server.
#
# Runs the gateway on this machine and consul-template in Docker. consul-template authenticates with a static Vault
# token, renders KV v2 secrets into a file (`-once`), and in daemon mode renders again after the secret gets a new
# KV version. It needs no Consul server for Vault secrets.
#
# Environment (all optional): KG_E2E_HOST_IP, KG_E2E_IMAGE (default hashicorp/consul-template:0.41), KG_E2E_DOCKER,
# KG_E2E_KEEP. Output: PASS/FAIL lines, calls.txt (the Vault calls made) and last-run.txt; exit code 0 only if all passed.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
E2E_NAME=consul-template
IMAGE="${KG_E2E_IMAGE:-hashicorp/consul-template:0.41}"
E2E_TITLE="consul-template ($IMAGE)"
. "$SCRIPT_DIR/../common/e2e-lib.sh"
C=kg-e2e-consul-template
CONTAINERS+=("$C")

note "Setup: PKI, secrets, gateway configuration (work dir $WORK, host IP $HOST_IP, image $IMAGE)"
check "test PKI" make_pki unused-kmip-client
check "pepper, development key and tokens" make_secrets ct-token
write_config '"apps": { "Backend": "local", "MetadataStore": "primary" }' \
  '{ "Name": "unused", "Namespace": "apps", "SubjectCommonName": "unused-kmip-client" }' \
  '{ "Path": "kv", "Namespace": "apps", "WritePolicy": "Versioned" }' \
  '{ "Name": "consul-template", "Namespace": "apps", "TokenHash": "'"$(cat "$WORK/ct-token.hash")"'", "Permissions": [ "Read", "ReadMetadata", "Locate", "Create" ] }'
set_log_level Debug
check "gateway starts (Vault :$VAULT_PORT)" gateway_start
check "secret kv/app written" vault_put ct-token kv/data/app '{"data":{"username":"alice","password":"ct-e2e-secret-value-1"}}'
check "secret kv/other/db written" vault_put ct-token kv/data/other/db '{"data":{"host":"db1"}}'

cat > "$WORK/ct.hcl" <<EOT
vault {
  address = "https://$HOST_IP:$VAULT_PORT"
  # how often a secret without a lease (a KV secret) is read again
  default_lease_duration = "3s"
  retry {
    attempts = 1
  }
  ssl {
    enabled = true
    verify  = true
    ca_cert = "/tmp/ct/ca.pem"
  }
}
template {
  contents    = "user={{ with secret \"kv/data/app\" }}{{ .Data.data.username }}{{ end }}\npassword={{ with secret \"kv/data/app\" }}{{ .Data.data.password }}{{ end }}\nversion={{ with secret \"kv/data/app\" }}{{ .Data.metadata.version }}{{ end }}\n"
  destination = "/tmp/ct/out.txt"
}
template {
  contents    = "{{ range secrets \"kv/metadata/other/\" }}{{ . }}\n{{ end }}"
  destination = "/tmp/ct/list.txt"
}
EOT
ct() { "$DOCKER" exec -e VAULT_TOKEN="$(cat "$WORK/$1")" "$C" consul-template "${@:2}"; }
out_has() { "$DOCKER" exec "$C" cat "$1" | grep -q "$2"; }

note "consul-template: render once"
"$DOCKER" rm -f "$C" >/dev/null 2>&1
check "container created" "$DOCKER" create --name "$C" --entrypoint sleep "$IMAGE" 3600
check "container started" "$DOCKER" start "$C"
check "configuration and CA copied" sh -c "'$DOCKER' exec '$C' mkdir -p /tmp/ct && '$DOCKER' cp '$(win "$WORK/ct.hcl")' '$C:/tmp/ct/ct.hcl' && '$DOCKER' cp '$(win "$WORK/ca.pem")' '$C:/tmp/ct/ca.pem'"
check "consul-template version" "$DOCKER" exec "$C" consul-template -version
check "render with -once" ct ct-token -once -config /tmp/ct/ct.hcl
check "rendered user" out_has /tmp/ct/out.txt "^user=alice$"
check "rendered password" out_has /tmp/ct/out.txt "^password=ct-e2e-secret-value-1$"
check "rendered KV version 1" out_has /tmp/ct/out.txt "^version=1$"
check "listing of kv/metadata/other/ rendered" out_has /tmp/ct/list.txt "^db$"
check_fails "wrong token: refused with 403" "permission denied|403" ct badtoken -once -config /tmp/ct/ct.hcl

note "consul-template: daemon mode picks up a new version"
check "daemon started" sh -c "'$DOCKER' exec -d -e VAULT_TOKEN='$(cat "$WORK/ct-token")' '$C' sh -c 'consul-template -config /tmp/ct/ct.hcl >/tmp/ct/daemon.log 2>&1'"
sleep 5
check "a new KV version is written" vault_put ct-token kv/data/app '{"data":{"username":"alice","password":"ct-e2e-secret-value-2"}}'
check "daemon renders version 2 (within 60 s)" wait_for 60 out_has /tmp/ct/out.txt "^password=ct-e2e-secret-value-2$"
check "rendered KV version 2" out_has /tmp/ct/out.txt "^version=2$"

note "Vault calls consul-template made (from the gateway log)"
{ echo "# Vault calls made by consul-template against the gateway, $(date -u '+%Y-%m-%d')"; vault_calls consul-template; echo; echo "# requests the gateway refused or has no endpoint for"; vault_refusals; } > "$WORK/calls.txt"
sed 's/^/      /' "$WORK/calls.txt"; cp "$WORK/calls.txt" "$SCRIPT_DIR/calls.txt"

note "Gateway log hygiene"
check "gateway log contains no token, pepper or development key" scan_log ct-token
finish
