#!/usr/bin/env bash
# Ceph RADOS Gateway SSE-KMS end-to-end test against a real KeysGateway.Server.
#
# Runs the gateway on this machine and, in Docker, a throwaway single-node Ceph cluster (one monitor, one memstore OSD,
# no authentication) with a RADOS Gateway (S3), and uses the gateway as the key server of S3 server-side encryption
# (SSE-KMS) twice: through the KMIP backend (Locate and Get) and through the Vault backend in KV mode (KV v2).
# An AWS CLI container is the S3 client. Each pass checks the encrypted object write and read (single and multipart),
# that the raw RADOS objects hold no plaintext, an unknown key id, a RADOS Gateway restart, a gateway outage and a wrong
# credential.
#
# Requirements: bash (Git Bash on Windows), openssl, curl, a Docker CLI whose context runs Linux containers that can
# reach this machine on the KMIP and Vault ports, a built KeysGateway.Server.
#
# Environment (all optional): KG_E2E_HOST_IP, KG_E2E_IMAGE (Ceph, default quay.io/ceph/ceph:v19), KG_E2E_DOCKER,
# KG_E2E_KEEP, KG_E2E_ONLY (kmip or vault).
# Output: PASS/FAIL lines, the calls the Ceph gateway made (calls.txt) and last-run.txt; exit code 0 only if all passed.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
E2E_NAME=ceph-rgw
IMAGE="${KG_E2E_IMAGE:-quay.io/ceph/ceph:v19}"
E2E_TITLE="Ceph RGW SSE-KMS ($IMAGE)"
. "$SCRIPT_DIR/../common/e2e-lib.sh"
CEPH=kg-e2e-ceph; S3C=kg-e2e-ceph-s3; NET=kg-e2e-ceph-net
PYKMIP_IMAGE="${KG_E2E_PYKMIP_IMAGE:-kg-pykmip:e2e}"
S3_IMAGE="${KG_E2E_S3_IMAGE:-amazon/aws-cli:latest}"
CONTAINERS+=("$CEPH" "$S3C" kg-e2e-pykmip)
trap 'cleanup; "$DOCKER" network rm "$NET" >/dev/null 2>&1' EXIT
MARKER="kg-e2e-plaintext-marker"
ACCESS_KEY=AKIAE2EEXAMPLEKEY
SECRET_KEY=e2eExampleSecretKey1234567890abcdefghij

# ---------------------------------------------------------------------------------------------------------------
note "Setup: PKI, secrets, gateway configuration (work dir $WORK, host IP $HOST_IP, image $IMAGE)"
if ! "$DOCKER" image inspect "$PYKMIP_IMAGE" >/dev/null 2>&1; then
  "$DOCKER" build -t "$PYKMIP_IMAGE" -f "$(win "$SCRIPT_DIR/Dockerfile.pykmip")" "$(win "$SCRIPT_DIR")" >"$WORK/build.log" 2>&1 || { tail -5 "$WORK/build.log"; exit 1; }
fi
check "test PKI" make_pki rgw kmipadmin
check "pepper, development key and tokens" make_secrets rgw-token admin-token
# RGW only reads keys: Locate and Get (Read). The administrator creates and activates the key.
write_config '"ceph": { "Backend": "local", "MetadataStore": "primary" }' \
  '{ "Name": "rgw", "Namespace": "ceph", "SubjectCommonName": "rgw", "Permissions": [ "Read", "ReadMetadata", "Locate" ] },
   { "Name": "kmipadmin", "Namespace": "ceph", "SubjectCommonName": "kmipadmin", "Permissions": [ "DatabaseClient", "Lifecycle" ] }' \
  '{ "Path": "kv", "Namespace": "ceph", "WritePolicy": "Versioned" }' \
  '{ "Name": "rgw-vault", "Namespace": "ceph", "TokenHash": "'"$(cat "$WORK/rgw-token.hash")"'", "Permissions": [ "Read", "ReadMetadata", "Locate" ] },
   { "Name": "admin", "Namespace": "ceph", "TokenHash": "'"$(cat "$WORK/admin-token.hash")"'", "Permissions": [ "DatabaseClient" ] }'
set_log_level Debug
check "gateway starts (KMIP :$KMIP_PORT, Vault :$VAULT_PORT)" gateway_start

# Files the Ceph container needs: the CA, the client certificates, and the tokens.
mkdir -p "$WORK/kgdir" "$WORK/pki-admin"
cp "$WORK/ca.pem" "$WORK/rogue-ca.pem" "$WORK/rgw.pem" "$WORK/rgw.key" "$WORK/unknown.pem" "$WORK/unknown.key" "$WORK/kgdir/"
cp "$WORK/rgw-token" "$WORK/kgdir/vault-token"; cp "$WORK/badtoken" "$WORK/kgdir/vault-badtoken"
cp "$WORK/ca.pem" "$WORK/pki-admin/ca.pem"; cp "$WORK/kmipadmin.pem" "$WORK/pki-admin/client.pem"; cp "$WORK/kmipadmin.key" "$WORK/pki-admin/client.key"

# The two keys: a 32-byte AES key for each backend, created the way an administrator does it.
KMIP_KEYID=rgw-bucket-key
VAULT_KEYID=ceph/bucketkey
create_kmip_key() { # the files go in with docker cp: the Docker host may be remote, so a bind mount would not see them
  "$DOCKER" rm -f kg-e2e-pykmip >/dev/null 2>&1
  "$DOCKER" create --name kg-e2e-pykmip "$PYKMIP_IMAGE" "$HOST_IP" "$KMIP_PORT" /pki "kg-$KMIP_KEYID" >/dev/null &&
  "$DOCKER" cp "$(win "$WORK/pki-admin")" kg-e2e-pykmip:/pki >/dev/null &&
  "$DOCKER" start -a kg-e2e-pykmip
}
put_vault_key() { openssl rand -base64 32 > "$WORK/vaultkey"; vault_put admin-token "kv/data/$VAULT_KEYID" '{"data":{"key":"'"$(cat "$WORK/vaultkey")"'"}}'; }

# ---------------------------------------------------------------------------------------------------------------
note "Ceph: cluster and RADOS Gateway"
"$DOCKER" rm -f "$CEPH" "$S3C" >/dev/null 2>&1; "$DOCKER" network rm "$NET" >/dev/null 2>&1
check "network" "$DOCKER" network create "$NET"
check "Ceph container created" "$DOCKER" create --name "$CEPH" --network "$NET" -e ACCESS_KEY="$ACCESS_KEY" -e SECRET_KEY="$SECRET_KEY" -e DNS_NAME="$CEPH" --entrypoint sleep "$IMAGE" 7200
check "bootstrap script copied" "$DOCKER" cp "$(win "$SCRIPT_DIR/ceph-up.sh")" "$CEPH:/ceph-up.sh"
check "gateway files copied" "$DOCKER" cp "$(win "$WORK/kgdir")" "$CEPH:/etc/ceph/kg"
check "Ceph container started" "$DOCKER" start "$CEPH"
check "single-node cluster and RADOS Gateway are up" "$DOCKER" exec "$CEPH" sh /ceph-up.sh
"$DOCKER" exec "$CEPH" radosgw --version | sed 's/^/      /'
check "S3 client container" sh -c "'$DOCKER' create --name '$S3C' --network '$NET' --entrypoint sleep -e AWS_ACCESS_KEY_ID=$ACCESS_KEY -e AWS_SECRET_ACCESS_KEY=$SECRET_KEY -e AWS_DEFAULT_REGION=us-east-1  '$S3_IMAGE' 7200 >/dev/null && '$DOCKER' start '$S3C' >/dev/null"
s3() { "$DOCKER" exec "$S3C" aws --endpoint-url "http://$CEPH:8000" "$@"; }
s3c() { "$DOCKER" exec "$S3C" sh -c "$*"; }
ceph_sh() { "$DOCKER" exec "$CEPH" sh -c "$*"; }
check "phase scripts copied into the containers" sh -c "'$DOCKER' cp '$(win "$SCRIPT_DIR/s3-phase.sh")' '$S3C:/s3-phase.sh' && '$DOCKER' cp '$(win "$SCRIPT_DIR/raw-check.sh")' '$CEPH:/raw-check.sh'"
check "test files in the S3 client" s3c "printf '%s\n' '$MARKER-small' > /tmp/small.txt && yes '$MARKER-big' | head -c 12582912 > /tmp/big.bin"
check "the S3 endpoint answers with the user's credentials" s3 s3api list-buckets

# rgw_configure LINES...: the gateway's settings for the pass, then restart it and wait for the S3 endpoint (one docker exec).
rgw_configure() {
  { echo "[client.rgw.test]"; printf '%s\n' "$@"; } > "$WORK/rgw-extra.conf"
  "$DOCKER" cp "$(win "$WORK/rgw-extra.conf")" "$CEPH:/etc/ceph/rgw-extra.conf" >/dev/null &&
  ceph_sh 'chmod 600 /etc/ceph/kg/* && cat /etc/ceph/ceph.base /etc/ceph/rgw-extra.conf > /etc/ceph/ceph.conf && rgw-start; for i in $(seq 1 90); do curl -sf http://127.0.0.1:8000/ >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1'
}
rgw_restart() { ceph_sh 'rgw-start; for i in $(seq 1 90); do curl -sf http://127.0.0.1:8000/ >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1'; }
# register_lines: turn the PASS/FAIL lines a phase script printed into check results.
register_lines() {
  local line
  while IFS= read -r line; do
    case "$line" in
      PASS\ *) pass "${line#PASS }" ;;
      FAIL\ *) fail "${line#FAIL }" ;;
      INFO\ *) echo "      ${line#INFO }" ;;
      "") ;;
      *) echo "      $line" ;;
    esac
  done <<<"$1"
}
run_phase() { register_lines "$("$DOCKER" exec "$S3C" sh /s3-phase.sh "$1" "http://$CEPH:8000" "$2" "$3" 2>&1)"; }
run_raw() { register_lines "$("$DOCKER" exec "$CEPH" sh /raw-check.sh "$MARKER" 2>&1)"; }

# ---------------------------------------------------------------------------------------------------------------
run_pass() { # kmip|vault
  local kind="$1" B="e2e-$1" KEYID
  note "Ceph RGW with the $kind backend"
  if [ "$kind" = kmip ]; then
    KEYID="$KMIP_KEYID"
    check "key created and activated at the gateway (KMIP)" create_kmip_key
    check "RGW configured for the KMIP backend" rgw_configure "rgw_crypt_s3_kms_backend = kmip" "rgw_crypt_kmip_addr = $HOST_IP:$KMIP_PORT" \
      "rgw_crypt_kmip_ca_path = /etc/ceph/kg/ca.pem" "rgw_crypt_kmip_client_cert = /etc/ceph/kg/rgw.pem" "rgw_crypt_kmip_client_key = /etc/ceph/kg/rgw.key" \
      "rgw_crypt_kmip_kms_key_template = kg-\$keyid"
  else
    KEYID="$VAULT_KEYID"
    check "key written to the gateway (Vault KV v2)" put_vault_key
    check "RGW configured for the Vault backend (KV)" rgw_configure "rgw_crypt_s3_kms_backend = vault" "rgw_crypt_vault_auth = token" \
      "rgw_crypt_vault_token_file = /etc/ceph/kg/vault-token" "rgw_crypt_vault_addr = https://$HOST_IP:$VAULT_PORT" \
      "rgw_crypt_vault_secret_engine = kv" "rgw_crypt_vault_prefix = /v1/kv/data" "rgw_crypt_vault_ssl_cacert = /etc/ceph/kg/ca.pem" "rgw_crypt_vault_verify_ssl = true"
  fi

  run_phase write "$B" "$KEYID"
  run_raw

  note "Ceph RGW ($kind): RADOS Gateway restart"
  check "RADOS Gateway restarts and the S3 endpoint is back" rgw_restart
  run_phase read "$B" "$KEYID"

  note "Ceph RGW ($kind): gateway outage"
  check "gateway stops" gateway_stop
  run_phase readfail "$B" "$KEYID"
  check "gateway back" gateway_start
  run_phase read "$B" "$KEYID"

  note "Ceph RGW ($kind): wrong credential"
  if [ "$kind" = kmip ]; then
    check "RGW configured with a valid but unmapped client certificate" rgw_configure "rgw_crypt_s3_kms_backend = kmip" "rgw_crypt_kmip_addr = $HOST_IP:$KMIP_PORT" \
      "rgw_crypt_kmip_ca_path = /etc/ceph/kg/ca.pem" "rgw_crypt_kmip_client_cert = /etc/ceph/kg/unknown.pem" "rgw_crypt_kmip_client_key = /etc/ceph/kg/unknown.key" \
      "rgw_crypt_kmip_kms_key_template = kg-\$keyid"
    run_phase readfail "$B" "$KEYID"
    check "RGW configured with the right certificate again" rgw_configure "rgw_crypt_s3_kms_backend = kmip" "rgw_crypt_kmip_addr = $HOST_IP:$KMIP_PORT" \
      "rgw_crypt_kmip_ca_path = /etc/ceph/kg/ca.pem" "rgw_crypt_kmip_client_cert = /etc/ceph/kg/rgw.pem" "rgw_crypt_kmip_client_key = /etc/ceph/kg/rgw.key" \
      "rgw_crypt_kmip_kms_key_template = kg-\$keyid"
  else
    check "RGW configured with a wrong token" rgw_configure "rgw_crypt_s3_kms_backend = vault" "rgw_crypt_vault_auth = token" \
      "rgw_crypt_vault_token_file = /etc/ceph/kg/vault-badtoken" "rgw_crypt_vault_addr = https://$HOST_IP:$VAULT_PORT" \
      "rgw_crypt_vault_secret_engine = kv" "rgw_crypt_vault_prefix = /v1/kv/data" "rgw_crypt_vault_ssl_cacert = /etc/ceph/kg/ca.pem" "rgw_crypt_vault_verify_ssl = true"
    run_phase readfail "$B" "$KEYID"
    check "RGW configured with the right token again" rgw_configure "rgw_crypt_s3_kms_backend = vault" "rgw_crypt_vault_auth = token" \
      "rgw_crypt_vault_token_file = /etc/ceph/kg/vault-token" "rgw_crypt_vault_addr = https://$HOST_IP:$VAULT_PORT" \
      "rgw_crypt_vault_secret_engine = kv" "rgw_crypt_vault_prefix = /v1/kv/data" "rgw_crypt_vault_ssl_cacert = /etc/ceph/kg/ca.pem" "rgw_crypt_vault_verify_ssl = true"
  fi
  run_phase read "$B" "$KEYID"
}

[ "${KG_E2E_ONLY:-kmip}" = vault ] || run_pass kmip
[ "${KG_E2E_ONLY:-vault}" = kmip ] || run_pass vault

note "Calls the RADOS Gateway made (from the gateway log)"
{ echo "# Calls made by Ceph RGW against the gateway, $(date -u '+%Y-%m-%d')"
  echo "# KMIP operations (principal, operation, outcome)"; kmip_calls rgw
  echo; echo "# Vault requests (principal, method, path -> status)"; vault_calls rgw-vault
  echo; echo "# requests the gateway refused or has no endpoint for"; vault_refusals; } > "$WORK/calls.txt"
sed 's/^/      /' "$WORK/calls.txt"; cp "$WORK/calls.txt" "$SCRIPT_DIR/calls.txt"

note "Gateway log hygiene"
check "gateway log contains no token, pepper or development key" scan_log rgw-token admin-token vaultkey
finish
