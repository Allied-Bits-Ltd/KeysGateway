#!/bin/bash
# Kubernetes KMS v2 interop run against the gateway's Transit engine, with the vault-kubernetes-kms plugin. Test tool
# only. Run it on the Docker host (kind needs local paths there).
#
# Usage:
#   run.sh grpc            the plugin in a container; kmscheck drives its gRPC socket (Status, Encrypt, Decrypt)
#   run.sh kind            a kind cluster with the plugin as a static pod: Secrets, etcd, rotation, replace
#   run.sh down            removes what grpc and kind created (containers, volume, cluster)
#
# Environment:
#   KG_VAULT_ADDR    gateway URL reachable from containers, e.g. https://<host-ip>:8200 (the IP must be in the
#                    gateway certificate's subject alternative names)
#   KG_CA_FILE       PEM file of the CA that issued the gateway certificate
#   VAULT_KMS_TOKEN  token for the plugin: Encrypt, Decrypt and ReadMetadata on the Transit mount
#   KG_ADMIN_TOKEN   (kind only) token allowed to rotate the key (Lifecycle)
#   KG_IMAGE         plugin image (default kg-vault-kubernetes-kms:v1.4.0, built from the Dockerfile here)
#   KIND             kind executable (default kind)
#
# Tokens are read from the environment only. For the static pod, the plugin token goes into a manifest that is
# written at run time to a private temporary file, copied into the node and deleted; it is never part of a committed
# file. Plaintexts and ciphertexts are never printed: only lengths, key IDs and the storage format headers.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
image=${KG_IMAGE:-kg-vault-kubernetes-kms:v1.4.0}
kind=${KIND:-kind}
cluster=kg-kms
node=$cluster-control-plane
mount=transit
key=kms

step() { printf '%-28s %-4s %s\n' "$1" "$2" "${3:-}"; }
fail() { step "$1" FAIL "${2:-}"; exit 1; }

need_env() {
  : "${KG_VAULT_ADDR:?KG_VAULT_ADDR must be set}"
  : "${KG_CA_FILE:?KG_CA_FILE must be set}"
  : "${VAULT_KMS_TOKEN:?VAULT_KMS_TOKEN must be set}"
  export VAULT_KMS_TOKEN
}

plugin_args=(
  "-vault-address=${KG_VAULT_ADDR:-}"
  -auth-method=token
  "-transit-mount=$mount"
  "-transit-key=$key"
  -socket=unix:///opt/kms/vaultkms.socket
  -force-socket-overwrite
  -disable-v1
)

# --- Step 2: the plugin's gRPC socket, without Kubernetes -------------------------------------------------------
run_grpc() {
  need_env
  # After a failure remove the container and the volume this run made (they are left in place after a success).
  trap 'rc=$?; if [ "$rc" != 0 ]; then docker rm -f -v kg-kms-plugin >/dev/null 2>&1 || true; docker volume rm kg-kms-sock >/dev/null 2>&1 || true; fi' EXIT
  docker volume create kg-kms-sock >/dev/null
  # The token is passed by name (-e VAULT_KMS_TOKEN), so its value is not on a command line.
  docker create --name kg-kms-plugin -e VAULT_KMS_TOKEN -v kg-kms-sock:/opt/kms "$image" \
    "${plugin_args[@]}" -vault-ca-cert=/gateway-ca.pem >/dev/null
  docker cp "$KG_CA_FILE" kg-kms-plugin:/gateway-ca.pem >/dev/null
  docker start kg-kms-plugin >/dev/null
  local check=(docker run --rm -v kg-kms-sock:/opt/kms --entrypoint /kmscheck "$image")
  for i in $(seq 1 30); do
    "${check[@]}" >/dev/null 2>&1 && break
    if [ "$i" = 30 ] || ! docker inspect -f '{{.State.Running}}' kg-kms-plugin | grep -q true; then
      docker logs kg-kms-plugin 2>&1 | tail -20
      fail grpc "the plugin did not answer"
    fi
    sleep 2
  done
  "${check[@]}" -expect-key-id "${1:-1}" || fail grpc "kmscheck failed"
  step grpc ok "plugin answered over its socket"
}

# --- Step 3: kind ---------------------------------------------------------------------------------------------
k() { docker exec -i "$node" kubectl --kubeconfig=/etc/kubernetes/admin.conf "$@"; }

etcd_get() {
  k -n kube-system exec "etcd-$node" -- etcdctl --endpoints=https://127.0.0.1:2379 \
    --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key \
    --cacert=/etc/kubernetes/pki/etcd/ca.crt get "$1" --print-value-only
}

# Prints the storage header of a Secret in etcd and, for KMS v2 values, the key version of the encrypted DEK source.
etcd_check() {
  local name=$1 want=$2 value header dekver
  # The value holds a test Secret in clear (when encryption is off): keep the file in the run's private directory.
  value=$(mktemp "$work/etcd.XXXXXX"); etcd_get "/registry/secrets/default/$name" > "$value"
  header=$(head -c 40 "$value" | tr -c '[:print:]' '.')
  dekver=$(grep -a -o 'vault:v[0-9]*:' "$value" | head -1 | sed 's/vault:v\([0-9]*\):/\1/' || true)
  local plain_found=0
  if [ -n "${3:-}" ] && grep -a -q -F "$3" "$value"; then plain_found=1; fi
  rm -f "$value"
  case "$want" in
    kms:*)
      [[ $header == k8s:enc:kms:v2:vault-kubernetes-kms:* ]] && [ "$dekver" = "${want#kms:}" ] && [ $plain_found = 0 ] \
        && step "etcd $name" ok "header k8s:enc:kms:v2:vault-kubernetes-kms:, DEK source key version $dekver, plaintext absent" \
        || fail "etcd $name" "header ${header:0:36}, DEK source key version ${dekver:-none}, plaintext present=$plain_found"
      ;;
    plain)
      [[ $header != k8s:enc:* ]] && step "etcd $name" ok "not encrypted (written before encryption was enabled)" \
        || fail "etcd $name" "header ${header:0:36}"
      ;;
  esac
}

read_back() {
  local name=$1 want=$2 got
  got=$(k get secret "$name" -n default -o jsonpath='{.data.value}' | base64 -d)
  [ "$got" = "$want" ] && step "read $name" ok "value matches ($(printf %s "$got" | wc -c) bytes)" \
    || fail "read $name" "value differs"
}

kmscheck_node() { docker exec "$node" /usr/local/bin/kmscheck -expect-key-id "$1"; }

run_kind() {
  need_env
  : "${KG_ADMIN_TOKEN:?KG_ADMIN_TOKEN must be set}"
  work=$(mktemp -d)
  # Whatever the way out, remove the private directory; after a failure also the cluster and the container this run made.
  trap 'rc=$?; rm -rf "$work"; if [ "$rc" != 0 ]; then docker rm -f -v kg-kms-extract >/dev/null 2>&1 || true; "$kind" delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi' EXIT
  "$kind" create cluster --name "$cluster" --config "$here/kind-config.yaml" --wait 120s
  "$kind" load docker-image "$image" --name "$cluster"

  # kmscheck, from the plugin image, into the node (it talks to the static pod's socket there).
  docker create --name kg-kms-extract "$image" >/dev/null
  docker cp kg-kms-extract:/kmscheck "$work/kmscheck" >/dev/null
  docker rm kg-kms-extract >/dev/null
  docker cp "$work/kmscheck" "$node:/usr/local/bin/kmscheck" >/dev/null
  docker cp "$KG_CA_FILE" "$node:/etc/kubernetes/kms/gateway-ca.pem" >/dev/null
  docker cp "$here/encryption-config.yaml" "$node:/etc/kubernetes/kms/encryption-config.yaml" >/dev/null

  # A Secret written before encryption is enabled.
  local before after
  before=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
  after=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
  k create secret generic kg-before -n default --from-literal=value="$before" >/dev/null

  # The plugin as a static pod. The manifest carries the token, so it is written to a private file and deleted.
  # The token goes into a single-quoted YAML scalar, where only a single quote needs escaping (by doubling it).
  local token_yaml=${VAULT_KMS_TOKEN//\'/\'\'}
  ( umask 077
    { cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: vault-kubernetes-kms
  namespace: kube-system
spec:
  priorityClassName: system-node-critical
  hostNetwork: true
  containers:
    - name: vault-kubernetes-kms
      image: docker.io/library/$image
      imagePullPolicy: Never
      args:
EOF
      for a in "${plugin_args[@]}" -vault-ca-cert=/etc/kubernetes/kms/gateway-ca.pem; do printf '        - "%s"\n' "$a"; done
      cat <<EOF
      env:
        - name: VAULT_KMS_TOKEN
          value: '$token_yaml'
      volumeMounts:
        - { name: kms-config, mountPath: /etc/kubernetes/kms, readOnly: true }
        - { name: kms-socket, mountPath: /opt/kms }
  volumes:
    - { name: kms-config, hostPath: { path: /etc/kubernetes/kms, type: Directory } }
    - { name: kms-socket, hostPath: { path: /opt/kms, type: DirectoryOrCreate } }
EOF
    } > "$work/vault-kubernetes-kms.yaml" )
  docker cp "$work/vault-kubernetes-kms.yaml" "$node:/etc/kubernetes/manifests/vault-kubernetes-kms.yaml" >/dev/null
  rm -f "$work/vault-kubernetes-kms.yaml"
  for i in $(seq 1 60); do
    kmscheck_node 1 >/dev/null 2>&1 && break
    [ "$i" = 60 ] && fail "plugin static pod" "no answer on /opt/kms/vaultkms.socket"
    sleep 2
  done
  step "plugin static pod" ok "socket answers"
  kmscheck_node 1

  # Enable encryption at rest: the API server restarts with the encryption configuration.
  docker exec "$node" sed -i \
    's#^    - kube-apiserver$#    - kube-apiserver\n    - --encryption-provider-config=/etc/kubernetes/kms/encryption-config.yaml#' \
    /etc/kubernetes/manifests/kube-apiserver.yaml
  for i in $(seq 1 90); do
    [ "$(k get --raw /readyz/kms-providers 2>/dev/null || true)" = ok ] && break
    [ "$i" = 90 ] && fail "encryption enabled" "/readyz/kms-providers not ok"
    sleep 2
  done
  step "encryption enabled" ok "/readyz/kms-providers ok"

  k create secret generic kg-secret -n default --from-literal=value="$after" >/dev/null
  step "create kg-secret" ok
  read_back kg-secret "$after"
  etcd_check kg-secret kms:1 "$after"
  etcd_check kg-before plain
  read_back kg-before "$before"

  # Rotate the key on the gateway; the plugin reports the new key ID, and kube-apiserver picks it up on its next
  # status poll and encrypts new writes with a new DEK seed.
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$KG_CA_FILE" -X POST \
    -H "X-Vault-Token: $KG_ADMIN_TOKEN" "$KG_VAULT_ADDR/v1/$mount/keys/$key/rotate")
  [ "$code" = 200 ] && step rotate ok "POST $mount/keys/$key/rotate -> $code" || fail rotate "HTTP $code"
  kmscheck_node 2
  read_back kg-secret "$after"
  k create secret generic kg-probe -n default --from-literal=value=probe >/dev/null
  for i in $(seq 1 90); do
    k annotate secret kg-probe -n default --overwrite kg/probe="$i" >/dev/null
    etcd_get /registry/secrets/default/kg-probe | grep -a -q 'vault:v2:' && break
    [ "$i" = 90 ] && fail "apiserver key_id 2" "new writes still use the old DEK"
    sleep 2
  done
  step "apiserver key_id 2" ok "new writes use a DEK seed wrapped with key version 2"

  k get secrets -A -o json | k replace -f - >/dev/null
  step "replace all secrets" ok "kubectl get secrets -A -o json | kubectl replace -f -"
  etcd_check kg-secret kms:2 "$after"
  etcd_check kg-before kms:2 "$before"
  read_back kg-secret "$after"
  read_back kg-before "$before"
  k delete secret kg-probe -n default >/dev/null
  step kind ok "all steps passed"
}

run_down() {
  docker rm -f -v kg-kms-plugin kg-kms-extract >/dev/null 2>&1 || true
  docker volume rm kg-kms-sock >/dev/null 2>&1 || true
  "$kind" delete cluster --name "$cluster" 2>/dev/null || true
}

case "${1:-}" in
  grpc) run_grpc "${2:-1}" ;;
  kind) run_kind ;;
  down) run_down ;;
  *) echo "usage: $0 grpc|kind|down" >&2; exit 2 ;;
esac
