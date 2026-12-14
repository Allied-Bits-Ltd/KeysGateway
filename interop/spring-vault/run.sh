#!/bin/bash
# Runs the Spring Vault interop tool in its container. Test tool only.
#
# Usage: KG_VAULT_TOKEN=<token> interop/spring-vault/run.sh <transit|renew> <gateway|openbao|vault> <addr> [<ca.pem>]
#
# The token is passed to the container through the environment (docker run -e KG_VAULT_TOKEN), never on a command
# line. The CA certificate, if given, is streamed in on stdin, so it also works with a remote Docker engine
# (DOCKER_CONTEXT). <addr> must be reachable from the container: use the host's LAN address, not 127.0.0.1, and put
# that address in the gateway certificate's subject alternative names.
set -euo pipefail
scenario=${1:?scenario}; target=${2:?target}; addr=${3:?addr}; ca=${4:-}
image=${KG_SPRING_VAULT_IMAGE:-kg-spring-vault-interop:1}
docker=${DOCKER:-docker}
: "${KG_VAULT_TOKEN:?KG_VAULT_TOKEN must be set}"
export KG_VAULT_TOKEN
args=(--scenario "$scenario" --target "$target" --addr "$addr")
if [ -n "$ca" ]; then
  MSYS_NO_PATHCONV=1 "$docker" run --rm -i -e KG_VAULT_TOKEN --entrypoint sh "$image" \
    -c 'cat > /tmp/ca.pem && exec java -cp "target/classes:target/dependency/*" keysgateway.interop.SpringVaultInterop "$@" --cacert /tmp/ca.pem' \
    sh "${args[@]}" < "$ca"
else
  MSYS_NO_PATHCONV=1 "$docker" run --rm -e KG_VAULT_TOKEN "$image" "${args[@]}"
fi
