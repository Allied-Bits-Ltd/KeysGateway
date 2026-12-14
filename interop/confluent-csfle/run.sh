#!/bin/bash
# Confluent CSFLE interop run against the gateway's Transit engine. Test tool only. Works with a local or a remote
# Docker engine (DOCKER_CONTEXT): nothing is read from the Docker host's file system.
#
# Usage:
#   run.sh up      starts a single-node Kafka broker on the network kg-csfle
#   run.sh test    runs csfle_interop.py in the client container (register, produce, consume)
#   run.sh down    removes the container and the network that "up" created
#
# Environment for "test":
#   KG_VAULT_ADDR   gateway URL reachable from containers, e.g. https://<host-ip>:8200 (the IP must be in the
#                   gateway certificate's subject alternative names)
#   KG_CA_FILE      PEM file of the CA that issued the gateway certificate (streamed into the client container)
#   VAULT_TOKEN     token for the client: Encrypt and Decrypt on the Transit mount
#   KG_IMAGE        client image (default kg-csfle-client:2.16.2, built from the Dockerfile here)
#
# The token is passed to the container by name (-e VAULT_TOKEN), never on a command line.
set -euo pipefail

image=${KG_IMAGE:-kg-csfle-client:2.16.2}
kafka_image=apache/kafka:4.4.0@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f
mount=transit
key=csfle
export MSYS_NO_PATHCONV=1

step() { printf '%-18s %-4s %s\n' "$1" "$2" "${3:-}"; }

run_up() {
  docker network create kg-csfle >/dev/null
  docker run -d --name kg-csfle-kafka --network kg-csfle \
    -e KAFKA_NODE_ID=1 -e KAFKA_PROCESS_ROLES=broker,controller \
    -e KAFKA_LISTENERS=PLAINTEXT://:9092,CONTROLLER://:9093 \
    -e KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://kg-csfle-kafka:9092 \
    -e KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER \
    -e KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT \
    -e KAFKA_CONTROLLER_QUORUM_VOTERS=1@kg-csfle-kafka:9093 \
    -e KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1 -e KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=1 \
    -e KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=1 -e KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS=0 \
    "$kafka_image" >/dev/null
  for i in $(seq 1 60); do
    docker run --rm --network kg-csfle --entrypoint python "$image" -I -c \
      'from confluent_kafka.admin import AdminClient; AdminClient({"bootstrap.servers": "kg-csfle-kafka:9092"}).list_topics(timeout=5)' \
      >/dev/null 2>&1 && break
    if [ "$i" = 60 ]; then docker logs kg-csfle-kafka 2>&1 | tail -20; step up FAIL "Kafka did not start"; exit 1; fi
    sleep 2
  done
  step up ok "Kafka is ready"
}

run_test() {
  : "${KG_VAULT_ADDR:?KG_VAULT_ADDR must be set}"
  : "${KG_CA_FILE:?KG_CA_FILE must be set}"
  : "${VAULT_TOKEN:?VAULT_TOKEN must be set}"
  export VAULT_TOKEN
  docker run --rm -i --network kg-csfle -e VAULT_TOKEN -e KG_KAFKA=kg-csfle-kafka:9092 \
    -e KG_KMS_KEY_ID="$KG_VAULT_ADDR/$mount/keys/$key" -e KG_TOPIC=kg-csfle --entrypoint sh "$image" \
    -c 'cat > /tmp/gateway-ca.pem && VAULT_CACERT=/tmp/gateway-ca.pem exec python -I /app/csfle_interop.py' \
    < "$KG_CA_FILE"
}

run_down() {
  docker rm -f -v kg-csfle-kafka >/dev/null 2>&1 || true
  docker network rm kg-csfle >/dev/null 2>&1 || true
}

case "${1:-}" in
  up) run_up ;;
  test) run_test ;;
  down) run_down ;;
  *) echo "usage: $0 up|test|down" >&2; exit 2 ;;
esac
