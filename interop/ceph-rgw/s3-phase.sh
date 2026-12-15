#!/bin/sh
# Runs INSIDE the S3 client container (amazon/aws-cli): one phase of the SSE-KMS test per call, so that the test needs one
# `docker exec` per phase instead of one per check (the Docker host can be remote and slow).
# Usage: s3-phase.sh PHASE ENDPOINT BUCKET KEYID
# Each line printed is "PASS name" or "FAIL name :: detail"; the caller turns them into check results.
#
#   write      bucket, unencrypted control object, SSE-KMS object, head, read back, multipart upload and read back,
#              and a write with an unknown key id (must be refused)
#   read       the SSE-KMS object and the multipart object read back unchanged
#   readfail   the SSE-KMS object cannot be read; the unencrypted object still can
set -u
PHASE="$1"; EP="$2"; B="$3"; K="$4"
aws_() { aws --endpoint-url "$EP" "$@"; }
ok() { echo "PASS $1"; }
bad() { echo "FAIL $1 :: $(printf '%s' "$2" | tr '\n' ' ' | cut -c1-300)"; }
# t NAME CMD...: the command must succeed
t() { n="$1"; shift; if out="$("$@" 2>&1)"; then ok "$n"; else bad "$n" "$out"; fi; }
# tf NAME CMD...: the command must fail; the error text is shown
tf() { n="$1"; shift; if out="$("$@" 2>&1)"; then bad "$n (unexpectedly succeeded)" "$out"; else ok "$n"; echo "INFO $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"; fi; }
same() { [ "$(md5sum < "$1")" = "$(md5sum < "$2")" ]; }
get_same() { aws_ s3api get-object --bucket "$B" --key "$1" "/tmp/out-$1" >/dev/null && same "/tmp/out-$1" "$2"; }
head_has() { aws_ s3api head-object --bucket "$B" --key obj-kms | grep -q "$1"; }
multipart_same() { aws_ s3 cp "s3://$B/big-kms" /tmp/big.out >/dev/null && same /tmp/big.out /tmp/big.bin; }
sse=--server-side-encryption

case "$PHASE" in
  write)
    t "bucket created" aws_ s3api create-bucket --bucket "$B"
    t "unencrypted control object" aws_ s3api put-object --bucket "$B" --key obj-plain --body /tmp/small.txt
    t "SSE-KMS object written (key $K)" aws_ s3api put-object --bucket "$B" --key obj-kms --body /tmp/small.txt $sse aws:kms --ssekms-key-id "$K"
    t "object reports SSE aws:kms" head_has aws:kms
    t "object reports the key id" head_has "$K"
    t "SSE-KMS object reads back unchanged" get_same obj-kms /tmp/small.txt
    t "multipart SSE-KMS upload (12 MB, aws s3 cp)" aws_ s3 cp /tmp/big.bin "s3://$B/big-kms" --sse aws:kms --sse-kms-key-id "$K"
    t "multipart object reads back unchanged" multipart_same
    tf "unknown key id: the write is refused" aws_ s3api put-object --bucket "$B" --key obj-nokey --body /tmp/small.txt $sse aws:kms --ssekms-key-id no-such-key
    ;;
  read)
    t "SSE-KMS object reads back unchanged" get_same obj-kms /tmp/small.txt
    t "multipart object reads back unchanged" multipart_same
    ;;
  readfail)
    tf "the SSE-KMS object cannot be read" get_same obj-kms /tmp/small.txt
    t "the unencrypted object is still readable" get_same obj-plain /tmp/small.txt
    ;;
  *) echo "FAIL unknown phase $PHASE"; exit 2 ;;
esac
