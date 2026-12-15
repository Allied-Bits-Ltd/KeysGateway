#!/bin/sh
# Runs INSIDE the Ceph container: do the raw RADOS objects of the test objects contain the plaintext marker?
# Usage: raw-check.sh MARKER   Prints "PASS name" or "FAIL name :: detail" lines.
M="$1"; POOL=default.rgw.buckets.data
has_marker() { # S3 key: success if any raw object of the key contains the marker
  for o in $(rados -p "$POOL" ls | grep -F -e "$1"); do
    rados -p "$POOL" get "$o" /tmp/raw.obj 2>/dev/null && grep -q "$M" /tmp/raw.obj && return 0
  done
  return 1
}
count() { rados -p "$POOL" ls | grep -c -F -e "$1"; }
for k in obj-kms big-kms; do
  n="$(count "$k")"
  if [ "$n" -lt 1 ]; then echo "FAIL no plaintext in the raw RADOS objects of $k :: no raw object found"
  elif has_marker "$k"; then echo "FAIL no plaintext in the raw RADOS objects of $k :: marker found"
  else echo "PASS no plaintext in the raw RADOS objects of $k ($n objects)"; fi
done
if has_marker obj-plain; then echo "PASS plaintext visible in the unencrypted control object (the raw check works)"
else echo "FAIL plaintext visible in the unencrypted control object (the raw check works) :: marker not found"; fi
