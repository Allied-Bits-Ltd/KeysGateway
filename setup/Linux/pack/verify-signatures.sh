#!/bin/bash
# Verifies the signatures of signed KeysGateway release files against the release public key. Needs no root.
#   verify-signatures.sh <dir> <public key (.asc)>
# Every .rpm must pass rpm -K with "digests signatures OK"; every other file (not .asc) needs <file>.asc that
# gpg --verify accepts. Exit 0 when all are valid.
set -eu

if [ $# -ne 2 ]; then
    echo "usage: verify-signatures.sh <dir> <public key>" >&2
    exit 2
fi
dir=$1
key=$2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --import "$key"
# rpm keeps its keys in a private database here, so the system's keys play no part.
rpm_defines=(--define "_dbpath $work/rpmdb" --define "_keyring rpmdb")
mkdir "$work/rpmdb"
rpmkeys "${rpm_defines[@]}" --import "$key"

failures=0
count=0
for f in "$dir"/*; do
    [ -f "$f" ] || continue
    case "$f" in
        *.asc) continue ;;
        *.rpm)
            count=$((count + 1))
            result=$(rpmkeys "${rpm_defines[@]}" -K "$f" 2>&1 || true)
            echo "$result"
            if printf '%s' "$result" | grep -q 'digests signatures OK$'; then
                echo "ok: $(basename "$f")"
            else
                echo "FAIL: $(basename "$f"): the rpm signature is missing or invalid"
                failures=$((failures + 1))
            fi
            ;;
        *)
            count=$((count + 1))
            if [ -f "$f.asc" ] && gpg --batch --verify "$f.asc" "$f"; then
                echo "ok: $(basename "$f").asc"
            else
                echo "FAIL: $(basename "$f"): no valid signature $(basename "$f").asc"
                failures=$((failures + 1))
            fi
            ;;
    esac
done
if [ "$count" -eq 0 ]; then
    echo "FAIL: nothing to verify in $dir"
    exit 1
fi
if [ "$failures" -ne 0 ]; then
    echo "SIGNATURES INVALID: $failures file(s)"
    exit 1
fi
echo "SIGNATURES VALID: $count file(s)"
