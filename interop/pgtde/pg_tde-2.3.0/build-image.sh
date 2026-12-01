#!/usr/bin/env bash
# Builds the pg_tde 2.3.0 test image (see Dockerfile). Test tool only.
#
# The Docker context is assembled in a temporary directory from a local clone of the public pg_tde repository with
# `git archive` (tag 2.3.0 and the libkmip submodule commit it pins), so no third-party code is copied into this
# repository. core.autocrlf is switched off for the archive: on Windows it would turn the build scripts' line endings
# into CRLF.
#
# Environment:
#   KG_PGTDE_SRC   required: a pg_tde clone with tag 2.3.0 and its libkmip submodule checked out
#   KG_E2E_DOCKER  docker CLI (default: docker, or %LOCALAPPDATA%/Programs/docker-cli/docker.exe)
#   KG_PGTDE_TAG   image tag (default kg-pgtde:18.7-pgtde2.3.0)

set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="${KG_PGTDE_SRC:?set KG_PGTDE_SRC to a pg_tde clone with tag 2.3.0}"
TAG="${KG_PGTDE_TAG:-kg-pgtde:18.7-pgtde2.3.0}"
EXPECTED_COMMIT=5dd7a9e4e3599d88546f5de67ff0f4ef3fe51a9a
DOCKER="${KG_E2E_DOCKER:-docker}"
if ! command -v "$DOCKER" >/dev/null 2>&1 && [ -x "${LOCALAPPDATA:-}/Programs/docker-cli/docker.exe" ]; then
  DOCKER="$LOCALAPPDATA/Programs/docker-cli/docker.exe"
fi

commit="$(git -C "$SRC" rev-parse '2.3.0^{commit}')"
[ "$commit" = "$EXPECTED_COMMIT" ] || { echo "tag 2.3.0 is $commit, expected $EXPECTED_COMMIT" >&2; exit 2; }
kmip_commit="$(git -C "$SRC" ls-tree 2.3.0 subprojects/libkmip | awk '{print $3}')"

CTX="$(mktemp -d "${TMPDIR:-/tmp}/kg-pgtde-ctx.XXXXXX")"
trap 'rm -rf "$CTX"' EXIT
mkdir -p "$CTX/pg_tde"
git -c core.autocrlf=false -C "$SRC" archive --format=tar 2.3.0 | tar -x -C "$CTX/pg_tde"
mkdir -p "$CTX/pg_tde/subprojects/libkmip"
git -c core.autocrlf=false -C "$SRC/subprojects/libkmip" archive --format=tar "$kmip_commit" | tar -x -C "$CTX/pg_tde/subprojects/libkmip"
rm -rf "$CTX/pg_tde/documentation"
cp "$HERE/Dockerfile" "$CTX/"

echo "Building $TAG from pg_tde $commit (libkmip $kmip_commit)"
if command -v cygpath >/dev/null 2>&1; then CTX_ARG="$(cygpath -m "$CTX")"; else CTX_ARG="$CTX"; fi
MSYS_NO_PATHCONV=1 "$DOCKER" build -t "$TAG" "$CTX_ARG"
MSYS_NO_PATHCONV=1 "$DOCKER" run --rm --entrypoint sh "$TAG" -c \
  "grep default_version /usr/pgsql-18/share/extension/pg_tde.control; ls /usr/pgsql-18/share/extension/pg_tde--2.2--2.3.sql"
