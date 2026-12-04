#!/bin/sh
# Starts KeysGateway with the configuration in the config folder next to this file. Works from any directory;
# the server replaces this shell, so its exit code and signals are passed through. Extra arguments go to the server.
self=$(readlink -f "$0" 2>/dev/null || printf '%s' "$0")
dir=$(cd "$(dirname "$self")" && pwd)
exec "$dir/KeysGateway.Server" --contentRoot "$dir/config" "$@"
