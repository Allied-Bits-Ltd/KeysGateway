#!/bin/bash
# linux-host-test.sh: tests the Linux package, install.sh and uninstall.sh on a real systemd host (not a container),
# where LoadCredential=, systemd-run and the unit's sandbox work as on a production machine. Started by
# setup/test/run-linux-host-test.ps1, or by hand:
#
#   linux-host-test.sh <installer N .tar.gz> <installer N+1 .tar.gz>
#
# <installer> is keysgateway-<version>-linux-<arch>-installer.tar.gz; N+1 must have a higher version (a build made with
# -VersionOverride). Run it as a user with passwordless sudo (sudo -n), or as root.
#
# NON-DESTRUCTIVE BY DESIGN. The test refuses to run inside a container, without sudo -n, or when anything of
# KeysGateway is on the host already: the package, the keysgateway user or group, /etc/keysgateway,
# /var/lib/keysgateway, the unit or its drop-ins, the install log, or a listener on the test ports. It only creates
# those (through install.sh) and its own temporary directories, and a trap removes all of it at the end, also after a
# failure or Ctrl+C: the package (purged), /etc/keysgateway, /var/lib/keysgateway, the drop-ins, the keysgateway user
# and group, /var/log/keysgateway-install.log and the temporary directories, followed by a daemon-reload. Whatever
# could not be removed is listed. The journal entries of the run stay (they hold no secret: check 5).
#
# The configuration is a Development one (development protector, SQLite metadata store), written by the server's own
# "config init" from the package (unpacked into a temporary directory): Vault API over TLS with a test CA on port
# 18200, health on 127.0.0.1:18201, no KMIP. Test ports are used so that nothing on the default ports is disturbed.
#
# LICENSE KEY: LICENSE_KEY_FILE names a license key signed for this build (LICENSE_KEY_TYPE: internal, the default, or
# public). With it the installation uses that license and key (stored as license.key, root:keysgateway 0640; the
# service logs event 7300; an upgrade keeps it); without it the installation uses the noncommercial license and the
# cases that need a valid key are reported as SKIPPED. The refusals (a corrupted installed key on --upgrade, renaming to
# license.key.old) run always. The key text is checked like the other secrets (check 5).
#
# Prints "PASS"/"FAIL" (and "NOT VERIFIED" where the host cannot show it) per check and a summary; exits 0 when no check
# failed.
set -uo pipefail

if [ $# -ne 2 ]; then
    echo "usage: linux-host-test.sh <installer N .tar.gz> <installer N+1 .tar.gz>" >&2
    exit 2
fi
tar_n=$(realpath -e "$1") || { echo "not found: $1" >&2; exit 2; }
tar_n1=$(realpath -e "$2") || { echo "not found: $2" >&2; exit 2; }

readonly vault_port=18200
readonly health_port=18201
readonly config=/etc/keysgateway/appsettings.json
readonly pepper_target=/etc/keysgateway/secrets/token-pepper
readonly devenv=/etc/keysgateway/secrets/development.env
readonly data_dir=/var/lib/keysgateway
readonly dropins=/etc/systemd/system/keysgateway.service.d
readonly install_log=/var/log/keysgateway-install.log
readonly unit=keysgateway.service
readonly public_name=kms.us-east-1.amazonaws.com
readonly license_key=/etc/keysgateway/license.key
readonly license_key_old=/etc/keysgateway/license.key.old
key_source=${LICENSE_KEY_FILE-}
key_type=${LICENSE_KEY_TYPE:-internal}
case "$key_type" in internal | public) ;; *) echo "LICENSE_KEY_TYPE must be internal or public" >&2; exit 2 ;; esac
if [ -n "$key_source" ] && [ ! -f "$key_source" ]; then echo "LICENSE_KEY_FILE names $key_source, which does not exist" >&2; exit 2; fi

passed=0
failed=0
unverified=0
failures=()

section() { printf '\n=== %s\n' "$*"; }
pass() { passed=$((passed + 1)); printf 'PASS %s\n' "$1"; }
fail() {
    failed=$((failed + 1))
    failures+=("$1")
    printf 'FAIL %s\n' "$1"
    if [ -n "${2-}" ]; then printf '%s\n' "$2" | tail -n 40 | sed 's/^/     | /'; fi
}
not_verified() { unverified=$((unverified + 1)); printf 'NOT VERIFIED %s\n' "$1"; }
skipped=0
skip() { skipped=$((skipped + 1)); printf 'SKIPPED %s (LICENSE_KEY_FILE is not set)\n' "$1"; }
# check <name> <command...>: passes when the command succeeds.
check() {
    local name=$1 out
    shift
    if out=$("$@" 2>&1); then pass "$name"; else fail "$name" "$out"; fi
}
# run_cmd <command...>: runs it, shows the output, keeps it in $out and the exit code in $rc.
run_cmd() {
    rc=0
    out=$("$@" 2>&1) || rc=$?
    printf '%s\n' "$out" | sed 's/^/     > /'
}
expect_rc() {
    if [ "$rc" -eq "$2" ]; then pass "$1 (exit $rc)"; else fail "$1 (exit $rc, expected $2)" "$out"; fi
}

S() { sudo -n "$@"; }
state() { systemctl is-active "$unit" 2> /dev/null || true; }
main_pid() { systemctl show -p MainPID --value "$unit" 2> /dev/null; }
sha() { S sha256sum "$1" | awk '{ print $1 }'; }
health_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:$health_port/health/$1" || true; }
# wait_health <live|ready> [seconds]
wait_health() {
    local i
    for ((i = 0; i < ${2:-60}; i++)); do
        [ "$(health_code "$1")" = 200 ] && return 0
        sleep 1
    done
    return 1
}
package_status() { dpkg-query -W -f='${db:Status-Status}' keysgateway 2> /dev/null || true; }
installed_version() {
    if [ "$kind" = deb ]; then
        [ "$(package_status)" = installed ] && dpkg-query -W -f='${Version}' keysgateway
    else
        # rpm -q prints "package keysgateway is not installed" to standard output when it is not installed.
        local v
        v=$(rpm -q --qf '%{VERSION}-%{RELEASE}' keysgateway 2> /dev/null) && printf '%s' "$v"
    fi
    return 0
}
# unit_run <systemd-run arguments...>: runs a transient unit as the wrapper does without a terminal (systemd writes
# the output into files; no --pipe, which SELinux may refuse) and prints its output; returns the unit's exit code.
unit_run() {
    local d urc=0
    d=$(S mktemp -d /run/kghost-unit.XXXXXX) || return 1
    S systemd-run --quiet --wait --collect -p StandardInput=null -p "StandardOutput=file:$d/stdout" \
        -p "StandardError=file:$d/stderr" "$@" || urc=$?
    S cat "$d/stdout" "$d/stderr" 2> /dev/null
    S rm -rf -- "$d"
    return "$urc"
}

# ------------------------------------------------------------------------------------------------ preconditions

section "preconditions"
if [ "$(id -u)" -ne 0 ] && ! sudo -n true 2> /dev/null; then
    echo "linux-host-test.sh needs root or passwordless sudo (sudo -n)" >&2
    exit 2
fi
if systemd-detect-virt --container --quiet 2> /dev/null || [ -e /.dockerenv ] || [ -e /run/.containerenv ]; then
    echo "linux-host-test.sh tests a real host; it refuses to run in a container (use run-linux-tests.ps1 there)" >&2
    exit 2
fi
if [ ! -d /run/systemd/system ]; then
    echo "linux-host-test.sh needs a host booted with systemd" >&2
    exit 2
fi
for tool in curl openssl jq tar sha256sum systemd-run getent; do
    command -v "$tool" > /dev/null 2>&1 || { echo "linux-host-test.sh needs $tool" >&2; exit 2; }
done
if command -v dpkg > /dev/null 2>&1 && command -v apt-get > /dev/null 2>&1; then kind=deb; else kind=rpm; fi
existing=()
if [ "$kind" = deb ]; then
    st=$(package_status)
    [ -z "$st" ] || [ "$st" = not-installed ] || existing+=("package keysgateway ($st)")
elif rpm -q keysgateway > /dev/null 2>&1; then
    existing+=("package keysgateway")
fi
getent passwd keysgateway > /dev/null && existing+=("user keysgateway")
getent group keysgateway > /dev/null && existing+=("group keysgateway")
for path in /etc/keysgateway "$data_dir" "$dropins" "$install_log" /usr/lib/systemd/system/$unit /lib/systemd/system/$unit \
    /etc/systemd/system/$unit /etc/systemd/system/multi-user.target.wants/$unit /opt/keysgateway /usr/bin/keysgateway; do
    if S test -e "$path" || S test -L "$path"; then existing+=("$path"); fi
done
if [ "$(systemctl show -p LoadState --value "$unit" 2> /dev/null)" = loaded ]; then existing+=("unit $unit (loaded)"); fi
for port in "$vault_port" "$health_port"; do
    if [ -n "$(S ss -Hltn "sport = :$port" 2> /dev/null)" ]; then existing+=("a listener on port $port"); fi
done
if [ ${#existing[@]} -gt 0 ]; then
    echo "linux-host-test.sh: KeysGateway (or something on its test ports) is already on this host; nothing was changed:" >&2
    printf '  %s\n' "${existing[@]}" >&2
    exit 2
fi
# shellcheck disable=SC1091
. /etc/os-release
echo "host: $PRETTY_NAME, $(uname -m), $(systemctl --version | head -n 1), package kind $kind, virtualization $(systemd-detect-virt 2> /dev/null || echo none)"
echo "clean: no keysgateway package, user, group, /etc/keysgateway, $data_dir, unit, drop-ins or install log"

# ------------------------------------------------------------------------------------------------ cleanup trap

work=$(mktemp -d "${TMPDIR:-/tmp}/kghost.XXXXXX")
chmod 0700 "$work"
# Certificates the service can read: not under /tmp (PrivateTmp) or /home (ProtectHome).
fixtures=$(S mktemp -d /opt/kghost-fixtures.XXXXXX)
S chmod 0755 "$fixtures"
sampler_pid=
start_epoch=$(date +%s)

cleanup() {
    local leftovers=() path
    trap - EXIT INT TERM HUP
    trap "" PIPE # the SSH session may be gone: cleaning up matters more than the output
    set +e
    [ -n "$sampler_pid" ] && kill "$sampler_pid" 2> /dev/null && wait "$sampler_pid" 2> /dev/null
    section "cleanup"
    S systemctl stop "$unit" > /dev/null 2>&1
    S systemctl disable "$unit" > /dev/null 2>&1
    if [ "$kind" = deb ]; then
        st=$(package_status)
        if [ -n "$st" ] && [ "$st" != not-installed ]; then S env DEBIAN_FRONTEND=noninteractive dpkg --purge keysgateway > /dev/null 2>&1; fi
    else
        rpm -q keysgateway > /dev/null 2>&1 && S rpm -e keysgateway > /dev/null 2>&1
    fi
    # Each of these was verified to be absent before the test, so whatever is there now was made by the test.
    S rm -rf --one-file-system /etc/keysgateway "$data_dir" "$dropins"
    S rm -f "$install_log" /etc/systemd/system/multi-user.target.wants/$unit
    if getent passwd keysgateway > /dev/null; then S userdel keysgateway > /dev/null 2>&1; fi
    if getent group keysgateway > /dev/null; then S groupdel keysgateway > /dev/null 2>&1; fi
    S rm -rf --one-file-system "$fixtures"
    rm -rf "$work"
    S systemctl daemon-reload
    S systemctl reset-failed "$unit" > /dev/null 2>&1
    S systemctl reset-failed 'keysgateway-cli-*' 'kghost-*' > /dev/null 2>&1

    # The host must be as it was.
    if [ "$kind" = deb ]; then
        st=$(package_status)
        [ -z "$st" ] || [ "$st" = not-installed ] || leftovers+=("package keysgateway ($st)")
    elif rpm -q keysgateway > /dev/null 2>&1; then
        leftovers+=("package keysgateway")
    fi
    getent passwd keysgateway > /dev/null && leftovers+=("user keysgateway")
    getent group keysgateway > /dev/null && leftovers+=("group keysgateway")
    for path in /etc/keysgateway "$data_dir" "$dropins" "$install_log" /usr/lib/systemd/system/$unit /lib/systemd/system/$unit \
        /etc/systemd/system/multi-user.target.wants/$unit /opt/keysgateway /usr/bin/keysgateway "$fixtures" "$work"; do
        if S test -e "$path" || S test -L "$path"; then leftovers+=("$path"); fi
    done
    [ "$(systemctl show -p LoadState --value "$unit" 2> /dev/null)" = loaded ] && leftovers+=("unit $unit (still loaded)")
    local units
    units=$(systemctl list-units --all --no-legend 'keysgateway*' 'kghost-*' 2> /dev/null | tr -s ' ' | paste -sd ';')
    [ -n "$units" ] && leftovers+=("units: $units")
    if [ ${#leftovers[@]} -eq 0 ]; then
        echo "host clean: no keysgateway package, user, group, /etc/keysgateway, $data_dir, unit, drop-ins, install log or test directories"
    else
        echo "CLEANUP INCOMPLETE; remove these by hand:"
        printf '  %s\n' "${leftovers[@]}"
        failed=$((failed + 1))
        failures+=("cleanup left: ${leftovers[*]}")
    fi

    section "summary"
    echo "passed: $passed, failed: $failed, not verified: $unverified, skipped: $skipped"
    for f in "${failures[@]}"; do echo "  FAILED: $f"; done
    [ "$failed" -eq 0 ] && exit 0
    exit 1
}
trap cleanup EXIT
trap 'echo "interrupted"; exit 130' INT TERM HUP

# ------------------------------------------------------------------------------------------------ fixtures

section "fixtures"
tar -xzf "$tar_n" -C "$work"
tar -xzf "$tar_n1" -C "$work"
n=$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'keysgateway-*-installer' | sort -V | head -n 1)
n1=$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'keysgateway-*-installer' | sort -V | tail -n 1)
if [ -z "$n" ] || [ "$n" = "$n1" ]; then echo "two installer bundles with different versions are needed" >&2; exit 2; fi
chmod -R go+rX "$work"
echo "N   = ${n##*/}"
echo "N+1 = ${n1##*/}"

# A test CA and a server certificate for localhost and 127.0.0.1 signed by it.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/ca.key" -out "$work/ca.pem" -days 2 -subj /CN=kghost-test-ca \
    -addext basicConstraints=critical,CA:true -addext keyUsage=critical,keyCertSign > /dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$work/server.key" -out "$work/server.csr" -subj /CN=localhost > /dev/null 2>&1
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$work/server.ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 \
    -extfile "$work/server.ext" -out "$work/server.pem" > /dev/null 2>&1
# Test-only key, readable by the service user (whose group does not exist yet).
S install -m 0644 -o root -g root "$work/server.pem" "$fixtures/server.pem"
S install -m 0644 -o root -g root "$work/server.key" "$fixtures/server.key"
rm -f "$work/ca.key" "$work/server.key" "$work/server.csr"

# The token pepper (never on a command line).
head -c 32 /dev/urandom | base64 -w 0 > "$work/pepper"
chmod 0600 "$work/pepper"
pepper=$(cat "$work/pepper")

# The configuration, written by the package's own "config init".
unpacked=$work/unpacked
mkdir -p "$unpacked"
if [ "$kind" = deb ]; then dpkg-deb -x "$n"/*.deb "$unpacked"; else (cd "$unpacked" && rpm2cpio "$n"/*.rpm | cpio -idm --quiet); fi
"$unpacked/opt/keysgateway/KeysGateway.Server" config init --out "$work/appsettings.init.json" --backend development \
    --acknowledge-single-copy --data-dir "$data_dir" --no-kmip --vault-port "$vault_port" --health-port "$health_port" \
    --server-cert "$fixtures/server.pem" --server-key "$fixtures/server.key" --pepper-file "$pepper_target" > /dev/null
rm -rf "$unpacked"
# The Vault API listens on the loopback interface only (config init writes 0.0.0.0); jq does not read the // comments
# at the top of the file, so they are dropped.
sed '/^[[:space:]]*\/\//d' "$work/appsettings.init.json" |
    jq --arg u "https://127.0.0.1:$vault_port" '.KeysGateway.Vault.Url = $u' > "$work/appsettings.json"
check "fixtures: test CA, server certificate, pepper, Development configuration" \
    test -s "$work/appsettings.json" -a -s "$work/ca.pem" -a -s "$fixtures/server.pem" -a -s "$work/pepper"

# The license: the given key (copied into the test's own directory), else noncommercial. A text that is not a key
# ("corrupted" for the checker) for the refusals.
if [ -n "$key_source" ]; then
    install -m 0600 "$key_source" "$work/license.key"
    license_args=(--license "$key_type" --license-key-file "$work/license.key")
    license_name=$key_type
else
    license_args=(--license noncommercial)
    license_name=noncommercial
fi
printf 'not a licence key\nkghost corrupted licence key text\n' > "$work/corrupted.key"
chmod 0600 "$work/corrupted.key"
# journal_has <regex> [seconds] [since epoch]: the service's journal (since the test started, or the given time) has a
# matching line.
journal_has() {
    local i
    for ((i = 0; i < ${2:-30}; i++)); do
        S journalctl --no-pager --since "@${3:-$start_epoch}" -o cat -u "$unit" 2> /dev/null | grep -Eq "$1" && return 0
        sleep 1
    done
    return 1
}

# Process command lines are sampled during the whole run (check 5).
(
    while :; do
        cat /proc/[0-9]*/cmdline 2> /dev/null | tr '\0' ' '
        echo
        sleep 0.2
    done
) > "$work/cmdlines" 2> /dev/null &
sampler_pid=$!

# ------------------------------------------------------------------------------------------------ 1. install

section "1. install.sh --silent --config --pepper-file"
run_cmd S bash "$n/install.sh" --silent "${license_args[@]}" --config "$work/appsettings.json" --pepper-file "$work/pepper"
expect_rc "1: install.sh installed and started the service" 0
check "1: the unit is active" test "$(state)" = active
check "1: the unit is enabled" test "$(systemctl is-enabled "$unit" 2> /dev/null)" = enabled
check "1: the user guide is installed to /usr/share/doc/keysgateway/guide" test -f /usr/share/doc/keysgateway/guide/installation.md
check "1: the license texts are installed to /usr/share/doc/keysgateway" bash -c "cd /usr/share/doc/keysgateway && test -s LICENSE.md && test -s LICENSE-Commercial-Internal-Server.md && test -s LICENSE-Commercial-Public-Server.md"
check "1: the log of install.sh records the license type" sudo -n grep -q "License type: $license_name (given with --license" "$install_log"
if [ -n "$key_source" ]; then
    check "1: the license key is stored as $license_key, root:keysgateway 0640" test "$(S stat -c '%a %U:%G' "$license_key")" = "640 root:keysgateway"
    check "1: the stored key is the given one" test "$(sha "$license_key")" = "$(sha "$work/license.key")"
    check "1: install.sh showed the key's details" grep -q 'The license key is valid.' <<< "$out"
    check "1: the service accepted the key (event 7300 in the journal)" journal_has '\[7300\]|License key .* accepted: licensee'
else
    skip "1: the license key is stored as root:keysgateway 0640 and the service logs event 7300"
    check "1: no license key is installed" bash -c "! sudo -n test -e $license_key"
    check "1: the service reports that it has no license key (event 7301 in the journal)" journal_has '\[7301\]|No license key found'
fi
check "1: install.sh names the user guide and its online copy" grep -q '/usr/share/doc/keysgateway/guide/README.md.*https://github.com/.*/docs/guide' <<< "$out"
show=$(systemctl show "$unit" -p Type -p User -p NoNewPrivileges -p ProtectSystem -p ProtectHome -p PrivateTmp \
    -p CapabilityBoundingSet -p RestrictAddressFamilies -p LockPersonality -p ProtectKernelTunables \
    -p ProtectKernelModules -p ProtectKernelLogs -p ReadWritePaths -p UMask -p Restart 2> /dev/null)
printf '%s\n' "$show" | sed 's/^/     > /'
for expected in Type=notify User=keysgateway NoNewPrivileges=yes ProtectSystem=strict ProtectHome=yes PrivateTmp=yes \
    LockPersonality=yes ProtectKernelTunables=yes ProtectKernelModules=yes ProtectKernelLogs=yes UMask=0077 Restart=on-failure; do
    check "1: systemctl show: $expected" grep -qx "$expected" <<< "$show"
done
check "1: systemctl show: CapabilityBoundingSet is empty" grep -qx 'CapabilityBoundingSet=' <<< "$show"
check "1: systemctl show: RestrictAddressFamilies is exactly AF_INET AF_INET6 AF_UNIX" bash -c \
    'l=$(grep "^RestrictAddressFamilies=" <<< "$1"); l=${l#*=}; for f in AF_INET AF_INET6 AF_UNIX; do grep -qw $f <<< "$l" || exit 1; done; test $(wc -w <<< "$l") -eq 3' _ "$show"
check "1: the unit loads the token pepper as a credential (LoadCredential=)" bash -c "systemctl cat $unit 2> /dev/null | grep -qx 'LoadCredential=token-pepper:/etc/keysgateway/secrets/token-pepper'"
pid=$(main_pid)
check "1: the service process runs as keysgateway" test "$(ps -o user= -p "$pid" | tr -d ' ')" = keysgateway
status=$(S cat "/proc/$pid/status")
check "1: process: NoNewPrivs 1" grep -Eq '^NoNewPrivs:[[:space:]]+1$' <<< "$status"
check "1: process: empty capability bounding set" grep -Eq '^CapBnd:[[:space:]]+0+$' <<< "$status"
check "1: process: seccomp filter active" grep -Eq '^Seccomp:[[:space:]]+2$' <<< "$status"
check "1: process: umask 0077" grep -Eq '^Umask:[[:space:]]+0077$' <<< "$status"
check "1: process: /etc is read-only in its namespace (ProtectSystem=strict)" bash -c "! sudo -n nsenter -t $pid -m -- touch /etc/kghost-ro 2> /dev/null"
check "1: process: /var/lib/keysgateway is writable in its namespace" S nsenter -t "$pid" -m -- sh -c 'touch /var/lib/keysgateway/.kghost && rm /var/lib/keysgateway/.kghost'
check "1: process: /home is empty in its namespace (ProtectHome)" bash -c "test -z \"\$(sudo -n nsenter -t $pid -m -- ls -A /home 2> /dev/null)\""

# ------------------------------------------------------------------------------------------------ 2. credential, Vault

section "2. LoadCredential and the Vault API over TLS"
check "2: /health/live is 200" wait_health live
check "2: /health/ready is 200" wait_health ready
creds=$(S ls -l "/run/credentials/$unit" 2>&1)
printf '%s\n' "$creds" | sed 's/^/     > /'
check "2: the credentials directory of the unit holds token-pepper" grep -q 'token-pepper' <<< "$creds"
check "2: the service was started with the pepper path in the credentials directory (%d)" \
    bash -c "sudo -n cat /proc/$pid/cmdline | tr '\\0' ' ' | grep -q -- '--KeysGateway:Vault:TokenPepperFile=/run/credentials/$unit/token-pepper'"
check "2: the service user cannot read the pepper file itself" bash -c "! sudo -n runuser -u keysgateway -- cat $pepper_target > /dev/null 2>&1"
# (Not through run_cmd: the token is a secret and is not shown.)
rc=0
out=$(S keysgateway token create 2>&1) || rc=$?
printf '%s\n' "$out" | sed 's/kgt\.[A-Za-z0-9_-]*/kgt.<redacted>/g; s/^/     > /'
expect_rc "2: sudo keysgateway token create" 0
token=$(awk '$1 == "Token" { print $NF }' <<< "$out" | grep -Ex 'kgt\.[A-Za-z0-9_-]{43}')
hash=$(awk '$1 == "TokenHash" { print $NF }' <<< "$out" | grep -Ex '[0-9a-f]{64}')
check "2: token create printed a token and its hash" test -n "$token" -a -n "$hash"
printf 'X-Vault-Token: %s\n' "$token" > "$work/token-header"
chmod 0600 "$work/token-header"
# The token goes into the configuration (Vault:Tokens reloads without a restart); same owner and mode as before.
# (jq does not read the // comments that config init writes at the top: they are dropped.)
[ -n "$hash" ] && S sed '/^[[:space:]]*\/\//d' "$config" |
    jq --arg h "$hash" '.KeysGateway.Vault.Tokens = ((.KeysGateway.Vault.Tokens // []) + [{"Name": "kghost", "Namespace": "default", "TokenHash": $h}])' \
    > "$work/appsettings.new" && S install -m 0640 -o root -g keysgateway "$work/appsettings.new" "$config"
vault() { # vault <method> <path> [json body]: prints the HTTP code and the body
    local args=(-s --max-time 10 --cacert "$work/ca.pem" -H @"$work/token-header" -o "$work/vault-body" -w '%{http_code}' -X "$1")
    [ -n "${3-}" ] && args+=(-H 'Content-Type: application/json' --data "$3")
    curl "${args[@]}" "https://127.0.0.1:$vault_port/v1/$2" || true
}
code=
for ((i = 0; i < 30; i++)); do
    code=$(vault GET auth/token/lookup-self)
    [ "$code" = 200 ] && break
    sleep 1
done
reloaded=after-reload
if [ "$code" != 200 ]; then
    echo "     (the token was not accepted after a reload within 30 s; restarting the service)"
    reloaded=after-restart
    S systemctl restart "$unit"
    wait_health ready 60
    code=$(vault GET auth/token/lookup-self)
fi
check "2: the token works against the Vault API over TLS with the test CA (lookup-self 200, $reloaded)" test "$code" = 200
code=$(vault POST tde/data/kghost '{"data":{"value":"kghost-secret-1"}}')
check "2: KV write tde/data/kghost (200)" test "$code" = 200
code=$(vault GET tde/data/kghost)
check "2: KV read tde/data/kghost returns the value" bash -c "test '$code' = 200 && grep -q kghost-secret-1 '$work/vault-body'"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$work/ca.pem" -H 'X-Vault-Token: kgt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' "https://127.0.0.1:$vault_port/v1/auth/token/lookup-self" || true)
check "2: an unknown token is refused (403)" test "$code" = 403
devkey=$(S sed -n 's/^KEYSGATEWAY_DEVELOPMENT_KEY=//p' "$devenv")

# ------------------------------------------------------------------------------------------------ 3. root wrapper

section "3. the root wrapper: config validate and admin check through systemd-run"
since=$(date '+%Y-%m-%d %H:%M:%S')
sleep 1
run_cmd S keysgateway config validate
expect_rc "3: sudo keysgateway config validate" 0
check "3: config validate says the configuration is valid" grep -q 'The configuration is valid.' <<< "$out"
run_cmd S keysgateway admin check
expect_rc "3: sudo keysgateway admin check" 0
sleep 1
units=$(S journalctl --no-pager --since "$since" -o cat _PID=1 2> /dev/null | grep -Eo 'keysgateway-cli-[0-9]+\.service' | sort -u)
printf '%s\n' "$units" | sed 's/^/     > /'
check "3: both commands ran in transient systemd-run units (keysgateway-cli-<pid>.service)" test "$(grep -c . <<< "$units")" -ge 2
# The pepper is root 0600 and the service user cannot read it (check 2), so a valid result shows that config validate
# ran as keysgateway with the pepper as a credential; the owners of the data show the same for admin check.
owners=$(S find "$data_dir" -printf '%u:%g %m %p\n')
printf '%s\n' "$owners" | sed 's/^/     > /'
check "3: nothing under $data_dir belongs to root (all keysgateway)" bash -c "test -z \"\$(sudo -n find $data_dir ! -user keysgateway -o ! -group keysgateway)\""
check "3: the metadata store exists" S test -s "$data_dir/meta.db"
run_cmd unit_run --unit="kghost-whoami-$$" -p User=keysgateway -p Group=keysgateway /usr/bin/id -un
check "3: systemd-run -p User=keysgateway (as the wrapper uses it) runs as keysgateway" test "$out" = keysgateway

# ------------------------------------------------------------------------------------------------ 4. name resolution

section "4. name resolution under the unit's sandbox"
sandbox=(-p User=keysgateway -p Group=keysgateway -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes
    -p CapabilityBoundingSet= -p LockPersonality=yes -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes
    -p UMask=0077)
if getent ahosts "$public_name" > /dev/null 2>&1; then
    run_cmd unit_run --unit="kghost-dns-$$" "${sandbox[@]}" \
        -p 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' getent ahosts "$public_name"
    expect_rc "4: getent ahosts $public_name works with the unit's sandbox (no AF_NETLINK)" 0
    # Whether the restriction is in force is checked with a TCP connection to the service's health port, not with name
    # resolution: through nss-resolve (Fedora) names are resolved by systemd-resolved over a Unix socket, which works
    # with AF_UNIX alone.
    # shellcheck disable=SC2016 # $0 is expanded by the inner bash
    tcp_probe=(/bin/bash -c 'exec 3<> "/dev/tcp/127.0.0.1/$0"' "$health_port")
    run_cmd unit_run --unit="kghost-tcp-$$" "${sandbox[@]}" \
        -p 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' "${tcp_probe[@]}"
    expect_rc "4: a TCP connection to 127.0.0.1:$health_port works with the unit's address families" 0
    run_cmd unit_run --unit="kghost-tcpneg-$$" "${sandbox[@]}" \
        -p 'RestrictAddressFamilies=AF_UNIX' "${tcp_probe[@]}"
    if [ "$rc" -ne 0 ]; then pass "4: and fails with RestrictAddressFamilies=AF_UNIX (the restriction is in force; exit $rc)"; else fail "4: a TCP connection still works with AF_UNIX only: the restriction is not in force"; fi
    run_cmd unit_run --unit="kghost-https-$$" "${sandbox[@]}" \
        -p 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' curl -s -o /dev/null -w '%{http_code}\n' --max-time 15 "https://$public_name/"
    if [ "$rc" -eq 0 ] && [[ $out =~ ^[1-5][0-9][0-9]$ ]]; then
        pass "4: an HTTPS request to $public_name works in the sandbox (HTTP $out)"
    else
        not_verified "4: HTTPS to $public_name from the sandbox (curl exit $rc, output '$out'; outbound HTTPS may be blocked)"
    fi
else
    not_verified "4: name resolution under the sandbox (the host itself cannot resolve $public_name)"
fi

# ------------------------------------------------------------------------------------------------ 6. restarts

section "6. restart behaviour"
pid_before=$(main_pid)
run_cmd S systemctl restart "$unit"
expect_rc "6: systemctl restart" 0
check "6: active after the restart" test "$(state)" = active
check "6: a new main process" test "$(main_pid)" != "$pid_before"
check "6: /health/ready is 200 after the restart" wait_health ready
restarts_before=$(systemctl show -p NRestarts --value "$unit")
pid_before=$(main_pid)
# systemd sends the signal to the main process of the unit only (never "kill -9 $pid": an empty or 0 main pid would
# signal the test's own process group).
if [ "$(state)" = active ] && [[ $pid_before =~ ^[1-9][0-9]*$ ]]; then
    S systemctl kill --kill-whom=main --signal=SIGKILL "$unit"
    echo "     sent SIGKILL to the main process $pid_before; waiting for systemd (RestartSec=10)"
else
    echo "     the service is not running; no SIGKILL sent"
fi
for ((i = 0; i < 60; i++)); do
    p=$(main_pid)
    if [ "$(state)" = active ] && [ -n "$p" ] && [ "$p" != 0 ] && [ "$p" != "$pid_before" ]; then break; fi
    sleep 1
done
check "6: systemd restarted the killed service (Restart=on-failure)" test "$(state)" = active -a "$(main_pid)" != "$pid_before"
check "6: NRestarts went up ($restarts_before -> $(systemctl show -p NRestarts --value "$unit"))" \
    test "$(systemctl show -p NRestarts --value "$unit")" -gt "$restarts_before"
check "6: /health/ready is 200 after the automatic restart" wait_health ready
code=$(vault GET tde/data/kghost)
check "6: the stored secret is still readable" bash -c "test '$code' = 200 && grep -q kghost-secret-1 '$work/vault-body'"

# ------------------------------------------------------------------------------------------------ 7. upgrade

section "7. upgrade N -> N+1 with install.sh"
config_sha=$(sha "$config")
pepper_sha=$(sha "$pepper_target")
devenv_sha=$(sha "$devenv")
version_before=$(installed_version)
pid_before=$(main_pid)
key_sha=
[ -z "$key_source" ] || key_sha=$(sha "$license_key")
run_cmd S bash "$n1/install.sh" --silent --license "$license_name"
expect_rc "7: install.sh (N+1) upgraded" 0
if [ -n "$key_source" ]; then
    check "7: the installed license key was checked and kept" test "$(sha "$license_key")" = "$key_sha"
    check "7: install.sh says the installed key is valid" grep -q 'The license key is valid.' <<< "$out"
else
    skip "7: an upgrade keeps the installed license key"
fi
check "7: the version changed ($version_before -> $(installed_version))" test "$(installed_version)" != "$version_before" -a -n "$(installed_version)"
check "7: the configuration is unchanged" test "$(sha "$config")" = "$config_sha"
check "7: the pepper is unchanged" test "$(sha "$pepper_target")" = "$pepper_sha"
check "7: the development key file is unchanged" test "$(sha "$devenv")" = "$devenv_sha"
check "7: the service is active" test "$(state)" = active
check "7: the service was restarted (new process)" test "$(main_pid)" != "$pid_before"
check "7: /health/ready is 200" wait_health ready
code=$(vault GET tde/data/kghost)
check "7: the data is kept: the secret written before the upgrade is readable with the same token" \
    bash -c "test '$code' = 200 && grep -q kghost-secret-1 '$work/vault-body'"

# ------------------------------------------------------------------------------------------------ 7b. license key

section "7b. license key: a refused installed key stops --upgrade; a license without a key renames it"
real_key_sha=
[ -z "$key_source" ] || real_key_sha=$(sha "$license_key")
S install -m 0640 -o root -g keysgateway "$work/corrupted.key" "$license_key"
version_before=$(installed_version)
pid_before=$(main_pid)
run_cmd S bash "$n1/install.sh" --silent --upgrade --license internal
expect_rc "7b: --upgrade with a corrupted installed key fails" 1
check "7b: the message says that the installed key does not cover this version" grep -q 'installed license key does not cover' <<< "$out"
check "7b: the package was not changed (same version)" test "$(installed_version)" = "$version_before"
check "7b: the package was not reinstalled (the service was not restarted)" test "$(main_pid)" = "$pid_before"
check "7b: the installed key is unchanged" test "$(sha "$license_key")" = "$(sha "$work/corrupted.key")"
if [ -n "$key_source" ]; then
    # The given key replaces the refused one; the refused one becomes license.key.old.
    run_cmd S bash "$n1/install.sh" --silent --upgrade --license "$key_type" --license-key-file "$work/license.key"
    expect_rc "7b: --upgrade with a valid --license-key-file replaces the refused key" 0
    check "7b: the given key is stored" test "$(sha "$license_key")" = "$real_key_sha"
    check "7b: the replaced key was renamed to license.key.old" test "$(sha "$license_key_old")" = "$(sha "$work/corrupted.key")"
else
    skip "7b: a valid --license-key-file replaces a refused installed key"
fi
key_before=$(sha "$license_key")
switch_epoch=$(date +%s)
run_cmd S bash "$n1/install.sh" --silent --license noncommercial
expect_rc "7b: switching to the noncommercial license" 0
check "7b: license.key is gone" bash -c "! sudo -n test -e $license_key"
check "7b: license.key.old is the key that was installed" test "$(sha "$license_key_old")" = "$key_before"
check "7b: install.sh logged the renaming" sudo -n grep -q "will be renamed to $license_key_old" "$install_log"
check "7b: the service reports that it has no license key now (event 7301)" journal_has '\[7301\]|No license key found' 60 "$switch_epoch"
check "7b: the service is active" test "$(state)" = active

# ------------------------------------------------------------------------------------------------ 5. secrets

section "5. no secret in the journal, the process command lines or the install log"
kill "$sampler_pid" 2> /dev/null
wait "$sampler_pid" 2> /dev/null
sampler_pid=
echo "     $(wc -l < "$work/cmdlines") command line samples; journal since $(date -d "@$start_epoch" '+%F %T')"
S journalctl --no-pager --since "@$start_epoch" -o cat > "$work/journal" 2> /dev/null
S journalctl --no-pager --since "@$start_epoch" -o cat -u "$unit" -u 'keysgateway-cli-*' > "$work/journal-units" 2> /dev/null
check "5: the journal has entries of the service" test -s "$work/journal-units"
S cat "$install_log" > "$work/install-log"
key_lines=
if [ -n "$key_source" ]; then
    # Every line of the key text with 8 or more characters (white space removed) is a pattern.
    key_lines=$(tr -d ' \t\r' < "$work/license.key" | awk 'length($0) >= 8')
fi
corrupted_lines=$(grep kghost "$work/corrupted.key")
for pair in "pepper:$pepper" "development key:$devkey" "Vault token:$token" "refused key text:$corrupted_lines"; do
    what=${pair%%:*}
    value=${pair#*:}
    if [ -z "$value" ]; then fail "5: the $what is known to the test"; continue; fi
    # The value goes to grep as a pattern file, so that it is not on grep's own command line.
    if grep -qF -f <(printf '%s\n' "$value") "$work/journal"; then fail "5: the $what is in the journal"; else pass "5: the $what is not in the journal"; fi
    if grep -qF -f <(printf '%s\n' "$value") "$work/cmdlines"; then fail "5: the $what was on a process command line"; else pass "5: the $what was on no process command line"; fi
    if grep -qF -f <(printf '%s\n' "$value") "$work/install-log"; then fail "5: the $what is in $install_log"; else pass "5: the $what is not in $install_log"; fi
done
if [ -n "$key_lines" ]; then
    for target in journal cmdlines install-log; do
        if grep -qF -f <(printf '%s\n' "$key_lines") "$work/$target"; then fail "5: the license key text is in $target"; else pass "5: the license key text is not in $target"; fi
    done
else
    skip "5: the license key text is in no journal entry, command line or install log"
fi
check "5: $install_log is root 0600" test "$(S stat -c '%a %U:%G' "$install_log")" = "600 root:root"

# ------------------------------------------------------------------------------------------------ 8. uninstall

section "8. uninstall.sh --silent --purge-config"
S install -m 0640 -o root -g keysgateway "$work/corrupted.key" "$license_key"
run_cmd S bash "$n1/uninstall.sh" --silent --purge-config
expect_rc "8: uninstall.sh" 0
check "8: the package is removed (purged)" test -z "$(installed_version)" -a "$(package_status)" != config-files
check "8: /etc/keysgateway is gone" bash -c "! sudo -n test -e /etc/keysgateway"
check "8: license.key is gone with it" bash -c "! sudo -n test -e $license_key"
check "8: the data directory is kept" S test -s "$data_dir/meta.db"
check "8: uninstall.sh names the kept data directory" grep -q "$data_dir" <<< "$out"
check "8: the unit file is gone" bash -c "! test -e /usr/lib/systemd/system/$unit && ! test -e /lib/systemd/system/$unit"
check "8: the unit is no longer loaded" test "$(systemctl show -p LoadState --value "$unit")" = not-found
check "8: the drop-ins written by install.sh are gone" bash -c "! sudo -n test -e $dropins"
check "8: the enablement link is gone" bash -c "! test -L /etc/systemd/system/multi-user.target.wants/$unit"
check "8: no service process is left" bash -c "! pgrep -u keysgateway > /dev/null"
# The trap removes the data directory, the user, the group and the install log.
