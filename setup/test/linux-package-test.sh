#!/bin/bash
# linux-package-test.sh: tests the Linux packages and install.sh / uninstall.sh inside a privileged systemd container
# (started by setup/test/run-linux-tests.ps1). Destructive: run it only in a throw-away container, as root.
#
#   linux-package-test.sh <installer N .tar.gz> <installer N+1 .tar.gz> [--scripts <dir>]
#
# <installer> is keysgateway-<version>-linux-<arch>-installer.tar.gz; N+1 must have a higher version (a build made
# with -VersionOverride). --scripts <dir> replaces install.sh, uninstall.sh and lib/ of both bundles with the ones in
# <dir> (to test changed scripts without a new build).
#
# CONTAINER SUBSTITUTE: in docker systemd containers LoadCredential= creates no credentials directory, so the unit
# cannot read the token pepper there. The test adds the drop-in zz-container-substitute.conf, which replaces
# LoadCredential= with a copy of the pepper in a runtime directory of the service (ExecStartPre=+, owner keysgateway,
# 0400) and points both pepper settings at it. Checks that depend on it are marked "[container substitute]"; the real
# LoadCredential= path must be verified on a real systemd host. Everything else runs for real.
#
# LICENSE_KEY_FILE names a license key signed for this build (LICENSE_KEY_TYPE: internal, the default, or public) for
# the cases that need a valid key; without it they are reported as SKIPPED.
#
# Prints "ok"/"FAIL" per check and a summary; exits 0 when every check passed.
set -uo pipefail

if [ $# -lt 2 ]; then
    echo "usage: linux-package-test.sh <installer N .tar.gz> <installer N+1 .tar.gz> [--scripts <dir>]" >&2
    exit 2
fi
tar_n=$1
tar_n1=$2
scripts=
if [ "${3-}" = --scripts ]; then scripts=${4-}; fi
[ "$(id -u)" -eq 0 ] || { echo "linux-package-test.sh must run as root" >&2; exit 2; }
# The test deletes /etc/keysgateway, /var/lib/keysgateway and /srv/kg*, and removes libssl or openssl-libs from the
# package database: it refuses to run outside a container and without KG_TEST_DESTRUCTIVE=1 (run-linux-tests.ps1).
in_container=no
if systemd-detect-virt --container --quiet 2> /dev/null || [ -e /.dockerenv ] || [ -e /run/.containerenv ]; then
    in_container=yes
fi
if [ "$in_container" != yes ] || [ "${KG_TEST_DESTRUCTIVE-}" != 1 ]; then
    echo "linux-package-test.sh is destructive: it runs only in a throw-away container with KG_TEST_DESTRUCTIVE=1" >&2
    exit 2
fi

work=/opt/kgtest
fixtures=/opt/kgtest-fixtures
log=/var/log/keysgateway-install.log
config=/etc/keysgateway/appsettings.json
pepper_file=/etc/keysgateway/secrets/token-pepper
license_key=/etc/keysgateway/license.key
license_key_old=/etc/keysgateway/license.key.old
devenv=/etc/keysgateway/secrets/development.env
dropins=/etc/systemd/system/keysgateway.service.d
substitute=$dropins/zz-container-substitute.conf
passed=0
failed=0
skipped=0
failures=()
key_source=${LICENSE_KEY_FILE-}
key_type=${LICENSE_KEY_TYPE:-internal}

# ------------------------------------------------------------------------------------------------ helpers

section() { printf '\n=== %s\n' "$*"; }
pass() { passed=$((passed + 1)); printf 'ok   %s\n' "$1"; }
fail() {
    failed=$((failed + 1))
    failures+=("$1")
    printf 'FAIL %s\n' "$1"
    if [ -n "${2-}" ]; then printf '%s\n' "$2" | sed 's/^/     | /' | tail -n 40; fi
}
# check <name> <command...>: passes when the command succeeds.
check() {
    local name=$1 out
    shift
    if out=$("$@" 2>&1); then pass "$name"; else fail "$name" "$out"; fi
}
# expect_rc <name> <expected exit code>: compares with $rc (set by run_script) and shows the output on failure.
expect_rc() {
    if [ "$rc" -eq "$2" ]; then pass "$1 (exit $rc)"; else fail "$1 (exit $rc, expected $2)" "$out"; fi
}
expect_output() {
    # A here-string, not a pipe: with pipefail, grep -q ending early would fail the pipe (SIGPIPE) on a long output.
    if grep -qF -- "$2" <<< "$out"; then pass "$1"; else fail "$1 (no '$2' in the output)" "$out"; fi
}
# run_script <command...>: runs it, keeps the output (stdout and stderr) in $out and the exit code in $rc.
run_script() {
    rc=0
    out=$("$@" 2>&1) || rc=$?
    printf '%s\n' "$out" | sed 's/^/     > /'
}
state() { systemctl is-active keysgateway 2> /dev/null || true; }
enabled() { systemctl is-enabled keysgateway 2> /dev/null || true; }
main_pid() { systemctl show -p MainPID --value keysgateway; }
installed_version() {
    if [ "$kind" = deb ]; then
        [ "$(dpkg-query -W -f='${db:Status-Status}' keysgateway 2> /dev/null)" = installed ] && dpkg-query -W -f='${Version}' keysgateway
    else
        rpm -q --qf '%{VERSION}-%{RELEASE}' keysgateway 2> /dev/null
    fi
}
not_installed() { ! installed_version > /dev/null 2>&1; }
health_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:8201/health/live || true; }
wait_health() {
    local _
    for _ in $(seq 1 30); do
        [ "$(health_code)" = 200 ] && return 0
        sleep 1
    done
    return 1
}
mode_owner() { stat -c '%a %U:%G' "$1"; }
sha() { sha256sum "$1" | awk '{ print $1 }'; }

# secret_absent <what> <value>: the value is in no journal message, no process command line and not in the install
# log.
secret_absent() {
    local what=$1 value=$2
    if [ -z "$value" ]; then fail "$what is known to the test"; return; fi
    # The value goes to grep as a pattern file, so that it is not on grep's own command line.
    if journalctl -b --no-pager -o cat 2> /dev/null | grep -qF -f <(printf '%s\n' "$value"); then fail "$what is not in the journal"; else pass "$what is not in the journal"; fi
    if cat /proc/[0-9]*/cmdline 2> /dev/null | tr '\0' '\n' | grep -qF -f <(printf '%s\n' "$value"); then fail "$what is in no process command line"; else pass "$what is in no process command line"; fi
    if grep -qF -f <(printf '%s\n' "$value") "$log" 2> /dev/null; then fail "$what is not in $log"; else pass "$what is not in $log"; fi
}

# clean_slate: removes the package, the configuration and the data (between scenarios; the test owns this container).
clean_slate() {
    systemctl stop keysgateway > /dev/null 2>&1 || true
    if [ "$kind" = deb ]; then dpkg --purge keysgateway > /dev/null 2>&1 || true; else rpm -e keysgateway > /dev/null 2>&1 || true; fi
    rm -rf /etc/keysgateway /var/lib/keysgateway /srv/kgdata "$dropins/data-dir.conf" "$dropins/development-key.conf"
    systemctl daemon-reload
    systemctl reset-failed keysgateway > /dev/null 2>&1 || true
}

# ------------------------------------------------------------------------------------------------ setup

section "setup"
if command -v dpkg > /dev/null 2>&1 && command -v apt-get > /dev/null 2>&1; then kind=deb; else kind=rpm; fi
# shellcheck disable=SC1091
. /etc/os-release
echo "system: $PRETTY_NAME, $(uname -m), $(systemctl --version | head -n 1), package kind $kind"
rm -rf "$work" "$fixtures"
install -d -m 0755 "$work" "$fixtures"
tar -xzf "$tar_n" -C "$work"
tar -xzf "$tar_n1" -C "$work"
n=$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'keysgateway-*-installer' | sort -V | head -n 1)
n1=$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'keysgateway-*-installer' | sort -V | tail -n 1)
if [ -z "$n" ] || [ "$n" = "$n1" ]; then echo "two installer bundles with different versions are needed" >&2; exit 2; fi
if [ -n "$scripts" ]; then
    for b in "$n" "$n1"; do
        cp "$scripts/install.sh" "$scripts/uninstall.sh" "$b/"
        cp "$scripts/lib/messages.sh" "$scripts/lib/log.sh" "$b/lib/"
    done
    echo "scripts replaced from $scripts"
fi
# The package version of a bundle (keysgateway-1.2.0-rc.1-linux-x64-installer gives 1.2.0~rc.1).
bundle_version() {
    local v=${1##*/keysgateway-}
    v=${v%-linux-*}
    printf '%s' "${v/-/\~}"
}
v1=$(bundle_version "$n1")
echo "N   = $n"
echo "N+1 = $n1"
check "the bundle has install.sh, uninstall.sh, lib/, messages/, SHA256SUMS, a .deb and a .rpm" \
    bash -c "cd '$n' && test -x install.sh && test -x uninstall.sh && test -f lib/messages.sh && test -f messages/en.msg && test -f messages/de.msg && test -f SHA256SUMS && ls *.deb *.rpm"
check "SHA256SUMS of the bundle is correct" bash -c "cd '$n' && sha256sum -c SHA256SUMS"
check "the bundle has the license checker bin/keysgateway-license-check (executable, in SHA256SUMS)" \
    bash -c "cd '$n' && test -x bin/keysgateway-license-check && grep -q '  bin/keysgateway-license-check\$' SHA256SUMS"

# Fixtures: a self-signed server certificate, a token pepper and a Development configuration written by the server's
# own "config init" (from the package, unpacked into a scratch directory).
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$fixtures/server.key" -out "$fixtures/server.pem" -days 30 \
    -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' > /dev/null 2>&1
chmod 0644 "$fixtures/server.key" "$fixtures/server.pem"
head -c 32 /dev/urandom | base64 -w 0 > "$fixtures/pepper"
chmod 0600 "$fixtures/pepper"
pepper=$(cat "$fixtures/pepper")
# A text that is not a license key (the checker says "corrupted"; no valid key is needed for the refusals): several
# lines and more than 1,200 characters, as a pasted key. key_marker shows whether the text reached a log.
{
    echo "not a licence key"
    for i in $(seq 1 24); do echo "kgtest corrupted licence key line $i abcdefghijklmnopqrstuvwxyz"; done
} > "$fixtures/corrupted.key"
chmod 0644 "$fixtures/corrupted.key"
key_marker="kgtest corrupted licence key line 7 "
unpacked=$(mktemp -d)
if [ "$kind" = deb ]; then dpkg-deb -x "$n"/*.deb "$unpacked"; else (cd "$unpacked" && rpm2cpio "$n"/*.rpm | cpio -idm --quiet); fi
make_config() { # make_config <out> <data dir> [extra config init options]
    local out=$1 data=$2
    shift 2
    "$unpacked/opt/keysgateway/KeysGateway.Server" config init --out "$out" --backend development --acknowledge-single-copy \
        --data-dir "$data" --no-kmip --vault-port 8200 --health-port 8201 --server-cert "$fixtures/server.pem" \
        --server-key "$fixtures/server.key" --pepper-file "$pepper_file" "$@" > /dev/null
}
make_config "$fixtures/dev.json" /var/lib/keysgateway
make_config "$fixtures/dev-srv.json" /srv/kgdata
"$unpacked/opt/keysgateway/KeysGateway.Server" config init --out "$fixtures/invalid.json" --backend development \
    --acknowledge-single-copy --data-dir /var/lib/keysgateway --no-kmip --vault-port 8200 --health-port 8201 \
    --server-cert /nonexistent/kgtest-server.pem --server-key /nonexistent/kgtest-server.key --pepper-file "$pepper_file" > /dev/null
rm -rf "$unpacked"
check "fixtures were made (certificate, pepper, configurations)" test -s "$fixtures/dev.json" -a -s "$fixtures/dev-srv.json" -a -s "$fixtures/invalid.json"

# The container substitute for LoadCredential= (see the header).
install -d -m 0755 "$dropins"
cat > "$substitute" << 'EOF'
# TEST ONLY (container substitute): docker systemd containers create no credentials directory for LoadCredential=.
[Service]
LoadCredential=
RuntimeDirectory=keysgateway-test
RuntimeDirectoryMode=0700
ExecStartPre=+/bin/sh -c 'install -m 0400 -o keysgateway -g keysgateway /etc/keysgateway/secrets/token-pepper /run/keysgateway-test/token-pepper'
ExecStart=
ExecStart=/opt/keysgateway/KeysGateway.Server --contentRoot /etc/keysgateway --KeysGateway:Vault:TokenPepperFile=/run/keysgateway-test/token-pepper --KeysGateway:Kmip:CredentialPepperFile=/run/keysgateway-test/token-pepper
EOF
chmod 0644 "$substitute"
systemctl daemon-reload
clean_slate

# ------------------------------------------------------------------------------------------------ arguments and checks

section "arguments, language and pre-checks (nothing is installed)"
run_script bash "$n/install.sh" --bogus
expect_rc "an unknown option is a usage error" 2
expect_output "the usage error names the option" "Unknown option: --bogus"
run_script bash "$n/install.sh" --config
expect_rc "an option without its value is a usage error" 2
run_script bash "$n/install.sh" --help
expect_rc "--help" 0
expect_output "--help lists --pepper-file" "--pepper-file"
run_script bash "$n/install.sh" --help --lang de
expect_output "--lang de: German help with umlauts (UTF-8)" "Abhängigkeiten"
run_script env LANG=de_DE.UTF-8 LC_ALL= LC_MESSAGES= bash "$n/install.sh" --bogus
expect_output "LANG=de_DE.UTF-8 chooses German" "Unbekannte Option: --bogus"
run_script env LANG=fr_FR.UTF-8 LC_ALL= LC_MESSAGES= bash "$n/install.sh" --bogus
expect_output "LANG=fr_FR.UTF-8 (no translation) falls back to English" "Unknown option: --bogus"
run_script env LANG=de_DE.UTF-8 LC_ALL=C bash "$n/install.sh" --bogus
expect_output "LC_ALL wins over LANG" "Unknown option: --bogus"
run_script bash "$n/install.sh" --lang xx-YY
expect_rc "an invalid --lang code is a usage error" 2
run_script runuser -u nobody -- bash "$n/install.sh" --silent
expect_rc "not root" 1
expect_output "not root: the message says so" "Run this script as root"
run_script bash "$n/install.sh" --silent --upgrade
expect_rc "--upgrade without an installation" 1
run_script bash "$n/install.sh" < /dev/null
expect_rc "questions without a terminal" 2
expect_output "questions without a terminal: the message names --silent" "--silent"
run_script bash "$n/install.sh" --silent
expect_rc "--silent without --license is a usage error" 2
expect_output "--silent without --license: the message names --license" "--license"
run_script bash "$n/install.sh" --silent --license bogus
expect_rc "an unknown license type is a usage error" 2
expect_output "an unknown license type: the message names the value" "'bogus' of --license is not valid"
run_script bash "$n/install.sh" --license
expect_rc "--license without its value is a usage error" 2
run_script bash "$n/install.sh" --license-key-file
expect_rc "--license-key-file without its value is a usage error" 2
expect_output "the usage error names --license-key-file" "The option --license-key-file needs a value"
run_script bash "$n/install.sh" --help
expect_output "--help lists --license-key-file" "--license-key-file <file|->"
check "the bundle has the four license texts" bash -c "cd '$n/licenses' && test -s noncommercial.txt && test -s trial.txt && test -s internal.txt && test -s public.txt"
check "licenses/internal.txt is the Internal Server license" grep -q "Internal Server License Agreement" "$n/licenses/internal.txt"
check "licenses/public.txt is the Public Server license" grep -q "Public Server License Agreement" "$n/licenses/public.txt"
check "licenses/noncommercial.txt is the PolyForm Noncommercial License" grep -q "PolyForm Noncommercial License 1.0.0" "$n/licenses/noncommercial.txt"
check "licenses/trial.txt is the PolyForm Free Trial License" grep -q "PolyForm Free Trial License 1.0.0" "$n/licenses/trial.txt"
check "licenses/trial.txt does not hold the other PolyForm license" bash -c "! grep -q Noncommercial '$n/licenses/trial.txt'"
run_script bash "$n/install.sh" --silent --data-dir /tmp/kgdata
expect_rc "--data-dir below /tmp is refused" 1
run_script bash "$n/install.sh" --silent --data-dir relative/dir
expect_rc "a relative --data-dir is refused" 1
install -d -m 0777 /srv/kgopen
run_script bash "$n/install.sh" --silent --data-dir /srv/kgopen/data
expect_rc "a --data-dir below a directory others can write to is refused" 1
expect_output "the unsafe parent is named" "/srv/kgopen"
rmdir /srv/kgopen
run_script bash "$n/install.sh" --silent --data-dir '/srv/kg data'
expect_rc "a --data-dir with a space is refused" 1
run_script bash "$n/install.sh" --silent --data-dir '/srv/kg;data'
expect_rc "a --data-dir with a semicolon is refused" 1
run_script bash "$n/install.sh" --silent --data-dir /srv/
expect_rc "--data-dir /srv/ (trailing slash) is refused" 1
run_script bash "$n/install.sh" --silent --data-dir /mnt//
expect_rc "--data-dir /mnt// (trailing slashes) is refused" 1
install -d -m 0700 /srv/kgreal
ln -s /srv/kgreal /srv/kglink
run_script bash "$n/install.sh" --silent --data-dir /srv/kglink
expect_rc "a symlinked --data-dir is refused" 1
install -d -m 0700 /srv/kgfull
touch /srv/kgfull/notes.txt
run_script bash "$n/install.sh" --silent --data-dir /srv/kgfull
expect_rc "a non-empty --data-dir without KeysGateway data is refused" 1
expect_output "the non-empty directory is reported" "is not empty"
install -d -m 0700 -o nobody /srv/kgother
run_script bash "$n/install.sh" --silent --data-dir /srv/kgother
expect_rc "a --data-dir owned by another user is refused" 1
expect_output "the owner problem is reported" "belongs neither to root nor to keysgateway"
install -d -m 0770 /srv/kggroupw
run_script bash "$n/install.sh" --silent --data-dir /srv/kggroupw
expect_rc "a --data-dir writable by its group is refused" 1
expect_output "the writable directory is reported" "can be changed by its group or by other users"
install -d -m 0700 /srv/kgforeign
install -m 0600 -o nobody /dev/null /srv/kgforeign/keys.db
run_script bash "$n/install.sh" --silent --data-dir /srv/kgforeign
expect_rc "a --data-dir holding a store owned by another user is refused" 1
expect_output "the foreign entry is named" "/srv/kgforeign/keys.db"
install -d -m 0700 /srv/kgentrylink
ln -s /etc/hostname /srv/kgentrylink/keys.db
run_script bash "$n/install.sh" --silent --data-dir /srv/kgentrylink
expect_rc "a --data-dir holding a link is refused" 1
install -d -m 0700 /srv/kgentryw /srv/kgentryw/backups
install -m 0622 /dev/null /srv/kgentryw/backups/keys.db
run_script bash "$n/install.sh" --silent --data-dir /srv/kgentryw
expect_rc "a --data-dir holding a backup others can write to is refused" 1
rm -rf /srv/kgreal /srv/kglink /srv/kgfull /srv/kgother /srv/kggroupw /srv/kgforeign /srv/kgentrylink /srv/kgentryw
run_script bash "$n/install.sh" --silent --config /nonexistent.json
expect_rc "a missing --config file" 1
bad=$work/bad-checksum
rm -rf "$bad"
cp -a "$n" "$bad"
awk '{ $1 = (substr($1, 1, 1) == "0" ? "1" : "0") substr($1, 2); print $1 "  " $2 }' "$n/SHA256SUMS" > "$bad/SHA256SUMS"
run_script bash "$bad/install.sh" --silent
expect_rc "a package that does not match SHA256SUMS is refused" 1
expect_output "the checksum message" "does not match SHA256SUMS"
rm -rf "$bad"
check "nothing was installed by the refused runs" not_installed

# ------------------------------------------------------------------------------------------------ license key refusals

section "license keys: a missing or refused key installs nothing"
run_script bash "$n/install.sh" --silent --license internal
expect_rc "--silent --license internal without a key is a usage error" 2
expect_output "the message names --license-key-file" "needs --license-key-file"
run_script bash "$n/install.sh" --silent --license public --license-key-file /nonexistent/license.key
expect_rc "a missing --license-key-file" 1
expect_output "the missing key file is named" "/nonexistent/license.key was not found"
run_script bash "$n/install.sh" --silent --license internal --license-key-file "$fixtures/corrupted.key"
expect_rc "a corrupted key file is refused" 1
expect_output "the reason is shown" "damaged or incomplete"
check "the install log records the outcome of the check" grep -q "outcome corrupted" "$log"
run_script bash -c "bash '$n/install.sh' --silent --license public --license-key-file - < '$fixtures/corrupted.key'"
expect_rc "a corrupted key from standard input (--license-key-file -) is refused" 1
expect_output "the reason is shown (standard input)" "damaged or incomplete"
run_script bash -c "bash '$n/install.sh' --silent --license internal --license-key-file <(cat '$fixtures/corrupted.key')"
expect_rc "a corrupted key from a pipe (--license-key-file <(...)) is refused" 1
expect_output "the reason is shown (pipe)" "damaged or incomplete"
run_script bash "$n/install.sh" --silent --license internal --license-key-file "$fixtures/corrupted.key" --lang de
expect_output "the reason in German" "beschädigt oder unvollständig"
check "nothing was installed by the refused keys" not_installed
check "no license.key was written" test ! -e "$license_key"
check "no temporary key directory is left" bash -c "! compgen -G '/tmp/keysgateway-key.*' > /dev/null"
secret_absent "the refused key text" "$key_marker"

section "license keys: a valid key from a pipe is stored as it was checked"
if [ -n "$key_source" ]; then
    run_script bash -c "bash '$n/install.sh' --silent --license '$key_type' --license-key-file <(cat '$key_source') --config '$fixtures/dev.json' --pepper-file '$fixtures/pepper'"
    expect_rc "installed with the key from <(...) [container substitute]" 0
    check "license.key is not empty" test -s "$license_key"
    check "license.key holds the key that was given" test "$(sha "$license_key")" = "$(sha "$key_source")"
    check "license.key is root:keysgateway 0640" test "$(mode_owner "$license_key")" = "640 root:keysgateway"
    clean_slate
else
    skipped=$((skipped + 1))
    echo "SKIPPED a valid key from <(...) is stored as it was checked (LICENSE_KEY_FILE is not set)"
fi

section "license keys: interactive refusals (a key file, a pasted key, cancel, back to the license choice)"
# A relative path is refused, the corrupted key file is refused, then "cancel the installation".
answers=$(printf '%s\n' 3 y 1 relative.key 1 "$fixtures/corrupted.key" 3)
run_script env PAGER=cat timeout 300 script -qec "bash $n/install.sh --config $fixtures/dev.json --pepper-file $fixtures/pepper" /dev/null <<< "$answers"
expect_rc "cancelled after a refused key file" 1
expect_output "the key menu is shown" "2) paste the key"
expect_output "a relative path is refused" "Enter an absolute path"
expect_output "the refused key file: the reason" "damaged or incomplete"
expect_output "the refusal offers the license choice" "2) back to the license choice"
expect_output "cancel says nothing was installed" "The installation was cancelled"
check "nothing was installed by the cancelled run" not_installed
# The menu's own "cancel".
run_script env PAGER=cat timeout 300 script -qec "bash $n/install.sh --config $fixtures/dev.json --pepper-file $fixtures/pepper" /dev/null <<< "$(printf '%s\n' 4 y 4)"
expect_rc "cancelled from the key menu" 1
check "nothing was installed by the cancelled menu" not_installed
# The corrupted key pasted (several lines, more than 1,200 characters), refused, then back to the license choice:
# noncommercial is chosen and installed.
answers=$({ printf '%s\n' 3 y 2; cat "$fixtures/corrupted.key"; printf '%s\n' '' 2 1 y; })
run_script env PAGER=cat timeout 300 script -qec "bash $n/install.sh --config $fixtures/dev.json --pepper-file $fixtures/pepper" /dev/null <<< "$answers"
expect_rc "installed with noncommercial after the refused pasted key [container substitute]" 0
expect_output "the paste prompt is shown" "finish with an empty line or Ctrl-D"
expect_output "the pasted key: the reason" "damaged or incomplete"
check "the install log records the pasted length, not the text" grep -q "Question: .* -> 1545 bytes" "$log"
check "the install log records the license chosen after going back" grep -q "License type: noncommercial (the user accepted its terms)" "$log"
check "the service is active [container substitute]" test "$(state)" = active
check "no license.key was written" test ! -e "$license_key"
check "no temporary key directory is left" bash -c "! compgen -G '/tmp/keysgateway-key.*' > /dev/null"
secret_absent "the pasted key text" "$key_marker"
clean_slate

# ------------------------------------------------------------------------------------------------ silent, no config

section "silent first installation without --config"
run_script bash "$n/install.sh" --silent --license noncommercial
expect_rc "installed, not started" 10
check "the install log records the license type" grep -q "License type: noncommercial (given with --license" "$log"
expect_output "the message says how to configure" "No configuration was installed"
check "the package is installed" installed_version
check "the service is enabled" test "$(enabled)" = enabled
check "the service is not running" test "$(state)" != active
check "a token pepper was created (root 0600)" test "$(mode_owner "$pepper_file")" = "600 root:root"
check "no appsettings.json was written" test ! -e "$config"
check "/etc/keysgateway is root:keysgateway 0750" test "$(mode_owner /etc/keysgateway)" = "750 root:keysgateway"
check "/etc/keysgateway/secrets is root 0700" test "$(mode_owner /etc/keysgateway/secrets)" = "700 root:root"
check "/var/lib/keysgateway is keysgateway 0700" test "$(mode_owner /var/lib/keysgateway)" = "700 keysgateway:keysgateway"
check "the install log is root 0600" test "$(mode_owner "$log")" = "600 root:root"
created_pepper=$(cat "$pepper_file")
secret_absent "the created pepper" "$created_pepper"
clean_slate

# ------------------------------------------------------------------------------------------------ silent with config

section "silent first installation with --config (Development) and --pepper-file"
run_script bash "$n/install.sh" --silent --license noncommercial --config "$fixtures/dev.json" --pepper-file "$fixtures/pepper"
expect_rc "installed and started [container substitute]" 0
expect_output "the development key warning is shown" "Evaluation only"
check "the service is active [container substitute]" test "$(state)" = active
check "the service is enabled" test "$(enabled)" = enabled
check "/health/live is 200 [container substitute]" wait_health
check "appsettings.json is root:keysgateway 0640" test "$(mode_owner "$config")" = "640 root:keysgateway"
check "appsettings.json is the given file" test "$(sha "$config")" = "$(sha "$fixtures/dev.json")"
check "the token pepper is the given one (root 0600)" test "$(mode_owner "$pepper_file") $(sha "$pepper_file")" = "600 root:root $(sha "$fixtures/pepper")"
check "development.env is root 0600" test "$(mode_owner "$devenv")" = "600 root:root"
check "development.env holds a 32-byte base64 key" bash -c "grep -Eq '^KEYSGATEWAY_DEVELOPMENT_KEY=[A-Za-z0-9+/]{43}=\$' '$devenv'"
check "the drop-in development-key.conf names the file (optional)" grep -qx "EnvironmentFile=-$devenv" "$dropins/development-key.conf"
devkey=$(sed -n 's/^KEYSGATEWAY_DEVELOPMENT_KEY=//p' "$devenv")
pid=$(main_pid)
check "the service process runs as keysgateway" test "$(ps -o user= -p "$pid" | tr -d ' ')" = keysgateway
show=$(systemctl show keysgateway -p Type -p User -p NoNewPrivileges -p ProtectSystem -p ProtectHome -p PrivateTmp \
    -p CapabilityBoundingSet -p RestrictAddressFamilies -p LockPersonality -p ProtectKernelTunables \
    -p ProtectKernelModules -p ProtectKernelLogs -p ReadWritePaths -p UMask -p RestartPreventExitStatus \
    -p PrivateDevices -p ProtectControlGroups -p ProtectClock -p ProtectHostname -p RestrictNamespaces \
    -p RestrictRealtime -p RestrictSUIDSGID -p ProtectProc -p RemoveIPC -p SystemCallArchitectures \
    -p SystemCallErrorNumber -p AssertPathExists 2> /dev/null)
printf '%s\n' "$show" | sed 's/^/     > /'
for expected in Type=notify User=keysgateway NoNewPrivileges=yes ProtectSystem=strict ProtectHome=yes PrivateTmp=yes \
    LockPersonality=yes ProtectKernelTunables=yes ProtectKernelModules=yes ProtectKernelLogs=yes UMask=0077 \
    PrivateDevices=yes ProtectControlGroups=yes ProtectClock=yes ProtectHostname=yes RestrictNamespaces=yes \
    RestrictRealtime=yes RestrictSUIDSGID=yes ProtectProc=invisible RemoveIPC=yes SystemCallArchitectures=native; do
    check "systemctl show: $expected" grep -qx "$expected" <<< "$show"
done
check "systemctl show: CapabilityBoundingSet is empty" bash -c "grep -Eqx 'CapabilityBoundingSet=' <<< \"\$1\"" _ "$show"
check "systemctl show: RestrictAddressFamilies is AF_INET AF_INET6 AF_UNIX" bash -c \
    "line=\$(grep '^RestrictAddressFamilies=' <<< \"\$1\"); for f in AF_INET AF_INET6 AF_UNIX; do grep -qw \$f <<< \"\$line\" || exit 1; done; test \$(wc -w <<< \"\${line#*=}\") -eq 3" _ "$show"
check "systemctl show: ReadWritePaths has /var/lib/keysgateway" grep -q '^ReadWritePaths=.*/var/lib/keysgateway' <<< "$show"
check "systemctl show: RestartPreventExitStatus has 1 and 243" bash -c "grep -q '^RestartPreventExitStatus=.*\\b1\\b' <<< \"\$1\" && grep -q '243' <<< \"\$1\"" _ "$show"
# The same settings, seen from the running process.
status=$(cat "/proc/$pid/status")
check "process: NoNewPrivs is 1" grep -Eq '^NoNewPrivs:[[:space:]]+1$' <<< "$status"
check "process: the capability bounding set is empty" grep -Eq '^CapBnd:[[:space:]]+0+$' <<< "$status"
check "process: seccomp filter active (RestrictAddressFamilies, LockPersonality)" grep -Eq '^Seccomp:[[:space:]]+2$' <<< "$status"
check "process: umask 0077" grep -Eq '^Umask:[[:space:]]+0077$' <<< "$status"
check "systemctl show: SystemCallErrorNumber is EPERM" bash -c "grep -Eqx 'SystemCallErrorNumber=(EPERM|1)' <<< \"\$1\"" _ "$show"
check "systemctl show: SystemCallFilter is set (@system-service)" bash -c "systemctl show -p SystemCallFilter --value keysgateway | grep -qw read"
check "process: private /dev (PrivateDevices)" bash -c "nsenter -t $pid -m -- test -c /dev/null && test \"\$(nsenter -t $pid -m -- ls /dev | wc -l)\" -lt \"\$(ls /dev | wc -l)\""
check "process: other processes are invisible in /proc (ProtectProc=invisible)" nsenter -t "$pid" -m -- runuser -u keysgateway -- sh -c '! test -e /proc/1/status'
check "process: /usr is read-only (ProtectSystem=strict)" bash -c "! nsenter -t $pid -m -- touch /usr/kgtest-ro 2> /dev/null"
check "process: /etc is read-only (ProtectSystem=strict)" bash -c "! nsenter -t $pid -m -- touch /etc/kgtest-ro 2> /dev/null"
check "process: /var/lib/keysgateway is writable (ReadWritePaths)" nsenter -t "$pid" -m -- sh -c 'touch /var/lib/keysgateway/.kgtest && rm /var/lib/keysgateway/.kgtest'
touch /tmp/kgtest-host-marker
check "process: private /tmp (PrivateTmp)" bash -c "! nsenter -t $pid -m -- test -e /tmp/kgtest-host-marker"
rm -f /tmp/kgtest-host-marker
install -d -m 0755 /home/kgtest-user
check "process: /home is inaccessible (ProtectHome)" bash -c "! nsenter -t $pid -m -- test -e /home/kgtest-user"
rmdir /home/kgtest-user
check "the store files belong to keysgateway" bash -c "test -z \"\$(find /var/lib/keysgateway ! -user keysgateway)\" && ls /var/lib/keysgateway/*.db"
# Name resolution under the unit's address-family restriction (glibc getaddrinfo, as used by .NET): it must work with
# AF_INET AF_INET6 AF_UNIX, and fail with AF_UNIX only (which shows that the restriction is in force).
sandbox=(-p User=keysgateway -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes
    -p CapabilityBoundingSet= -p LockPersonality=yes -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes
    -p PrivateDevices=yes -p ProtectControlGroups=yes -p ProtectClock=yes -p ProtectHostname=yes -p RestrictNamespaces=yes
    -p RestrictRealtime=yes -p RestrictSUIDSGID=yes -p ProtectProc=invisible -p RemoveIPC=yes
    -p SystemCallArchitectures=native -p SystemCallFilter=@system-service -p SystemCallErrorNumber=EPERM)
if getent ahosts github.com > /dev/null 2>&1; then
    check "name resolution works under the unit's sandbox (RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX)" \
        systemd-run --quiet --wait --pipe --collect "${sandbox[@]}" -p 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' getent ahosts github.com
    check "name resolution fails with RestrictAddressFamilies=AF_UNIX (the restriction is in force)" \
        bash -c "! systemd-run --quiet --wait --pipe --collect ${sandbox[*]} -p RestrictAddressFamilies=AF_UNIX getent ahosts github.com"
else
    echo "SKIPPED: name resolution under the sandbox (the container cannot resolve names)"
fi
# config validate through the keysgateway command.
run_script runuser -u keysgateway -- /usr/bin/keysgateway config validate
expect_rc "config validate as keysgateway without the pepper (the pepper and the development key are not readable)" 1
if printf '%s' "$out" | grep -qF -f <(printf '%s\n' "$pepper"); then fail "config validate as keysgateway does not print the pepper"; else pass "config validate as keysgateway does not print the pepper"; fi
run_script systemd-run --quiet --wait --pipe --collect -p User=keysgateway -p "EnvironmentFile=$devenv" /usr/bin/keysgateway config validate \
    --KeysGateway:Vault:TokenPepperFile /run/keysgateway-test/token-pepper --KeysGateway:Kmip:CredentialPepperFile /run/keysgateway-test/token-pepper
expect_rc "config validate as keysgateway with the service's pepper copy and the development key [container substitute]" 0
run_script /usr/bin/keysgateway config validate
echo "     (informational, not counted: config validate as root runs through systemd-run with LoadCredential=, which" \
    "does not work in a docker container; exit $rc; to be verified on a real systemd host)"
secret_absent "the pepper" "$pepper"
secret_absent "the development key" "$devkey"

# ------------------------------------------------------------------------------------------------ upgrade, stopped

section "license keys on an upgrade: an installed key that does not cover the build stops it before the package changes"
install -m 0640 -o root -g keysgateway "$fixtures/corrupted.key" "$license_key"
key_sha=$(sha "$license_key")
version_n=$(installed_version)
pid_before=$(main_pid)
run_script bash "$n1/install.sh" --silent --upgrade --license internal
expect_rc "--upgrade with an installed key that is refused fails" 1
expect_output "the message says that the installed key does not cover this version" "installed license key does not cover"
expect_output "the reason is shown" "damaged or incomplete"
check "N is still installed (the package was not changed)" test "$(installed_version)" = "$version_n"
check "the service was not restarted" test "$(main_pid)" = "$pid_before"
check "the installed key is unchanged" test "$(sha "$license_key")" = "$key_sha"
run_script bash "$n1/install.sh" --silent --upgrade --license public --license-key-file "$fixtures/corrupted.key"
expect_rc "--upgrade with a refused --license-key-file fails" 1
check "N is still installed after the refused key file" test "$(installed_version)" = "$version_n"
ln -s /etc/hostname "$license_key_old"
run_script bash "$n1/install.sh" --silent --license noncommercial
expect_rc "a link at license.key.old is refused" 1
expect_output "the link is named" "$license_key_old is a symbolic link"
check "N is still installed after the refused link" test "$(installed_version)" = "$version_n"
check "the installed key is still there" test "$(sha "$license_key")" = "$key_sha"
rm -f "$license_key_old"
printf 'an older key\n' > "$license_key_old"

section "upgrade N -> N+1 of a stopped and disabled service"
systemctl stop keysgateway
systemctl disable keysgateway > /dev/null 2>&1
config_sha=$(sha "$config")
pepper_sha=$(sha "$pepper_file")
run_script bash "$n1/install.sh" --silent --license noncommercial --config "$fixtures/invalid.json"
expect_rc "upgraded" 0
expect_output "--config is ignored on an upgrade" "--config is ignored"
expect_output "the service was left stopped" "left stopped"
expect_output "the installed key was renamed (a license without a key)" "was renamed to $license_key_old"
check "license.key is gone" test ! -e "$license_key"
check "license.key.old is the installed key (the older one was replaced)" test "$(sha "$license_key_old")" = "$key_sha"
check "license.key.old keeps root:keysgateway 0640" test "$(mode_owner "$license_key_old")" = "640 root:keysgateway"
check "the install log records the renaming" grep -q "the installed key $license_key will be renamed to $license_key_old" "$log"
check "N+1 is installed" test "$(installed_version)" = "$v1-1"
check "the service stayed stopped" test "$(state)" != active
check "the service stayed disabled" test "$(enabled)" = disabled
check "the configuration is unchanged" test "$(sha "$config")" = "$config_sha"
check "the pepper is unchanged" test "$(sha "$pepper_file")" = "$pepper_sha"
check "the data is kept" bash -c "ls /var/lib/keysgateway/*.db"

# ------------------------------------------------------------------------------------------------ uninstall, reinstall

section "uninstall (keep the configuration), reinstall N over the kept configuration"
run_script bash "$n1/uninstall.sh" --silent
expect_rc "uninstalled" 0
expect_output "uninstall says where the data is" "/var/lib/keysgateway"
check "the package is removed" not_installed
check "the configuration is kept" test -f "$config"
check "the pepper is kept" test -f "$pepper_file"
check "the data is kept" bash -c "ls /var/lib/keysgateway/*.db"
run_script bash "$n/install.sh" --silent --license noncommercial
expect_rc "reinstalled over the kept configuration and started [container substitute]" 0
check "the service is active [container substitute]" test "$(state)" = active
check "/health/live is 200 [container substitute]" wait_health
check "the configuration is unchanged" test "$(sha "$config")" = "$config_sha"

# ------------------------------------------------------------------------------------------------ upgrade, running

section "upgrade N -> N+1 of a running service"
pid_before=$(main_pid)
run_script bash "$n1/install.sh" --silent --license noncommercial --upgrade
expect_rc "upgraded [container substitute]" 0
check "the service is active after the upgrade [container substitute]" test "$(state)" = active
check "the service was restarted (new process)" test "$(main_pid)" != "$pid_before"
check "/health/live is 200 [container substitute]" wait_health
check "the configuration is unchanged" test "$(sha "$config")" = "$config_sha"
check "the pepper is unchanged" test "$(sha "$pepper_file")" = "$pepper_sha"
check "the data is kept" bash -c "ls /var/lib/keysgateway/*.db"
check "the service is enabled" test "$(enabled)" = enabled

section "license keys: choosing a license without a key asks before the installed key is renamed (interactive)"
install -m 0640 -o root -g keysgateway "$fixtures/corrupted.key" "$license_key"
# noncommercial, no (back to the license choice), trial, yes.
run_script env PAGER=cat timeout 300 script -qec "bash $n1/install.sh" /dev/null <<< "$(printf '%s\n' 1 y n 2 y y)"
expect_rc "reinstalled after the questions [container substitute]" 0
expect_output "the question names license.key.old" "Rename the installed key to $license_key_old?"
check "the license chosen after going back is recorded" grep -q "License type: trial (the user accepted its terms)" "$log"
check "license.key was renamed to license.key.old" bash -c "test ! -e '$license_key' && test -f '$license_key_old'"
check "the service is active [container substitute]" test "$(state)" = active

section "reinstall the same version (N+1), in German"
run_script bash "$n1/install.sh" --silent --license noncommercial --lang de
expect_rc "reinstalled [container substitute]" 0
expect_output "German output with umlauts (UTF-8)" "Der KeysGateway-Dienst läuft."
check "the service is active [container substitute]" test "$(state)" = active
run_script env LANG=fr_FR.UTF-8 LC_ALL= LC_MESSAGES= bash "$n1/install.sh" --silent --license noncommercial
expect_output "LANG=fr_FR.UTF-8: English output" "The KeysGateway service is running."
expect_output "a reinstallation says so (not an upgrade from X to X)" "Reinstalling KeysGateway $v1-1..."
run_script bash "$n1/install.sh" --silent --license noncommercial --lang fr
expect_output "--lang fr: the missing translation is reported" "There is no translation for 'fr'"
secret_absent "the pepper (after the upgrades)" "$pepper"
secret_absent "the development key (after the upgrades)" "$devkey"

section "downgrade N+1 -> N is refused"
run_script bash "$n/install.sh" --silent --license noncommercial
expect_rc "the older installer refuses" 1
expect_output "the downgrade message" "Downgrading is not supported"
check "N+1 is still installed" test "$(installed_version)" = "$v1-1"
check "the service is still active [container substitute]" test "$(state)" = active

section "uninstall --purge-config"
install -m 0640 -o root -g keysgateway "$fixtures/corrupted.key" "$license_key"
run_script bash "$n1/uninstall.sh" --silent --purge-config
expect_rc "uninstalled with --purge-config" 0
check "the package is removed" not_installed
check "/etc/keysgateway is deleted" test ! -e /etc/keysgateway
check "license.key is deleted with it" test ! -e "$license_key"
check "/var/lib/keysgateway is kept" bash -c "ls /var/lib/keysgateway/*.db"
expect_output "uninstall says where the data is" "/var/lib/keysgateway"
if [ "$kind" = deb ]; then
    check "dpkg: the package is purged" bash -c "! dpkg-query -W -f='\${db:Status-Status}' keysgateway 2> /dev/null | grep -q config-files"
fi
clean_slate

# ------------------------------------------------------------------------------------------------ invalid configuration

section "invalid configuration"
run_script bash "$n/install.sh" --silent --license noncommercial --config "$fixtures/invalid.json" --pepper-file "$fixtures/pepper"
expect_rc "installed, not started" 10
expect_output "the message points to the log" "the configuration is invalid"
check "the service is not running" test "$(state)" != active
check "the configuration errors are in the journal" bash -c "journalctl -b --no-pager -t keysgateway-install | grep -q kgtest-server"
check "the configuration errors are in the install log" grep -q kgtest-server "$log"
expect_output "unreadable certificate paths get a warning" "cannot read /nonexistent/kgtest-server.pem"
clean_slate

# ------------------------------------------------------------------------------------------------ data directory

section "custom data directory"
run_script bash "$n/install.sh" --silent --license noncommercial --config "$fixtures/dev-srv.json" --pepper-file "$fixtures/pepper" --data-dir /srv/kgdata
expect_rc "installed and started with --data-dir [container substitute]" 0
check "the data directory is keysgateway 0700" test "$(mode_owner /srv/kgdata)" = "700 keysgateway:keysgateway"
check "the drop-in data-dir.conf allows writing to it" grep -qx 'ReadWritePaths=/srv/kgdata' "$dropins/data-dir.conf"
check "systemctl show: ReadWritePaths has /srv/kgdata" bash -c "systemctl show -p ReadWritePaths keysgateway | grep -q /srv/kgdata"
check "/health/live is 200 [container substitute]" wait_health
check "the store files are in /srv/kgdata and belong to keysgateway" bash -c "ls /srv/kgdata/*.db && test -z \"\$(find /srv/kgdata ! -user keysgateway)\""
section "package manager removal keeps the data"
if [ "$kind" = deb ]; then
    run_script dpkg --purge keysgateway
    expect_rc "dpkg --purge" 0
else
    run_script rpm -e keysgateway
    expect_rc "rpm -e" 0
fi
expect_output "the removal names the custom data directory" "/srv/kgdata"
expect_output "the removal names the license key among the kept files" "license key (license.key): /etc/keysgateway"
check "/srv/kgdata is kept" bash -c "ls /srv/kgdata/*.db"
check "/var/lib/keysgateway is kept" test -d /var/lib/keysgateway
check "/etc/keysgateway is kept" test -f "$config"
run_script bash "$n/uninstall.sh" --silent --purge-config
expect_rc "uninstall.sh --purge-config after the package is gone" 0
check "/etc/keysgateway is deleted" test ! -e /etc/keysgateway
check "/srv/kgdata is still kept" bash -c "ls /srv/kgdata/*.db"
check "--purge-config removed the drop-in data-dir.conf written by install.sh" test ! -e "$dropins/data-dir.conf"
check "--purge-config removed the drop-in development-key.conf written by install.sh" test ! -e "$dropins/development-key.conf"
check "--purge-config left the other drop-ins alone" test -f "$substitute"
clean_slate

section "a stale data-directory drop-in from an earlier installation"
printf '%s\n[Service]\n%s\n' "# Written by install.sh: the KeysGateway data directory /srv/kgold." "ReadWritePaths=/srv/kgold" > "$dropins/data-dir.conf"
systemctl daemon-reload
install -m 0644 "$fixtures/pepper" "$fixtures/pepper-readable"
run_script bash "$n/install.sh" --silent --license noncommercial --config "$fixtures/dev.json" --pepper-file "$fixtures/pepper-readable"
expect_rc "installed and started with the default data directory [container substitute]" 0
expect_output "the stale drop-in is reported as removed" "of an earlier installation with another data directory was removed"
expect_output "a readable --pepper-file source gets a warning" "can be read by other users"
check "the stale drop-in is gone" test ! -e "$dropins/data-dir.conf"
check "systemctl show: ReadWritePaths no longer has /srv/kgold" bash -c "! systemctl show -p ReadWritePaths keysgateway | grep -q /srv/kgold"
check "the service is active [container substitute]" test "$(state)" = active
rm -f "$fixtures/pepper-readable"
clean_slate

section "direct package installation: the keysgateway command makes files the service can read"
if [ "$kind" = deb ]; then run_script dpkg -i "$n"/*.deb; else run_script rpm -U "$n"/*.rpm; fi
expect_rc "the package installs without install.sh" 0
expect_output "the package recommends install.sh" "recommended way to configure it is install.sh"
expect_output "the package names the pepper command" "keysgateway pepper create --out /etc/keysgateway/secrets/token-pepper"
run_script keysgateway pepper create --out "$pepper_file"
expect_rc "keysgateway pepper create --out, run by root" 0
check "the pepper is root:root 0600 (systemd reads it for LoadCredential=)" test "$(mode_owner "$pepper_file")" = "600 root:root"
init_options=(--backend development --acknowledge-single-copy --data-dir /var/lib/keysgateway --no-kmip --vault-port 8200
    --health-port 8201 --server-cert "$fixtures/server.pem" --server-key "$fixtures/server.key" --pepper-file "$pepper_file")
run_script keysgateway config init --out "$config" "${init_options[@]}"
expect_rc "keysgateway config init --out /etc/keysgateway/appsettings.json, run by root" 0
check "the configuration is root:keysgateway 0640" test "$(mode_owner "$config")" = "640 root:keysgateway"
check "the service user can read the configuration" runuser -u keysgateway -- test -r "$config"
config_sha=$(sha "$config")
run_script keysgateway config init --out "$config" "${init_options[@]}"
expect_rc "config init over an existing configuration without --force fails" 2
check "the existing configuration is unchanged" test "$(sha "$config")" = "$config_sha"
check "the existing configuration keeps root:keysgateway 0640" test "$(mode_owner "$config")" = "640 root:keysgateway"
run_script bash -c "cd /etc/keysgateway && keysgateway config init --out appsettings.json --force $(printf '%q ' "${init_options[@]}")"
expect_rc "config init --force with a relative --out in /etc/keysgateway" 0
check "the replaced configuration is root:keysgateway 0640" test "$(mode_owner "$config")" = "640 root:keysgateway"
run_script keysgateway config init --out "$fixtures/elsewhere.json" "${init_options[@]}"
expect_rc "config init outside /etc/keysgateway" 0
check "a configuration outside /etc/keysgateway stays root:root 0600" test "$(mode_owner "$fixtures/elsewhere.json")" = "600 root:root"
rm -f "$fixtures/elsewhere.json"
clean_slate

# ------------------------------------------------------------------------------------------------ interactive

section "interactive first installation (answers through a terminal)"
# The license text goes through $PAGER (cat here: a pager would wait for a key); declining installs nothing.
run_script env PAGER=cat timeout 300 script -qec "bash $n/install.sh" /dev/null <<< "$(printf '%s\n' 3 n)"
expect_rc "declining the license stops the installation" 1
expect_output "the declined license was shown" "Internal Server License Agreement"
expect_output "the declined license: the message says nothing was installed" "The license was not accepted"
check "nothing was installed by the declined license" not_installed
answers=$(printf '%s\n' 2 y '' n y '' y '' 5 y y n "$fixtures/server.pem" "$fixtures/server.key" y y y)
run_script env PAGER=cat timeout 300 script -qec "bash $n/install.sh" /dev/null <<< "$answers"
expect_rc "installed and started from the answers [container substitute]" 0
check "the install log records the accepted license type" grep -q "License type: trial (the user accepted its terms)" "$log"
check "the service is active [container substitute]" test "$(state)" = active
check "/health/live is 200 [container substitute]" wait_health
check "the configuration has the development backend and no KMIP" bash -c "grep -q '\"Type\": \"Development\"' '$config' && grep -q '\"Enabled\": false' '$config'"
check "the certificates were copied into /etc/keysgateway/certs (root:keysgateway 0640)" \
    bash -c "test \"\$(stat -c '%a %U:%G' /etc/keysgateway/certs/server.key)\" = '640 root:keysgateway' && grep -q /etc/keysgateway/certs/server.pem '$config'"
check "appsettings.json is root:keysgateway 0640" test "$(mode_owner "$config")" = "640 root:keysgateway"
run_script bash "$n/uninstall.sh" --silent --purge-config
expect_rc "uninstalled" 0
clean_slate

section "interactive first installation with generated certificates"
answers=$(printf '%s\n' 1 y '' n y '' y '' 5 y y y gateway.test,10.0.0.5 y y)
run_script env PAGER=cat timeout 300 script -qec "bash $n/install.sh" /dev/null <<< "$answers"
expect_rc "installed and started with generated certificates [container substitute]" 0
expect_output "the generated certificates are named in the output" "gateway.test, 10.0.0.5, localhost, 127.0.0.1, ::1"
check "the service is active [container substitute]" test "$(state)" = active
certs=/etc/keysgateway/certs
check "the server certificate, its key and the authority are root:keysgateway 0640" \
    bash -c "for f in ca.pem server.pem server.key; do test \"\$(stat -c '%a %U:%G' $certs/\$f)\" = '640 root:keysgateway' || exit 1; done"
check "client.pem and client.key stay root only (0600)" \
    bash -c "for f in client.pem client.key; do test \"\$(stat -c '%a %U:%G' $certs/\$f)\" = '600 root:root' || exit 1; done"
check "the authority key was not kept" bash -c "! ls $certs | grep -q 'ca.key'"
check "the configuration names the generated certificate and key" bash -c "grep -q $certs/server.pem '$config' && grep -q $certs/server.key '$config'"
check "the server certificate lists the given names" bash -c "openssl x509 -in $certs/server.pem -noout -text | grep -q 'DNS:gateway.test' && openssl x509 -in $certs/server.pem -noout -text | grep -q 'IP Address:10.0.0.5'"
check "the server certificate verifies against the authority" openssl verify -CAfile "$certs/ca.pem" "$certs/server.pem"
check "the client certificate verifies against the authority" openssl verify -CAfile "$certs/ca.pem" "$certs/client.pem"
check "the install log records no private key" bash -c "! grep -q 'PRIVATE KEY' '$log'"
run_script bash "$n/uninstall.sh" --silent --purge-config
expect_rc "uninstalled" 0
clean_slate

# ------------------------------------------------------------------------------------------------ dependencies

section "the license check without libssl and with --no-deps: a clear message, nothing installed"
# An ldconfig that lists no library makes libssl look missing (removing it would break the container).
fakebin=/root/kgtest-fakebin
install -d -m 0755 "$fakebin"
printf '#!/bin/sh\n# TEST ONLY: an ldconfig that lists no library\nexit 0\n' > "$fakebin/ldconfig"
chmod 0755 "$fakebin/ldconfig"
run_script env PATH="$fakebin:$PATH" bash "$n/install.sh" --silent --license internal --license-key-file "$fixtures/corrupted.key" --no-deps
expect_rc "the license check needs OpenSSL, which --no-deps does not install" 1
expect_output "the message names OpenSSL and --no-deps" "needs OpenSSL, and --no-deps prevents installing it"
if [ "$kind" = deb ]; then
    expect_output "the message names a libssl package" "Install the package libssl"
else
    expect_output "the message names openssl-libs" "Install the package openssl-libs"
fi
check "the key was not checked (OpenSSL first)" bash -c "! grep -q 'outcome corrupted' <(tail -n 5 '$log')"
check "nothing was installed without OpenSSL" not_installed
rm -rf "$fakebin"

section "missing libssl: a clear dependency error (--no-deps)"
if [ "$kind" = deb ]; then
    ssl=$(dpkg-query -W -f='${Package} ${db:Status-Status}\n' 'libssl3*' 'libssl1.1' 2> /dev/null | awk '$2 == "installed" { print $1 }')
    # Only from the dpkg database: coreutils and systemd need the library, so its files are put back.
    for p in $ssl; do
        dpkg -L "$p" | while IFS= read -r f; do if [ -f "$f" ] || [ -L "$f" ]; then printf '%s\n' "$f"; fi; done > /root/kgtest-ssl-files
        tar -cf /root/kgtest-ssl.tar -T /root/kgtest-ssl-files 2> /dev/null
        dpkg --remove --force-depends --force-remove-essential "$p" > /dev/null 2>&1
        tar -xf /root/kgtest-ssl.tar -C / 2> /dev/null
    done
    check "libssl is no longer installed for dpkg (its files were put back)" bash -c "! dpkg-query -W -f='\${db:Status-Status}\n' $ssl 2> /dev/null | grep -qx installed"
else
    # Only from the rpm database: rpm itself needs the library.
    rpm -e --nodeps --justdb openssl-libs > /dev/null 2>&1
fi
run_script bash "$n/install.sh" --silent --license noncommercial --no-deps
expect_rc "the installation fails" 1
if [ "$kind" = deb ]; then
    expect_output "the missing dependency is named" "Missing dependencies: libssl3t64 | libssl3 | libssl1.1"
else
    expect_output "the missing dependency is named" "Missing dependencies: openssl-libs"
fi
check "no package is left installed" not_installed

# ------------------------------------------------------------------------------------------------ summary

section "summary"
echo "passed: $passed, failed: $failed, skipped: $skipped"
for f in "${failures[@]}"; do echo "  FAILED: $f"; done
[ "$failed" -eq 0 ]
