#!/bin/bash
# install.sh: installs or upgrades KeysGateway from this bundle (the .deb or .rpm next to this script).
#
#   install.sh [--silent] [--license <type>] [--license-key-file <file|->] [--lang <ll[_CC]>] [--data-dir <dir>]
#              [--config <file>] [--pepper-file <file>] [--no-start] [--no-deps] [--upgrade]
#
# Needs bash 4 or later, root, systemd, apt/dpkg or dnf/yum with rpm, and a machine that matches the bundled package.
# First it asks which license applies to the use of KeysGateway (noncommercial use, commercial evaluation, a purchased
# Internal Server license or a purchased Public Server license), shows the text of that license and asks for its
# acceptance. --license <noncommercial|trial|internal|public> names the license instead and counts as accepting it;
# --silent needs it (the texts are in licenses/ next to this script).
# The Internal Server and Public Server licenses need a license key, which bin/keysgateway-license-check (the checker of
# this build) checks before anything is installed: the installed /etc/keysgateway/license.key may be kept, or a key is
# read from a file or pasted (interactive), or comes from --license-key-file (a file, or - for standard input; needed
# with --silent on a first installation). The key goes through a private temporary directory only, never into a command
# line or the log, and is stored as /etc/keysgateway/license.key (root:keysgateway 0640) after the package is installed;
# a replaced key, or one left when a license without a key is chosen, is renamed to license.key.old.
# On a first installation (no /etc/keysgateway/appsettings.json yet) it asks the questions of the Windows installer and
# writes the configuration with "config init" (or copies --config), installs the token pepper (--pepper-file, or a new
# one from "pepper create"), validates the configuration and starts the service. An upgrade keeps the configuration,
# the pepper, the data and the state of the service (a stopped or disabled service stays so).
#
# Exit codes: 0 done; 1 failure; 2 usage error; 10 installed, but the service was not started (no configuration, an
# invalid configuration, or the service did not start). Log: /var/log/keysgateway-install.log (0600, no secret values).
if [ -z "${BASH_VERSINFO-}" ] || [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
    echo "install.sh needs bash 4 or later." >&2
    exit 1
fi
set -euo pipefail
umask 077

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/messages.sh
. "$here/lib/messages.sh"
# shellcheck source=lib/log.sh
. "$here/lib/log.sh"

readonly server=/opt/keysgateway/KeysGateway.Server
readonly config_dir=/etc/keysgateway
readonly config_file=/etc/keysgateway/appsettings.json
readonly secrets_dir=/etc/keysgateway/secrets
readonly pepper_target=/etc/keysgateway/secrets/token-pepper
readonly certs_dir=/etc/keysgateway/certs
readonly development_env=/etc/keysgateway/secrets/development.env
readonly default_data_dir=/var/lib/keysgateway
readonly dropin_dir=/etc/systemd/system/keysgateway.service.d
readonly log_file=/var/log/keysgateway-install.log
readonly unit=keysgateway.service
readonly repository_url=https://github.com/Allied-Bits-Ltd/KeysGateway

# ------------------------------------------------------------------------------------------------ output and log

log() {
    kg_log "$@"
}
say() {
    local text
    text=$(msg "$@")
    printf '%s\n' "$text"
    log "$text"
}
warn() {
    local text
    text=$(msg "$@")
    printf '%s\n' "$text" >&2
    log "$text"
}

open_log() {
    # Opened once; a link or a file that is not a regular file of root is refused (see lib/log.sh).
    if ! kg_open_log "$log_file"; then
        warn ShLogFileRefused Path="$log_file"
        exit 1
    fi
    log "=== install.sh $(printf '%q ' "${original_args[@]}")(language $KG_LANGUAGE)"
}

# run <command> [arguments]: runs a command that handles no secret value, with its output in the log (and on the
# terminal unless --silent, or when it fails). Returns its exit code; the output is in $run_output.
run_output=
run() {
    local rc=0
    log "> $(printf '%q ' "$@")"
    run_output=$(kg_run_closed "$@" 2>&1) || rc=$?
    if [ -n "$run_output" ]; then
        kg_log_raw "$run_output"
        if [ "$silent" = no ] || [ "$rc" -ne 0 ]; then
            printf '%s\n' "$run_output"
        fi
    fi
    log "exit code $rc"
    return "$rc"
}

usage() {
    msg ShUsage Script="${0##*/}"
    msg ShInstallOptions
}

usage_error() {
    printf '%s\n' "$(msg ShUsageError Message="$1")" >&2
    usage >&2
    exit 2
}

# ------------------------------------------------------------------------------------------------ arguments

original_args=("$@")
silent=no
language=
license_type=
license_key_source=
data_dir=
config_source=
pepper_source=
no_start=no
no_deps=no
upgrade_only=no
problems=()

# The language first, so that every message (including usage errors) uses it.
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    case "${args[$i]}" in
        --lang) [ $((i + 1)) -lt ${#args[@]} ] && language=${args[$((i + 1))]} ;;
        --lang=*) language=${args[$i]#--lang=} ;;
    esac
done
if [ -n "$language" ] && ! [[ $language =~ ^[a-z]{2}(_[A-Z]{2})?$ ]]; then
    kg_messages_init "$here/messages" en
    usage_error "--lang $language"
fi
kg_messages_init "$here/messages" "$language"

while [ $# -gt 0 ]; do
    option=$1
    shift
    value=
    case "$option" in
        --*=*) value=${option#*=}; option=${option%%=*}; set -- "$value" "$@" ;;
    esac
    case "$option" in
        --silent) silent=yes ;;
        --no-start) no_start=yes ;;
        --no-deps) no_deps=yes ;;
        --upgrade) upgrade_only=yes ;;
        -h | --help) usage; exit 0 ;;
        --lang | --license | --license-key-file | --data-dir | --config | --pepper-file)
            if [ $# -eq 0 ] || [ -z "$1" ]; then
                problems+=("$(msg ShOptionNeedsValue Option="$option")")
                continue
            fi
            case "$option" in
                --lang) ;;
                --license)
                    case "$1" in
                        noncommercial | trial | internal | public) license_type=$1 ;;
                        *) problems+=("$(msg ShLicenseInvalid Value="$1")") ;;
                    esac
                    ;;
                --license-key-file) license_key_source=$1 ;;
                --data-dir) data_dir=$1 ;;
                --config) config_source=$1 ;;
                --pepper-file) pepper_source=$1 ;;
            esac
            shift
            ;;
        *) problems+=("$(msg ShUnknownOption Option="$option")") ;;
    esac
done
if [ ${#problems[@]} -gt 0 ]; then
    usage_error "${problems[0]}"
fi

# ------------------------------------------------------------------------------------------------ checks

if [ "$(id -u)" -ne 0 ]; then
    warn ShRunAsRoot
    exit 1
fi
open_log
if [ -n "$KG_LANGUAGE_MISSING" ]; then
    say ShLanguageFallback Language="$KG_LANGUAGE_MISSING"
fi
if [ ! -d /run/systemd/system ] || ! command -v systemctl > /dev/null 2>&1; then
    warn ShNeedsSystemd
    exit 1
fi
# LoadCredential= with %d in the unit needs systemd 248; the first line of the output is "systemd NNN (...)".
systemd_version=$(systemctl --version 2> /dev/null | sed -n '1s/^systemd \([0-9][0-9]*\).*/\1/p')
if [ -n "$systemd_version" ] && [ "$systemd_version" -lt 248 ]; then
    warn ShSystemdTooOld Version="$systemd_version"
    exit 1
fi

machine=$(uname -m)
case "$machine" in
    x86_64) deb_arch=amd64; rpm_arch=x86_64 ;;
    aarch64 | arm64) deb_arch=arm64; rpm_arch=aarch64 ;;
    *) warn ShUnsupportedArchitecture Machine="$machine"; exit 1 ;;
esac

if command -v dpkg > /dev/null 2>&1 && command -v apt-get > /dev/null 2>&1; then
    kind=deb
elif command -v rpm > /dev/null 2>&1 && { command -v dnf > /dev/null 2>&1 || command -v yum > /dev/null 2>&1; }; then
    kind=rpm
    rpm_tool=dnf
    command -v dnf > /dev/null 2>&1 || rpm_tool=yum
elif command -v zypper > /dev/null 2>&1; then
    warn ShZypperUnsupported
    exit 1
else
    warn ShNoPackageManager
    exit 1
fi

shopt -s nullglob
if [ "$kind" = deb ]; then
    packages=("$here"/keysgateway_*_"$deb_arch".deb)
else
    packages=("$here"/keysgateway-*."$rpm_arch".rpm)
fi
shopt -u nullglob
if [ ${#packages[@]} -ne 1 ]; then
    warn ShPackageNotFound Machine="$machine" Directory="$here"
    exit 1
fi
package=${packages[0]}
package_name=${package##*/}

# The package must match the checksum list of the bundle.
if [ ! -f "$here/SHA256SUMS" ]; then
    warn ShChecksumMismatch File="$package_name"
    exit 1
fi
expected=$(awk -v n="$package_name" '$2 == n || $2 == "*" n { print $1; exit }' "$here/SHA256SUMS")
actual=$(sha256sum "$package" | awk '{ print $1 }')
if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
    warn ShChecksumMismatch File="$package_name"
    exit 1
fi
log "Package $package_name (sha256 $actual) for $machine, package manager $kind."

if [ "$kind" = deb ]; then
    package_version=$(dpkg-deb -f "$package" Version)
    installed_status=$(dpkg-query -W -f='${db:Status-Status}' keysgateway 2> /dev/null || true)
    installed_version=
    if [ "$installed_status" = installed ]; then
        installed_version=$(dpkg-query -W -f='${Version}' keysgateway)
    fi
else
    package_version=$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "$package" 2> /dev/null)
    installed_version=$(rpm -q --qf '%{VERSION}-%{RELEASE}' keysgateway 2> /dev/null || true)
    if ! rpm -q keysgateway > /dev/null 2>&1; then
        installed_version=
    fi
fi
log "Package version $package_version; installed version ${installed_version:-none}."
# version_older <a> <b>: true when package version a sorts before b (dpkg rules for a deb; for an rpm the versions,
# checked to hold only version characters, are compared by sort -V, which also sorts "~" first).
version_older() {
    if [ "$kind" = deb ]; then
        dpkg --compare-versions "$1" lt "$2"
        return
    fi
    [[ $1 =~ ^[A-Za-z0-9.~+_-]+$ && $2 =~ ^[A-Za-z0-9.~+_-]+$ ]] || return 1
    [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]
}
if [ -n "$installed_version" ] && version_older "$package_version" "$installed_version"; then
    warn ShDowngradeRefused Installed="$installed_version" Version="$package_version"
    exit 1
fi
if [ "$upgrade_only" = yes ] && [ -z "$installed_version" ]; then
    warn ShNotInstalledForUpgrade
    exit 1
fi

# The configuration decides between a first configuration and keeping what is there.
configured=no
[ -e "$config_file" ] && configured=yes
if [ "$configured" = yes ] || [ "$upgrade_only" = yes ]; then
    for option_value in "--config:$config_source" "--data-dir:$data_dir"; do
        if [ -n "${option_value#*:}" ]; then
            say ShOptionIgnored Option="${option_value%%:*}" Path="$config_file"
        fi
    done
    config_source=
    data_dir=
fi

# ------------------------------------------------------------------------------------------------ helpers

# is_safe_path <path>: absolute, without "." or ".." components or a trailing "/", only characters that need no
# quoting in a unit file or in JSON.
is_safe_path() {
    local path=$1
    [[ $path =~ ^/[A-Za-z0-9._/+-]+$ ]] || return 1
    [[ /$path/ == */./* || /$path/ == */../* || $path == *//* || $path == */ ]] && return 1
    return 0
}

# strip_slashes <path>: prints the path without trailing slashes ("/" stays "/").
strip_slashes() {
    local path=$1
    while [[ $path == ?*/ ]]; do
        path=${path%/}
    done
    printf '%s' "$path"
}

# check_data_dir <dir>: the data directory must be safe to give to the service: not a system directory, every existing
# parent owned by root and writable by nobody else (so no other user can replace it), an existing directory not
# writable by its group or others, everything in it owned by root or keysgateway, writable by nobody else and not a
# link (so no other user can have planted or still change a store or a backup), and an existing directory other than
# the default must be empty or hold KeysGateway data. Prints the problem and returns 1 when it cannot be used.
check_data_dir() {
    local dir=$1 parent owner mode entry service_uid
    if ! is_safe_path "$dir"; then
        warn ShDataDirInvalid Path="$dir"
        return 1
    fi
    case "$dir/" in
        / | /bin/* | /boot/* | /dev/* | /etc/* | /home/* | /lib/* | /lib32/* | /lib64/* | /libx32/* | /proc/* | /root/* | \
            /run/* | /sbin/* | /sys/* | /tmp/* | /usr/* | /var/tmp/* | /var/run/* | /var/lock/* | /opt/keysgateway/* | \
            /var/log/* | /var/cache/* | /var/spool/* | /var/mail/* | /opt/ | /srv/ | /var/ | /var/lib/ | /mnt/ | /media/)
            warn ShDataDirInvalid Path="$dir"
            return 1
            ;;
    esac
    parent=$dir
    while [ "$parent" != / ]; do
        parent=$(dirname "$parent")
        [ -e "$parent" ] || [ -L "$parent" ] || continue
        if [ -L "$parent" ] || [ ! -d "$parent" ]; then
            warn ShDataDirUnsafeParent Path="$dir" Parent="$parent"
            return 1
        fi
        owner=$(stat -c %u "$parent") || return 1
        mode=$(stat -c %a "$parent") || return 1
        if [ "$owner" != 0 ] || (((8#$mode & 8#022) != 0)); then
            warn ShDataDirUnsafeParent Path="$dir" Parent="$parent"
            return 1
        fi
    done
    if [ -L "$dir" ] || { [ -e "$dir" ] && [ ! -d "$dir" ]; }; then
        warn ShDataDirInvalid Path="$dir"
        return 1
    fi
    if [ -d "$dir" ]; then
        mode=$(stat -c %a "$dir") || return 1
        if (((8#$mode & 8#022) != 0)); then
            warn ShDataDirWritable Path="$dir" Mode="$mode"
            return 1
        fi
        # The service user may not exist yet (first installation): then only root may own the entries.
        service_uid=$(id -u keysgateway 2> /dev/null) || service_uid=0
        entry=$(find "$dir" -mindepth 1 \( -type l -o \( ! -uid 0 ! -uid "$service_uid" \) -o -perm /022 \) -print -quit) \
            || return 1
        if [ -n "$entry" ]; then
            warn ShDataDirForeignEntry Path="$dir" Entry="$entry"
            return 1
        fi
    fi
    if [ -d "$dir" ] && [ "$dir" != "$default_data_dir" ]; then
        owner=$(stat -c %U "$dir") || return 1
        if [ "$owner" != root ] && [ "$owner" != keysgateway ]; then
            warn ShDataDirNotOwned Path="$dir"
            return 1
        fi
        while IFS= read -r -d '' entry; do
            case "${entry##*/}" in
                *.db | *.db-wal | *.db-shm | *.db-journal | backups) ;;
                *) warn ShDataDirNotEmpty Path="$dir"; return 1 ;;
            esac
        done < <(find "$dir" -mindepth 1 -maxdepth 1 -print0)
    fi
    return 0
}

# prepare_data_dir <dir>: creates the data directory (missing parents root 0755) for the service user, and for a
# directory other than the default the drop-in that lets the service write to it.
prepare_data_dir() {
    local dir=$1 path='' part
    check_data_dir "$dir" || return 1
    IFS=/ read -r -a parts <<< "${dir#/}"
    for part in "${parts[@]:0:${#parts[@]}-1}"; do
        path=$path/$part
        [ -d "$path" ] || run install -d -m 0755 -o root -g root "$path" || return 1
    done
    if [ -d "$dir" ]; then
        run chown keysgateway:keysgateway "$dir" || return 1
        run chmod 0700 "$dir" || return 1
    else
        run install -d -m 0700 -o keysgateway -g keysgateway "$dir" || return 1
    fi
    if [ "$dir" != "$default_data_dir" ]; then
        # Also replaces a drop-in that names another directory (left from an earlier installation).
        write_dropin data-dir.conf "# Written by install.sh: the KeysGateway data directory $dir." "ReadWritePaths=$dir" || return 1
        say ShDataDirDropIn Path="$dropin_dir/data-dir.conf"
    elif [ -e "$dropin_dir/data-dir.conf" ] || [ -L "$dropin_dir/data-dir.conf" ]; then
        # A drop-in left from an earlier installation with another data directory would keep that directory writable
        # for the service (or break its start when the directory is gone).
        if [ -L "$dropin_dir" ]; then
            warn ShLinkRefused Path="$dropin_dir"
            return 1
        fi
        log "Removing the stale drop-in $dropin_dir/data-dir.conf: $(sed -n 's/^ReadWritePaths=//p' "$dropin_dir/data-dir.conf" 2> /dev/null | head -n 1)"
        run rm -f -- "$dropin_dir/data-dir.conf" || return 1
        say ShStaleDropInRemoved Path="$dropin_dir/data-dir.conf"
    fi
    return 0
}

# write_dropin <name> <comment> <setting>: writes /etc/systemd/system/keysgateway.service.d/<name> (root 0644).
write_dropin() {
    if [ -L "$dropin_dir" ] || [ -L "$dropin_dir/$1" ]; then
        warn ShLinkRefused Path="$dropin_dir/$1"
        return 1
    fi
    # Called as "write_dropin ... || exit 1", where errexit does not apply: every step is checked.
    install -d -m 0755 -o root -g root "$dropin_dir" || return 1
    rm -f -- "$dropin_dir/$1.new" || return 1
    printf '%s\n[Service]\n%s\n' "$2" "$3" > "$dropin_dir/$1.new" || return 1
    chmod 0644 "$dropin_dir/$1.new" || return 1
    mv -f -- "$dropin_dir/$1.new" "$dropin_dir/$1" || return 1
    log "Wrote $dropin_dir/$1 ($3)."
}

# install_file <source> <target> <group> <mode>: copies a file the target of which does not exist yet.
install_file() {
    if [ -e "$2" ] || [ -L "$2" ]; then
        warn ShFileExists Path="$2"
        return 1
    fi
    run install -m "$4" -o root -g "$3" "$1" "$2"
}

# copy_certificate <file>: copies a certificate or key into /etc/keysgateway/certs (readable by the service) and
# prints the new path; a different file of the same name gets a number.
copy_certificate() {
    local source=$1 name base extension target n=1
    name=${source##*/}
    base=${name%.*}
    extension=
    [ "$base" != "$name" ] && extension=.${name##*.}
    target=$certs_dir/$name
    while [ -e "$target" ]; do
        # (sha256sum, not cmp: diffutils is not installed everywhere)
        if [ "$(sha256sum < "$source")" = "$(sha256sum < "$target")" ]; then
            printf '%s\n' "$target"
            return 0
        fi
        n=$((n + 1))
        target=$certs_dir/$base-$n$extension
    done
    install -m 0640 -o root -g keysgateway "$source" "$target" < /dev/null || return 1
    log "Copied $source to $target."
    printf '%s\n' "$target"
}

service_state() {
    systemctl is-active "$unit" 2> /dev/null || true
}

# wait_active: the gateway stops itself when a store cannot be opened; it must still run a moment after the start.
wait_active() {
    [ "$(service_state)" = active ] || return 1
    sleep 5
    [ "$(service_state)" = active ]
}

# ------------------------------------------------------------------------------------------------ questions

yes_answers='^([yY]|[yY][eE][sS])$'
no_answers='^([nN]|[nN][oO])$'
if [ "$KG_LANGUAGE" = de ] || [[ $KG_LANGUAGE == de_* ]]; then
    yes_answers='^([yYjJ]|[yY][eE][sS]|[jJ][aA])$'
    no_answers='^([nN]|[nN][oO]|[nN][eE][iI][nN])$'
fi

# ask <variable> <prompt> [default]: reads one line; an empty answer gives the default.
ask() {
    local answer prompt=$2 default=${3-}
    if [ -n "$default" ]; then
        prompt="$prompt [$default]"
    fi
    read -r -p "$prompt: " answer || exit 1
    [ -n "$answer" ] || answer=$default
    printf -v "$1" '%s' "$answer"
    log "Question: $2 -> $answer"
}

# ask_yes_no <prompt> <y|n>: returns 0 for yes.
ask_yes_no() {
    local answer hint
    if [ "$2" = y ]; then hint=$(msg ShYesNoDefaultYes); else hint=$(msg ShYesNoDefaultNo); fi
    while true; do
        read -r -p "$1 $hint " answer || exit 1
        [ -n "$answer" ] || answer=$2
        if [[ $answer =~ $yes_answers ]]; then log "Question: $1 -> yes"; return 0; fi
        if [[ $answer =~ $no_answers ]]; then log "Question: $1 -> no"; return 1; fi
    done
}

ask_port() {
    local value
    while true; do
        ask value "$2" "$3"
        if [[ $value =~ ^[0-9]{1,5}$ ]] && [ "$value" -ge 1 ] && [ "$value" -le 65535 ]; then
            printf -v "$1" '%s' "$value"
            return 0
        fi
        msg CommonPortRange Min=1 Max=65535
    done
}

ask_required() {
    local value
    while true; do
        ask value "$2" "${3-}"
        if [ -n "$value" ]; then
            printf -v "$1" '%s' "$value"
            return 0
        fi
        msg ShValueRequired Field="$2"
    done
}

# ask_file <variable> <prompt> <optional yes|no>: an absolute path of an existing file (or empty when optional).
ask_file() {
    local value
    while true; do
        ask value "$2"
        if [ -z "$value" ] && [ "$3" = yes ]; then
            printf -v "$1" '%s' ''
            return 0
        fi
        if [ -z "$value" ]; then
            msg ShValueRequired Field="$2"
        elif [[ $value != /* ]]; then
            msg ShPathNotAbsolute Path="$value"
        elif [ ! -f "$value" ]; then
            msg ShFileNotFound Path="$value"
        else
            printf -v "$1" '%s' "$value"
            return 0
        fi
    done
}

# The license types: the values of --license and the names of the texts in licenses/ next to this script.
license_ids=(noncommercial trial internal public)
license_messages=(CommonLicenseNoncommercial CommonLicenseTrial CommonLicenseInternal CommonLicensePublic)

# show_license <file>: the text, through a pager when the output is a terminal ($PAGER, else less or more).
show_license() {
    local file=$1 pager=
    if [ -t 1 ]; then
        pager=${PAGER:-}
        if [ -z "$pager" ] && command -v less > /dev/null 2>&1; then
            pager='less'
        elif [ -z "$pager" ] && command -v more > /dev/null 2>&1; then
            pager='more'
        fi
    fi
    if [ -n "$pager" ]; then
        # shellcheck disable=SC2086 # $PAGER may carry options
        $pager "$file" || true
    else
        cat "$file"
    fi
}

# choose_license: which license applies to the use of KeysGateway, and its acceptance. --license names the license and
# counts as accepting it (it is the only way in a silent run or with --upgrade, which have no one to ask). Otherwise the user chooses,
# the text is shown, and the terms must be accepted. Sets license_type.
choose_license() {
    local choice i text
    if [ -n "$license_type" ]; then
        log "License type: $license_type (given with --license; its terms are accepted)."
        return 0
    fi
    if [ "$silent" = yes ] || [ "$upgrade_only" = yes ]; then
        warn ShLicenseRequired Directory="$here/licenses" Url="$repository_url"
        exit 2
    fi
    if [ ! -t 0 ]; then
        warn ShNeedsTerminal
        exit 2
    fi
    echo
    msg CommonLicenseTypePrompt
    for i in "${!license_ids[@]}"; do
        printf '  %d) %s\n' $((i + 1)) "$(msg "${license_messages[$i]}")"
    done
    while true; do
        ask choice "$(msg ShBackendChoice)"
        case "$choice" in
            1 | 2 | 3 | 4) license_type=${license_ids[$((choice - 1))]}; break ;;
        esac
    done
    text=$here/licenses/$license_type.txt
    if [ ! -f "$text" ]; then
        warn ShLicenseTextMissing Path="$text"
        exit 1
    fi
    show_license "$text"
    if ! ask_yes_no "$(msg ShLicenseAccept)" n; then
        say ShLicenseDeclined
        exit 1
    fi
    log "License type: $license_type (the user accepted its terms)."
}

# ------------------------------------------------------------------------------------------------ license key

readonly checker_name=bin/keysgateway-license-check
readonly checker=$here/$checker_name
readonly license_key_target=$config_dir/license.key
readonly license_key_old=$config_dir/license.key.old
# A key file that is copied into the private directory before it is checked (a key is about 1,200 characters); a
# larger one is checked where it is, and the checker says why it is refused.
readonly key_copy_limit=65536
checker_ready=no
key_dir=
# What happens to /etc/keysgateway/license.key after the package is installed: store (key_file), keep, retire or none.
key_action=none
key_file=
# The result of the last check_license_key: the checker's exit code and its key=value lines.
check_rc=0
declare -gA check_values=()

# key_interactive: true when the user can be asked about the key (not --silent, not --upgrade, a terminal).
key_interactive() {
    [ "$silent" = no ] && [ "$upgrade_only" = no ] && [ -t 0 ]
}

key_installed() {
    [ -e "$license_key_target" ] || [ -L "$license_key_target" ]
}

# check_key_paths: /etc/keysgateway, license.key and (when a key is installed) license.key.old must not be links or
# other than a directory and regular files, as for the other files the script writes.
check_key_paths() {
    local path
    if [ -L "$config_dir" ] || { [ -e "$config_dir" ] && [ ! -d "$config_dir" ]; }; then
        warn ShLinkRefused Path="$config_dir"
        return 1
    fi
    for path in "$license_key_target" "$license_key_old"; do
        if [ -L "$path" ] || { [ -e "$path" ] && [ ! -f "$path" ]; }; then
            warn ShLinkRefused Path="$path"
            return 1
        fi
        key_installed || break
    done
    return 0
}

# shellcheck disable=SC2317,SC2329 # called through the EXIT trap
remove_key_dir() {
    if [ -n "$key_dir" ]; then
        rm -rf -- "$key_dir"
        key_dir=
    fi
}

# make_key_dir: the private directory (0700, made under umask 077) for the key input and the checker's error output,
# removed when the script exits (an earlier EXIT trap still runs). It takes no arguments: set -- below only parses the
# earlier trap.
# shellcheck disable=SC2120
make_key_dir() {
    local previous
    [ -z "$key_dir" ] || return 0
    if ! key_dir=$(umask 077 && mktemp -d --tmpdir keysgateway-key.XXXXXXXX) || [ -z "$key_dir" ]; then
        key_dir=
        log "Could not create a temporary directory for the license key."
        warn CommonLicenseKeyCheckerFailed LogFile="$log_file"
        exit 1
    fi
    previous=$(trap -p EXIT)
    if [ -n "$previous" ]; then
        eval "set -- $previous"
        # shellcheck disable=SC2064 # the earlier handler is added as it is now
        trap "remove_key_dir; $3" EXIT
    else
        trap remove_key_dir EXIT
    fi
    # Ctrl-C and termination end the script through exit, so that the EXIT trap removes the directory.
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    log "Temporary directory for the license key: $key_dir"
}

# has_libssl: true when the dynamic linker knows libssl.so.3 or libssl.so.1.1 (the checker's .NET cryptography loads
# one of them). Without ldconfig it cannot tell, and the checker simply runs.
has_libssl() {
    local tool listing
    tool=$(command -v ldconfig 2> /dev/null) || tool=
    if [ -z "$tool" ] && [ -x /sbin/ldconfig ]; then
        tool=/sbin/ldconfig
    fi
    [ -n "$tool" ] || return 0
    listing=$("$tool" -p 2> /dev/null) || listing=
    [[ $listing =~ libssl\.so\.(3|1\.1)[[:space:]] ]]
}

# ensure_checker_dependencies: the checker of this bundle must match SHA256SUMS, and OpenSSL must be installed before
# it runs: the package that depends on it is not installed yet. The library is installed with the package manager
# (libssl3t64, libssl3 or libssl1.1, whichever apt knows first; openssl-libs with dnf or yum); --no-deps refuses.
ensure_checker_dependencies() {
    local expected actual candidate='' p rc=0
    [ "$checker_ready" = no ] || return 0
    expected=$(awk -v n="$checker_name" '$2 == n || $2 == "*" n { print $1; exit }' "$here/SHA256SUMS")
    actual=
    if [ -f "$checker" ]; then
        actual=$(sha256sum < "$checker" | awk '{ print $1 }')
    fi
    if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
        warn ShChecksumMismatch File="$checker_name"
        exit 1
    fi
    if ! has_libssl; then
        if [ "$kind" = deb ]; then
            for p in libssl3t64 libssl3 libssl1.1; do
                if apt-cache show --no-all-versions "$p" > /dev/null 2>&1; then
                    candidate=$p
                    break
                fi
            done
            [ -n "$candidate" ] || candidate=libssl3
        else
            candidate=openssl-libs
        fi
        log "libssl.so.3 and libssl.so.1.1 are not installed (ldconfig -p); the license check needs $candidate."
        if [ "$no_deps" = yes ]; then
            warn ShLicenseKeyNeedsOpenssl Package="$candidate"
            exit 1
        fi
        umask 022
        if [ "$kind" = deb ]; then
            run env DEBIAN_FRONTEND=noninteractive apt-get install -y "$candidate" || rc=$?
        else
            run "$rpm_tool" install -y "$candidate" || rc=$?
        fi
        umask 077
        if [ "$rc" -ne 0 ]; then
            warn ShPackageFailed LogFile="$log_file"
            exit 1
        fi
    fi
    checker_ready=yes
}

# cv <name>: a value of the last check (empty when the checker did not print it).
cv() {
    printf '%s' "${check_values[$1]-}"
}

# check_ran: true when the checker ran and decided (exit code 0 or 10..18); anything else means it could not run.
check_ran() {
    [ "$check_rc" -eq 0 ] || { [ "$check_rc" -ge 10 ] && [ "$check_rc" -le 18 ]; }
}

# check_license_key <file> <internal|public>: runs the checker of this build on a key file (only paths on its command
# line), sets check_rc and check_values and logs the outcome (never the key text: the checker prints none).
check_license_key() {
    local file=$1 type=$2 output='' line name errors summary
    check_rc=0
    check_values=()
    log "> $(printf '%q ' "$checker" --key-file "$file" --type "$type")"
    output=$(kg_run_closed "$checker" --key-file "$file" --type "$type" < /dev/null 2> "$key_dir/check.err") || check_rc=$?
    while IFS= read -r line; do
        name=${line%%=*}
        if [[ $line == *=* && $name =~ ^[A-Za-z]+$ ]]; then
            check_values[$name]=${line#*=}
        fi
    done <<< "$output"
    # Standard error holds a usage line, the type of an unexpected error or a message of the runtime; never key text.
    errors=$(head -c 2000 "$key_dir/check.err" 2> /dev/null | tr -s '\n' ' ') || errors=
    rm -f -- "$key_dir/check.err"
    [ -z "$errors" ] || log "License checker (standard error): $errors"
    summary="License check of $file for the license type $type: exit code $check_rc, outcome ${check_values[outcome]:-none}"
    [ -z "$(cv detail)" ] || summary+=" ($(cv detail))"
    if [ "$check_rc" -eq 0 ]; then
        summary+=", licensee $(cv licensee), type $(cv type), seats $(cv seats), term $(cv term), expires $(cv expires),"
        summary+=" updates until $(cv updatesUntil), latest major $(cv latestMajor), evaluation $(cv evaluation), clock behind $(cv clockBehind)"
    elif [ "$check_rc" -eq 18 ]; then
        summary+=", version failures $(cv versionFailures), minimum $(cv minimumMajor), limit $(cv majorLimit),"
        summary+=" release date limit $(cv releaseDateLimit), build $(cv buildMajor) released $(cv buildReleaseDate)"
    fi
    [ -z "$(cv fileError)" ] || summary+=", file error $(cv fileError)"
    check_ran || summary+="; the license checker could not run"
    log "$summary."
}

# license_type_name <internal|public|1|2>: the translated name of a license type.
license_type_name() {
    case "$1" in
        internal | 1) msg CommonLicenseKeyTypeInternal ;;
        public | 2) msg CommonLicenseKeyTypePublic ;;
        *) printf '%s\n' "$1" ;;
    esac
}

# license_details: the translated details of the key of the last (valid) check.
license_details() {
    local seats latest updates term
    seats=$(cv seats)
    if [[ $seats == -* ]]; then
        seats=$(msg CommonLicenseKeySeatsUnlimited)
    elif [ "$seats" = 0 ]; then
        seats=$(msg CommonLicenseKeySeatsCountry)
    fi
    latest=$(cv latestMajor)
    [ -n "$latest" ] || latest=$(msg CommonLicenseKeyAnyVersion)
    updates=$(cv updatesUntil)
    [ -n "$updates" ] || updates=$(msg CommonLicenseKeyUpdatesUnlimited)
    term=$(cv term)
    if [ "${term,,}" = graceperiod ] && [ -n "$(cv graceUntil)" ]; then
        term=$(msg CommonLicenseKeyTermGrace Date="$(cv graceUntil)")
    elif [ -n "$(cv expires)" ]; then
        term=$(msg CommonLicenseKeyTermExpires Date="$(cv expires)")
    else
        term=$(msg CommonLicenseKeyTermPerpetual)
    fi
    # The licensee last: its text is not searched for the other placeholders.
    msg CommonLicenseKeyValid Type="$(license_type_name "$(cv type)")" Seats="$seats" LatestMajor="$latest" \
        UpdatesUntil="$updates" Term="$term" Licensee="$(cv licensee)"
    if [ "$(cv evaluation)" = true ]; then
        msg CommonLicenseKeyEvaluation
    fi
    if [ "$(cv clockBehind)" = true ]; then
        msg CommonLicenseKeyClockBehind Today="$(cv localToday)" Effective="$(cv effectiveToday)"
    fi
}

# license_refusal <path>: the translated reason why the last check refused the key (the path names the file the user
# gave), or that the checker could not run.
license_refusal() {
    local failures reasons='' limit
    if ! check_ran || [ "$check_rc" -eq 0 ]; then
        msg CommonLicenseKeyCheckerFailed LogFile="$log_file"
        return
    fi
    case "$(cv outcome)" in
        missing | unreadable) msg CommonLicenseKeyUnreadable Path="$1" ;;
        empty) msg CommonLicenseKeyEmpty ;;
        too-large) msg CommonLicenseKeyTooLarge ;;
        corrupted) msg CommonLicenseKeyCorrupted ;;
        unsupported) msg CommonLicenseKeyUnsupported ;;
        not-genuine) msg CommonLicenseKeyNotGenuine ;;
        withdrawn) msg CommonLicenseKeyWithdrawn ;;
        other-product) msg CommonLicenseKeyOtherProduct ;;
        unknown-type) msg CommonLicenseKeyUnknownType ;;
        type-mismatch)
            msg CommonLicenseKeyTypeMismatch KeyType="$(license_type_name "$(cv licenseType)")" \
                Selected="$(license_type_name "$license_type")"
            ;;
        expired) msg CommonLicenseKeyExpired Date="$(cv expired)" ;;
        version-not-covered)
            failures=",$(cv versionFailures),"
            if [[ $failures == *,below-minimum,* ]]; then
                reasons=$(msg CommonLicenseKeyVersionBelowMinimum Minimum="$(cv minimumMajor)" Build="$(cv buildMajor)")
            fi
            if [[ $failures == *,limit-reached,* ]]; then
                # The limit is exclusive: a limit of 3 covers the versions 2.x and below.
                limit=$(cv majorLimit)
                [[ $limit =~ ^[0-9]{1,9}$ ]] && limit=$((10#$limit - 1))
                reasons=${reasons:+$reasons; }$(msg CommonLicenseKeyVersionLimitReached Latest="$limit" Build="$(cv buildMajor)")
            fi
            if [[ $failures == *,released-after-limit,* ]]; then
                reasons=${reasons:+$reasons; }$(msg CommonLicenseKeyVersionReleasedAfter Limit="$(cv releaseDateLimit)" Build="$(cv buildReleaseDate)")
            fi
            msg CommonLicenseKeyVersionNotCovered Reason="$reasons"
            ;;
        *) msg CommonLicenseKeyCheckerFailed LogFile="$log_file" ;;
    esac
}

# tell <stdout|stderr> <text>: prints a text that is already translated and logs it.
tell() {
    if [ "$1" = stderr ]; then
        printf '%s\n' "$2" >&2
    else
        printf '%s\n' "$2"
    fi
    log "$2"
}

# copy_key_input <file|-> <copy>: the file to check. The input (standard input, a pipe such as <(...), a device or a
# regular file) is copied into the private directory, at most key_copy_limit + 1 bytes: the copy is what is checked
# and stored, so the bytes checked are the bytes stored. A directory, an unreadable file and a regular file larger than
# key_copy_limit are checked where they are (the checker says why it refuses them; such a file is never stored, see
# key_checked_copy).
copy_key_input() {
    local size
    if [ "$1" = - ]; then
        head -c $((key_copy_limit + 1)) > "$2" || true
        printf '%s\n' "$2"
        return 0
    fi
    if [ -d "$1" ] || [ ! -r "$1" ]; then
        printf '%s\n' "$1"
        return 0
    fi
    if [ -f "$1" ] && size=$(stat -L -c %s -- "$1" 2> /dev/null) && [ "$size" -gt "$key_copy_limit" ]; then
        printf '%s\n' "$1"
        return 0
    fi
    if head -c $((key_copy_limit + 1)) -- "$1" > "$2" 2> /dev/null; then
        printf '%s\n' "$2"
    else
        # Not readable after all: an empty copy, which the checker refuses (a partly read pipe is never checked again).
        : > "$2"
        printf '%s\n' "$2"
    fi
}

# key_checked_copy <file>: true when the checked file is a copy in the private directory (only such a file is stored).
key_checked_copy() {
    [ -n "$key_dir" ] && [[ $1 == "$key_dir"/* ]]
}

# key_refusal <file> <path>: the reason why the key in <file> (given as <path>) is not used: the checker's refusal, or,
# for a file that was checked where it is and still found valid, that it is too large to be copied.
key_refusal() {
    if [ "$check_rc" -eq 0 ]; then
        log "The key in $1 was checked where it is (not copied); it is not stored."
        msg CommonLicenseKeyTooLarge
    else
        license_refusal "$2"
    fi
}

# looks_like_path <answer>: true for an answer that may be shown and logged as a path. A license key line has neither
# "/" nor "." (Crockford Base32, a few symbols and hyphens).
looks_like_path() {
    [[ $1 =~ ^[A-Za-z0-9._/+@~-]+$ && ( $1 == */* || $1 == *.* ) ]]
}

# read_pasted_key <file>: reads the pasted key into the file, line by line, until an empty line (after the first line
# of text) or the end of the input (Ctrl-D). Lines of any length; the key is only echoed by the terminal.
read_pasted_key() {
    local line started=no xtrace=no
    : > "$1"
    msg ShLicenseKeyPastePrompt
    # No trace of the key lines, also under bash -x.
    [[ $- != *x* ]] || xtrace=yes
    { set +x; } 2> /dev/null
    while true; do
        if ! IFS= read -r line; then
            [ -z "$line" ] || printf '%s\n' "$line" >> "$1"
            break
        fi
        if [ -z "${line//[[:space:]]/}" ]; then
            [ "$started" = no ] || break
            continue
        fi
        started=yes
        printf '%s\n' "$line" >> "$1"
    done
    line=
    [ "$xtrace" = no ] || set -x
    log "Question: $(msg ShLicenseKeyPastePrompt) -> $(wc -c < "$1") bytes"
}

# ask_unlogged <variable> <prompt> <pattern>: reads one line like ask, but logs the answer only when it matches the
# pattern: an answer at a menu or path prompt may be a key pasted at the wrong moment.
ask_unlogged() {
    local answer
    read -r -p "$2: " answer || exit 1
    printf -v "$1" '%s' "$answer"
    if [[ $answer =~ $3 ]]; then
        log "Question: $2 -> $answer"
    else
        log "Question: $2 -> (${#answer} characters, not logged)"
    fi
}

cancel_installation() {
    say ShInstallCancelled
    exit 1
}

# ask_refusal_choice: after a refused key; returns 0 for another key, 3 for the license choice; cancel exits.
ask_refusal_choice() {
    local choice
    msg ShLicenseKeyRefusedMenu
    while true; do
        ask_unlogged choice "$(msg ShBackendChoice)" '^[1-3]$'
        case "$choice" in
            1) return 0 ;;
            2) return 3 ;;
            3) cancel_installation ;;
        esac
    done
}

# accept_key <file>: the checked key is stored after the package is installed; its details are shown.
accept_key() {
    key_file=$1
    key_action=store
    tell stdout "$(license_details)"
}

# ask_license_key: the menu (a key file, a pasted key, back, cancel) until a key is valid. Returns 0 (key_file is set),
# or 3 for "back to the license choice"; cancel exits.
ask_license_key() {
    local choice path shown file rc
    while true; do
        echo
        msg CommonLicenseKeyPrompt
        msg ShLicenseKeyMenu
        ask_unlogged choice "$(msg ShBackendChoice)" '^[1-4]$'
        case "$choice" in
            1)
                # Only the path of an existing file is logged, and only something that looks like a path is shown:
                # anything else may be key text pasted at the wrong prompt.
                read -r -p "$(msg ShLicenseKeyPathPrompt): " path || exit 1
                if [ -n "$path" ] && [ -e "$path" ]; then
                    log "Question: $(msg ShLicenseKeyPathPrompt) -> $path"
                else
                    log "Question: $(msg ShLicenseKeyPathPrompt) -> (${#path} characters, not an existing file; not logged)"
                fi
                shown=$path
                looks_like_path "$path" || shown="(${#path})"
                if [ -z "$path" ]; then
                    continue
                elif [[ $path != /* ]]; then
                    msg ShPathNotAbsolute Path="$shown"
                    continue
                elif [ ! -e "$path" ]; then
                    msg ShLicenseKeyFileNotFound Path="$shown"
                    continue
                fi
                file=$(copy_key_input "$path" "$key_dir/input.key")
                ;;
            2)
                file=$key_dir/input.key
                read_pasted_key "$file"
                path=$file
                ;;
            3) return 3 ;;
            4) cancel_installation ;;
            *) continue ;;
        esac
        check_license_key "$file" "$license_type"
        if [ "$check_rc" -eq 0 ] && key_checked_copy "$file"; then
            accept_key "$file"
            return 0
        fi
        tell stdout "$(key_refusal "$file" "$path")"
        rc=0
        ask_refusal_choice || rc=$?
        [ "$rc" -ne 3 ] || return 3
    done
}

# obtain_license_key: the key for license_type (internal or public): --license-key-file, else the installed key (kept
# when it covers this build; asked interactively), else the menu. Without anyone to ask, a refused key ends the script
# (exit 1) and a missing one is a usage error (exit 2). Returns 0, or 3 for "back to the license choice".
obtain_license_key() {
    local source file rc
    check_key_paths || exit 1
    # What cannot work without anyone to ask stops before anything (OpenSSL included) is installed.
    if ! key_interactive; then
        if [ -z "$license_key_source" ] && ! key_installed; then
            if [ "$silent" = yes ] || [ "$upgrade_only" = yes ]; then
                warn ShLicenseKeyRequired
            else
                warn ShNeedsTerminal
            fi
            exit 2
        fi
        if [ -n "$license_key_source" ] && [ "$license_key_source" != - ] && [ ! -e "$license_key_source" ]; then
            warn ShLicenseKeyFileNotFound Path="$license_key_source"
            exit 1
        fi
    fi
    ensure_checker_dependencies
    # shellcheck disable=SC2119 # make_key_dir takes no arguments
    make_key_dir
    if [ -n "$license_key_source" ]; then
        source=$license_key_source
        # Used once: after a refusal the user enters another key.
        license_key_source=
        if [ "$source" != - ] && [ ! -e "$source" ]; then
            warn ShLicenseKeyFileNotFound Path="$source"
        else
            file=$(copy_key_input "$source" "$key_dir/input.key")
            check_license_key "$file" "$license_type"
            if [ "$check_rc" -eq 0 ] && key_checked_copy "$file"; then
                log "The license key from --license-key-file $source is stored as $license_key_target."
                accept_key "$file"
                return 0
            fi
            tell stderr "$(key_refusal "$file" "$source")"
            key_interactive || exit 1
            rc=0
            ask_refusal_choice || rc=$?
            [ "$rc" -ne 3 ] || return 3
        fi
    elif key_installed; then
        check_license_key "$license_key_target" "$license_type"
        if [ "$check_rc" -eq 0 ]; then
            if ! key_interactive || ask_yes_no "$(msg CommonLicenseKeyKeepInstalled Licensee="$(cv licensee)" Type="$(license_type_name "$(cv type)")")" y; then
                log "The installed license key $license_key_target is kept."
                key_action=keep
                tell stdout "$(license_details)"
                return 0
            fi
        elif key_interactive; then
            # A key of the other license type does not matter: the user chose another type.
            if ! check_ran || [ "$(cv outcome)" != type-mismatch ]; then
                say CommonLicenseKeyInstalledNotCovered
                tell stdout "$(license_refusal "$license_key_target")"
            fi
        else
            check_ran && warn CommonLicenseKeyInstalledNotCovered
            tell stderr "$(license_refusal "$license_key_target")"
            warn ShLicenseKeyRequired
            exit 1
        fi
    fi
    ask_license_key
}

# decide_key_retirement: a license without a key while a key is installed: the key is renamed to license.key.old after
# the package is installed, interactively only after a yes. Returns 3 for "back to the license choice" (no).
decide_key_retirement() {
    key_installed || return 0
    check_key_paths || exit 1
    if key_interactive && ! ask_yes_no "$(msg CommonLicenseKeyRetireQuestion Path="$license_key_old")" y; then
        log "The installed license key is kept; back to the license choice."
        return 3
    fi
    log "A license without a license key was chosen: the installed key $license_key_target will be renamed to $license_key_old."
    key_action=retire
}

# select_license: the license (choose_license) and, for internal and public, its key; "back" chooses again.
select_license() {
    local rc
    while true; do
        choose_license
        key_action=none
        key_file=
        rc=0
        case "$license_type" in
            internal | public)
                obtain_license_key || rc=$?
                ;;
            *)
                if [ -n "$license_key_source" ]; then
                    log "--license-key-file is ignored: the license $license_type has no license key."
                    license_key_source=
                fi
                decide_key_retirement || rc=$?
                ;;
        esac
        [ "$rc" -ne 0 ] || return 0
        license_type=
    done
}

# store_license_key <file>: the checked key as /etc/keysgateway/license.key (root:keysgateway 0640, readable by the
# service); a different installed key is renamed to license.key.old first, the same key is kept as it is.
store_license_key() {
    check_key_paths || return 1
    if [ ! -d "$config_dir" ]; then
        warn ShLinkRefused Path="$config_dir"
        return 1
    fi
    if [ -f "$license_key_target" ]; then
        if [ "$(sha256sum < "$1")" = "$(sha256sum < "$license_key_target")" ]; then
            log "$license_key_target already holds this license key; it is kept as it is."
            return 0
        fi
        retire_license_key || return 1
    fi
    log "Storing the license key ($(wc -c < "$1") bytes) as $license_key_target."
    run install -o root -g keysgateway -m 0640 "$1" "$license_key_target" || return 1
    say ShLicenseKeyStored Path="$license_key_target"
}

# retire_license_key: renames /etc/keysgateway/license.key to license.key.old (an older one is replaced).
retire_license_key() {
    check_key_paths || return 1
    [ -f "$license_key_target" ] || return 0
    run mv -f -T -- "$license_key_target" "$license_key_old" || return 1
    say CommonLicenseKeyRetired Path="$license_key_old"
}

backend=
init_args=()
certificate_files=()
copy_certificates=no
generate_certificates=no
client_ca_wanted=no
certificate_hosts=()
start_after=yes

# ask_certificate_hosts: the names and addresses that clients use to reach this computer, for the server certificate
# (sets certificate_hosts; the default is the name of this computer).
ask_certificate_hosts() {
    local value default_host pattern='^[A-Za-z0-9._:, ;-]+$'
    default_host=$(hostname -f 2> /dev/null || hostname 2> /dev/null || echo localhost)
    while true; do
        ask value "$(msg ShCertificateHosts)" "$default_host"
        if [[ $value =~ $pattern ]]; then
            IFS=', ;' read -r -a certificate_hosts <<< "$value"
            if [ ${#certificate_hosts[@]} -gt 0 ]; then
                return 0
            fi
        fi
        msg ShCertificateHostsInvalid
    done
}

ask_configuration() {
    local kmip=yes vault=yes health=yes kmip_port=5696 vault_port=8200 health_port=8201 choice value
    local aws_region aws_key aws_prefix azure_key azure_vault azure_tenant azure_client azure_cert
    local server_cert server_key ca
    echo
    msg ShInteractiveIntro
    echo
    while true; do
        ask value "$(msg CommonDataDirectoryPrompt)" "${data_dir:-$default_data_dir}"
        value=$(strip_slashes "$value")
        if check_data_dir "$value"; then
            data_dir=$value
            break
        fi
    done

    echo
    msg ShEndpointsTitle
    while true; do
        kmip=no; vault=no; health=no
        if ask_yes_no "$(msg ShEnableKmip)" y; then kmip=yes; ask_port kmip_port "$(msg ShKmipPort)" 5696; fi
        if ask_yes_no "$(msg ShEnableVault)" y; then vault=yes; ask_port vault_port "$(msg ShVaultPort)" 8200; fi
        if ask_yes_no "$(msg ShEnableHealth)" y; then health=yes; ask_port health_port "$(msg ShHealthPort)" 8201; fi
        if [ "$kmip" = no ] && [ "$vault" = no ]; then
            msg ShNoEndpoint
            continue
        fi
        if { [ "$kmip" = yes ] && [ "$vault" = yes ] && [ "$kmip_port" = "$vault_port" ]; } ||
            { [ "$kmip" = yes ] && [ "$health" = yes ] && [ "$kmip_port" = "$health_port" ]; } ||
            { [ "$vault" = yes ] && [ "$health" = yes ] && [ "$vault_port" = "$health_port" ]; }; then
            msg ShPortDuplicate
            continue
        fi
        break
    done

    echo
    msg CommonBackendPrompt
    printf '  1) %s\n  2) %s\n  3) %s\n  4) %s\n  5) %s\n' "$(msg CommonBackendAws)" "$(msg CommonBackendAzure)" \
        "$(msg CommonBackendLocalAws)" "$(msg CommonBackendLocalAzure)" "$(msg CommonBackendDevelopment)"
    while true; do
        ask choice "$(msg ShBackendChoice)" 1
        case "$choice" in
            1) backend=aws ;;
            2) backend=azure ;;
            3) backend=sqlite-aws ;;
            4) backend=sqlite-azure ;;
            5) backend=development ;;
            *) continue ;;
        esac
        break
    done
    init_args=(--backend "$backend" --data-dir "$data_dir" --pepper-file "$pepper_target")
    case "$backend" in
        sqlite-aws | sqlite-azure | development)
            if ! ask_yes_no "$(msg ShSingleCopy)" n; then
                say ShSingleCopyRequired
                exit 1
            fi
            init_args+=(--acknowledge-single-copy)
            ;;
    esac
    if [ "$backend" = development ]; then
        msg ShDevelopmentWarning
        ask_yes_no "$(msg ShContinue)" n || exit 1
    fi
    case "$backend" in
        aws | sqlite-aws)
            ask_required aws_region "$(msg ShAwsRegion)"
            ask_required aws_key "$(msg ShAwsKey)"
            init_args+=(--aws-region "$aws_region" --aws-kms-key "$aws_key")
            if [ "$backend" = aws ]; then
                ask aws_prefix "$(msg ShAwsPrefix)"
                [ -z "$aws_prefix" ] || init_args+=(--aws-prefix "$aws_prefix")
            fi
            ;;
        azure | sqlite-azure)
            ask_required azure_key "$(msg ShAzureKeyId)"
            init_args+=(--azure-key-id "$azure_key")
            if [ "$backend" = azure ]; then
                ask_required azure_vault "$(msg ShAzureSecretsVault)"
                init_args+=(--azure-secrets-vault "$azure_vault")
            fi
            msg ShAzureCredential
            printf '  1) %s\n  2) %s\n' "$(msg ShAzureManagedIdentity)" "$(msg ShAzureClientCertificate)"
            while true; do
                ask choice "$(msg ShBackendChoice)" 1
                [ "$choice" = 1 ] || [ "$choice" = 2 ] && break
            done
            if [ "$choice" = 1 ]; then
                init_args+=(--azure-credential ManagedIdentity)
            else
                ask_required azure_tenant "$(msg ShAzureTenant)"
                ask_required azure_client "$(msg ShAzureClient)"
                ask_file azure_cert "$(msg ShAzureCertificate)" no
                certificate_files+=("$azure_cert")
                init_args+=(--azure-credential ClientCertificate --azure-tenant-id "$azure_tenant" --azure-client-id "$azure_client"
                    --azure-certificate "$azure_cert")
            fi
            ;;
    esac

    if [ "$kmip" = yes ]; then init_args+=(--kmip-port "$kmip_port"); else init_args+=(--no-kmip); fi
    if [ "$vault" = yes ]; then init_args+=(--vault-port "$vault_port"); else init_args+=(--no-vault); fi
    if [ "$health" = yes ]; then init_args+=(--health-port "$health_port"); else init_args+=(--no-health); fi

    echo
    if ask_yes_no "$(msg ShGenerateCertificates)" n; then
        # make_certificates (create_configuration) makes them with "cert create" and adds them to init_args.
        ask_certificate_hosts
        generate_certificates=yes
        client_ca_wanted=$kmip
    else
        msg ShCertificatesIntro
        ask_file server_cert "$(msg ShServerCertificate)" yes
        ask_file server_key "$(msg ShServerKey)" yes
        if [ -n "$server_cert" ]; then init_args+=(--server-cert "$server_cert"); certificate_files+=("$server_cert"); fi
        if [ -n "$server_key" ]; then init_args+=(--server-key "$server_key"); certificate_files+=("$server_key"); fi
        if [ "$kmip" = yes ]; then
            while true; do
                ask_file ca "$(msg ShClientCa)" yes
                [ -n "$ca" ] || break
                init_args+=(--client-ca "$ca")
                certificate_files+=("$ca")
            done
        fi
        if [ ${#certificate_files[@]} -gt 0 ] && ask_yes_no "$(msg ShCopyCertificates Path="$certs_dir")" y; then
            copy_certificates=yes
        fi
    fi
    ask_yes_no "$(msg ShStartService)" y || start_after=no
    echo
    ask_yes_no "$(msg CommonConfirmInstall Path=/opt/keysgateway)" y || exit 1
}

# ------------------------------------------------------------------------------------------------ before installing

if [ "$configured" = no ] && [ "$upgrade_only" = no ]; then
    if [ -n "$config_source" ]; then
        if [ ! -f "$config_source" ]; then
            warn ShFileNotFound Path="$config_source"
            exit 1
        fi
    elif [ "$silent" = no ]; then
        if [ ! -t 0 ]; then
            warn ShNeedsTerminal
            exit 2
        fi
    fi
    if [ -n "$data_dir" ]; then
        data_dir=$(strip_slashes "$data_dir")
        check_data_dir "$data_dir" || exit 1
    fi
fi
if [ -n "$pepper_source" ] && [ ! -f "$pepper_source" ]; then
    warn ShFileNotFound Path="$pepper_source"
    exit 1
fi
if [ -n "$pepper_source" ] && (((8#$(stat -L -c %a "$pepper_source") & 8#044) != 0)); then
    warn ShPepperSourceReadable Path="$pepper_source" Target="$pepper_target"
fi
select_license
if [ "$configured" = no ] && [ "$upgrade_only" = no ] && [ -z "$config_source" ] && [ "$silent" = no ]; then
    ask_configuration
fi

state_before=$(service_state)
enabled_before=$(systemctl is-enabled "$unit" 2> /dev/null || true)
log "Service before: ${state_before:-unknown}, ${enabled_before:-not installed}."

# ------------------------------------------------------------------------------------------------ package

# restore_service: the package manager rolls back the package itself; a service that ran before runs again.
restore_service() {
    if [ "$state_before" = active ] && [ "$(service_state)" != active ]; then
        run systemctl start "$unit" || true
    fi
}

# report_dependencies: names the missing packages from the package manager's output.
report_dependencies() {
    local missing
    if [ "$kind" = deb ]; then
        missing=$(printf '%s\n' "$run_output" | sed -n 's/^ keysgateway depends on \(.*\); however:$/\1/p' | sort -u | paste -sd ',' - | sed 's/,/, /g')
    else
        missing=$(printf '%s\n' "$run_output" | sed -n 's/^[[:space:]]*\(.*\) is needed by keysgateway.*$/\1/p' | sort -u | paste -sd ',' - | sed 's/,/, /g')
    fi
    if [ -n "$missing" ]; then
        warn ShMissingDependencies Packages="$missing"
    fi
}

if [ -n "$installed_version" ] && [ "$installed_version" = "$package_version" ]; then
    say ShReinstalling Version="$package_version"
elif [ -n "$installed_version" ]; then
    say ShUpgrading From="$installed_version" To="$package_version"
else
    say ShInstallingPackage Version="$package_version"
fi
rc=0
export DEBIAN_FRONTEND=noninteractive
umask 022
if [ "$kind" = deb ]; then
    if [ "$no_deps" = yes ]; then
        run dpkg -i "$package" || rc=$?
    elif [ "$installed_version" = "$package_version" ]; then
        run apt-get install -y --reinstall "$package" || rc=$?
    else
        run apt-get install -y "$package" || rc=$?
    fi
else
    if [ "$no_deps" = yes ]; then
        run rpm -U --replacepkgs "$package" || rc=$?
    elif [ "$installed_version" = "$package_version" ]; then
        run "$rpm_tool" reinstall -y "$package" || rc=$?
    else
        run "$rpm_tool" install -y "$package" || rc=$?
    fi
fi
umask 077
if [ "$rc" -ne 0 ]; then
    report_dependencies
    if [ "$kind" = deb ] && [ -z "$installed_version" ] &&
        [ "$(dpkg-query -W -f='${db:Status-Status}' keysgateway 2> /dev/null || true)" != installed ] &&
        [ "$(dpkg-query -W -f='${db:Status-Status}' keysgateway 2> /dev/null || true)" != config-files ] &&
        dpkg-query -W keysgateway > /dev/null 2>&1; then
        # dpkg -i leaves a package whose dependencies are missing unpacked, which blocks apt; a first installation
        # is removed again.
        run dpkg -r keysgateway || true
    fi
    restore_service
    warn ShPackageFailed LogFile="$log_file"
    exit 1
fi
run systemctl daemon-reload || true
# The license key, now that the package has made /etc/keysgateway and the group keysgateway (the gateway notices the
# change of the key file and checks it again).
case "$key_action" in
    store) store_license_key "$key_file" || exit 1 ;;
    retire) retire_license_key || exit 1 ;;
esac
# The package installs the user guide; its online copy is at the release tag of the installed version. The product
# version is the first "version" of the manifest; the runtime packs listed after it have their own.
installed_build=$(sed -n '/^ *"version": *"/{s/^ *"version": *"\([^"]*\)".*/\1/p;q;}' /opt/keysgateway/build-manifest.json 2> /dev/null || true)
if [ -n "$installed_build" ]; then
    say CommonGuide Path=/usr/share/doc/keysgateway/guide/README.md \
        Url="$repository_url/tree/v$installed_build/docs/guide"
fi

# ------------------------------------------------------------------------------------------------ configuration

# make_certificates: trial certificates from "cert create" in /etc/keysgateway/certs, added to init_args. The service
# group reads the server certificate, its key and the authority; client.pem and client.key (root only) are for the client.
make_certificates() {
    local args=() host
    for host in "${certificate_hosts[@]}"; do
        [ -z "$host" ] || args+=(--host "$host")
    done
    if ! run "$server" cert create --out-dir "$certs_dir" "${args[@]}"; then
        warn ShCertificatesFailed LogFile="$log_file"
        return 1
    fi
    run chown root:keysgateway "$certs_dir/ca.pem" "$certs_dir/server.pem" "$certs_dir/server.key" || return 1
    run chmod 0640 "$certs_dir/ca.pem" "$certs_dir/server.pem" "$certs_dir/server.key" || return 1
    init_args+=(--server-cert "$certs_dir/server.pem" --server-key "$certs_dir/server.key")
    if [ "$client_ca_wanted" = yes ]; then
        init_args+=(--client-ca "$certs_dir/ca.pem")
    fi
    say ShCertificatesGenerated Directory="$certs_dir"
}

# create_configuration: the data directory, the token pepper, appsettings.json and the development keys of a first
# installation. Exits 10 when --silent gave no configuration.
create_configuration() {
    local dir file copied variable key i
    for dir in "$config_dir" "$secrets_dir" "$certs_dir"; do
        if [ -L "$dir" ] || [ ! -d "$dir" ]; then
            warn ShLinkRefused Path="$dir"
            exit 1
        fi
    done

    if [ -z "$data_dir" ]; then
        data_dir=$default_data_dir
    fi
    prepare_data_dir "$data_dir" || exit 1

    # An existing token pepper is kept: a new one would invalidate every token and KMIP credential.
    if [ -e "$pepper_target" ]; then
        say ShPepperKept Path="$pepper_target"
    elif [ -n "$pepper_source" ]; then
        install_file "$pepper_source" "$pepper_target" root 0600 || exit 1
        say ShPepperCopied Path="$pepper_target"
    else
        if ! run "$server" pepper create --out "$pepper_target"; then
            warn ShPepperFailed LogFile="$log_file"
            exit 1
        fi
        say ShPepperCreated Path="$pepper_target"
    fi

    # The configuration: copied (--config) or written by "config init" from the answers.
    if [ -n "$config_source" ]; then
        install_file "$config_source" "$config_file" keysgateway 0640 || exit 1
        say ShConfigCopied Path="$config_file"
    elif [ "$silent" = yes ]; then
        say ShNoConfiguration Path="$config_file"
        exit 10
    else
        if [ "$generate_certificates" = yes ]; then
            make_certificates || exit 1
        fi
        if [ "$copy_certificates" = yes ]; then
            for ((i = 1; i < ${#init_args[@]}; i++)); do
                [[ ${init_args[$((i - 1))]} == --* ]] || continue
                for file in "${certificate_files[@]}"; do
                    if [ "${init_args[$i]}" = "$file" ]; then
                        copied=$(copy_certificate "$file") || exit 1
                        init_args[i]=$copied
                        say ShCertificateCopied Path="$copied"
                        break
                    fi
                done
            done
        fi
        if ! run "$server" config init --out "$config_file" "${init_args[@]}"; then
            warn ShConfigInitFailed LogFile="$log_file"
            exit 1
        fi
        say ShConfigCreated Path="$config_file"
    fi
    # config init writes the file for root only; the service reads it through its group.
    run chown root:keysgateway "$config_file"
    run chmod 0640 "$config_file"

    # Evaluation configurations: the development protector reads its key from an environment variable. The key is
    # made here and goes only into a root-only file that systemd reads for the service (and the keysgateway command
    # for its systemd-run units); never into a command line or the log.
    mapfile -t development_variables < <(grep -o '"DevelopmentKeyEnvironmentVariable"[[:space:]]*:[[:space:]]*"[A-Za-z_][A-Za-z0-9_]*"' "$config_file" |
        sed 's/.*"\([A-Za-z_][A-Za-z0-9_]*\)"$/\1/' | sort -u)
    if [ ${#development_variables[@]} -gt 0 ]; then
        if [ -L "$development_env" ] || { [ -e "$development_env" ] && [ ! -f "$development_env" ]; }; then
            warn ShLinkRefused Path="$development_env"
            exit 1
        fi
        : >> "$development_env"
        chmod 0600 "$development_env"
        for variable in "${development_variables[@]}"; do
            if grep -q "^$variable=" "$development_env"; then
                log "The development key variable $variable is already in $development_env; it is kept."
                continue
            fi
            key=$(head -c 32 /dev/urandom | base64 -w 0)
            printf '%s=%s\n' "$variable" "$key" >> "$development_env"
            key=
            say ShDevelopmentKeyCreated Variable="$variable" Path="$development_env"
        done
        write_dropin development-key.conf "# Written by install.sh: the development key of an evaluation configuration." \
            "EnvironmentFile=-$development_env" || exit 1
        warn ShDevelopmentWarning
    fi
    run systemctl daemon-reload || true
}

# validate_server: the offline check the service makes at start-up, run as root with the pepper file itself (the
# service gets it as a credential) and the development keys only in its own environment.
# shellcheck disable=SC2317,SC2329 # called through run
validate_server() (
    if [ -f "$development_env" ]; then
        while IFS= read -r line; do
            if [[ $line =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then
                export "${line%%=*}=${line#*=}"
            fi
        done < "$development_env"
    fi
    exec "$server" config validate --contentRoot "$config_dir" \
        --KeysGateway:Vault:TokenPepperFile "$pepper_target" --KeysGateway:Kmip:CredentialPepperFile "$pepper_target"
)

if [ "$configured" = yes ]; then
    say ShConfigKept Path="$config_file"
    if [ ! -e "$pepper_target" ] && [ -n "$pepper_source" ]; then
        install_file "$pepper_source" "$pepper_target" root 0600 || exit 1
        say ShPepperCopied Path="$pepper_target"
    elif [ ! -e "$pepper_target" ]; then
        say ShPepperMissing Path="$pepper_target"
    fi
    if [ -n "$installed_version" ]; then
        # An upgrade or a reinstallation: the state of the service stays as it was (the package restarted it only if
        # it was running).
        if [ "$state_before" = active ]; then
            if wait_active; then
                say ShServiceRunning
                exit 0
            fi
            warn ShServiceStartFailed Unit="$unit" LogFile="$log_file"
            exit 10
        fi
        say ShServiceKeptStopped
        exit 0
    fi
    # The package had been removed and the configuration kept: it is validated and started as after a first
    # installation.
elif [ "$upgrade_only" = yes ]; then
    say ShNoConfiguration Path="$config_file"
    exit 10
else
    create_configuration
fi

# Certificate files the service cannot read make it fail at start-up: under /root or /home (ProtectHome), under /tmp
# or /var/tmp (PrivateTmp), or without read access for the service user. Warnings only.
mapfile -t certificate_paths < <({
    grep -o '"\(CertificatePath\|CertificateKeyPath\)"[[:space:]]*:[[:space:]]*"[^"]*"' "$config_file" | sed 's/.*"\([^"]*\)"$/\1/'
    tr -d '\n' < "$config_file" | grep -o '"TrustedClientCaPaths"[[:space:]]*:[[:space:]]*\[[^]]*\]' | grep -o '"[^"]*"' | sed -n '2,$p' | tr -d '"'
} | sort -u)
for certificate in "${certificate_paths[@]}"; do
    [ -n "$certificate" ] || continue
    case "$certificate" in
        /root/* | /home/* | /tmp/* | /var/tmp/*)
            warn ShCertificateHidden Path="$certificate"
            continue
            ;;
    esac
    if [[ $certificate == /* ]] && ! runuser -u keysgateway -- test -r "$certificate" 2> /dev/null; then
        warn ShCertificateNotReadable Path="$certificate"
    fi
done

log "$server config validate --contentRoot $config_dir (with the pepper file $pepper_target)"
if ! run validate_server; then
    # The problems also go to the journal, next to the service's own messages.
    if command -v systemd-cat > /dev/null 2>&1; then
        printf '%s\n' "$run_output" | systemd-cat -t keysgateway-install -p err || true
    fi
    warn CommonServiceNotStarted LogFile="$log_file"
    exit 10
fi
say ShConfigValid

if [ "$no_start" = yes ] || [ "$start_after" = no ]; then
    say ShServiceNotStartedByRequest
    exit 0
fi
run systemctl enable "$unit" || true
run systemctl start "$unit" || true
if wait_active; then
    say CommonServiceStarted
    exit 0
fi
warn ShServiceStartFailed Unit="$unit" LogFile="$log_file"
exit 10
