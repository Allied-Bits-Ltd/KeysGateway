#!/bin/bash
# install.sh: installs or upgrades KeysGateway from this bundle (the .deb or .rpm next to this script).
#
#   install.sh [--silent] [--license <type>] [--lang <ll[_CC]>] [--data-dir <dir>] [--config <file>]
#              [--pepper-file <file>] [--no-start] [--no-deps] [--upgrade]
#
# Needs bash 4 or later, root, systemd, apt/dpkg or dnf/yum with rpm, and a machine that matches the bundled package.
# First it asks which license applies to the use of KeysGateway (noncommercial use, commercial evaluation, a purchased
# Internal Server license or a purchased Public Server license), shows the text of that license and asks for its
# acceptance. --license <noncommercial|trial|internal|public> names the license instead and counts as accepting it;
# --silent needs it (the texts are in licenses/ next to this script).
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
        --lang | --license | --data-dir | --config | --pepper-file)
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
choose_license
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
# The package installs the user guide; its online copy is at the release tag of the installed version.
installed_build=$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' /opt/keysgateway/build-manifest.json 2> /dev/null || true)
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
# shellcheck disable=SC2317 # called through run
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
