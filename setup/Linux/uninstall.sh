#!/bin/bash
# uninstall.sh: stops and removes KeysGateway.
#
#   uninstall.sh [--silent] [--purge-config] [--lang <ll[_CC]>]
#
# Stops and disables the service and removes the package. --purge-config also deletes /etc/keysgateway (the
# configuration, the certificates, the token pepper and the license key license.key). The data (/var/lib/keysgateway or the directory of the
# data-directory drop-in) is never deleted; the script says where it is. Without --silent it asks before removing and
# asks whether to delete the configuration.
#
# Exit codes: 0 done (also when KeysGateway was not installed); 1 failure; 2 usage error.
# Log: /var/log/keysgateway-install.log (0600).
if [ -z "${BASH_VERSINFO-}" ] || [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
    echo "uninstall.sh needs bash 4 or later." >&2
    exit 1
fi
set -euo pipefail
umask 077

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/messages.sh
. "$here/lib/messages.sh"
# shellcheck source=lib/log.sh
. "$here/lib/log.sh"

readonly config_dir=/etc/keysgateway
readonly default_data_dir=/var/lib/keysgateway
readonly dropin_dir=/etc/systemd/system/keysgateway.service.d
readonly log_file=/var/log/keysgateway-install.log
readonly unit=keysgateway.service

messages_dir=$here/messages
[ -f "$messages_dir/en.msg" ] || messages_dir=/usr/share/keysgateway/messages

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
run() {
    local rc=0 output
    log "> $(printf '%q ' "$@")"
    output=$(kg_run_closed "$@" 2>&1) || rc=$?
    if [ -n "$output" ]; then
        kg_log_raw "$output"
        if [ "$silent" = no ] || [ "$rc" -ne 0 ]; then
            printf '%s\n' "$output"
        fi
    fi
    log "exit code $rc"
    return "$rc"
}
usage() {
    msg ShUsage Script="${0##*/}"
    msg ShUninstallOptions
}
usage_error() {
    printf '%s\n' "$(msg ShUsageError Message="$1")" >&2
    usage >&2
    exit 2
}

original_args=("$@")
silent=no
purge=no
language=
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    case "${args[$i]}" in
        --lang) [ $((i + 1)) -lt ${#args[@]} ] && language=${args[$((i + 1))]} ;;
        --lang=*) language=${args[$i]#--lang=} ;;
    esac
done
if [ -n "$language" ] && ! [[ $language =~ ^[a-z]{2}(_[A-Z]{2})?$ ]]; then
    kg_messages_init "$messages_dir" en
    usage_error "--lang $language"
fi
kg_messages_init "$messages_dir" "$language"

while [ $# -gt 0 ]; do
    option=$1
    shift
    case "$option" in
        --lang=*) ;;
        --silent) silent=yes ;;
        --purge-config) purge=yes ;;
        -h | --help) usage; exit 0 ;;
        --lang)
            if [ $# -eq 0 ] || [ -z "$1" ]; then
                usage_error "$(msg ShOptionNeedsValue Option="$option")"
            fi
            shift
            ;;
        *) usage_error "$(msg ShUnknownOption Option="$option")" ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    warn ShRunAsRoot
    exit 1
fi
if ! kg_open_log "$log_file"; then
    warn ShLogFileRefused Path="$log_file"
    exit 1
fi
log "=== uninstall.sh $(printf '%q ' "${original_args[@]}")(language $KG_LANGUAGE)"
if [ -n "$KG_LANGUAGE_MISSING" ]; then
    say ShLanguageFallback Language="$KG_LANGUAGE_MISSING"
fi

kind=
installed=no
if command -v dpkg-query > /dev/null 2>&1 && dpkg-query -W keysgateway > /dev/null 2>&1; then
    kind=deb
    status=$(dpkg-query -W -f='${db:Status-Status}' keysgateway 2> /dev/null || true)
    case "$status" in
        not-installed | config-files | '') ;;
        *) installed=yes ;;
    esac
elif command -v rpm > /dev/null 2>&1 && rpm -q keysgateway > /dev/null 2>&1; then
    kind=rpm
    installed=yes
fi

# The data directory of the drop-in (a directory other than /var/lib/keysgateway), read before anything is removed.
data_dirs=("$default_data_dir")
if [ -f "$dropin_dir/data-dir.conf" ]; then
    custom=$(sed -n 's/^ReadWritePaths=\(.*\)$/\1/p' "$dropin_dir/data-dir.conf" | head -n 1)
    [ -z "$custom" ] || data_dirs+=("$custom")
fi

if [ "$silent" = no ]; then
    if [ ! -t 0 ]; then
        warn ShNeedsTerminal
        exit 2
    fi
    yes_answers='^([yY]|[yY][eE][sS])$'
    [[ $KG_LANGUAGE == de* ]] && yes_answers='^([yYjJ]|[yY][eE][sS]|[jJ][aA])$'
    if [ "$installed" = yes ]; then
        read -r -p "$(msg ShConfirmUninstall) $(msg ShYesNoDefaultNo) " answer || exit 1
        log "Question: remove -> $answer"
        [[ $answer =~ $yes_answers ]] || exit 1
    fi
    if [ "$purge" = no ] && [ -d "$config_dir" ]; then
        read -r -p "$(msg ShPurgeQuestion Path="$config_dir") $(msg ShYesNoDefaultNo) " answer || exit 1
        log "Question: purge -> $answer"
        [[ $answer =~ $yes_answers ]] && purge=yes
    fi
fi

if [ "$installed" = yes ]; then
    run systemctl stop "$unit" || true
    run systemctl disable "$unit" || true
    if [ "$kind" = deb ]; then
        if [ "$purge" = yes ]; then
            run dpkg --purge keysgateway || { warn ShRemoveFailed LogFile="$log_file"; exit 1; }
        else
            run dpkg -r keysgateway || { warn ShRemoveFailed LogFile="$log_file"; exit 1; }
        fi
    else
        run rpm -e keysgateway || { warn ShRemoveFailed LogFile="$log_file"; exit 1; }
    fi
    say ShRemoved
elif [ "$kind" = deb ] && [ "$purge" = yes ]; then
    # Removed before, the package still in the config-files state.
    run dpkg --purge keysgateway || true
    say ShNotInstalled
else
    say ShNotInstalled
fi

if [ "$purge" = yes ] && [ -e "$config_dir" ]; then
    refuse=no
    if [ -L "$config_dir" ] || [ ! -d "$config_dir" ]; then
        refuse=yes
    fi
    for dir in "${data_dirs[@]}"; do
        case "$dir/" in
            "$config_dir"/*) refuse=yes ;;
        esac
    done
    if [ "$refuse" = yes ]; then
        warn ShPurgeRefused Path="$config_dir"
        exit 1
    fi
    run rm -rf --one-file-system -- "$config_dir" || { warn ShRemoveFailed LogFile="$log_file"; exit 1; }
    say ShConfigPurged Path="$config_dir"
fi
if [ "$purge" = yes ] && [ ! -L "$dropin_dir" ]; then
    # The drop-ins install.sh wrote belong to the configuration: the development key file is gone, and a data
    # directory drop-in would give a later installation write access to the old directory (which is kept and named
    # below). Drop-ins of the administrator are left alone.
    for name in data-dir.conf development-key.conf; do
        if [ -f "$dropin_dir/$name" ] && grep -q '^# Written by install.sh' "$dropin_dir/$name"; then
            run rm -f -- "$dropin_dir/$name" || { warn ShRemoveFailed LogFile="$log_file"; exit 1; }
            say ShDropInRemoved Path="$dropin_dir/$name"
        fi
    done
    rmdir -- "$dropin_dir" 2> /dev/null || true
elif [ -d "$config_dir" ]; then
    say ShConfigKeptAt Path="$config_dir"
fi
if [ -d /run/systemd/system ]; then
    run systemctl daemon-reload || true
fi

for dir in "${data_dirs[@]}"; do
    if [ -e "$dir" ]; then
        say ShDataDirectoryNotRemoved Path="$dir"
    fi
done
if [ -d "$dropin_dir" ]; then
    say ShDropInsKept Path="$dropin_dir"
fi
exit 0
