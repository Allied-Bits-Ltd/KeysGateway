# Install log for install.sh and uninstall.sh (sourced; bash 4.1 or later).
#
#   kg_open_log <file>   opens the log once for appending (0600); returns 1 when it cannot be used safely
#   kg_log <text>        appends a time-stamped line
#   kg_log_raw <text>    appends the text as it is (command output)
#
# /var/log may be writable by a group (syslog on Ubuntu), so the path is not trusted: the file is opened once, and the
# opened file must be a regular file of root with one link that is still the file at the path (not a link to another
# file). Everything is written through that descriptor. Commands started with kg_run_closed do not inherit it.

KG_LOG_FD=

kg_open_log() {
    local file=$1 fd opened current
    [ -L "$file" ] && return 1
    { exec {fd}>> "$file"; } 2> /dev/null || return 1
    opened=$(stat -L -c '%u %h %d:%i %F' "/proc/self/fd/$fd" 2> /dev/null) || opened=
    current=$(stat -c '%d:%i' "$file" 2> /dev/null) || current=
    case "$opened" in
        "0 1 $current regular file" | "0 1 $current regular empty file") ;;
        *)
            exec {fd}>&-
            return 1
            ;;
    esac
    if [ -L "$file" ] || ! chmod 0600 "/proc/self/fd/$fd"; then
        exec {fd}>&-
        return 1
    fi
    KG_LOG_FD=$fd
}

kg_log() {
    if [ -n "$KG_LOG_FD" ]; then
        printf '%s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*" >&"$KG_LOG_FD"
    fi
}

kg_log_raw() {
    if [ -n "$KG_LOG_FD" ]; then
        printf '%s\n' "$1" >&"$KG_LOG_FD"
    fi
}

# kg_run_closed <command...>: runs the command without the log descriptor.
kg_run_closed() {
    if [ -n "$KG_LOG_FD" ]; then
        "$@" {KG_LOG_FD}>&-
    else
        "$@"
    fi
}
