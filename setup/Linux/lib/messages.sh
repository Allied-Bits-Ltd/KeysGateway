# Message loader for install.sh and uninstall.sh (sourced; bash 4 or later).
#
# The message files are messages/<lang>.msg: one "Key=text" per line, UTF-8, a newline written as \n, placeholders
# {Name}. English (en.msg) is always loaded first and the chosen language over it, so a key that a translation lacks
# is shown in English. Nothing is evaluated: the files are only split at the first "=".
#
#   kg_messages_init <messages dir> [<language code>]   chooses the language and loads the files
#   msg <Key> [Name=value ...]                          prints the text with the placeholders filled in
#
# The language is the one given (--lang), otherwise the first of LC_ALL, LC_MESSAGES and LANG that is set;
# de_DE.UTF-8 is tried as de_DE, then de. C and POSIX mean English. After kg_messages_init, KG_LANGUAGE is the
# language used and KG_LANGUAGE_MISSING the code that was given explicitly but has no translation (else empty).

# KG_LANGUAGE and KG_LANGUAGE_MISSING are read by the scripts that source this file.
# shellcheck disable=SC2034
declare -gA KG_MESSAGES=()
KG_LANGUAGE=en
KG_LANGUAGE_MISSING=

# In bash 5.2 an unquoted "&" in a replacement stands for the matched text; the replacements below are quoted anyway.
shopt -u patsub_replacement 2>/dev/null || true

kg_load_message_file() {
    local file=$1 line key text
    [ -f "$file" ] || return 1
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%$'\r'}
        [[ $line == *=* ]] || continue
        key=${line%%=*}
        text=${line#*=}
        [[ $key =~ ^(Sh|Common)[A-Za-z0-9]+$ ]] || continue
        text=${text//'\n'/$'\n'}
        KG_MESSAGES[$key]=$text
    done < "$file"
    return 0
}

# kg_language_candidates <code>: prints ll_CC and ll for a locale name such as de_DE.UTF-8 or de_DE@euro.
kg_language_candidates() {
    local code=$1
    code=${code%%.*}
    code=${code%%@*}
    case "$code" in
        '' | C | POSIX) printf '%s\n' en; return ;;
    esac
    printf '%s\n' "$code"
    if [[ $code == *_* ]]; then
        printf '%s\n' "${code%%_*}"
    fi
}

kg_messages_init() {
    local dir=$1 explicit=${2-} requested candidate
    if [ -n "$explicit" ]; then
        requested=$explicit
    else
        requested=${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}
    fi
    KG_MESSAGES=()
    KG_LANGUAGE=en
    KG_LANGUAGE_MISSING=
    kg_load_message_file "$dir/en.msg" || true
    while IFS= read -r candidate; do
        [[ $candidate =~ ^[a-z]{2}(_[A-Z]{2})?$ ]] || continue
        if [ "$candidate" = en ]; then
            return 0
        fi
        if kg_load_message_file "$dir/$candidate.msg"; then
            KG_LANGUAGE=$candidate
            return 0
        fi
    done < <(kg_language_candidates "$requested")
    if [ -n "$explicit" ]; then
        KG_LANGUAGE_MISSING=$explicit
    fi
    return 0
}

# msg <Key> [Name=value ...]: a key without a text prints the key itself (the message files are missing or old).
msg() {
    local key=$1 text name value arg
    shift
    text=${KG_MESSAGES[$key]-$key}
    for arg in "$@"; do
        name=${arg%%=*}
        value=${arg#*=}
        text=${text//"{$name}"/"$value"}
    done
    printf '%s\n' "$text"
}
