# Helpers for run-matrix.sh adapter scripts (bash). Source it:  . "$(dirname "$0")/../adapter-lib.sh"
# Nothing here is required by the runner: an adapter only has to honour the contract in ../README.md
# (arguments in, a LISTENING line for a server, one RESULT line, exit status 0 ok / 1 fail / 3 n/a).

# qtls_result <status> [key=value ...]   - print the RESULT line and exit with the matching status.
qtls_result()
{
    local status=$1
    shift
    echo "RESULT status=$status $*"
    case $status in
    ok) exit 0 ;;
    n/a) exit 3 ;;
    *) exit 1 ;;
    esac
}

# qtls_na <reason-without-spaces>        - this implementation cannot express the request.
qtls_na()
{
    qtls_result n/a "reason=$1"
}

# qtls_alt_key <bundle> <use-case>       - print the alternate private key file, or nothing.
# x9pki-sdk writes <use-case>-alt.key for most chains and <prefix>-alt-<suffix>.key for some.
qtls_alt_key()
{
    local f
    for f in "$1/$2-alt.key" "$1/${2%-*}-alt-${2##*-}.key"
    do
        if [ -f "$f" ]; then
            echo "$f"
            return 0
        fi
    done
    return 0
}

# qtls_chain <bundle> <use-case>         - print <use-case>.chain, else <use-case>.cer.
qtls_chain()
{
    if [ -f "$1/$2.chain" ]; then
        echo "$1/$2.chain"
    else
        echo "$1/$2.cer"
    fi
}

# qtls_sorted_list <cks-list>            - "3,1,2" -> "1,2,3"; used to compare lists as sets.
qtls_sorted_list()
{
    echo "$1" | tr ',' '\n' | sort -n | tr '\n' ',' | sed 's/,$//'
}

# qtls_run <log> <command...>            - run a command with stdout+stderr in <log>, as a child that
# is terminated when the runner terminates this script. Returns the command's exit status.
# Standard input is /dev/null unless QTLS_STDIN names a file or FIFO (a background command does not
# inherit the script's own).
qtls_run()
{
    local log=$1
    shift
    "$@" <"${QTLS_STDIN:-/dev/null}" >"$log" 2>&1 &
    QTLS_CHILD=$!
    trap 'kill "$QTLS_CHILD" 2>/dev/null; exit 1' TERM INT
    wait "$QTLS_CHILD"
}

# qtls_start <log> <command...>          - same, but return at once; the pid is in QTLS_CHILD.
qtls_start()
{
    local log=$1
    shift
    "$@" <"${QTLS_STDIN:-/dev/null}" >"$log" 2>&1 &
    QTLS_CHILD=$!
    trap 'kill "$QTLS_CHILD" 2>/dev/null; exit 1' TERM INT
}

# qtls_tmpdir                            - a scratch directory removed when the script exits.
qtls_tmpdir()
{
    QTLS_TMP=$(mktemp -d "${TMPDIR:-/tmp}/qtls-adapter.XXXXXX") || exit 1
    trap 'rm -rf "$QTLS_TMP"' EXIT
}
