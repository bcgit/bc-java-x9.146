#!/bin/bash
# X9.146 QTLS / CKS compatibility matrix runner.
#
# Runs every client implementation against every server implementation, for each certificate bundle
# and each pair of CKS lists, and writes what was negotiated (or how the handshake failed) as a
# Markdown table and a CSV file. An implementation is a directory with two executables, "server" and
# "client" (see README.md, "Adapter contract"); nothing in this script knows about a specific one.
#
# Needs bash (3.2 or later, with /dev/tcp) and POSIX sed, awk, grep, tr, date, mktemp.

usage()
{
    cat <<'EOF'
Usage: run-matrix.sh [options] [<label>=]<bundle-dir> ...

  <bundle-dir>            x9pki-sdk bundle: <use-case>.key, <use-case>-alt.key, <use-case>.chain,
                          root.cer. The label (default: the directory name) names it in the output.

Options:
  --impls <a,b,..>        implementations, as clients and as servers (default: bc,wolfssl).
                          A name is a directory under adapters/; <name>=<dir> adds one from elsewhere.
  --clients <a,b,..>      client side only (default: --impls)
  --servers <a,b,..>      server side only (default: --impls)
  --cases "<c>:<s> ..."   CKS list pairs, client list : server list. A list is comma separated,
                          most preferred first; "-" means no CKS at all (classic handshake).
                          Default: a built-in set covering baseline, diagonal, subsets, opposite
                          preference orders and disjoint lists (run with --list-cases to see it).
  --dialect <d,..>        wire form(s) to run: auto (default), draft, wolfssl. auto runs each pair
                          once, in "draft" if both sides speak it, else in the first form they share;
                          a named form runs every pair that shares it (e.g. auto,wolfssl).
  --server-use-case <u>   default generic-server
  --client-use-case <u>   default generic-client
  --out <prefix>          write <prefix>.md and <prefix>.csv (default: ./cks-matrix-<UTC date>)
  --title <text>          heading of the Markdown file
  --timeout <seconds>     per handshake (default 30)
  --base-port <n>         first port to try (default: 20000 + a per-run offset)
  --logs <dir>            keep each side's stdout/stderr there (default: removed on exit)
  --list-cases            print the default cases and exit
  --help

Exit status: 0 if every cell is as expected, 1 if any cell is unexpected, 2 on a usage error.
"Expected" is decided from the two lists as sets: either side "-" -> classic (0); no common value
-> failure; otherwise any common value. Which common value wins is the result, not a check.
EOF
}

DEFAULT_CASES="-:- 1:1 2:2 3:3 1:3,2,1 2:3,2,1 3:3,2,1 3,2,1:1 3,2,1:2 3,2,1:3 3,2,1:3,2,1 1,2,3:3,2,1 3,2,1:2,1 2:1 1:2 3:2,1 3,2,1:- -:3,2,1"

HERE=$(cd "$(dirname "$0")" && pwd)
IMPLS=bc,wolfssl
CLIENTS=
SERVERS=
CASES=$DEFAULT_CASES
DIALECTS=auto
SERVER_UC=generic-server
CLIENT_UC=generic-client
OUT=
TITLE="X9.146 CKS compatibility matrix"
TIMEOUT=30
PORT=$((20000 + $$ % 20000))
LOGS=
BUNDLES=()

die()
{
    echo "run-matrix: $*" >&2
    exit 2
}

while [ $# -gt 0 ]
do
    case $1 in
    --impls) IMPLS=$2; shift 2 ;;
    --clients) CLIENTS=$2; shift 2 ;;
    --servers) SERVERS=$2; shift 2 ;;
    --cases) CASES=$2; shift 2 ;;
    --dialect) DIALECTS=$2; shift 2 ;;
    --server-use-case) SERVER_UC=$2; shift 2 ;;
    --client-use-case) CLIENT_UC=$2; shift 2 ;;
    --out) OUT=$2; shift 2 ;;
    --title) TITLE=$2; shift 2 ;;
    --timeout) TIMEOUT=$2; shift 2 ;;
    --base-port) PORT=$2; shift 2 ;;
    --logs) LOGS=$2; shift 2 ;;
    --list-cases) echo "$DEFAULT_CASES" | tr ' ' '\n'; exit 0 ;;
    --help|-h) usage; exit 0 ;;
    -*) die "unknown option $1 (try --help)" ;;
    *) BUNDLES+=("$1"); shift ;;
    esac
done

[ ${#BUNDLES[@]} -gt 0 ] || { usage >&2; exit 2; }
[ -n "$CLIENTS" ] || CLIENTS=$IMPLS
[ -n "$SERVERS" ] || SERVERS=$IMPLS
[ -n "$OUT" ] || OUT=./cks-matrix-$(date -u +%Y-%m-%d)

# impl_dir <name or name=dir>  -> sets IMPL_NAME, IMPL_DIR
impl_dir()
{
    case $1 in
    *=*) IMPL_NAME=${1%%=*}; IMPL_DIR=${1#*=} ;;
    *) IMPL_NAME=$1; IMPL_DIR=$HERE/adapters/$1 ;;
    esac
    [ -x "$IMPL_DIR/server" ] && [ -x "$IMPL_DIR/client" ] \
        || die "implementation '$IMPL_NAME': no executable server and client in $IMPL_DIR"
    IMPL_DIR=$(cd "$IMPL_DIR" && pwd)
}

impl_dialects()
{
    if [ -f "$1/dialects" ]; then
        tr -s ' \n\t' '   ' <"$1/dialects"
    else
        echo draft
    fi
}

has_word()
{
    case " $2 " in
    *" $1 "*) return 0 ;;
    esac
    return 1
}

# pair_dialects <client dir> <server dir>  -> the dialects to run this pair in
pair_dialects()
{
    local cd sd d out=
    cd=$(impl_dialects "$1")
    sd=$(impl_dialects "$2")
    for d in $(echo "$DIALECTS" | tr ',' ' ')
    do
        if [ "$d" = auto ]; then
            if has_word draft "$cd" && has_word draft "$sd"; then
                out="$out draft"
            else
                for d in $cd
                do
                    if has_word "$d" "$sd"; then
                        out="$out $d"
                        break
                    fi
                done
            fi
        elif has_word "$d" "$cd" && has_word "$d" "$sd"; then
            out="$out $d"
        fi
    done
    # Each form once, in the order found.
    echo $out | tr ' ' '\n' | awk '!seen[$0]++' | tr '\n' ' '
}

# expected <client list> <server list>  -> "0", "fail" or the common values as "1|2"
expected()
{
    local v out=
    if [ "$1" = "-" ] || [ "$2" = "-" ]; then
        echo 0
        return
    fi
    for v in $(echo "$1" | tr ',' ' ')
    do
        if has_word "$v" "$(echo "$2" | tr ',' ' ')"; then
            out="${out:+$out|}$v"
        fi
    done
    echo "${out:-fail}"
}

next_port()
{
    while :
    do
        PORT=$((PORT + 1))
        [ "$PORT" -le 60000 ] || PORT=20001
        # Something answering on the port means it is taken.
        if ! (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
            return
        fi
    done
}

# Each adapter runs as its own process group (set -m), so a wrapper script and whatever it started
# can be stopped together.
set -m
kill_group()
{
    kill -TERM -- "-$1" 2>/dev/null || kill -TERM "$1" 2>/dev/null
}

# wait_exit <pid> <seconds>  -> 0 if it exited in time (status in RC), 1 if it had to be killed
wait_exit()
{
    local i=0 max=$(($2 * 20))
    while kill -0 "$1" 2>/dev/null
    do
        if [ $i -ge $max ]; then
            kill_group "$1"
            wait "$1" 2>/dev/null
            RC=timeout
            return 1
        fi
        i=$((i + 1))
        sleep 0.05
    done
    wait "$1" 2>/dev/null
    RC=$?
    return 0
}

result_line()
{
    grep '^RESULT ' "$1" 2>/dev/null | tail -1 | sed 's/^RESULT //'
}

field()
{
    echo "$2" | tr ' ' '\n' | sed -n "s/^$1=//p" | grep -v '^none$' | head -1
}

# side_status <result line> <exit status>  -> ok | fail | n/a | timeout | error
side_status()
{
    local st
    st=$(field status "$1")
    case $st in
    ok|fail|n/a) echo "$st" ;;
    *) if [ "$2" = timeout ]; then echo timeout; else echo error; fi ;;
    esac
}

SERVER_PID=
if [ -n "$LOGS" ]; then
    mkdir -p "$LOGS" || die "cannot create $LOGS"
    WORK=$(cd "$LOGS" && pwd)
    cleanup()
    {
        [ -z "$SERVER_PID" ] || kill_group "$SERVER_PID"
    }
else
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/cks-matrix.XXXXXX") || exit 1
    cleanup()
    {
        [ -z "$SERVER_PID" ] || kill_group "$SERVER_PID"
        rm -rf "$WORK"
    }
fi
trap cleanup EXIT
trap 'exit 130' INT TERM

ROWS=$WORK/rows.tsv
: >"$ROWS"
N=0

# run_cell <label> <bundle> <client> <client dir> <server> <server dir> <dialect> <client list> <server list>
run_cell()
{
    local label=$1 bundle=$2 cname=$3 cdir=$4 sname=$5 sdir=$6 dialect=$7 ccks=$8 scks=$9
    local base sres cres sst cst src crc i max listening=0
    local result negotiated= alert= exp verdict cn sn ca sa

    N=$((N + 1))
    base=$WORK/$(printf '%04d' $N)
    next_port

    QTLS_DIALECT=$dialect QTLS_TIMEOUT=$TIMEOUT \
        "$sdir/server" "$bundle" "$BSUC" "$PORT" "$scks" >"$base.server.out" 2>"$base.server.err" &
    SERVER_PID=$!

    i=0
    max=$((TIMEOUT * 20))
    while [ $i -lt $max ]
    do
        if grep -q '^LISTENING' "$base.server.out" 2>/dev/null; then
            listening=1
            break
        fi
        kill -0 "$SERVER_PID" 2>/dev/null || break
        i=$((i + 1))
        sleep 0.05
    done

    cres=
    crc=
    if [ $listening = 1 ]; then
        QTLS_DIALECT=$dialect QTLS_TIMEOUT=$TIMEOUT \
            "$cdir/client" "$bundle" "$BCUC" 127.0.0.1 "$PORT" "$ccks" >"$base.client.out" 2>"$base.client.err" &
        wait_exit $! "$TIMEOUT"
        crc=$RC
        cres=$(result_line "$base.client.out")
        cst=$(side_status "$cres" "$crc")
        if [ "$cst" = n/a ]; then
            # Nothing connected; the server is still waiting.
            kill_group "$SERVER_PID"
            wait "$SERVER_PID" 2>/dev/null
            src=
        else
            wait_exit "$SERVER_PID" "$TIMEOUT"
            src=$RC
        fi
    elif kill -0 "$SERVER_PID" 2>/dev/null; then
        kill_group "$SERVER_PID"
        wait "$SERVER_PID" 2>/dev/null
        src=timeout
        cst=skipped
    else
        wait "$SERVER_PID" 2>/dev/null
        src=$?
        cst=skipped
    fi
    SERVER_PID=
    sres=$(result_line "$base.server.out")
    sst=$(side_status "$sres" "$src")
    [ "$cst" != n/a ] || sst=skipped

    cn=$(field negotiated_cks "$cres")
    sn=$(field negotiated_cks "$sres")
    if [ "$cst" = n/a ] || [ "$sst" = n/a ]; then
        result=n/a
    elif [ "$cst" = ok ] && [ "$sst" = ok ]; then
        [ -n "$cn" ] && [ "$cn" != '?' ] || cn=$sn
        [ -n "$sn" ] && [ "$sn" != '?' ] || sn=$cn
        if [ "$cn" = "$sn" ]; then
            result=ok
            negotiated=${cn:-?}
        else
            result=mismatch
            negotiated="client=$cn,server=$sn"
        fi
    elif [ "$cst" = fail ] || [ "$sst" = fail ]; then
        result=fail
        # Name the alert and who raised it; "side=local" marks the originator.
        ca=$(field alert "$cres")
        sa=$(field alert "$sres")
        if [ -n "$sa" ] && [ "$(field side "$sres")" = local ]; then
            alert="$sa from server"
        elif [ -n "$ca" ] && [ "$(field side "$cres")" = local ]; then
            alert="$ca from client"
        elif [ -n "$ca$sa" ]; then
            alert=${ca:-$sa}
        fi
        if [ -z "$alert" ]; then
            # No alert seen: fall back to whatever error either side reported.
            alert=$(field error "$cres")
            [ -n "$alert" ] || alert=$(field error "$sres")
            alert=${alert:+error $alert}
        fi
        if [ "$cst" = ok ] || [ "$sst" = ok ]; then
            alert="${alert:+$alert; }client $cst, server $sst"
        fi
    elif [ "$cst" = timeout ] || [ "$sst" = timeout ]; then
        result=timeout
    else
        result=error
        alert="client $cst${crc:+ (exit $crc)}, server $sst${src:+ (exit $src)}"
    fi

    exp=$(expected "$ccks" "$scks")
    case $result in
    n/a) verdict=- ;;
    ok)
        if has_word "$negotiated" "$(echo "$exp" | tr '|' ' ')"; then verdict=expected; else verdict=UNEXPECTED; fi ;;
    fail)
        if [ "$exp" = fail ]; then verdict=expected; else verdict=UNEXPECTED; fi ;;
    *) verdict=UNEXPECTED ;;
    esac

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$label" "$cname" "$sname" "$dialect" "$ccks" "$scks" "$exp" "$result" "$negotiated" "$alert" \
        "$verdict" "$cres" "$sres" >>"$ROWS"
    printf '%-34s %-9s -> %-9s %-8s %-6s : %-6s  %s %s %s\n' "$label" "$cname" "$sname" "[$dialect]" \
        "$ccks" "$scks" "$result" "$negotiated$alert" "$([ $verdict = UNEXPECTED ] && echo '(!)')" >&2
    if [ -z "$LOGS" ]; then
        rm -f "$base".*
    fi
}

# Resolve implementations once.
CNAMES=() CDIRS=() SNAMES=() SDIRS=()
for x in $(echo "$CLIENTS" | tr ',' ' ')
do
    impl_dir "$x"
    CNAMES+=("$IMPL_NAME")
    CDIRS+=("$IMPL_DIR")
done
for x in $(echo "$SERVERS" | tr ',' ' ')
do
    impl_dir "$x"
    SNAMES+=("$IMPL_NAME")
    SDIRS+=("$IMPL_DIR")
done

# bundle_use_case <dir> <use-case> <bundle.env key>  -> the use case to use for this bundle: the
# given one if its key file is there, else the one named by a bundle.env (written by
# toolchain/setup-x9pki-toolchain.sh, because the SDK's file names differ between trust chains).
bundle_use_case()
{
    local uc=$2 f
    if [ ! -f "$1/$uc.key" ] && [ -f "$1/bundle.env" ]; then
        f=$(sed -n "s/^$3=//p" "$1/bundle.env" | head -1)
        [ -z "$f" ] || uc=${f%.key}
    fi
    echo "$uc"
}

# Check every bundle before running anything.
BLABELS=() BDIRS=() BSUCS=() BCUCS=()
for b in "${BUNDLES[@]}"
do
    case $b in
    *=*) label=${b%%=*}; dir=${b#*=} ;;
    *) dir=$b; label=$(basename "$b") ;;
    esac
    [ -f "$dir/root.cer" ] || die "$dir: no root.cer - not an x9pki-sdk bundle directory"
    suc=$(bundle_use_case "$dir" "$SERVER_UC" SERVER_KEY)
    [ -f "$dir/$suc.key" ] || die "$dir: no $suc.key (see --server-use-case)"
    BLABELS+=("$label")
    BDIRS+=("$(cd "$dir" && pwd)")
    BSUCS+=("$suc")
    BCUCS+=("$(bundle_use_case "$dir" "$CLIENT_UC" CLIENT_KEY)")
done

bi=0
while [ $bi -lt ${#BDIRS[@]} ]
do
    label=${BLABELS[$bi]}
    dir=${BDIRS[$bi]}
    BSUC=${BSUCS[$bi]}
    BCUC=${BCUCS[$bi]}
    bi=$((bi + 1))

    # A bundle without an alternate key cannot do CKS 1/2/3: run only the cases where the server
    # sends no CKS list.
    chimera=0
    if [ -f "$dir/$BSUC-alt.key" ] || [ -f "$dir/${BSUC%-*}-alt-${BSUC##*-}.key" ]; then
        chimera=1
    fi

    for case in $CASES
    do
        ccks=${case%%:*}
        scks=${case#*:}
        [ "$case" != "$ccks" ] || die "case '$case': expected <client list>:<server list>"
        [ $chimera = 1 ] || [ "$scks" = "-" ] || continue
        ci=0
        while [ $ci -lt ${#CNAMES[@]} ]
        do
            si=0
            while [ $si -lt ${#SNAMES[@]} ]
            do
                for d in $(pair_dialects "${CDIRS[$ci]}" "${SDIRS[$si]}")
                do
                    run_cell "$label" "$dir" "${CNAMES[$ci]}" "${CDIRS[$ci]}" "${SNAMES[$si]}" "${SDIRS[$si]}" \
                        "$d" "$ccks" "$scks"
                done
                si=$((si + 1))
            done
            ci=$((ci + 1))
        done
    done
done

# CSV: every field quoted.
{
    echo '"bundle","client","server","dialect","client_cks","server_cks","expected","result","negotiated_cks","alert","verdict","client_result","server_result"'
    awk -F '\t' '{
        line = ""
        for (i = 1; i <= NF; i++) {
            f = $i
            gsub(/"/, "\"\"", f)
            line = line (i > 1 ? "," : "") "\"" f "\""
        }
        print line
    }' "$ROWS"
} >"$OUT.csv"

# Markdown: one table per bundle, a row per case, a column per client -> server pair.
{
    echo "# $TITLE"
    echo
    echo "Generated $(date -u '+%Y-%m-%d %H:%M UTC') by \`misc/x9146-interop/run-matrix.sh\` (Bouncy Castle X9.146 fork). TLS 1.3, server authentication."
    echo
    echo "Implementations:"
    echo
    for x in $(echo "$CLIENTS,$SERVERS" | tr ',' '\n' | awk '!seen[$0]++')
    do
        impl_dir "$x"
        if [ -x "$IMPL_DIR/version" ]; then
            v=$("$IMPL_DIR/version" 2>/dev/null | head -1)
        else
            v=
        fi
        echo "- \`$IMPL_NAME\`${v:+: $v}; speaks: $(impl_dialects "$IMPL_DIR")"
    done
    echo
    cat <<'EOF'
How to read it:

- Columns are *client -> server*, with the wire form used in brackets: `draft` is the X9.146 draft
  encoding, `wolfssl` the form wolfSSL 5.9.4 speaks (see `WOLFSSL-DIVERGENCES.md`).
- Rows are the CKS lists each side was given, most preferred first; `-` means that side sent no
  `certificate_key_selection` extension.
- A cell is the negotiated CKS value (`0` = classic handshake, `1` native, `2` alternative,
  `3` both), or `fail` with the first fatal alert and who raised it, or `n/a` when one of the two
  implementations has no way to be given that list.
- *expected* is derived from the two lists as sets: `0` if either side sent none, `fail` if they
  share no value, otherwise any shared value. `(!)` marks a cell outside it.
EOF
    awk -F '\t' '
    {
        b = $1
        col = $2 " -> " $3 " [" $4 "]"
        row = $5 SUBSEP $6
        if (!(b in bseen)) { bseen[b] = 1; border[++nb] = b }
        if (!((b, col) in cseen)) { cseen[b, col] = 1; corder[b, ++nc[b]] = col }
        if (!((b, row) in rseen)) { rseen[b, row] = 1; rorder[b, ++nr[b]] = row; rexp[b, row] = $7 }
        if ($8 == "ok") cell = $9
        else if ($8 == "fail") cell = "fail" ($10 != "" ? ": " $10 : "")
        else if ($8 == "mismatch") cell = "mismatch: " $9
        else if ($8 == "n/a") cell = "n/a"
        else cell = $8 ($10 != "" ? ": " $10 : "")
        if ($11 == "UNEXPECTED") cell = cell " (!)"
        gsub(/\|/, "\\|", cell)
        cells[b, row, col] = cell
    }
    END {
        for (i = 1; i <= nb; i++) {
            b = border[i]
            printf "\n## %s\n\n| client offers | server accepts | expected |", b
            for (c = 1; c <= nc[b]; c++) printf " %s |", corder[b, c]
            printf "\n|---|---|---|"
            for (c = 1; c <= nc[b]; c++) printf "---|"
            printf "\n"
            for (r = 1; r <= nr[b]; r++) {
                row = rorder[b, r]
                split(row, p, SUBSEP)
                e = rexp[b, row]
                gsub(/\|/, " or ", e)
                printf "| `%s` | `%s` | %s |", p[1], p[2], e
                for (c = 1; c <= nc[b]; c++) {
                    v = cells[b, row, corder[b, c]]
                    printf " %s |", (v == "" ? "" : v)
                }
                printf "\n"
            }
        }
    }' "$ROWS"
} >"$OUT.md"

TOTAL=$(wc -l <"$ROWS" | tr -d ' ')
BAD=$(awk -F '\t' '$11 == "UNEXPECTED"' "$ROWS" | wc -l | tr -d ' ')
NA=$(awk -F '\t' '$8 == "n/a"' "$ROWS" | wc -l | tr -d ' ')
echo "run-matrix: $TOTAL cells, $NA n/a, $BAD unexpected -> $OUT.md, $OUT.csv" >&2
[ "$BAD" = 0 ]
