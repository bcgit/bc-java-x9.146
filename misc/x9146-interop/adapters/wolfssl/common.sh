# Shared by the wolfSSL server and client adapters.
#
# Environment:
#   WOLFSSL_HOME   wolfSSL source/build directory holding examples/server/server and
#                  examples/client/client, built with --enable-dual-alg-certs and --enable-debug
#                  (the negotiated CKS value is read from the debug log; without it the adapter
#                  reports negotiated_cks=? and the runner takes the peer's value).
#   LD_LIBRARY_PATH  must reach libwolfssl if the example programs are not libtool wrappers.

. "$(dirname "$0")/../adapter-lib.sh"

wolfssl_locate()
{
    [ -n "$WOLFSSL_HOME" ] || qtls_na WOLFSSL_HOME_not_set
    WOLFSSL_BIN="$WOLFSSL_HOME/examples/$1/$1"
    [ -x "$WOLFSSL_BIN" ] || qtls_na "not_found:examples/$1/$1"
}

# wolfssl_alert <log>  - "alert=<name>(<code>) side=local|peer" for the first fatal alert, or
# "error=<wolfSSL error code>" when the log shows a failure without one; nothing if neither.
wolfssl_alert()
{
    local sent got err
    sent=$(sed -n 's/^SendAlert: \([0-9][0-9]*\) \([a-z_]*\).*/\2(\1)/p' "$1" | grep -v '^close_notify' | head -1)
    # A received alert is logged as "got ALERT!", "Alert type: <name>", "... error = <code> ...".
    got=$(awk '/^got ALERT!/ { f = 1; next }
               f == 1 && /^Alert type: / { name = $3; f = 2; next }
               f == 2 && /error = [0-9]+/ { sub(/.*error = /, ""); sub(/ .*/, ""); print name "(" $0 ")"; exit }' "$1")
    err=$(sed -n 's/.*\(SSL_connect\|SSL_accept\|wolfSSL_connect\|wolfSSL_accept\)[a-zA-Z_ ]*error \(-[0-9][0-9]*\).*/\2/p' "$1" | head -1)
    if [ -n "$sent" ]; then
        echo "alert=$sent side=local${err:+ error=$err}"
    elif [ -n "$got" ]; then
        echo "alert=$got side=peer${err:+ error=$err}"
    elif [ -n "$err" ]; then
        echo "error=$err"
    fi
}
