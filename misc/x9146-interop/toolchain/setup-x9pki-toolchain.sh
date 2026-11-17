#!/bin/bash
#
# Builds the X9 PKI toolchain used for X9.146 (QTLS / CKS) interop testing into
# user prefixes (no sudo), issues x9pki-sdk end-entity bundles and checks that
# wolfSSL can handshake with itself on them.
#
#   setup-x9pki-toolchain.sh [stage ...]
#
# Stages (default: all, in this order):
#   clone      clone x9pki-sdk (public) and x9sdk-chimera-tools (private, SSH)
#   openssl    build OpenSSL 3.5.x into $OPENSSL_PREFIX (ML-DSA, -not_after)
#   wolfssl    download + build wolfSSL 5.9.4-stable into $QTLS_PREFIX
#   tool       fix, build, test and install x9-sdk-chimera into $QTLS_PREFIX/bin
#   fix-icas   re-issue the SDK's chimera ICA certificates (see README.md)
#   issue      issue generic-server / generic-client bundles into $BUNDLES
#              (STRIP_CUSTOM_EKU=1: without the X9 custom EKU OID, see README.md)
#   selftest   wolfSSL example server <-> client TLS 1.3 handshake per bundle
#
# Everything lives under $X9PKI_HOME (default ~/Projects/x9pki); nothing is
# written into the bc-java tree. See README.md next to this script for the
# deviations from the upstream READMEs.

set -u -o pipefail

X9PKI_HOME="${X9PKI_HOME:-$HOME/Projects/x9pki}"
QTLS_PREFIX="${QTLS_PREFIX:-$HOME/opt/qtls}"
OPENSSL_PREFIX="${OPENSSL_PREFIX:-$HOME/opt/openssl-3.5}"
OPENSSL_VERSION="${OPENSSL_VERSION:-3.5.9}"
WOLFSSL_VERSION=5.9.4-stable          # pinned by the chimera-tools Makefile
JOBS="${JOBS:-$(nproc)}"

SDK="$X9PKI_HOME/x9pki-sdk"
TOOLS="$X9PKI_HOME/x9sdk-chimera-tools"
WOLFSSL_SRC="$TOOLS/data/pkgs/wolfssl-$WOLFSSL_VERSION"
BUNDLES="${BUNDLES:-$X9PKI_HOME/bundles}"
LOGS="$X9PKI_HOME/logs"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# All 16 SDK dev trust chains; override with CHAINS="a b c".
CHAINS="${CHAINS:-chimera-eccp256-mldsa44 chimera-eccp-mldsa44 \
chimera-rsa2048-mldsa44 chimera-rsa-mldsa44 \
chimera-ed25519-mldsa44 chimera-eddsa-mldsa44 \
chimera-bpool256-mldsa44 chimera-bpool-mldsa44 \
eccp256 rsa2048 rsa4096 rsa mldsa44 mldsa65 mldsa87 mldsa}"

# The replacement for the upstream env.sh (which hard-codes /opt/qtls).
export PATH="$OPENSSL_PREFIX/bin:$QTLS_PREFIX/bin:$PATH"
export LD_LIBRARY_PATH="$QTLS_PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

MAKE_ARGS=(DEST_DIR="$QTLS_PREFIX" SUDO=)

die()  { echo "ERROR: $*" >&2; exit 1; }
note() { echo "== $*"; }

mkdir -p "$X9PKI_HOME" "$LOGS"

stage_clone()
{
    note "clone"
    [ -d "$SDK/.git" ] || git clone https://github.com/x9pki/x9pki-sdk.git "$SDK" || die "sdk clone"
    # Private repository: needs an SSH key with access. Keep its contents private.
    [ -d "$TOOLS/.git" ] || git clone git@github.com:x9pki/x9sdk-chimera-tools.git "$TOOLS" || die "tools clone"
    echo "x9pki-sdk            $(git -C "$SDK" log --format='%h %ad %s' --date=short -1)"
    echo "x9sdk-chimera-tools  $(git -C "$TOOLS" log --format='%h %ad %s' --date=short -1)"
}

stage_openssl()
{
    note "openssl $OPENSSL_VERSION -> $OPENSSL_PREFIX"
    if [ -x "$OPENSSL_PREFIX/bin/openssl" ]; then
        "$OPENSSL_PREFIX/bin/openssl" version
        return
    fi
    local pkgs="$X9PKI_HOME/pkgs" tar="openssl-$OPENSSL_VERSION.tar.gz"
    local url="https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION"
    mkdir -p "$pkgs" && cd "$pkgs" || die "pkgs dir"
    [ -f "$tar" ] || wget -q "$url/$tar" "$url/$tar.sha256" || die "openssl download"
    [ "$(sha256sum "$tar" | cut -d' ' -f1)" = "$(cut -d' ' -f1 "$tar.sha256")" ] || die "openssl checksum"
    rm -rf "openssl-$OPENSSL_VERSION" && tar xzf "$tar" && cd "openssl-$OPENSSL_VERSION" || die "openssl unpack"
    # rpath so the binary finds its own libcrypto without LD_LIBRARY_PATH
    # (which must keep pointing at the system/wolfSSL libraries only).
    ./Configure --prefix="$OPENSSL_PREFIX" --openssldir="$OPENSSL_PREFIX/ssl" --libdir=lib \
        no-tests '-Wl,-rpath,$(LIBRPATH)' > "$LOGS/openssl-build.log" 2>&1 \
        && make -j"$JOBS" >> "$LOGS/openssl-build.log" 2>&1 \
        && make install_sw install_ssldirs >> "$LOGS/openssl-build.log" 2>&1 \
        || die "openssl build (see $LOGS/openssl-build.log)"
    "$OPENSSL_PREFIX/bin/openssl" version
}

stage_wolfssl()
{
    note "wolfssl $WOLFSSL_VERSION -> $QTLS_PREFIX"
    cd "$TOOLS" || die "no tools checkout"
    if [ -x "$WOLFSSL_SRC/examples/server/server" ] && [ -f "$QTLS_PREFIX/lib/libwolfssl.so" ]; then
        echo "already built: $WOLFSSL_SRC"
        return
    fi
    [ -f "data/pkgs/wolfssl-v$WOLFSSL_VERSION.zip" ] || make download/wolfssl > "$LOGS/wolfssl-download.log" 2>&1 \
        || die "wolfssl download"
    # Upstream: "make build/wolfssl" (prefix /opt/qtls, "sudo make install").
    make "${MAKE_ARGS[@]}" build/wolfssl > "$LOGS/wolfssl-build.log" 2>&1 \
        || die "wolfssl build (see $LOGS/wolfssl-build.log)"
    ls -l "$WOLFSSL_SRC/examples/server/server" "$WOLFSSL_SRC/examples/client/client"
}

# The tool's "gencert -req" overwrites the subjectAltPublicKeyInfo taken from
# the CSR with the *issuer's* alternative public key (README.md, "Defect 1").
# Insert a guard after the line that picks the key to embed. Idempotent.
patch_tool()
{
    local f="$TOOLS/src/req_cert_sign.c"
    grep -q 'LOCAL FIX (bc-java x9146-interop)' "$f" && return 0
    [ "$(grep -cE '^\s*embed_alt_pkey\s*=' "$f")" = 1 ] || die "patch anchor not found in $f - upstream changed, re-check Defect 1"
    awk '{ print }
         /^[ \t]*embed_alt_pkey[ \t]*=/ {
             print ""
             print "    // LOCAL FIX (bc-java x9146-interop): a certificate issued from a CSR"
             print "    // already carries the subject'"'"'s subjectAltPublicKeyInfo, copied from the"
             print "    // request; do not replace it with the CA'"'"'s alternative public key."
             print "    if (!is_req && subject_alt_pkey == NULL &&"
             print "        cert->sapkiDer != NULL && cert->sapkiLen > 0) {"
             print "        embed_alt_pkey = NULL;"
             print "    }"
         }' "$f" > "$f.new" && mv "$f.new" "$f"
}

stage_tool()
{
    note "x9-sdk-chimera"
    cd "$TOOLS" || die "no tools checkout"
    patch_tool
    rm -f src/x9-sdk-chimera
    make "${MAKE_ARGS[@]}" release > "$LOGS/tool-build.log" 2>&1 || die "tool build (see $LOGS/tool-build.log)"
    # Root / ICA / EE chain + 288-case certificate matrix. Needs OpenSSL >= 3.5
    # on PATH: the matrix verifies with "openssl verify".
    make "${MAKE_ARGS[@]}" test > "$LOGS/tool-test.log" 2>&1 || die "tool tests failed (see $LOGS/tool-test.log)"
    grep -A2 '== Summary' "$LOGS/tool-test.log"
    make "${MAKE_ARGS[@]}" install > /dev/null || die "tool install"
    echo "installed: $(type -path x9-sdk-chimera)"
}

alt_spki_hash() { python3 -I "$HERE/alt_spki.py" "$1" | sha256sum | cut -d' ' -f1; }
key_spki_hash() { openssl pkey -in "$1" -pubout -outform DER | sha256sum | cut -d' ' -f1; }

# The chimera ICA certificates shipped in x9pki-sdk were made by the defective
# tool: each carries the ROOT's alternative public key. Re-issue them from the
# existing root, with the existing ICA keys, the way bin/gen-pki.sh does. Roots
# (and so the SDK trust store) are untouched. "git -C $SDK checkout x9pki-dev"
# restores the originals.
stage_fix_icas()
{
    note "fix-icas"
    cd "$SDK" || die "no sdk checkout"
    local params chain
    for params in params/x9pki-chimera-*-trust-anchor; do
        chain="$(basename "$params" | sed 's/^x9pki-//;s/-trust-anchor$//')"
        (
            . "$params"
            dir="x9pki-dev/$OUT_DIR"
            for ica in "${ICA_LIST[@]}"; do
                key_v="${ica}_KEY"; alt_v="${ica}_ALT_KEY"; cert_v="${ica}_CERT"; subj_v="${ica}_SUBJECT_NAME"
                key="$dir/${!key_v}"; alt="$dir/${!alt_v}"; cert="$dir/${!cert_v}"
                if [ "$(alt_spki_hash "$cert")" = "$(key_spki_hash "$alt")" ]; then
                    echo "  ok       $chain ${!cert_v}"
                    continue
                fi
                subject="$(echo "${!subj_v}" | sed -e 's|,||g' -e 's|/|,|g' -e 's|^,||')"
                req="$(mktemp)"
                x9-sdk-chimera genreq -outform PEM -subject_key "$key" -subject_alt_key "$alt" \
                        -subject "$subject" -out "$req" > /dev/null 2>&1 \
                    && x9-sdk-chimera gencert -outform PEM -req "$req" \
                        -ca_native_key "$dir/$ROOT_KEY" -ca_alt_key "$dir/$ROOT_ALT_KEY" -ca_cert "$dir/$ROOT_CERT" \
                        -extfile profiles/cdn-ica.profile -out "$cert" \
                        -not_before 20250101000000Z -not_after 99991231125959Z > /dev/null 2>&1 \
                    || { echo "  FAILED   $chain ${!cert_v}"; exit 1; }
                rm -f "$req"
                [ "$(alt_spki_hash "$cert")" = "$(key_spki_hash "$alt")" ] || { echo "  STILL BAD $chain ${!cert_v}"; exit 1; }
                # Reported, not fatal: see README.md "Defect 2" (Ed448 chains).
                python3 -I "$HERE/verify_alt_sig.py" "$(type -path openssl)" "$cert" "$dir/$ROOT_CERT" > /dev/null \
                    && echo "  reissued $chain ${!cert_v}" \
                    || echo "  reissued $chain ${!cert_v} (WARNING: alt signature does not verify against the root)"
            done
        ) || die "fix-icas $chain"
    done
}

# Issues generic-server + generic-client for one chain and moves the result to
# $BUNDLES/<chain>/, with a bundle.env naming the files (names differ per chain).
issue_chain()
{
    local chain="$1" out="$BUNDLES/$1" params="params/x9pki-$1-trust-anchor"
    rm -rf newcerts
    bin/gen-cert.sh issue -t "$chain" -u generic-server -a DNS:localhost -a IP:127.0.0.1 > "$LOGS/issue-$chain.log" 2>&1 \
        && bin/gen-cert.sh issue -t "$chain" -u generic-client >> "$LOGS/issue-$chain.log" 2>&1 \
        || return 1
    rm -rf "$out" && mkdir -p "$BUNDLES" && mv newcerts "$out" || return 1
    rm -f profiles/*.profile.tmp
    (
        . "$params"
        {
            echo "# x9pki-sdk bundle, trust chain $chain ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
            echo "CHAIN=$chain"
            echo "HYBRID=${GENERIC_ICA_HYBRID_TYPE:-none}"
            echo "ROOT=$ROOT_CERT"
            echo "SERVER_KEY=$GENERIC_EE_SERVER_KEY"
            echo "SERVER_ALT_KEY=${GENERIC_EE_SERVER_ALT_KEY:-}"
            echo "SERVER_CERT=$GENERIC_EE_SERVER_CERT"
            echo "SERVER_CHAIN=$GENERIC_EE_SERVER_CHAIN"
            echo "CLIENT_KEY=$GENERIC_EE_CLIENT_KEY"
            echo "CLIENT_ALT_KEY=${GENERIC_EE_CLIENT_ALT_KEY:-}"
            echo "CLIENT_CERT=$GENERIC_EE_CLIENT_CERT"
            echo "CLIENT_CHAIN=$GENERIC_EE_CLIENT_CHAIN"
        } > "$out/bundle.env"
        # the issuing CA on its own, for verifiers that want it separately
        cp "x9pki-dev/$OUT_DIR/$GENERIC_ICA_CERT" "$out/ica.cer"
    )
}

# Native chain with OpenSSL; for chimera also the alternative signature of the
# EE certificates and that each EE alt key matches its certificate.
check_bundle()
{
    local d="$BUNDLES/$1" ee
    (
        . "$d/bundle.env"
        for ee in SERVER CLIENT; do
            cert_v="${ee}_CERT"; key_v="${ee}_KEY"; alt_v="${ee}_ALT_KEY"
            openssl verify -CAfile "$d/$ROOT" -untrusted "$d/ica.cer" "$d/${!cert_v}" > /dev/null 2>&1 || { echo "native-chain($ee)"; exit 1; }
            [ "$(openssl x509 -in "$d/${!cert_v}" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum)" = \
              "$(openssl pkey -in "$d/${!key_v}" -pubout -outform DER | sha256sum)" ] || { echo "key-mismatch($ee)"; exit 1; }
            if [ "$HYBRID" = chimera ]; then
                [ "$(alt_spki_hash "$d/${!cert_v}")" = "$(key_spki_hash "$d/${!alt_v}")" ] || { echo "alt-key-mismatch($ee)"; exit 1; }
                python3 -I "$HERE/verify_alt_sig.py" "$(type -path openssl)" "$d/${!cert_v}" "$d/ica.cer" > /dev/null || { echo "alt-sig($ee)"; exit 1; }
            fi
        done
        if [ "$HYBRID" = chimera ]; then
            python3 -I "$HERE/verify_alt_sig.py" "$(type -path openssl)" "$d/ica.cer" "$d/$ROOT" > /dev/null || { echo "alt-sig(ica)"; exit 1; }
        fi
    )
}

stage_issue()
{
    note "issue -> $BUNDLES"
    cd "$SDK" || die "no sdk checkout"
    openssl version | grep -qE 'OpenSSL 3\.([5-9]|[1-9][0-9])\.' || die "gen-cert.sh needs OpenSSL >= 3.5 first on PATH"
    local chain why failed=0
    if [ "${STRIP_CUSTOM_EKU:-0}" = 1 ]; then
        # Workaround for README.md "Defect 2": drop the X9 custom EKU OID from
        # the EE profiles for this run, so the alternative signature covers
        # the real TBSCertificate. Restored below.
        sed -i -E 's/^(extendedKeyUsage=.*), *1\.3\.133\.[0-9.]+ *$/\1/' profiles/generic-server.profile profiles/generic-client.profile
        echo "  (custom EKU OID stripped from the generic EE profiles)"
    fi
    for chain in $CHAINS; do
        if ! issue_chain "$chain"; then
            echo "  FAILED  $chain (issue, see $LOGS/issue-$chain.log)"; failed=1
        elif ! why="$(check_bundle "$chain")"; then
            # the bundle is kept so that selftest can show what wolfSSL makes of it
            echo "  BAD     $chain (independent check failed: $why)"; failed=1
        else
            echo "  ok      $chain"
        fi
    done
    git checkout -q -- profiles/generic-server.profile profiles/generic-client.profile
    return $failed
}

# wolfSSL example server and client, TLS 1.3, server authentication only.
# -d: server does not ask for a client certificate (the example client has no
#     --altPrivKey, so it cannot produce an alternative CertificateVerify).
# -V / -C: no CRL checks (the build has --enable-crl; the SDK publishes none).
# Returns 0 when both sides exit 0; logs go to $LOGS/selftest-<chain>-*.log.
wolfssl_handshake()
{
    local chain="$1" port="$2" d="$BUNDLES/$1" srv cli ready rc
    srv="$LOGS/selftest-$chain-server.log"; cli="$LOGS/selftest-$chain-client.log"; ready="$(mktemp -u)"
    (
        . "$d/bundle.env"
        cd "$WOLFSSL_SRC" || exit 1
        alt=()
        [ -n "$SERVER_ALT_KEY" ] && alt=(--altPrivKey "$d/$SERVER_ALT_KEY")
        timeout 30 ./examples/server/server -v 4 -p "$port" -d -V -R "$ready" \
            -c "$d/$SERVER_CHAIN" -k "$d/$SERVER_KEY" "${alt[@]}" > "$srv" 2>&1 &
        spid=$!
        for _ in $(seq 100); do [ -f "$ready" ] && break; sleep 0.1; done
        timeout 20 ./examples/client/client -v 4 -h 127.0.0.1 -p "$port" -x -C -A "$d/$ROOT" > "$cli" 2>&1
        rc=$?
        wait $spid || rc=1
        rm -f "$ready"
        exit $rc
    )
}

stage_selftest()
{
    note "selftest (wolfSSL $WOLFSSL_VERSION server <-> client, TLS 1.3)"
    local chain port=11611 failed=0 extra
    for chain in $CHAINS; do
        [ -f "$BUNDLES/$chain/bundle.env" ] || { echo "  skipped $chain (no bundle)"; continue; }
        port=$((port + 1))
        if wolfssl_handshake "$chain" "$port"; then
            extra=""
            if grep -q '^HYBRID=chimera' "$BUNDLES/$chain/bundle.env"; then
                # debug build: the client logs each verified alternative signature
                extra=" (alt signatures verified by client: $(grep -c 'Alt signature has been verified' "$LOGS/selftest-$chain-client.log"))"
            fi
            echo "  ok      $chain$extra"
        else
            echo "  FAILED  $chain: $(grep -hE 'wolfSSL_(connect|accept) error|SSL_accept failed' "$LOGS/selftest-$chain-client.log" "$LOGS/selftest-$chain-server.log" | head -1)"
            failed=1
        fi
    done
    return $failed
}

[ $# -gt 0 ] || set -- clone openssl wolfssl tool fix-icas issue selftest
rc=0
for stage in "$@"; do
    case "$stage" in
        clone)    stage_clone ;;
        openssl)  stage_openssl ;;
        wolfssl)  stage_wolfssl ;;
        tool)     stage_tool ;;
        fix-icas) stage_fix_icas ;;
        issue)    stage_issue || rc=1 ;;
        selftest) stage_selftest || rc=1 ;;
        *)        die "unknown stage: $stage" ;;
    esac
done
exit $rc
