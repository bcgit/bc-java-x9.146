# Bouncy Castle X9.146 QTLS demo client and server

Shell wrappers around `org.bouncycastle.tls.examples.X9146QtlsDemo` (in `misc/src/main/java`), a
standalone TLS 1.3 client and server for exercising ANSI X9.146 Certificate Key Selection (CKS)
negotiation against Bouncy Castle from a shell - for example against wolfSSL, or to build a
compatibility matrix.

Scope is what wolfSSL offers today: a classic handshake (no `certificate_key_selection` extension) and
chimera certificates under CKS 1 (`cks_chimera_native`), 2 (`cks_chimera_alternative`) and
3 (`cks_chimera_hybrid`). Any other CKS value is reported as "not supported by this demo" (exit 3).

## Requirements

`JAVA_HOME` pointing at a JDK 25+. On first use (or with `BC_QTLS_REBUILD=1`) the wrapper runs
`./gradlew :misc:classes` from the repository root; after that it runs straight from the Gradle class
directories.

## Credentials: the x9pki-sdk bundle

The demo reads the folder `bin/gen-cert.sh issue` writes (`newcerts/` by default), for a use case `U`:

| File | Content |
|---|---|
| `U.key` | native private key, PKCS#8 PEM |
| `U-alt.key` (or `P-alt-S.key` for `U` = `P-S`) | alternate ML-DSA private key, chimera chains only |
| `U.chain` | end-entity certificate followed by the issuing CA (sent as the chain); `U.cer` if absent |
| `root.cer` | root CA, used as the trust anchor |

`--bundle <dir> --use-case <U>` picks these up; `--cert`, `--chain`, `--key`, `--alt-key` and
`--trust` override individual files (PEM or DER), e.g. to use the SDK's `x9pki-trust-store.pem` as
trust, or BC's own fixtures in `tls/src/test/resources/org/bouncycastle/tls/test/x9146/`.

The server uses its alternate key (and so can negotiate CKS 1/2/3) only when it is given `--cks`;
without `--cks` it does a classic handshake with the native key.

## Examples

```sh
cd misc/x9146-interop
export JAVA_HOME=/path/to/jdk-25

# Server: chimera credential from an SDK bundle, accepts CKS 3, 2 and 1 (in that order of preference).
./bc-qtls-server.sh --bundle ~/x9pki-sdk/newcerts --use-case generic-server --cks 3,2,1 --port 4433

# Client: trust the bundle's root, ask for native-only.
./bc-qtls-client.sh --trust ~/x9pki-sdk/newcerts/root.cer --cks native --port 4433

# Classic baseline (neither side sends the extension).
./bc-qtls-server.sh --bundle ~/x9pki-sdk/newcerts --port 4433
./bc-qtls-client.sh --trust ~/x9pki-sdk/newcerts/root.cer --port 4433

# Mutual authentication: the client presents generic-client from the same bundle.
./bc-qtls-server.sh --bundle ~/x9pki-sdk/newcerts --cks 3,2,1 --client-auth
./bc-qtls-client.sh --bundle ~/x9pki-sdk/newcerts --use-case generic-client --cks 3

# Handshake trace, including the hex of the 0xff92 extension in each message.
./bc-qtls-client.sh --trust ~/x9pki-sdk/newcerts/root.cer --cks 3,2,1 --verbose
```

`--cks` takes numbers or names (`native`, `alternative`, `hybrid`, or the `cks_*` constant names),
most preferred first. Run either script with `--help` for every option.

## Output

Progress goes to stderr. Stdout carries only machine-readable lines: the server prints
`LISTENING host=... port=...` when it is ready (so `--port 0` works too), and each side prints one
`RESULT` line per connection:

```
RESULT role=client status=ok negotiated_cks=3 version=TLSv1.3 cipher=TLS_AES_128_GCM_SHA256 sigalg=ecdsa_secp256r1_sha256 alt_sigalg=mldsa44
RESULT role=client status=fail alert=unsupported_cks_value(224) side=peer
```

- `negotiated_cks` - CKS value used for server authentication (`0` = classic). With `--client-auth`,
  `client_cks` is the client-authentication value.
- `sigalg` / `alt_sigalg` - the server's native / alternate CertificateVerify schemes, `-` when that
  key did not sign (CKS 1 signs native only, 2 alternate only, 3 both).
- `alert=<name>(<code>) side=local|peer` - the first fatal alert, raised by this side or received.

Exit status: 0 ok, 1 handshake or connection failure, 2 usage error, 3 not supported by this demo. A
server without `--once` keeps accepting connections and answers each client line with a reply line.

## What is validated

The peer's chain is always PKIX-validated to the configured trust anchors (native signatures, validity,
basic constraints, key usage; no revocation, no host name check). When the negotiated CKS uses the
alternate key (2 or 3) every link must also carry an alternate signature, verified against the
issuer's alternate key. There is no "accept anything" mode.

## Selection behaviour worth knowing

The server picks the value from the client's list order (the client's preference) among those its
credential and the client's `signature_algorithms` allow. When both sides send a CKS list but the
lists admit no common usable value - e.g. client `--cks 1` against server `--cks 2`, or a chimera
server against client `--cks 0` - the handshake fails with `unsupported_cks_value(224)`; it does not
fall back to a classic handshake. A side that sends no `--cks` at all gets a classic handshake. The
X9.146 draft does not say which of fail or fallback is intended for the disjoint case; this is
Bouncy Castle's choice, listed in [X9-DISCUSSION.md](X9-DISCUSSION.md) for the X9 group.

## Talking to wolfSSL: `--dialect wolfssl`

wolfSSL (5.9.4, and its current master) carries CKS differently from the X9.146 draft Bouncy Castle
implements, so the two do not interoperate in the default `--dialect draft`. `--dialect wolfssl` makes
the demo speak wolfSSL's form on both sides: raw extension octets, the server's choice in
EncryptedExtensions, a combined `0xFExx` CertificateVerify for CKS 3, and the server's list order
deciding. Only CKS 1, 2 and 3 can be offered in it. Every difference, with captured bytes and the
results against wolfSSL's example programs, is in [WOLFSSL-DIVERGENCES.md](WOLFSSL-DIVERGENCES.md).

```sh
# BC client against examples/server/server -v 4 -d -V -c ... -k ... --altPrivKey ...
./bc-qtls-client.sh --trust $B/root.cer --dialect wolfssl --cks 3 --port 11111

# BC server for examples/client/client -v 4 -x -C -A $B/root.cer (which always offers 3, 2, 1);
# the server's list picks the value. Use --dialect wolfssl even without --cks: wolfSSL's client always
# sends the extension, and a draft server cannot read it.
./bc-qtls-server.sh --bundle $B --use-case generic-server --dialect wolfssl --cks 2,1 --port 11111
```

With `--client-auth` and `--dialect wolfssl` there is no list in the CertificateRequest; the value
selected for the server also applies to the client's CertificateVerify, as in wolfSSL.
