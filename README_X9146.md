# ANSI X9.146 (QTLS) in this Bouncy Castle fork

ANSI X9.146 lets a TLS 1.3 endpoint authenticate with a certificate that carries a second
(post-quantum) key, and negotiate which of the keys sign the handshake. The negotiation is the
Certificate Key Selection (CKS) extension, `certificate_key_selection`. This fork of Bouncy Castle
implements the X9.146 QTLS-20260721 *Post-Edits* draft (the text balloted as X9F5/26 LB #3) in the
`tls` module, and ships a demo client and server, a
compatibility matrix runner and interop reports in [`misc/x9146-interop/`](misc/x9146-interop/README.md).

## What is implemented

The CKS values of draft sec. 6.1 (`org.bouncycastle.tls.CertificateKeySelectionType`):

| Value | Name | Certificate | What signs |
|---|---|---|---|
| 0 | `default` | standard | native key, CertificateVerify (classic TLS 1.3) |
| 1 | `chimera_native` | chimera (alternative key and signature in X.509 extensions) | native key, CertificateVerify |
| 2 | `chimera_alternative` | chimera | alternative key, CertificateVerify |
| 3 | `chimera_hybrid` | chimera | both keys, ExtendedCertificateVerify |
| 4 | `composite_hybrid` | composite | one composite signature |
| 5 | `related_certs_hybrid` | related certificates pair ([RFC 9763](https://www.rfc-editor.org/rfc/rfc9763)) | both certificates' keys, ExtendedCertificateVerify |
| 6 | `addpsk_with_default` | standard, plus an external PSK ([RFC 9973](https://www.rfc-editor.org/rfc/rfc9973)) | native key |
| 7, 8 | `addpsk_with_chimera_native` / `_alternative` | chimera, plus an external PSK | native / alternative key |
| 9 | `addpsk_with_composite` | composite, plus an external PSK | one composite signature |
| 10 | `addpsk_with_related_related` | related pair, plus an external PSK | Related certificate key |
| 11 | `addpsk_with_related_main` | related pair, plus an external PSK | Main certificate key |

- The setup and selection algorithm of draft sec. 6.2 (Figures 2 and 3) picks the value from the
  authenticating credential's certificate type, the peer's `signature_algorithms` and the peer's CKS
  list; the selected value travels in the first CertificateEntry of the Certificate message. Server
  and client authentication are negotiated separately.
- Chimera chains: when the negotiated value uses the alternative key (2, 3), every certificate in
  the peer's chain must also carry an alternative signature that verifies under its issuer's
  alternative key.
- Composite (4, 9) runs on the JCA crypto stack, for the ML-DSA-44 + ECDSA P-256 code point; the
  other values run on the lightweight (`BcTlsCrypto`) stack.
- The extension code point (`0xff92`) is provisional until IANA assigns one. The draft defines no
  alerts of its own (sec. 6.5): every X9.146 failure - an unadvertised or unusable CKS value, an
  algorithm the peer cannot verify, a Related pair whose RFC 9763 binding does not check - is sent as
  `general_error(117)` from [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846), with the cause in
  the local exception message.
- Tests: `TlsX9146ProtocolTest`, `TlsX9146CompositeVerifierTest` and `TlsX9146WolfSSLDialectTest` in
  `tls/src/test/java/org/bouncycastle/tls/test/`, run by `./gradlew :tls:test`. Their certificates
  are in `tls/src/test/resources/org/bouncycastle/tls/test/x9146/`.

An application opts in through its `TlsClient` / `TlsServer`: the credential it returns (a dual
native + alternative signer for a chimera certificate) and the CKS list it advertises. The demo in
`misc/src/main/java/org/bouncycastle/tls/examples/` (`X9146DemoTlsClient`, `X9146DemoTlsServer`) is
the worked example.

## The demo: classic baseline and CKS 1, 2, 3

`misc/x9146-interop/bc-qtls-server.sh` and `bc-qtls-client.sh` run a Bouncy Castle server and client
from a shell. They cover what wolfSSL offers today - a classic handshake and chimera certificates
under CKS 1, 2 and 3 - and take the folder that [x9pki-sdk](https://github.com/x9pki/x9pki-sdk)'s
`bin/gen-cert.sh issue` writes (`<use-case>.key`, `<use-case>-alt.key`, `<use-case>.chain`,
`root.cer`).

```sh
cd misc/x9146-interop
export JAVA_HOME=/path/to/jdk-25        # the first run builds :misc:classes with Gradle
B=~/x9pki-sdk/newcerts                  # an SDK bundle issued from a chimera trust chain

# Server accepting CKS 3, 2 and 1; client offering the same.
./bc-qtls-server.sh --bundle $B --use-case generic-server --cks 3,2,1 --port 4433
./bc-qtls-client.sh --trust $B/root.cer --cks 3,2,1 --port 4433

# Classic TLS 1.3: leave --cks out on either side.
./bc-qtls-client.sh --trust $B/root.cer --port 4433
```

Each side prints one machine-readable line and exits 0 on success:

```
RESULT role=client status=ok negotiated_cks=3 version=TLSv1.3 cipher=TLS_AES_128_GCM_SHA256 sigalg=ecdsa_secp256r1_sha256 alt_sigalg=mldsa44
RESULT role=client status=fail alert=general_error(117) side=peer
```

All options (mutual authentication, individual key and certificate files, `--verbose` with the hex of
the extension in each message) are in [`misc/x9146-interop/README.md`](misc/x9146-interop/README.md)
and `--help`.

## The compatibility matrix

`misc/x9146-interop/run-matrix.sh` runs every client implementation against every server
implementation, for each bundle directory and each pair of CKS lists - including lists that differ
between the two sides - and writes a Markdown table and a CSV file:

```sh
export WOLFSSL_HOME=/path/to/wolfssl-5.9.4-stable     # built with --enable-dual-alg-certs --enable-debug
./run-matrix.sh --out cks-matrix $B                    # Bouncy Castle and wolfSSL, 18 default cases
```

An implementation is two adapter scripts with a fixed contract (`server <bundle> <use-case> <port>
<cks-list>` and `client <bundle> <use-case> <host> <port> <cks-list>`, each printing a `RESULT` line),
so another library is added without changing the runner. Adapters for Bouncy Castle, the wolfSSL
example programs and stock OpenSSL (a peer without X9.146) are in `misc/x9146-interop/adapters/`. A
run from 2026-11-17 (after the Post-Edits alignment) is committed as
[`misc/x9146-interop/matrix/2026-11-17-bc-wolfssl-postedits.md`](misc/x9146-interop/matrix/2026-11-17-bc-wolfssl-postedits.md).

Building wolfSSL, the x9pki tools and the bundles without root is scripted in
[`misc/x9146-interop/toolchain/`](misc/x9146-interop/toolchain/README.md). It uses the
`x9sdk-chimera-tools` repository, which is private; access is by request to the X9 PKI maintainers,
and nothing from it is in this repository.

## Bouncy Castle (the draft) and wolfSSL do not speak the same CKS

[wolfSSL 5.9.4](https://github.com/wolfSSL/wolfssl/releases/tag/v5.9.4-stable) carries CKS in a form
that differs from the 2026-07-21 draft, so the two cannot complete a CKS handshake as they stand:

| | Draft (Bouncy Castle's default) | wolfSSL 5.9.4 |
|---|---|---|
| Extension body | length-prefixed list of values | raw value octets, values 1-3 only |
| Server's choice | in the first CertificateEntry of Certificate | in EncryptedExtensions |
| CKS 3 signatures | ExtendedCertificateVerify: two schemes, two signatures | one CertificateVerify with a combined `0xFExx` scheme |
| Client authentication | negotiated separately (CertificateRequest / client Certificate) | the server-authentication value is reused |
| Who decides | Figure 3: 3 if the client offered it, else the client's order of 2 and 1 | the server's list order (the example server has none and takes the client's first value) |

To test against wolfSSL anyway, Bouncy Castle has an opt-in **wolfSSL dialect** that speaks wolfSSL's
form: `--dialect wolfssl` in the demo, `TlsPeer.getCertificateKeySelectionDialect()` or the property
`org.bouncycastle.tls.x9146_wolfssl_dialect=true` in the API. It is off by default and the draft
behaviour is unchanged. With it, Bouncy Castle and wolfSSL interoperate in both directions for the
classic baseline and CKS 1, 2 and 3. The full comparison, with captured bytes, per-chain results and
the wolfSSL defects met on the way, is
[`misc/x9146-interop/WOLFSSL-DIVERGENCES.md`](misc/x9146-interop/WOLFSSL-DIVERGENCES.md); the places
where the draft itself left a choice open are in
[`misc/x9146-interop/X9-DISCUSSION.md`](misc/x9146-interop/X9-DISCUSSION.md).

## What is not covered

- The demo and the matrix stop at CKS 0-3. Values 4-11 are implemented and tested inside Bouncy
  Castle only (`TlsX9146ProtocolTest`); there is no other implementation to run them against yet.
- The matrix does server authentication only. The demo can do mutual authentication
  (`--client-auth`), but the wolfSSL example client cannot load an alternative key.
- OpenSSL has no X9.146 support; the `openssl` adapter is a classic-only peer.
- Not every SDK trust chain works with wolfSSL (Ed25519 and Ed448 native keys do not), and the SDK's
  chimera certificates have defects that a byte-exact verifier rejects under CKS 2 and 3; see
  `misc/x9146-interop/toolchain/README.md`.
- No performance measurements have been made.
