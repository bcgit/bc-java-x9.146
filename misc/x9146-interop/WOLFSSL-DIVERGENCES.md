# X9.146 CKS: Bouncy Castle (2026-07-21 draft) vs wolfSSL — wire differences

Where Bouncy Castle's implementation of the X9.146 QTLS draft (2026-07-21) and wolfSSL's current
Certificate Key Selection (CKS) code put different bytes on the wire, and what Bouncy Castle does about
it. Captured on 2026-11-11.

| | Version |
|---|---|
| wolfSSL | **v5.9.4-stable** (the version the x9pki toolchain builds), `--enable-dual-alg-certs`, examples `examples/server/server` and `examples/client/client` |
| wolfSSL master | `61982828f6` (2026-11-11): the CKS and hybrid CertificateVerify code is the same on the wire as 5.9.4. The only CKS-related changes are memory-safety fixes (`peerSigSpec` is freed and reset when a second ClientHello is parsed after HelloRetryRequest; a `GetPeerCert` NULL check in `DoTls13CertificateVerify`). Everything below holds for both. |
| Certificates | x9pki-sdk `0934577`, `bundles-noeku/` (see `toolchain/README.md`, Defects 1-2) |
| Bouncy Castle | this fork; the draft is the default, wolfSSL's form is the opt-in dialect described at the end |

All four differences are in **how** CKS is carried. Both use the same extension code point
(`certificate_key_selection`, `0xff92`), the same values (1 native, 2 alternative, 3 both), and sign the
same content: the RFC 8446 sec. 4.4.3 CertificateVerify input (64 spaces, context string, 0, transcript
hash), with ML-DSA in pure mode and an empty context, for both the native and the alternative signature.

## Summary

| # | Item | X9.146 draft (BC default) | wolfSSL 5.9.4 |
|---|---|---|---|
| 1 | Extension body | `KeySelection signature_identifier<2..2^16-1>`: 2-octet length + 1 octet per value | raw value octets, no length; 1 to 3 octets, each 1, 2 or 3 |
| 2 | Where the server's choice travels | `certificate_key_selection` in the first CertificateEntry of the server's Certificate; server's own list not sent | `certificate_key_selection` in EncryptedExtensions, holding the single selected value; nothing in Certificate |
| 3 | CKS 3 CertificateVerify | ExtendedCertificateVerify: two SignatureSchemes, each with its own signature | one combined `0xFExx` SignatureScheme, signature field = two length-prefixed signatures |
| 4 | Client authentication | separate negotiation: list in CertificateRequest, value in client's Certificate | no separate negotiation: the server-authentication value also governs the client's CertificateVerify; the extension is not allowed in CertificateRequest |

Plus behaviour differences that are not encodings: who decides (5), what is checked before choosing (6),
and when alternative chain signatures are checked (7).

## 1. Extension body

ClientHello offering 3, 2, 1:

```
draft (BC):   ff92 0005  0003 03 02 01
wolfSSL:      ff92 0003  03 02 01           <- captured from examples/client/client (always sends this list)
```

wolfSSL `TLSX_CKS_Parse` (`src/tls.c`) rejects a body that is empty or longer than 3 octets
(`BUFFER_ERROR`) and any octet other than 1, 2, 3 (`BAD_FUNC_ARG`), so `default(0)` and every
value from 4 up cannot be offered to wolfSSL. A draft body `00 03 03 02 01` is 5 octets. Observed first
failure BC client → wolfSSL server: the server log shows "CKS extension received", then "ClientHello
with SupportedGroups extension missing required KeyShare extension" (the extensions after the rejected
one are not processed), a `missing_extension(109)` alert and `SSL_accept error -310`. Read the other way,
a draft endpoint takes wolfSSL's `03 02` as a length of 770; first failure wolfSSL client → BC server
was an `internal_error` from BC (an EOF), now a `decode_error` (see "Changes to the draft path" below).

## 2. Where the selected value is signalled

wolfSSL server → client, EncryptedExtensions (decrypted, captured on the BC client), CKS 3 / 2 / 1:

```
EncryptedExtensions body: 001f  ff92 0001 03  000a 0016 ...   (cks 3)
                                ff92 0001 02                   (cks 2)
                                ff92 0001 01                   (cks 1)
```

The draft (sec. 6.1, and BC's WI-10 / D1-D2) moves this into the first CertificateEntry:

```
Certificate, entry[0] extensions:  ff92 0003  0001 03        (draft, BC)
```

wolfSSL accepts `certificate_key_selection` only in ClientHello and EncryptedExtensions; in any other
message it fails with `EXT_NOT_ALLOWED`. A BC client in draft mode in turn rejects it in
EncryptedExtensions (`illegal_parameter`, "Invalid extension").

## 3. CKS 3 (both) CertificateVerify

wolfSSL server, chimera ECDSA P-256 + ML-DSA-44 (2498-byte body, full vector in
`tls/src/test/resources/org/bouncycastle/tls/test/x9146/wolfssl/cks3-p256-mldsa44-certificateverify.hex`):

```
fea1                 SignatureScheme: wolfSSL HYBRID_P256_MLDSA_44
09be                 signature<0..2^16-1>, 2494 octets, containing:
  0046  3044...      native ECDSA signature (70 octets)
  0974  ....         alternative ML-DSA-44 signature (2420 octets)
```

RSA-2048 + ML-DSA-44 (`...-rsa2048-mldsa44-...hex`): `fea2 0a78 0100 <RSA-PSS 256> 0974 <ML-DSA 2420>`.

The draft's ExtendedCertificateVerify (sec. 6.4) for the same keys:

```
0403 0046 3044...    primaryAlgorithm ecdsa_secp256r1_sha256, signature
0904 0974 ....       altAlgorithm mldsa44, altSignature
```

wolfSSL's combined code points (`src/tls13.c`, `EncodeDualSigAlg` / `DecodeTls13HybridSigAlg`, "These
match up with what the OQS team has defined"):

| Code | Native + alternative | Native hash wolfSSL uses |
|---|---|---|
| `0xFEA1` | ECDSA + ML-DSA-44 | SHA-256 |
| `0xFEA2` | RSA-PSS + ML-DSA-44 | SHA-256 |
| `0xFEA4` | ECDSA + ML-DSA-65 | SHA-384 |
| `0xFEA6` | ECDSA + ML-DSA-87 | SHA-512 |
| `0xFED1`-`0xFED4` | ML-DSA native + ECDSA/RSA alternative | (BC does not map these) |
| `0xFED5`-`0xFED7`, `0xFED8`, `0xFED9`, `0xFEDB` | Falcon combinations | (BC does not map these) |

Points worth knowing about this encoding:

- The code is chosen from the two **key types** only. The curve is not part of it: wolfSSL sends
  `0xFEA1` for a brainpoolP256r1 native key as well, and would send it for a P-384 native key with
  ML-DSA-44, signing with SHA-256 because that is the hash the code implies.
- There is no code for Ed25519 or Ed448 native keys. A wolfSSL server with an Ed25519 + ML-DSA-44
  chimera certificate fails CKS 3 with `ALGO_ID_E` (-133) in `SendTls13CertificateVerify`.
- The receiver does not check the combined code against its own `signature_algorithms` (it is never
  advertised); the CKS 1 and 2 schemes are checked.
- CKS 1 and 2 use ordinary single-scheme CertificateVerify messages in both: `0403 0047 ...` (native),
  `0904 0974 ...` (alternative, ML-DSA-44), as the draft has it.

## 4. Client authentication

wolfSSL has no separate client-authentication negotiation: `ssl->sigSpec`, settled by the
ClientHello/EncryptedExtensions exchange, also selects what the client's CertificateVerify carries. A
CertificateRequest with the extension is rejected (`EXT_NOT_ALLOWED`). The draft (sec. 8.6) has the
server advertise a list in CertificateRequest and the client signal its own value in its Certificate.
The wolfSSL example client has no option to load an alternative key, so (reading
`SendTls13CertificateVerify`; not run) it cannot complete client authentication under CKS 2 or 3: with
no alternative key it stops with `NO_PRIVATE_KEY`.

## 5. Who decides

- wolfSSL server **with** its own list (`wolfSSL_UseCKS`): the first value of the **server's** list
  that the client also offered.
- wolfSSL server **without** its own list (the example server; it has no option for one): the
  client's first value.
- wolfSSL client: its own most preferred value that the server's answer contains; none is fatal
  (`MATCH_SUITE_ERROR`).
- Draft (sec. 6.2, Figure 3), as BC implements it: the server follows the **client's** order, among
  the values its credential and the client's `signature_algorithms` allow and that are in **both**
  lists, and aborts with `general_error(117)` (the draft's `unsupported_cks_value`) if there is none (see `X9-DISCUSSION.md` items 1
  and 3).

Consequence: the wolfSSL example client always offers 3, 2, 1, so a draft server whose own list
includes 3 always answers 3, wherever 3 sits in that list; a wolfSSL-style server takes the first
value of its own list. A server list without 3 gives the same answer either way for these lists
(`--cks 2` on the server yields 2), though the two can still differ when both lists hold 2 and 1 in
opposite orders: the draft form follows the client's order, wolfSSL's the server's.

## 6. What is checked before choosing

A wolfSSL server does not check that the value it picks is usable: not whether the client's
`signature_algorithms` contain the native or alternative scheme, nor (for 1/2/3) whether the
certificate is a chimera certificate. Its only check is having an alternative private key at all; a
server without one omits the extension and the handshake is classic, whatever the client offered.
The draft's Figure 2/3 gates (BC) do check both.

## 7. Alternative chain signatures

wolfSSL verifies the alternative signatures of a chimera chain while building the path whenever the
certificates carry them, also under CKS 1 and with no CKS at all ("Alt signature has been verified!"
appears in every run). The draft's `chimera_native(1)` says the alternative is ignored; BC checks the
alternative chain signatures only for CKS 2 and 3. With certificates whose alternative signature is
wrong this would turn a draft-valid CKS 1 handshake into a failure on wolfSSL. Not seen in practice
here: the SDK's broken certificates (toolchain Defect 2) pass wolfSSL's check because it re-encodes
the certificate in the same lossy way the issuer did; BC, which verifies the bytes as received,
rejects them under CKS 2/3 (`bad_certificate`, "failed alternative") and accepts them under CKS 1.

## wolfSSL defects found on the way

1. **Ed25519/Ed448 native + CKS 2, client side.** `DoTls13CertificateVerify` "swaps in" the
   alternative key by freeing the native one, with branches for RSA, ECC, ML-DSA, SLH-DSA and Falcon
   only. An Ed25519 native key falls through to `PEER_KEY_ERROR` (-342) and the client sends
   `decrypt_error`, although BC's ML-DSA signature is valid (BC's own client verifies the same
   server). Master has the same code.
2. Ed25519 + ML-DSA under CKS 3 has no hybrid code point (see 3), so neither side can do it.
3. Already in `toolchain/README.md`: Ed448 CA certificates in the peer chain fail on wolfSSL ("No public
   key found for certificate", -140), and the SDK's `chimera-eddsa` alternative signatures do not
   verify (Defect 3).

## Results (TLS 1.3, server authentication unless noted)

`bc-client`: wolfSSL `examples/server/server -v 4 -d -V -c <chain> -k <key> --altPrivKey <alt>` and
`bc-qtls-client.sh --dialect wolfssl --cks N`. `wolfssl-client`: `bc-qtls-server.sh --dialect wolfssl
--cks N` and `examples/client/client -v 4 -x -C -A root.cer` (offers 3, 2, 1). Baseline: no `--cks`
and, against wolfSSL, no `--altPrivKey`; the BC server needs `--dialect wolfssl` even then, because
the wolfSSL client always sends the extension.

| Bundle (`bundles-noeku/`) | Direction | Baseline | CKS 1 | CKS 2 | CKS 3 |
|---|---|---|---|---|---|
| chimera-eccp256-mldsa44 | BC client → wolfSSL server | ok | ok | ok | ok |
| | wolfSSL client → BC server | ok | ok | ok | ok |
| chimera-eccp-mldsa44 | both | ok | ok | ok | ok |
| chimera-rsa2048-mldsa44 | both | ok | ok | ok | ok (`0xFEA2`) |
| chimera-rsa-mldsa44 | both | ok | ok | ok | ok |
| chimera-bpool256-mldsa44, chimera-bpool-mldsa44 | both | ok¹ | ok¹ | ok¹ | ok¹ (`0xFEA1`) |
| chimera-ed25519-mldsa44 | BC client → wolfSSL server | ok | ok | ok | fail: wolfSSL `ALGO_ID_E` (no code point) |
| | wolfSSL client → BC server | ok | ok | fail: wolfSSL defect 1 | fail: no code point (BC refuses locally) |
| chimera-eddsa-mldsa44 | BC client → wolfSSL server | ok | ok | fail: SDK Defect 3 (BC rejects alt chain) | fail: same |
| | wolfSSL client → BC server | fail: wolfSSL -140, "No public key found for certificate" (Ed448 CA) | fail: same | fail: same | fail: same |
| eccp256, rsa2048 (classic) | both | ok | | | |
| mldsa44 (classic, ML-DSA native) | both | ok | | | |

¹ Needed the TLS 1.3 brainpool schemes (`0x081A`-`0x081C`) in the BC demo's `signature_algorithms`;
BC's defaults leave them out, and a wolfSSL server with a brainpool key then fails every handshake
with `MATCH_SUITE_ERROR` ("Unsupported cipher suite"). Not CKS-related.

Client authentication, BC client → wolfSSL server (`-A root.cer` instead of `-d`), chimera-eccp256:
CKS 1, 2 and 3 ok, the client signing with the value selected for the server. wolfSSL client → BC
server with client authentication: not possible with the example client (section 4).

Negative checks, chimera-eccp256, CKS 2 and 3, wrong ML-DSA-44 alternative key on the signing side
(another bundle's): wolfSSL server → BC client fails with BC `decrypt_error`; BC server → wolfSSL client
fails with wolfSSL `SIG_VERIFY_E` (-229) and a `decrypt_error` alert. Corrupting either signature inside a
combined `0xFEA1` CertificateVerify is covered by `TlsX9146WolfSSLDialectTest`.

## What Bouncy Castle does about it

`org.bouncycastle.tls.CertificateKeySelectionDialect.wolfssl`, off by default, selected per connection
by overriding `TlsPeer.getCertificateKeySelectionDialect()` or for every `AbstractTlsPeer` (including
BCJSSE) by the property `org.bouncycastle.tls.x9146_wolfssl_dialect=true`. The demo's
`--dialect wolfssl` uses the per-connection hook. Under it BC speaks items 1-4 the wolfSSL way and
follows item 5's server-order selection, but keeps the draft's usability checks (item 6) and its CKS
2/3-only alternative chain checks (item 7). Everything in the draft dialect is byte-for-byte unchanged;
the 31 draft conformance tests in `TlsX9146ProtocolTest` pass as before.

Changes to the draft path made along the way: a `certificate_key_selection` body whose length prefix
does not match the body (e.g. a wolfSSL list) is now a `decode_error` instead of an `internal_error`.

## Reproducing

Toolchain and bundles: `toolchain/setup-x9pki-toolchain.sh`. Then, from the wolfSSL source directory
with `LD_LIBRARY_PATH` set as in `toolchain/README.md`, for example:

```sh
B=~/Projects/x9pki/bundles-noeku/chimera-eccp256-mldsa44
./examples/server/server -v 4 -p 11611 -d -V -c $B/generic-server.chain -k $B/generic-server.key \
    --altPrivKey $B/generic-server-alt.key
.../misc/x9146-interop/bc-qtls-client.sh --trust $B/root.cer --dialect wolfssl --cks 3 --port 11611 --verbose

.../misc/x9146-interop/bc-qtls-server.sh --bundle $B --use-case generic-server --dialect wolfssl --cks 2,1 \
    --port 11612 --once
./examples/client/client -v 4 -h 127.0.0.1 -p 11612 -x -C -A $B/root.cer
```

`--verbose` prints the `0xff92` body each side sends or receives.
