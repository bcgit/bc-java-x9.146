# X9 PKI toolchain for X9.146 (QTLS / CKS) interop testing

`setup-x9pki-toolchain.sh` builds, without root, everything needed to produce
x9pki-sdk certificate bundles and a wolfSSL peer to test Bouncy Castle against:

| What | Version | Where (defaults) |
| ---- | ------- | ---------------- |
| [x9pki-sdk](https://github.com/x9pki/x9pki-sdk) (public) | `0934577` (2026-10-30) | `~/Projects/x9pki/x9pki-sdk` |
| x9sdk-chimera-tools (**private**, SSH clone) | `0952b4c` (2026-10-30) + local fix | `~/Projects/x9pki/x9sdk-chimera-tools` |
| wolfSSL | `v5.9.4-stable` (`3c5eead449`) | lib in `~/opt/qtls`, source + examples in `x9sdk-chimera-tools/data/pkgs/wolfssl-5.9.4-stable` |
| `x9-sdk-chimera` | built from the above | `~/opt/qtls/bin` |
| OpenSSL | 3.5.9 | `~/opt/openssl-3.5` |
| Bundles | generic-server + generic-client, 16 chains | `~/Projects/x9pki/bundles/<chain>/` |
| Bundles, custom EKU OID removed | 8 chimera chains | `~/Projects/x9pki/bundles-noeku/<chain>/` |

Nothing is written into the bc-java tree, and nothing from the private
repository is copied here.

```
misc/x9146-interop/toolchain/setup-x9pki-toolchain.sh              # everything
misc/x9146-interop/toolchain/setup-x9pki-toolchain.sh issue selftest   # stages

# second bundle set, see "Defect 2"
STRIP_CUSTOM_EKU=1 BUNDLES=~/Projects/x9pki/bundles-noeku \
  CHAINS="chimera-eccp256-mldsa44 chimera-rsa2048-mldsa44 ..." \
  misc/x9146-interop/toolchain/setup-x9pki-toolchain.sh issue selftest
```

Stages: `clone openssl wolfssl tool fix-icas issue selftest`. Each is
re-runnable; `issue` replaces the bundle folders with freshly generated keys.
Logs go to `~/Projects/x9pki/logs/`. To use the tools by hand:

```
export PATH=$HOME/opt/openssl-3.5/bin:$HOME/opt/qtls/bin:$PATH
export LD_LIBRARY_PATH=$HOME/opt/qtls/lib
```

## Bundle layout

A bundle folder is what `bin/gen-cert.sh issue` leaves in `newcerts/` after
issuing `generic-server` (SAN `DNS:localhost, IP:127.0.0.1`) and
`generic-client`, plus two additions: `ica.cer` (the issuing CA on its own) and
`bundle.env`, which names the files, because the SDK's file names differ
between chains (`generic-server-alt.key`, `generic-alt-server.key`,
`generic-ee-server.key`, ...):

```
CHAIN=chimera-eccp256-mldsa44
HYBRID=chimera                      # or "none"
ROOT=root.cer
SERVER_KEY=generic-server.key       # PKCS#8 PEM, native key
SERVER_ALT_KEY=generic-server-alt.key   # PKCS#8 PEM, ML-DSA-44; empty if not chimera
SERVER_CERT=generic-server.cer
SERVER_CHAIN=generic-server.chain   # EE certificate + issuing CA
CLIENT_KEY=...  CLIENT_ALT_KEY=...  CLIENT_CERT=...  CLIENT_CHAIN=...
```

## wolfSSL example peers

Run them from the wolfSSL source directory with `LD_LIBRARY_PATH` set as above:

```
cd ~/Projects/x9pki/x9sdk-chimera-tools/data/pkgs/wolfssl-5.9.4-stable
B=~/Projects/x9pki/bundles-noeku/chimera-eccp256-mldsa44
./examples/server/server -v 4 -p 11611 -d -V \
    -c $B/generic-server.chain -k $B/generic-server.key --altPrivKey $B/generic-server-alt.key
./examples/client/client -v 4 -h 127.0.0.1 -p 11611 -x -C -A $B/root.cer
```

`-v 4` is TLS 1.3, `-d` no client certificate request, `-x` no client
certificate, `-V` / `-C` no CRL checks. The client always offers the CKS list
`BOTH, ALTERNATIVE, NATIVE` (hard-coded in `examples/client/client.c`); the
library is a debug build, so both programs log the whole handshake - look for
`CKS extension received`, `Alt signature has been verified!` and
`Doing ML-DSA peer cert alt verify`.

## Self-test result (wolfSSL server <-> wolfSSL client, TLS 1.3, server auth)

| Chain | Handshake | Independent check of the certificates |
| ----- | --------- | ------------------------------------- |
| `chimera-eccp256-mldsa44`, `chimera-eccp-mldsa44` | ok, hybrid CertificateVerify | EE alt signature bad (Defect 2); ok in `bundles-noeku` |
| `chimera-rsa2048-mldsa44`, `chimera-rsa-mldsa44` | ok, hybrid CertificateVerify | same |
| `chimera-bpool256-mldsa44`, `chimera-bpool-mldsa44` | ok, hybrid CertificateVerify | same |
| `chimera-ed25519-mldsa44` | **fails** (wolfSSL limitation 1) | same |
| `chimera-eddsa-mldsa44` | **fails** (wolfSSL limitation 2) | ICA alt signature bad even in `bundles-noeku` (Defect 3) |
| `eccp256`, `rsa2048`, `rsa4096`, `rsa` | ok | ok |
| `mldsa44`, `mldsa65`, `mldsa87`, `mldsa` | ok | ok |

"Independent check" is `verify_alt_sig.py`: it rebuilds the PreTBSCertificate
of X.509 (10/2019) sec. 9.8 from the certificate's own DER bytes (the
TBSCertificate without its `signature` field and without the
`altSignatureValue` extension, nothing re-encoded) and verifies
`altSignatureValue` under the issuer's `subjectAltPublicKeyInfo` with OpenSSL
3.5 (pure ML-DSA, empty context). The native chain is checked with
`openssl verify`.

## Deviations from the upstream READMEs

- **Prefix and sudo.** Upstream installs into `/opt/qtls` with `sudo make
  install`. Here every `make` gets `DEST_DIR=$HOME/opt/qtls SUDO=`. Both
  repositories' `env.sh` hard-code `/opt/qtls`; they are not used - the script
  exports `PATH` / `LD_LIBRARY_PATH` itself. (`src/tests/test_cert_matrix.sh`
  sources the tools `env.sh`; that only prepends a non-existent directory.)
- **OpenSSL.** The system has 3.0.13. 3.5+ is needed not only for the ML-DSA
  chains as the SDK README says, but also (a) by `gen-cert.sh` for every chain,
  because it passes `-not_after` to `openssl x509`, and (b) by the tool's own
  `make test`: with 3.0.13 the certificate matrix fails 180 of 288 cases (every
  DER case, since 3.0 `verify -CAfile` wants PEM, and every ML-DSA-native case)
  although nothing is wrong with the tool. With 3.5.9 first on `PATH` it is 288
  of 288. OpenSSL 3.5.9 is built from the release tarball into
  `~/opt/openssl-3.5` with an rpath, so it needs no `LD_LIBRARY_PATH` entry.
  The SDK `Dockerfile` (`openca.org/ubuntu24-crypto`) was not tried.
- **`gen-cert.sh -o`** is documented in its help text but not implemented
  ("Unknown option"); output always goes to `newcerts/`, which the script moves.
  It also leaves `profiles/*.profile.tmp` behind; the script removes them.
- **CRLs.** The wolfSSL build has `--enable-crl` and the example programs then
  insist on a CRL for the peer chain (`-362 CRL missing`); the SDK publishes
  none, hence `-V` / `-C`.
- **Local fix to x9-sdk-chimera** (Defect 1) and **re-issued ICA certificates**
  in the SDK checkout (stage `fix-icas`). `git -C ~/Projects/x9pki/x9pki-sdk
  checkout x9pki-dev` and `git -C ~/Projects/x9pki/x9sdk-chimera-tools checkout
  src` undo both.

## Defects found upstream

These need reporting to the X9 PKI maintainers; until they are fixed the
published SDK chimera chains cannot be validated by any implementation that
checks the alternative signatures against the real certificate bytes.

**Defect 1 - `x9-sdk-chimera gencert -req` certifies the issuer's alternative
key.** When a certificate is issued from a CSR, the tool first copies the
`subjectAltPublicKeyInfo` from the request and then overwrites it with the
public half of `-ca_alt_key`. Consequences in x9pki-sdk `0934577`: in all 8
chimera chains every ICA certificate (`cdn-ica`, `generic-ica`, `iso20022-ica`,
`qrcodes-ica`) carries the **root's** ML-DSA key, not the one in
`*-ica-alt.key`; an EE certificate carries its ICA's alt key, so its own
`*-alt.key` matches nothing, and its alternative signature (made with the real
ICA alt key) does not verify under the ICA certificate. The tool's `make test`
does not notice because it only verifies self-signed roots. wolfSSL does: the
handshake fails with `Confirm alternative signature failed` / `-155`. The
script inserts a five-line guard (kept in place by the tool checkout, not
copied here) and re-issues the 32 ICA certificates from the existing root and
ICA keys, as `bin/gen-pki.sh` would; the roots, and so
`x9pki-trust-store.pem`, are unchanged.

**Defect 2 - the alternative signature does not cover an unrecognised EKU
OID.** `profiles/generic-server.profile` has `extendedKeyUsage=serverAuth,
1.3.133.16.840.79.0.3.34`. The certificate contains both OIDs, but the
alternative signature is computed over a pre-TBS in which the second one is
missing (verified: removing it from the reconstructed pre-TBS makes the
signature verify). wolfSSL's handshake-time check re-encodes the certificate
the same lossy way, so wolfSSL accepts these certificates while a verifier
working on the actual bytes must reject them. Every chimera `generic-server`
certificate is affected (`generic-client`, `clientAuth` only, is not).
`STRIP_CUSTOM_EKU=1` issues from a profile without that OID; those are the
`bundles-noeku` certificates, which verify both ways.

**Defect 3 - Ed448 native keys.** In `chimera-eddsa-mldsa44` (Ed448 root and
ICAs) no alternative signature verifies independently, not even the
self-signed root's as shipped; the cause was not pursued.

wolfSSL 5.9.4 limitations seen in the self-test (not SDK defects):

1. Ed25519 native + ML-DSA alternative: the server fails in
   `SendTls13CertificateVerify` with `ALGO_ID_E` (-133) when the hybrid
   signature is negotiated.
2. An Ed448 CA certificate in the peer chain: the client's alternative
   signature check fails with `No public key found for certificate` (-140).
3. `examples/client/client` has no `--altPrivKey`, so the example client
   cannot authenticate with a hybrid CertificateVerify; client authentication
   was not exercised.

## Files

- `setup-x9pki-toolchain.sh` - the build / issue / self-test script.
- `verify_alt_sig.py <openssl> <subject.pem> <issuer.pem>` - the independent
  alternative-signature check described above.
- `alt_spki.py <cert.pem>` - writes a certificate's `subjectAltPublicKeyInfo`
  DER to stdout.
