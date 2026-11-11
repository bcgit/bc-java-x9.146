# x9pki-sdk development trust chains vs Bouncy Castle: certificate-level results

Before any X9.146 QTLS interop, this checks that the certificates and private keys published in
[x9pki-sdk](https://github.com/x9pki/x9pki-sdk) (`x9pki-dev/x9pki-<name>-trust-chain/`, 16 chains,
root plus four intermediate CAs each) can be consumed by BC at the certificate level.

- SDK revision probed: `0934577` (2026-10-30), exported clean with `git archive`.
- Probe: `tls/src/test/java/org/bouncycastle/tls/test/X9PkiSdkChainTest.java`. No SDK material is
  copied into this tree; the test is skipped unless it is told where a checkout is.

```
# stand-alone, prints the table below (see docs/claude/build-and-test.md for the classpath)
java -cp <tls, pkix, util, prov, core classes + junit> org.bouncycastle.tls.test.X9PkiSdkChainTest <x9pki-sdk checkout> [report.md]

# as a test: -Dx9pki.sdk.home=<checkout> on a direct JUnit run, or through Gradle
X9PKI_SDK_HOME=<checkout> ./gradlew :tls:cleanTest :tls:test --tests org.bouncycastle.tls.test.AllTests
```

The test fails only on a failure it cannot attribute to one of the causes below, each of which it
proves from the certificates themselves, so it is green against the published SDK and against a
corrected one, and red on anything new.

## Result

Cell = `pass (checks run)`, `FAIL failed/run: cause`, or `n/a`.

| chain | parse | native chain sig | alt chain sig | key load | key/cert match | TLS chain check (Bc) | TLS chain check (Jca) | TLS credential (Bc) | TLS credential (Jca) |
|---|---|---|---|---|---|---|---|---|---|
| chimera-bpool-mldsa44 | pass (5) | pass (5) | pass (5) | pass (10) | FAIL 4/10: SDK-1 | pass (12) | pass (12) | FAIL 4/10: SDK-1 | FAIL 4/10: SDK-1 |
| chimera-bpool256-mldsa44 | pass (5) | pass (5) | pass (5) | pass (10) | FAIL 4/10: SDK-1 | pass (12) | pass (12) | FAIL 4/10: SDK-1 | FAIL 4/10: SDK-1 |
| chimera-eccp-mldsa44 | pass (5) | pass (5) | pass (5) | pass (10) | FAIL 4/10: SDK-1 | pass (12) | pass (12) | FAIL 4/10: SDK-1 | FAIL 4/10: SDK-1 |
| chimera-eccp256-mldsa44 | pass (5) | pass (5) | pass (5) | pass (10) | FAIL 4/10: SDK-1 | pass (12) | pass (12) | FAIL 4/10: SDK-1 | FAIL 4/10: SDK-1 |
| chimera-ed25519-mldsa44 | pass (5) | pass (5) | pass (5) | pass (10) | FAIL 4/10: SDK-1 | pass (12) | pass (12) | FAIL 4/10: SDK-1 | FAIL 4/10: SDK-1 |
| chimera-eddsa-mldsa44 | pass (5) | pass (5) | FAIL 5/5: SDK-2 | pass (10) | FAIL 4/10: SDK-1 | FAIL 8/12: SDK-2 | FAIL 8/12: SDK-2 | FAIL 4/10: SDK-1 | FAIL 4/10: SDK-1 |
| chimera-rsa-mldsa44 | pass (5) | pass (5) | pass (5) | pass (10) | FAIL 4/10: SDK-1 | pass (12) | pass (12) | FAIL 4/10: SDK-1 | FAIL 4/10: SDK-1 |
| chimera-rsa2048-mldsa44 | pass (5) | pass (5) | pass (5) | pass (10) | FAIL 4/10: SDK-1 | pass (12) | pass (12) | FAIL 4/10: SDK-1 | FAIL 4/10: SDK-1 |
| eccp256 | pass (6) | pass (5) | n/a | pass (5) | pass (5) | pass (4) | pass (4) | pass (5) | pass (5) |
| mldsa | pass (5) | pass (5) | n/a | pass (5) | pass (5) | pass (4) | pass (4) | pass (5) | pass (5) |
| mldsa44 | pass (6) | pass (5) | n/a | pass (5) | pass (5) | pass (4) | pass (4) | pass (5) | pass (5) |
| mldsa65 | pass (5) | pass (5) | n/a | pass (5) | pass (5) | pass (4) | pass (4) | pass (5) | pass (5) |
| mldsa87 | pass (6) | pass (5) | n/a | pass (5) | pass (5) | pass (4) | pass (4) | pass (5) | pass (5) |
| rsa | pass (6) | pass (5) | n/a | pass (5) | pass (5) | pass (4) | pass (4) | pass (5) | pass (5) |
| rsa2048 | pass (6) | pass (5) | n/a | pass (5) | pass (5) | pass (4) | pass (4) | pass (5) | pass (5) |
| rsa4096 | pass (5) | pass (5) | n/a | pass (5) | pass (5) | pass (4) | pass (4) | pass (5) | pass (5) |

`x9pki-trust-store.pem` and `.p7b` parse, hold the same 16 certificates, and those are exactly the 16
`root.cer` files.

What each column does:

- **parse** - every `.cer` (including `expired/`) as PEM, `X509CertificateHolder`, the BC
  `CertificateFactory`, `BcTlsCrypto.createCertificate` and `JcaTlsCrypto.createCertificate`; the
  alternative public key of a chimera certificate is decoded too.
- **native chain sig** - root self-signature and each intermediate against the root
  (`isSignatureValid`, `X509Certificate.verify`), plus a BC PKIX `CertPathValidator` run.
- **alt chain sig** - `X509CertificateHolder.isAlternativeSignatureValid` under the root's
  `subjectAltPublicKeyInfo`.
- **key load** - every `.key` / `-alt.key` through `PEMParser` + `JcaPEMKeyConverter`, the lightweight
  `PrivateKeyFactory` and the JCA `KeyFactory` (the loaders the TLS mocks use).
- **key/cert match** - sign with the private key, verify with the public key in the certificate
  (`subjectPublicKeyInfo`, or `subjectAltPublicKeyInfo` for an `-alt.key`).
- **TLS chain check** - the handshake's own per-link check, `TlsUtils.checkHybridChainSignatures`,
  for CKS 1, 2 and 3 on a chimera chain and the native pass alone otherwise.
- **TLS credential** - build a `Bc`/`JcaDefaultTlsCredentialedSigner` (dual on a chimera certificate)
  from the certificate and key files, sign with the TLS 1.3 scheme for the key type, verify. The
  SDK publishes CA certificates only, and a CA certificate is correctly refused as the verifying
  end-entity of a CertificateVerify (no `digitalSignature`), so the verifier side uses the
  certificate's bare public key: this column proves key loading and signing, not that these
  certificates are usable TLS end-entities.

Everything BC is asked to do, it does: all 16 chains parse, natively chain-validate (including the
`99991231...Z` notAfter and the custom policy OID), and every key loads - ECDSA P-256/384/521,
Brainpool 256/384/512, Ed25519, Ed448, RSA 2048/3072/4096 and ML-DSA-44/65/87 in the seed+expanded
PKCS#8 form. Brainpool and Ed448 are not a BC limitation at this level; the TLS 1.3 schemes
`ecdsa_brainpoolP*r1tls13_*` and `ed448` build and verify on both crypto stacks.

## BC defect found and fixed

`TlsUtils.checkHybridChainSignatures` obtained the issuer's verifiers through
`TlsCertificate.createVerifier` / `createAltVerifier`, which enforce `digitalSignature` because they
exist for the end-entity's CertificateVerify. Every SDK CA asserts `keyCertSign | cRLSign` only, as
CAs normally do, so every chain failed the chimera chain check for CKS 1, 2 and 3 with
`certificate_unknown(46); KeyUsage does not allow digital signatures` (on the JCA stack a bare
`internal_error(80)`). BC's own fixtures never showed it because their CAs carry no KeyUsage at all.

Fixed: the verifiers are built from the issuer's bare public key, and `keyCertSign` is required when
the issuer has a KeyUsage extension (RFC 5280 sec. 4.2.1.3), failing with `bad_certificate`.
Regression tests in `TlsX9146ProtocolTest`: `testChimeraChainCAKeyUsage`,
`testMutualAuthChimeraChainCAKeyUsage`, `testChimeraChainIssuerWithoutKeyCertSign`, on BC-generated
chains (`X9146ChimeraChainUtil.Variant.CA_KEY_USAGE` / `ISSUER_WITHOUT_KEY_CERT_SIGN`).

## BC gap found and closed (was BC-JCA)

When this probe was first run, chimera alternative-key support existed on `BcTlsCrypto` only: on
`JcaTlsCrypto`, `createAltVerifier` threw "X9.146 alternate-key verification not supported on the JCA
crypto stack" and `JcaDefaultTlsCredentialedSigner` had no dual (native + alternate) constructor, so
CKS 2 and 3 could not run there and the two Jca columns failed with a `BC-JCA` cause. Both are now
implemented (`JcaTlsRawKeyCertificate.createAltVerifier`, the dual
`JcaDefaultTlsCredentialedSigner` constructor), the probe no longer has a `BC-JCA` cause, and the Jca
columns above match the Bc ones: what still fails there is SDK-1 and SDK-2 only. Covered without
the SDK by `JcaTlsX9146ProtocolTest` (every `TlsX9146ProtocolTest` row on the JCA stack) and
`JcaTlsAltVerifierTest`.

## Findings to report to the X9 PKI SDK maintainer

### SDK-1: intermediate CA certificates carry the root's alternative public key (all 8 chimera chains)

In every `x9pki-chimera-*-trust-chain`, the `subjectAltPublicKeyInfo` (2.5.29.72) of all four
intermediates is byte-identical to the root's. The intermediate's own `*-ica-alt.key` is therefore
not the private half of the key its certificate advertises (32 of 32 intermediate alternative keys
fail a sign/verify round trip against their certificate; the 8 root alternative keys match).

Consequence: an end-entity certificate alt-signed with `generic-ica-alt.key` cannot be verified
with the alternative key in `generic-ica.cer`, so a correct relying party rejects every chain under
CKS 2 and 3. Reproduce with any ASN.1 dump: compare the 2.5.29.72 value of `root.cer` and
`generic-ica.cer`.

Cause, in `x9sdk-chimera-tools` `src/req_cert_sign.c` (`_sign_cert_or_req`): when no subject
alternative key is passed explicitly, the key embedded in the certificate falls back to the *CA's*
alternative key, which also overwrites the `subjectAltPublicKeyInfo` copied from the CSR. A
certificate issued from a CSR should keep the CSR's. Re-issuing the intermediates with that fallback
suppressed gives certificates whose alternative keys match (verified: SDK-1 disappears, everything
else unchanged).

### SDK-2: alternative signatures on Ed448 certificates are signatures over nothing

In `x9pki-chimera-eddsa-mldsa44-trust-chain` (Ed448 native keys), the `altSignatureValue` of the root
and of all four intermediates does not verify over the PreTBSCertificate. It verifies over the
**empty message**: the ML-DSA-44 signature covers zero bytes.

This is more than an interop failure. The alternative signature binds nothing, so it can be moved
onto any other certificate from the same issuer and will "verify" in an implementation that has the
same defect; an implementation relying on the alternative signature alone (CKS 2) is not checking
the certificate contents at all.

Cause: wolfSSL 5.9.4 `wc_GeneratePreTBS` (`src/x509.c`) re-encodes the certificate through
`wolfssl_x509_make_der`, which has no branch for an Ed448 subject public key and returns
`WOLFSSL_FAILURE`, which is `0`. The tool treats only a negative return as an error, takes `0` as the
PreTBS length, and signs a zero-length buffer. Two fixes are needed: treat `<= 0` as failure in the
tool, and give `wolfssl_x509_make_der` an Ed448 branch (a wolfSSL issue). It is not fixed by
re-issuing: freshly issued Ed448 intermediates show the same thing.

### SDK-3 (from the locally issued end-entity bundles, not the committed chains): custom EKU OIDs break the PreTBS

End-entity certificates issued with the SDK profile's Extended Key Usage
(`serverAuth, 1.3.133.16.840.79.0.3.34`) have an `altSignatureValue` that does not verify over the
PreTBSCertificate; the same certificates issued without the EKU extension verify. Same root cause as
SDK-2 in a milder form: `wc_GeneratePreTBS` does not filter the DER it was given, it re-encodes from
a parsed structure, so anything that does not round-trip exactly (here an EKU OID wolfSSL does not
know) yields bytes no other implementation can reproduce. The PreTBS should be derived from the
certificate's own TBS bytes. (Detail and the bundles belong to the toolchain sub-task.)

### Smaller points

- **File naming**: `x9pki-chimera-rsa-mldsa44-trust-chain` names its intermediate alternative keys
  `<name>-alt-ica.key`; the other seven chimera chains use `<name>-ica-alt.key`. A script fed "the
  folder" has to special-case it.
- **Chain names vs contents**: `chimera-rsa2048-mldsa44` contains no RSA-2048 key (root RSA-4096,
  intermediates RSA-3072: the same profile as `chimera-rsa-mldsa44`); in `rsa2048`, `cdn-ica` is
  RSA-3072; `mldsa87` and `mldsa` both have an ML-DSA-87 root, over ML-DSA-65 and ML-DSA-44
  intermediates in the first and ML-DSA-65 ones in the second. `description.txt` omits the QR-codes
  intermediate.
- **ECDSA hash strength**: every ECDSA chain signs with `ecdsa-with-SHA256`, including the P-521,
  P-384, brainpoolP512r1 and brainpoolP384r1 CA keys. BC accepts it. In TLS 1.3 an ECDSA signature
  scheme fixes the curve with the hash (`ecdsa_secp256r1_sha256` is P-256 only), so there is no
  `signature_algorithms_cert` value that describes "P-521 with SHA-256"; a strict peer may refuse
  the chain. Pairing the hash with the curve (SHA-384 for the 384-bit curves, SHA-512 for P-521 and
  BP-512) avoids the question.
- **notAfter**: the "no expiry" value is encoded `99991231125959Z`; RFC 5280 sec. 4.1.2.5 specifies
  `99991231235959Z` for a certificate with no well-defined expiration. BC parses and validates
  either.
- **KeyUsage criticality**: the chimera chains mark KeyUsage critical; the eight non-chimera chains
  do not (RFC 5280 sec. 4.2.1.3: conforming CAs SHOULD mark it critical).
- **Alternative key strength**: all chimera chains pair ML-DSA-44 with every native key size, up to
  P-521 / RSA-4096. Not an error; noted because X9.146 composite codepoints pair by level.
