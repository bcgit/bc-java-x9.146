# X9.146 QTLS: separability, stripping and EUF-CMA (ballot comment #10)

Analysis of ballot comment #10 on *X9.146 QTLS-20260721 - Post-Edits* (X9F5/26 LB #3), with the
Bouncy Castle tests written to check it: `TlsX9146StrippingAttackTest` (tls test tree).

> Permitting system configurations to decide whether to trust individual signatures or hybrid
> signatures via a concatenation combiner has security implications that may result in unintended
> consequences. This concatenation combiner has no separability protection; in fact, this extension
> explicitly permits separability. This can introduce EUF-CMA vulnerabilities for component
> algorithms. The possible issue here could be a stripping attack to remove one of the signature
> components; however, wouldn't that result in wrong TLS transcript validation and failure in TLS
> session establishment?

## Short answer

- **The combiner is separable.** Under `chimera_hybrid(3)` and `related_certs_hybrid(5)` each half of
  the ExtendedCertificateVerify is an ordinary signature over exactly the content a single-signature
  TLS 1.3 CertificateVerify signs (sec. 6.4: "each signature covers the hash of the transcript ... and
  they use the same context string as defined in Section 4.4.3 of TLS"). A stripped half is a valid
  standalone signature.
- **Stripping does not work in the handshake**, as the comment suggests. The CKS label that says how
  many signatures are owed is in the Certificate message, which is part of the transcript each half
  signs. To present a stripped half as a single-signature proof, an attacker must change that label,
  which changes the transcript. The stripped signature then no longer verifies. The transcript also
  carries both randoms and key shares, so a half from another session does not verify either. The
  key schedule binds the ClientHello, so an on-path attacker cannot downgrade the advertised CKS list.
- **The real exposure is downgrade, not stripping.** An attacker who can forge one component (a
  CRQC against the classical half) has nothing to strip: it signs a fresh transcript of its own with
  the component it can forge. Hybrid authentication then holds only if the relying party refuses
  every way of being authenticated by that component alone. That refusal sits entirely in the relying
  party's advertised CKS list and in how strictly the implementation enforces it. The tests found two
  places where BC did not enforce it; both are fixed (below).
- **EUF-CMA of the components is not weakened by the combiner itself.** Within TLS, the signing
  oracle a peer gets is the same one it would get from a single-signature CertificateVerify. The
  component-security risk is **key reuse**: using a hybrid's component key in a non-hybrid context,
  where that key alone authenticates. Sec. 6.6 already forbids that ("SHALL use unique keys").
  Chimera certificates, though, are *meant* to be usable as classic certificates (`default(0)`,
  `chimera_native(1)`), so any relying party that accepts those values accepts classical-only
  security by configuration. That is the "system configurations decide" part of the comment, and the
  draft should say so explicitly.

## Why separability does not become a stripping attack in TLS 1.3

What each signature signs (RFC 8446 sec. 4.4.3, unchanged by X9.146):

```
0x20 * 64 || "TLS 1.3, server CertificateVerify" || 0x00 || Transcript-Hash(ClientHello .. Certificate)
```

1. **The label is signed.** Sec. 6.1 puts the used CKS value in the `certificate_key_selection`
   extension of the first CertificateEntry, before the CertificateVerify. Both halves of a CKS 3
   ExtendedCertificateVerify therefore sign a transcript that says "3". A verifier that is told "1",
   or is told nothing, hashes a different Certificate message. This is the protocol-level equivalent
   of putting the combiner identifier inside the signed message, which is how combiners that are
   separable by construction are usually made non-separable in practice.
2. **The label fixes the message format.** Under 3 or 5 the receiver parses an ExtendedCertificateVerify
   and requires both signatures (`TlsUtils.verify13ExtendedCertificateVerify`, fail-closed). A single
   CertificateVerify, an empty half, a half spliced from another session and swapped halves are all
   rejected (tests below).
3. **Every transcript is unique to its session.** It includes both randoms and the key shares, so a
   component captured from one handshake verifies in no other.
4. **The flight is encrypted and the key schedule binds the cleartext messages.** Certificate and
   CertificateVerify travel under handshake traffic keys derived from Transcript-Hash(ClientHello ..
   ServerHello). An on-path attacker who rewrites the client's CKS list in the ClientHello leaves the
   two ends with different keys. The client cannot even decrypt EncryptedExtensions (`bad_record_mac`),
   long before any signature is checked.
5. **Cross-protocol reuse.** The stripped native half is byte-for-byte a TLS 1.3 CertificateVerify for
   that transcript, so it is useful only to a verifier with the same transcript hash, which is a hash
   collision. Outside TLS, the 64-space prefix and the context string already separate TLS 1.3
   signatures from other protocols' signed content, and sec. 6.6 forbids the key reuse that would make
   it matter.

So an attacker who cannot forge *either* component cannot use separability to get a session
established.

## Where the real risk is: the relying party's policy, and enforcing it

Hybrid authentication is meant to protect against an attacker who can forge **one** component. That
attacker does not strip anything: it is the TLS endpoint, computes its own transcript, and signs with
the component it can forge. The only defence is the relying party refusing every CKS outcome that a
single classical (or single PQ) signature can satisfy:

| What the attacker sends | Classical forgery enough? | Relying party must |
|---|---|---|
| Certificate labelled 3 or 5, ExtendedCertificateVerify | no: both halves are checked | (already enforced) |
| Certificate labelled 1, 2 or 0 | yes | not advertise it |
| Certificate with **no** CKS label (what a server that does not implement X9.146 sends) | yes | treat absence as `default(0)`, so reject it unless 0 was advertised |
| Certificate labelled 6-11 (addpsk), **no PSK negotiated** | yes: the PSK is what supplies quantum resistance | reject an addpsk label unless `tls_cert_with_extern_psk` was negotiated |

Before this change BC handled the last two rows wrongly:

- **No CKS label** was accepted as `default(0)` even when the relying party's list was `{3}`. A
  classical-only attacker presenting the genuine chimera certificate with an ECDSA CertificateVerify
  was authenticated (`testClassicalOnlyAttackerOmitsCksExtension`, client side;
  `testClientAuthOmitsCksExtension`, server side).
- **An addpsk label without a PSK** was accepted: the client advertised only
  `addpsk_with_chimera_native(7)`, the attacker did not know the PSK, did not negotiate it, labelled
  its Certificate 7 and signed with ECDSA alone (`testAddPskLabelWithoutPsk`).

Both now fail with `general_error`, the draft's `unsupported_cks_value` (`TlsUtils.receiveCertificateKeySelection`,
used for both authentication legs). An endpoint that sends no CKS list still gets a classic
RFC 8446 handshake, and a list that includes `default(0)` still accepts a peer without the extension.
The fix covers the draft encoding. The opt-in wolfSSL dialect is unchanged: its lists cannot carry
0, so a wolfSSL-dialect client still treats "no answer" as a standard handshake
(`WOLFSSL-DIVERGENCES.md`).

## Tests (`tls/src/test/java/org/bouncycastle/tls/test/TlsX9146StrippingAttackTest.java`)

The attacking server is a `TlsServerProtocol` subclass that tampers with the Certificate or
CertificateVerify the honest code would send. The on-path attacker is a proxy that rewrites the
cleartext ClientHello. The relying party advertises `chimera_hybrid(3)` only unless stated otherwise.

| Test | Attack | Result |
|---|---|---|
| `testHonestHybrid` | none (baseline) | CKS 3 negotiated |
| `testStripAlternateSignature` | ECV with an empty ML-DSA half | `decrypt_error` |
| `testStripPrimarySignature` | ECV with an empty ECDSA half | `decrypt_error` |
| `testNativeOnlyCertificateVerifyUnderHybridLabel` | label 3, plain CertificateVerify with the native half only | client aborts while parsing the ECV |
| `testSpliceAlternateSignatureFromAnotherSession` | fresh native half + valid ML-DSA half from an earlier session | `decrypt_error` |
| `testSwapComponents` | halves and schemes swapped | `certificate_unknown` |
| `testOnPathClientHelloCksRewrite` | client offers {3, 1}; on-path rewrite to {0, 1} | `bad_record_mac` (keys diverge) |
| `testOnPathProxyPassThrough` | control: same proxy, bytes unchanged | CKS 3 negotiated |
| `testClassicalOnlyAttackerOmitsCksExtension` | native key only; no CKS label; ECDSA CertificateVerify | `general_error` (**was accepted as CKS 0**) |
| `testAddPskLabelWithoutPsk` | client offers {7} + PSK; attacker labels 7 without the PSK | `general_error` (**was accepted as CKS 7**) |
| `testClientAuthOmitsCksExtension` | client-auth leg: server asks for {3}, client sends no label | server `general_error` (**was accepted**) |

The three marked tests fail without the fix in `TlsUtils.receiveCertificateKeySelection` (checked
by reverting it). `related_certs_hybrid(5)` uses the same ExtendedCertificateVerify verification code
as 3, and composite (4/9) is a single signature from a non-separable composite scheme, so neither got
separate stripping rows.

## Points for the X9 group

Recorded as item 11 in `X9-DISCUSSION.md`:

1. State that a Certificate without the CKS extension means `default(0)` and is subject to the same
   "must have been advertised" rule as any other value (sec. 6.1 / 8.5).
2. State that an addpsk value (6-11) is valid only when `tls_cert_with_extern_psk` was negotiated.
3. Add a security consideration: the concatenation combiner is separable; the CKS label in the
   transcript is what stops stripping inside a handshake; hybrid authentication only protects a
   relying party whose advertised list excludes every single-algorithm value (0, 1, 2 and, without a
   PSK, 6-11); and chimera certificates are by design usable as classical certificates, so their
   native key gives classical security to every relying party that accepts 0 or 1.
