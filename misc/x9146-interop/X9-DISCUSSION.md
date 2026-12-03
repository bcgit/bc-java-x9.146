# X9.146 QTLS - points to raise with the X9 group

Items found while building the Bouncy Castle QTLS demo and interop tooling, where the draft leaves
the behaviour open and Bouncy Castle has had to pick one. Each entry says what BC does today, so
other implementations can compare.

**Draft tracked.** Since 2026-11-17 BC follows *X9.146 QTLS-20260721 - Post-Edits - Clean*, the text
balloted as X9F5/26 LB #3 (closed 2026-11-03). Against the earlier 2026-07-21 (JJS) text that means:
`addpsk_with_related_related` is 10 and `addpsk_with_related_main` is 11 (they were the other way
round), and every X9.146 failure is sent as `general_error(117)` from RFC 9846 instead of the
provisional `unsupported_cks_value(224)` / `unrelated_certificates(225)` and the `handshake_failure`
BC used for `unsupported_algorithm`. Items 4-10 below are inconsistencies still present in that text.

## 1. Disjoint CKS lists: fail or fall back to a classic handshake?

**Situation.** Both endpoints send `certificate_key_selection`, but no value is acceptable to both.
Example: the client advertises `{1}` (chimera native only), the server's own supported list is `{2}`
(chimera alternative only), and the server holds a chimera certificate whose two algorithms the client
can both verify. Figure 3 selection, driven by the client's list, lands on `1`; the server's local
policy does not allow `1`.

**What the draft says.** Sec. 6.1 / 8.5 say an endpoint must not use a value it did not itself
advertise, and Figures 2/3 define `unsupported_cks_value` for a value the *peer* did not advertise.
They do not say what the selecting side does when the value the peer's list leads to is excluded by its
*own* list: abort, or omit the extension and complete a standard RFC 8446 handshake.

**What BC does (since this change).** Abort (the draft's `unsupported_cks_value`, sent as
`general_error(117)` since the Post-Edits draft), on
the server-authentication and the client-authentication legs alike. Previously BC fell back to a
classic handshake (`negotiated_cks = 0`).

**Why.** Both endpoints explicitly opted into X9.146. Completing a classic handshake neither asked for
hides the configuration mismatch, and in a deployment that relies on the PQ alternate key it is a
silent downgrade to classical-only authentication. The fallback stays available where it is
unambiguous: an endpoint that sends no CKS list gets a standard handshake.

**Question for the group.** Is the abort the intended behaviour? If so, could sec. 6.2 / Figure 3 say
so explicitly (and name the alert), so implementations agree? If a fallback is intended instead, under
what conditions, and does the receiver then accept a Certificate with no CKS value even though it
advertised a list without `default(0)`?

Related: whether values rewritten during selection (7 -> 8, 10 -> 11) must also appear in the
selector's own list (BC editor item ED-9). BC now requires it; see item 3.

**Where in BC.** `TlsUtils.selectCertificateKeySelection` (tls), test
`TlsX9146ProtocolTest.testDisjointListsLocalPolicyFails`; demo row
`X9146QtlsDemoTest.testDisjointLocalPolicyFails` (`client --cks 1` against `server --cks 2`).

## 2. The deployed implementation (wolfSSL) and the draft disagree on the wire

**Situation.** wolfSSL 5.9.4 (and its current master), the implementation the x9pki toolchain builds,
carries CKS in a form that predates the 2026-07 drafts: a raw-octet extension body, the selected value
in EncryptedExtensions, one value for both authentication directions, and a combined `0xFExx`
SignatureScheme for the dual signature instead of ExtendedCertificateVerify. A draft implementation and
wolfSSL cannot complete a single CKS handshake with each other. Details and captured bytes:
[WOLFSSL-DIVERGENCES.md](WOLFSSL-DIVERGENCES.md).

**What BC does.** Implements the draft by default and wolfSSL's form as an opt-in dialect, so it can
test against both.

**Question for the group.** Is wolfSSL expected to move to the draft encoding, and on what timeline? If
the compatibility matrix is to include today's wolfSSL, should it record the dialect each row used?
Two wolfSSL behaviours also bear on the draft itself: it lets the server's list order decide (the draft
follows the client's), and it verifies alternative chain signatures even under `chimera_native(1)`.

## 3. Overlapping CKS lists: Figure 3 never consults the selector's own list

**Situation.** A chimera server restricted to `{1}`, `{2}` or `{2, 1}`; a client that offers
`{3, 2, 1}` and can verify both of the certificate's algorithms. The lists share a value, so one would
expect that value to be negotiated.

**What the draft says.** Figure 2 sets the starting value from the certificate type (chimera -> 3) and
Figure 3 keeps 3 whenever both algorithms are usable and the *peer* advertised 3; the downgrade to 2
or 1 happens only when the peer did not. The selecting side's own list is not an input to either
figure. Read literally, the algorithm lands on 3, which the server's configuration excludes, and
sec. 6.1 / 8.5 forbid the server from using it - so lists that overlap fail.

**What BC does (decided 2026-11-17).** It runs Figures 2/3 over the *intersection* of the two lists,
kept in the peer's order: a value missing from the selector's own list is treated exactly like one
the peer did not advertise. For the lists above Figure 3 therefore takes its downgrade branch and
negotiates 1, 2 and 2. The same rule applies:

- on the client-authentication leg (the client's own list against the CertificateRequest list);
- to the Figure 2 gate for 0, 4, 5, 6 and 9, which must be in both lists;
- to the PSK-hybrid rewrites (editor item ED-9): 7 -> 8 and 10 -> 11 are taken when 7 or 10 is missing
  from *either* list, and 8 or 11 must then be in both. A negotiated PSK hybrid is still never
  downgraded to a certificate-only mode.

The handshake aborts (`general_error(117)`, the draft's `unsupported_cks_value`) only when the
intersection holds no usable value (item 1). Before this decision BC followed the figures literally
and aborted; the sample matrix of 2026-11-11 showed that as `(!)` cells in the `bc -> bc [draft]`
column.

**Why.** The value sent is always one both endpoints listed, so a peer that implements the figures
literally still accepts it - the change turns aborts into handshakes and never produces a value the
literal reading would reject. It lets a server's list steer a capable client down to 2 or 1, which a
deployment restricting CKS by configuration would expect, and it gives the same result as wolfSSL's
form for these lists (first value of the server's list that the client offered: 1, 2, 2). The two
forms still differ on *order*: the draft form follows the client's order among the shared values,
wolfSSL's the server's.

**Question for the group.** Is running Figures 2/3 over the intersection the intended behaviour? If
so, could the figures take the selector's own list as an input (or sec. 6.2 say that a value absent
from it is treated as unadvertised), including for the 7 -> 8 and 10 -> 11 rewrites? If the literal
reading is intended instead - a deployment is expected to restrict CKS by its choice of certificate
and signature algorithms rather than by its list - a sentence saying that the selector's list is only
a check on the outcome would save implementers the surprise.

**Where in BC.** `TlsUtils.selectCertificateKeySelection` (tls); tests
`TlsX9146ProtocolTest.testOverlappingLists*` (both legs),
`testPskHybridRewriteWhenLocalListExcludesNative`, `testPskHybridNoRewriteTargetInLocalListFails`,
`testRelatedPairPskRewriteWhenLocalListExcludesRelated`; demo rows
`X9146QtlsDemoTest.testServerListSteersWithinOverlap` and
`testClientListSteersClientAuthWithinOverlap`; `matrix/2026-11-17-bc-wolfssl.md`. Reproduce with
`bc-qtls-server.sh --cks 2,1` and `bc-qtls-client.sh --cks 3,2,1` (negotiates 2).

## 4. The figures and the text still name the alerts sec. 6.5 removed

**Situation.** Sec. 6.5 of the Post-Edits draft says QTLS "does not define new values for the Alert
interface and uses the general error defined in RFC 9846: general_error (117)". Figures 2/3, the
sec. 6.2 prose, sec. 8.3 and sec. 9.4/9.5 still say `unsupported_cks_value` and
`unsupported_algorithm`, and the sec. 9.4 Certificate-creation pseudo-code says
`unsupported_certificate`; none of these has a code point.

**What BC does.** Sends `general_error(117)` for every one of them (and for a failed RFC 9763
relation check, which earlier drafts called `unrelated_certificates`), with a distinct local message
per cause so a log still says which check failed. The wolfSSL dialect sends `handshake_failure(40)`,
which is what wolfSSL itself sends for a CKS mismatch.

**Question for the group.** Replace the remaining alert names with `general_error`, or say once in
sec. 6.5 that every alert name in the figures maps to it.

## 5. Sec. 9.4 pseudo-code: ALG_1 = Main, and Main chain first

**Situation.** The enum, Table 3, Table 5 and sec. 9.4 prose make `addpsk_with_related_related (10)`
the starting PSK value, signed with ALG_1, and 10 uses the Related certificate's key - so ALG_1 is the
Related key. Sec. 9.5's ExtendedCertificateVerify order (Related first) and sec. 9.4.1's chain order
(Related chain first, Main chain second) agree. The sec. 9.4 Certificate-creation pseudo-code instead
sets `ALG_1 <- main_cert_algorithm`, `ALG_2 <- related_cert_algorithm` and emits
`main_chain || related_chain`.

**What BC does.** Follows the enum, the tables and the prose: ALG_1 = Related, Related chain first;
Related + PSK starts at 10 (Related key) and rewrites to 11 (Main key) when the peer cannot verify the
Related key's algorithm.

**Question for the group.** Fix the pseudo-code to `ALG_1 <- related_cert_algorithm` and
`related_chain || main_chain`.

## 6. Table 5 lost the Related + PSK row for "both algorithms supported"

**Situation.** Table 5 has a Chimera + PSK row for both algorithms supported (-> 7, ALG_1 + PSK) but
the Post-Edits table no longer has the matching Related + PSK row (the JJS text had it, -> 10). Only
the "ALG_1 only" (-> 10) and "ALG_2 only" (-> 11) rows remain.

**What BC does.** Figure 3 (unchanged) prefers ALG_1, so with both algorithms usable BC selects 10.

**Question for the group.** Restore the row, or say if dropping it was intended.

## 7. Where the CKS extension appears: Table 4 vs the text

**Situation.** Table 4 (sec. 6.1.5) now lists the extension's messages as `CH, SH, CT`. Sec. 6.1 and
the handshake-rule sections put the list in ClientHello and CertificateRequest and the selected value
in the Certificate message; nothing is ever carried in ServerHello, and CertificateRequest is missing
from the table. Sec. 8.3 also says the Certificate may carry the value only if it "was present in the
Client Hello or the Server Hello messages".

**What BC does.** CH and CR (lists), CT (selected value, first CertificateEntry). Never SH.

**Question for the group.** Table 4 should read `CH, CR, CT`; in sec. 8.3, "Server Hello" probably
means CertificateRequest.

## 8. Certificate carries one value, but the type has a 2-octet floor

**Situation.** Sec. 6.1 defines the extension body as `KeySelection signature_identifier<2..2^16-1>`.
`KeySelection` is one octet, so the floor means at least two values - but the Certificate message
carries exactly one selected value, which that type cannot hold.

**What BC does.** Uses the two-octet length prefix the type implies in all three messages, without
enforcing the floor: in Certificate it writes and accepts exactly one value (length 1) and rejects any
other count with `decode_error`.

**Question for the group.** Lower the floor to 1 (or give the Certificate message its own
single-value form).

## 9. chimera_native "ignores" the extensions, but chain validation checks whenever supported

**Situation.** Sec. 8.3 says when a chimera certificate is used without the chimera values, "no special
process shall be used or relied upon that leverages the extra information in the certificate's
extensions", and `chimera_native (1)` reads the same way. Sec. 8.6 (unchanged from the JJS text) says
a relying party validates the alternate signature of each chain certificate "if and only if the
alternate signature algorithm is supported", with no reference to the CKS value.

**What BC does.** Checks alternative chain signatures only under CKS 2 and 3 (the values whose
CertificateVerify uses the alternative key). wolfSSL checks them under 1 as well (item 2).

**Question for the group.** Which reading is intended?

## 10. Smaller points from the Post-Edits diff

- Sec. 9.4 (Post-Edits) dropped the paragraph letting an authenticating party omit certificates that
  the Related and Main chains share, with the relying party borrowing them from the Main chain. BC
  never implemented the omission: it requires both chains in full, so nothing changes for BC; but if
  the removal was accidental, implementations that do omit will not interoperate with BC.
- Sec. 9.4 also dropped the 0707-era `inappropriate_fallback (86)` sentence; the remaining sentence
  says `unsupported_algorithm`. BC sends `general_error` (item 4).
- The Classic Certificates paragraph of sec. 6.1.1 no longer says what 0 / 6 mean with a chimera
  certificate (previously: the chimera extensions are ignored). BC treats a chimera certificate under
  0 / 6 as a classic one, native key only, as before.

## 11. Separability (ballot comment #10): what a missing or PSK label must mean

**Situation.** Ballot comment #10 asks whether the separable concatenation combiner of
`chimera_hybrid (3)` / `related_certs_hybrid (5)` allows stripping attacks. It does not inside a
handshake: the CKS label in the Certificate message is part of the transcript both halves sign. But an
attacker who can forge one component (a CRQC against the classical half) need not strip anything. It
only needs a relying party that accepts a single classical signature, and two such paths are not closed
by the text: a Certificate with **no** CKS extension, and an **addpsk** label (6-11) when no external
PSK was negotiated. Full analysis and tests: [X9146-STRIPPING-ANALYSIS.md](X9146-STRIPPING-ANALYSIS.md).

**What the draft says.** Sec. 6.1 / 8.5 require the used value to be one the receiver advertised, and
Table 3 reads no extension as `default (0)`. Neither says that an absent extension is subject to the
"advertised" rule, nor that 6-11 require `tls_cert_with_extern_psk` to have been negotiated.

**What BC does (since 2026-12-03).** Rejects, with `general_error`, a peer Certificate without the CKS
extension when the local list left out `default (0)`, and an addpsk value when no external PSK was
negotiated, on both authentication legs. An endpoint that sends no list still gets a classic handshake.
Before, BC accepted both, and a relying party advertising only `{3}` (or only `{7}` with a PSK) was
authenticated by an ECDSA signature alone.

**Question for the group.** Could sec. 6.1 / 8.5 state both rules, and could the security
considerations say that (a) the combiner is separable and the signed CKS label is what prevents
stripping, (b) hybrid authentication protects only a relying party whose list excludes every
single-algorithm value (0, 1, 2, and 6-11 without a PSK), and (c) a chimera certificate is a classical
certificate to any relying party that accepts 0 or 1?
