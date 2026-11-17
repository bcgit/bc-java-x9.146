# X9.146 QTLS - points to raise with the X9 group

Items found while building the Bouncy Castle QTLS demo and interop tooling, where the draft
(2026-07-21) leaves the behaviour open and Bouncy Castle has had to pick one. Each entry says what
BC does today, so other implementations can compare.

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

**What BC does (since this change).** Abort with `unsupported_cks_value` (provisional code 224), on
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

The handshake aborts with `unsupported_cks_value` only when the intersection holds no usable value
(item 1). Before this decision BC followed the figures literally and aborted; the sample matrix of
2026-11-11 showed that as `(!)` cells in the `bc -> bc [draft]` column.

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
`testRelatedPairPskRewriteWhenLocalListExcludesMain`; demo rows
`X9146QtlsDemoTest.testServerListSteersWithinOverlap` and
`testClientListSteersClientAuthWithinOverlap`; `matrix/2026-11-17-bc-wolfssl.md`. Reproduce with
`bc-qtls-server.sh --cks 2,1` and `bc-qtls-client.sh --cks 3,2,1` (negotiates 2).
