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

Related, still open from earlier review: whether values rewritten during selection (7 -> 8, 10 -> 11)
must also appear in the selector's own list (BC editor item ED-9).

**Where in BC.** `TlsUtils.selectCertificateKeySelection` (tls), test
`TlsX9146ProtocolTest.testDisjointListsLocalPolicyFails`; demo row
`X9146QtlsDemoTest.testDisjointLocalPolicyFails` (`client --cks 1` against `server --cks 2`).
