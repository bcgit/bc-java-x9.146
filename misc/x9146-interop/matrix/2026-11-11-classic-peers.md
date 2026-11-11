# X9.146 CKS compatibility matrix: classic handshakes, including a CKS-unaware peer (OpenSSL), 2026-11-11

Generated 2026-11-11 22:54 UTC by `misc/x9146-interop/run-matrix.sh` (Bouncy Castle X9.146 fork). TLS 1.3, server authentication.

Implementations:

- `bc`: Bouncy Castle 1.86 X9.146 fork (7dd0a0f469), X9146QtlsDemo; speaks: draft wolfssl 
- `wolfssl`: wolfSSL 5.9.4, examples/server/server and examples/client/client; speaks: wolfssl 
- `openssl`: OpenSSL 3.5.9, s_server and s_client (no X9.146 support: classic handshakes only); speaks: draft wolfssl 

How to read it:

- Columns are *client -> server*, with the wire form used in brackets: `draft` is the X9.146 draft
  encoding, `wolfssl` the form wolfSSL 5.9.4 speaks (see `WOLFSSL-DIVERGENCES.md`).
- Rows are the CKS lists each side was given, most preferred first; `-` means that side sent no
  `certificate_key_selection` extension.
- A cell is the negotiated CKS value (`0` = classic handshake, `1` native, `2` alternative,
  `3` both), or `fail` with the first fatal alert and who raised it, or `n/a` when one of the two
  implementations has no way to be given that list.
- *expected* is derived from the two lists as sets: `0` if either side sent none, `fail` if they
  share no value, otherwise any shared value. `(!)` marks a cell outside it.

## chimera-eccp256-mldsa44

| client offers | server accepts | expected | bc -> bc [draft] | bc -> wolfssl [wolfssl] | bc -> openssl [draft] | wolfssl -> bc [wolfssl] | wolfssl -> wolfssl [wolfssl] | wolfssl -> openssl [wolfssl] | openssl -> bc [draft] | openssl -> wolfssl [wolfssl] | openssl -> openssl [draft] |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `-` | `-` | 0 | 0 | 0 | 0 | n/a | n/a | n/a | 0 | 0 | 0 |
| `3,2,1` | `-` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | n/a | n/a | n/a |
| `-` | `3,2,1` | 0 | 0 | 0 | n/a | n/a | n/a | n/a | 0 | 0 | n/a |

## chimera-rsa2048-mldsa44

| client offers | server accepts | expected | bc -> bc [draft] | bc -> wolfssl [wolfssl] | bc -> openssl [draft] | wolfssl -> bc [wolfssl] | wolfssl -> wolfssl [wolfssl] | wolfssl -> openssl [wolfssl] | openssl -> bc [draft] | openssl -> wolfssl [wolfssl] | openssl -> openssl [draft] |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `-` | `-` | 0 | 0 | 0 | 0 | n/a | n/a | n/a | 0 | 0 | 0 |
| `3,2,1` | `-` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | n/a | n/a | n/a |
| `-` | `3,2,1` | 0 | 0 | 0 | n/a | n/a | n/a | n/a | 0 | 0 | n/a |

## eccp256

| client offers | server accepts | expected | bc -> bc [draft] | bc -> wolfssl [wolfssl] | bc -> openssl [draft] | wolfssl -> bc [wolfssl] | wolfssl -> wolfssl [wolfssl] | wolfssl -> openssl [wolfssl] | openssl -> bc [draft] | openssl -> wolfssl [wolfssl] | openssl -> openssl [draft] |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `-` | `-` | 0 | 0 | 0 | 0 | n/a | n/a | n/a | 0 | 0 | 0 |
| `3,2,1` | `-` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | n/a | n/a | n/a |

## mldsa44

| client offers | server accepts | expected | bc -> bc [draft] | bc -> wolfssl [wolfssl] | bc -> openssl [draft] | wolfssl -> bc [wolfssl] | wolfssl -> wolfssl [wolfssl] | wolfssl -> openssl [wolfssl] | openssl -> bc [draft] | openssl -> wolfssl [wolfssl] | openssl -> openssl [draft] |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `-` | `-` | 0 | 0 | 0 | 0 | n/a | n/a | n/a | 0 | 0 | 0 |
| `3,2,1` | `-` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | n/a | n/a | n/a |
