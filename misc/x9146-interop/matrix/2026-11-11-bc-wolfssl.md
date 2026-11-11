# X9.146 CKS compatibility matrix: Bouncy Castle and wolfSSL, 2026-11-11

Generated 2026-11-11 22:53 UTC by `misc/x9146-interop/run-matrix.sh` (Bouncy Castle X9.146 fork). TLS 1.3, server authentication.

Implementations:

- `bc`: Bouncy Castle 1.86 X9.146 fork (7dd0a0f469), X9146QtlsDemo; speaks: draft wolfssl 
- `wolfssl`: wolfSSL 5.9.4, examples/server/server and examples/client/client; speaks: wolfssl 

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

| client offers | server accepts | expected | bc -> bc [draft] | bc -> bc [wolfssl] | bc -> wolfssl [wolfssl] | wolfssl -> bc [wolfssl] | wolfssl -> wolfssl [wolfssl] |
|---|---|---|---|---|---|---|---|
| `-` | `-` | 0 | 0 | 0 | 0 | n/a | n/a |
| `1` | `1` | 1 | 1 | 1 | n/a | n/a | n/a |
| `2` | `2` | 2 | 2 | 2 | n/a | n/a | n/a |
| `3` | `3` | 3 | 3 | 3 | n/a | n/a | n/a |
| `1` | `3,2,1` | 1 | 1 | 1 | 1 | n/a | n/a |
| `2` | `3,2,1` | 2 | 2 | 2 | 2 | n/a | n/a |
| `3` | `3,2,1` | 3 | 3 | 3 | 3 | n/a | n/a |
| `3,2,1` | `1` | 1 | fail: unsupported_cks_value(224) from server (!) | 1 | n/a | 1 | n/a |
| `3,2,1` | `2` | 2 | fail: unsupported_cks_value(224) from server (!) | 2 | n/a | 2 | n/a |
| `3,2,1` | `3` | 3 | 3 | 3 | n/a | 3 | n/a |
| `3,2,1` | `3,2,1` | 3 or 2 or 1 | 3 | 3 | 3 | 3 | 3 |
| `1,2,3` | `3,2,1` | 1 or 2 or 3 | 3 | 3 | 1 | n/a | n/a |
| `3,2,1` | `2,1` | 2 or 1 | fail: unsupported_cks_value(224) from server (!) | 2 | n/a | 2 | n/a |
| `2` | `1` | fail | fail: unsupported_cks_value(224) from server | fail: unsupported_cks_value(224) from server | n/a | n/a | n/a |
| `1` | `2` | fail | fail: unsupported_cks_value(224) from server | fail: unsupported_cks_value(224) from server | n/a | n/a | n/a |
| `3` | `2,1` | fail | fail: unsupported_cks_value(224) from server | fail: unsupported_cks_value(224) from server | n/a | n/a | n/a |
| `3,2,1` | `-` | 0 | 0 | 0 | 0 | 0 | 0 |
| `-` | `3,2,1` | 0 | 0 | 0 | 0 | n/a | n/a |

## chimera-rsa2048-mldsa44

| client offers | server accepts | expected | bc -> bc [draft] | bc -> bc [wolfssl] | bc -> wolfssl [wolfssl] | wolfssl -> bc [wolfssl] | wolfssl -> wolfssl [wolfssl] |
|---|---|---|---|---|---|---|---|
| `-` | `-` | 0 | 0 | 0 | 0 | n/a | n/a |
| `1` | `1` | 1 | 1 | 1 | n/a | n/a | n/a |
| `2` | `2` | 2 | 2 | 2 | n/a | n/a | n/a |
| `3` | `3` | 3 | 3 | 3 | n/a | n/a | n/a |
| `1` | `3,2,1` | 1 | 1 | 1 | 1 | n/a | n/a |
| `2` | `3,2,1` | 2 | 2 | 2 | 2 | n/a | n/a |
| `3` | `3,2,1` | 3 | 3 | 3 | 3 | n/a | n/a |
| `3,2,1` | `1` | 1 | fail: unsupported_cks_value(224) from server (!) | 1 | n/a | 1 | n/a |
| `3,2,1` | `2` | 2 | fail: unsupported_cks_value(224) from server (!) | 2 | n/a | 2 | n/a |
| `3,2,1` | `3` | 3 | 3 | 3 | n/a | 3 | n/a |
| `3,2,1` | `3,2,1` | 3 or 2 or 1 | 3 | 3 | 3 | 3 | 3 |
| `1,2,3` | `3,2,1` | 1 or 2 or 3 | 3 | 3 | 1 | n/a | n/a |
| `3,2,1` | `2,1` | 2 or 1 | fail: unsupported_cks_value(224) from server (!) | 2 | n/a | 2 | n/a |
| `2` | `1` | fail | fail: unsupported_cks_value(224) from server | fail: unsupported_cks_value(224) from server | n/a | n/a | n/a |
| `1` | `2` | fail | fail: unsupported_cks_value(224) from server | fail: unsupported_cks_value(224) from server | n/a | n/a | n/a |
| `3` | `2,1` | fail | fail: unsupported_cks_value(224) from server | fail: unsupported_cks_value(224) from server | n/a | n/a | n/a |
| `3,2,1` | `-` | 0 | 0 | 0 | 0 | 0 | 0 |
| `-` | `3,2,1` | 0 | 0 | 0 | 0 | n/a | n/a |

## sdk-as-issued/chimera-eccp256-mldsa44

| client offers | server accepts | expected | bc -> bc [draft] | bc -> bc [wolfssl] | bc -> wolfssl [wolfssl] | wolfssl -> bc [wolfssl] | wolfssl -> wolfssl [wolfssl] |
|---|---|---|---|---|---|---|---|
| `-` | `-` | 0 | 0 | 0 | 0 | n/a | n/a |
| `1` | `1` | 1 | 1 | 1 | n/a | n/a | n/a |
| `2` | `2` | 2 | fail: bad_certificate(42) from client (!) | fail: bad_certificate(42) from client (!) | n/a | n/a | n/a |
| `3` | `3` | 3 | fail: bad_certificate(42) from client (!) | fail: bad_certificate(42) from client (!) | n/a | n/a | n/a |
| `1` | `3,2,1` | 1 | 1 | 1 | 1 | n/a | n/a |
| `2` | `3,2,1` | 2 | fail: bad_certificate(42) from client (!) | fail: bad_certificate(42) from client (!) | fail: bad_certificate(42) from client (!) | n/a | n/a |
| `3` | `3,2,1` | 3 | fail: bad_certificate(42) from client (!) | fail: bad_certificate(42) from client (!) | fail: bad_certificate(42) from client (!) | n/a | n/a |
| `3,2,1` | `1` | 1 | fail: unsupported_cks_value(224) from server (!) | 1 | n/a | 1 | n/a |
| `3,2,1` | `2` | 2 | fail: unsupported_cks_value(224) from server (!) | fail: bad_certificate(42) from client (!) | n/a | 2 | n/a |
| `3,2,1` | `3` | 3 | fail: bad_certificate(42) from client (!) | fail: bad_certificate(42) from client (!) | n/a | 3 | n/a |
| `3,2,1` | `3,2,1` | 3 or 2 or 1 | fail: bad_certificate(42) from client (!) | fail: bad_certificate(42) from client (!) | fail: bad_certificate(42) from client (!) | 3 | 3 |
| `1,2,3` | `3,2,1` | 1 or 2 or 3 | fail: bad_certificate(42) from client (!) | fail: bad_certificate(42) from client (!) | 1 | n/a | n/a |
| `3,2,1` | `2,1` | 2 or 1 | fail: unsupported_cks_value(224) from server (!) | fail: bad_certificate(42) from client (!) | n/a | 2 | n/a |
| `2` | `1` | fail | fail: unsupported_cks_value(224) from server | fail: unsupported_cks_value(224) from server | n/a | n/a | n/a |
| `1` | `2` | fail | fail: unsupported_cks_value(224) from server | fail: unsupported_cks_value(224) from server | n/a | n/a | n/a |
| `3` | `2,1` | fail | fail: unsupported_cks_value(224) from server | fail: unsupported_cks_value(224) from server | n/a | n/a | n/a |
| `3,2,1` | `-` | 0 | 0 | 0 | 0 | 0 | 0 |
| `-` | `3,2,1` | 0 | 0 | 0 | 0 | n/a | n/a |

## eccp256

| client offers | server accepts | expected | bc -> bc [draft] | bc -> bc [wolfssl] | bc -> wolfssl [wolfssl] | wolfssl -> bc [wolfssl] | wolfssl -> wolfssl [wolfssl] |
|---|---|---|---|---|---|---|---|
| `-` | `-` | 0 | 0 | 0 | 0 | n/a | n/a |
| `3,2,1` | `-` | 0 | 0 | 0 | 0 | 0 | 0 |

## mldsa44

| client offers | server accepts | expected | bc -> bc [draft] | bc -> bc [wolfssl] | bc -> wolfssl [wolfssl] | wolfssl -> bc [wolfssl] | wolfssl -> wolfssl [wolfssl] |
|---|---|---|---|---|---|---|---|
| `-` | `-` | 0 | 0 | 0 | 0 | n/a | n/a |
| `3,2,1` | `-` | 0 | 0 | 0 | 0 | 0 | 0 |
