# Bouncy Castle X9.146 QTLS interop kit

Three things live here:

- **`bc-qtls-server.sh` / `bc-qtls-client.sh`** - a Bouncy Castle TLS 1.3 server and client for
  exercising ANSI X9.146 Certificate Key Selection (CKS) from a shell, fed by an x9pki-sdk
  certificate bundle. Described first, below.
- **`run-matrix.sh` + `adapters/`** - a compatibility matrix runner: every client implementation
  against every server implementation, per bundle and per pair of CKS lists. See
  [Compatibility matrix](#compatibility-matrix). Sample output is in [`matrix/`](matrix/).
- **Reports** - [WOLFSSL-DIVERGENCES.md](WOLFSSL-DIVERGENCES.md) (where wolfSSL 5.9.4 and the X9.146
  draft differ on the wire), [X9-DISCUSSION.md](X9-DISCUSSION.md) (draft questions for the X9 group),
  [X9146-STRIPPING-ANALYSIS.md](X9146-STRIPPING-ANALYSIS.md) (ballot comment #10: separability and
  stripping, with the attack tests)
  and [`toolchain/`](toolchain/README.md) (building wolfSSL and the x9pki tools, issuing bundles, and
  the certificate defects found on the way).

## Demo client and server

The two scripts wrap `org.bouncycastle.tls.examples.X9146QtlsDemo` (in `misc/src/main/java`), a
standalone TLS 1.3 client and server.

Scope is what wolfSSL offers today: a classic handshake (no `certificate_key_selection` extension) and
chimera certificates under CKS 1 (`cks_chimera_native`), 2 (`cks_chimera_alternative`) and
3 (`cks_chimera_hybrid`). Any other CKS value is reported as "not supported by this demo" (exit 3).

### Requirements

`JAVA_HOME` pointing at a JDK 25+. On first use (or with `BC_QTLS_REBUILD=1`) the wrapper runs
`./gradlew :misc:classes` from the repository root; after that it runs straight from the Gradle class
directories.

### Credentials: the x9pki-sdk bundle

The demo reads the folder `bin/gen-cert.sh issue` writes (`newcerts/` by default), for a use case `U`:

| File | Content |
|---|---|
| `U.key` | native private key, PKCS#8 PEM |
| `U-alt.key` (or `P-alt-S.key` for `U` = `P-S`) | alternate ML-DSA private key, chimera chains only |
| `U.chain` | end-entity certificate followed by the issuing CA (sent as the chain); `U.cer` if absent |
| `root.cer` | root CA, used as the trust anchor |

`--bundle <dir> --use-case <U>` picks these up; `--cert`, `--chain`, `--key`, `--alt-key` and
`--trust` override individual files (PEM or DER), e.g. to use the SDK's `x9pki-trust-store.pem` as
trust, or BC's own fixtures in `tls/src/test/resources/org/bouncycastle/tls/test/x9146/`.

The server uses its alternate key (and so can negotiate CKS 1/2/3) only when it is given `--cks`;
without `--cks` it does a classic handshake with the native key.

### Examples

```sh
cd misc/x9146-interop
export JAVA_HOME=/path/to/jdk-25

# Server: chimera credential from an SDK bundle, accepts CKS 3, 2 and 1 (in that order of preference).
./bc-qtls-server.sh --bundle ~/x9pki-sdk/newcerts --use-case generic-server --cks 3,2,1 --port 4433

# Client: trust the bundle's root, ask for native-only.
./bc-qtls-client.sh --trust ~/x9pki-sdk/newcerts/root.cer --cks native --port 4433

# Classic baseline (neither side sends the extension).
./bc-qtls-server.sh --bundle ~/x9pki-sdk/newcerts --port 4433
./bc-qtls-client.sh --trust ~/x9pki-sdk/newcerts/root.cer --port 4433

# Mutual authentication: the client presents generic-client from the same bundle.
./bc-qtls-server.sh --bundle ~/x9pki-sdk/newcerts --cks 3,2,1 --client-auth
./bc-qtls-client.sh --bundle ~/x9pki-sdk/newcerts --use-case generic-client --cks 3

# Handshake trace, including the hex of the 0xff92 extension in each message.
./bc-qtls-client.sh --trust ~/x9pki-sdk/newcerts/root.cer --cks 3,2,1 --verbose
```

`--cks` takes numbers or names (`native`, `alternative`, `hybrid`, or the `cks_*` constant names),
most preferred first. Run either script with `--help` for every option.

### Output

Progress goes to stderr. Stdout carries only machine-readable lines: the server prints
`LISTENING host=... port=...` when it is ready (so `--port 0` works too), and each side prints one
`RESULT` line per connection:

```
RESULT role=client status=ok negotiated_cks=3 version=TLSv1.3 cipher=TLS_AES_128_GCM_SHA256 sigalg=ecdsa_secp256r1_sha256 alt_sigalg=mldsa44
RESULT role=client status=fail alert=general_error(117) side=peer
```

- `negotiated_cks` - CKS value used for server authentication (`0` = classic). With `--client-auth`,
  `client_cks` is the client-authentication value.
- `sigalg` / `alt_sigalg` - the server's native / alternate CertificateVerify schemes, `-` when that
  key did not sign (CKS 1 signs native only, 2 alternate only, 3 both).
- `alert=<name>(<code>) side=local|peer` - the first fatal alert, raised by this side or received.

Exit status: 0 ok, 1 handshake or connection failure, 2 usage error, 3 not supported by this demo. A
server without `--once` keeps accepting connections and answers each client line with a reply line.

### What is validated

The peer's chain is always PKIX-validated to the configured trust anchors (native signatures, validity,
basic constraints, key usage; no revocation, no host name check). When the negotiated CKS uses the
alternate key (2 or 3) every link must also carry an alternate signature, verified against the
issuer's alternate key. There is no "accept anything" mode.

### Selection behaviour worth knowing

In the draft form the server runs the draft's Figure 2/3 algorithm on its credential, the client's
`signature_algorithms` and the values **both** sides listed, taken in the client's order: with a
chimera certificate it takes 3 when 3 is in both lists (wherever 3 sits in the client's list), and
otherwise whichever of 2 and 1 comes first in the client's list among those the server also allows.
So a server's `--cks` list steers a capable client: client `--cks 3,2,1` against server `--cks 2,1`
negotiates 2, against `--cks 1` it negotiates 1. The client does the same for client authentication,
with the roles swapped. When the lists share nothing usable (client `--cks 1` against server
`--cks 2`) the handshake fails with `general_error(117)` (the draft's `unsupported_cks_value`) - it does not fall back to a classic
handshake. A side that sends no `--cks` at all gets a classic handshake. The draft's figures consult
only the peer's list and do not say what happens when the result is outside the selector's own list,
nor whether fail or fallback is intended for disjoint lists; both are Bouncy Castle's readings,
listed in [X9-DISCUSSION.md](X9-DISCUSSION.md) (items 1 and 3) for the X9 group.
With `--dialect wolfssl` the server instead takes the first value of its own list that the client
offered.

### Talking to wolfSSL: `--dialect wolfssl`

wolfSSL (5.9.4, and its current master) carries CKS differently from the X9.146 draft Bouncy Castle
implements, so the two do not interoperate in the default `--dialect draft`. `--dialect wolfssl` makes
the demo speak wolfSSL's form on both sides: raw extension octets, the server's choice in
EncryptedExtensions, a combined `0xFExx` CertificateVerify for CKS 3, and the server's list order
deciding. Only CKS 1, 2 and 3 can be offered in it. Every difference, with captured bytes and the
results against wolfSSL's example programs, is in [WOLFSSL-DIVERGENCES.md](WOLFSSL-DIVERGENCES.md).

```sh
# BC client against examples/server/server -v 4 -d -V -c ... -k ... --altPrivKey ...
./bc-qtls-client.sh --trust $B/root.cer --dialect wolfssl --cks 3 --port 11111

# BC server for examples/client/client -v 4 -x -C -A $B/root.cer (which always offers 3, 2, 1);
# the server's list picks the value. Use --dialect wolfssl even without --cks: wolfSSL's client always
# sends the extension, and a draft server cannot read it.
./bc-qtls-server.sh --bundle $B --use-case generic-server --dialect wolfssl --cks 2,1 --port 11111
```

With `--client-auth` and `--dialect wolfssl` there is no list in the CertificateRequest; the value
selected for the server also applies to the client's CertificateVerify, as in wolfSSL.

## Compatibility matrix

```sh
cd misc/x9146-interop
export JAVA_HOME=/path/to/jdk-25
export WOLFSSL_HOME=/path/to/wolfssl-5.9.4-stable      # holds examples/server/server, examples/client/client
export LD_LIBRARY_PATH=/path/to/wolfssl/lib            # only if the examples are not libtool wrappers

./run-matrix.sh ~/x9pki-sdk/newcerts                   # one bundle, bc and wolfssl, default cases
./run-matrix.sh --out matrix/today bundles/chimera-eccp256-mldsa44 bundles/chimera-rsa2048-mldsa44
```

That writes `cks-matrix-<date>.md` and `.csv` (or `<--out>.md` / `.csv`): one table per bundle, a row
per pair of CKS lists, a column per *client -> server* pair. `run-matrix.sh --help` lists the options;
the ones that matter:

| Option | Meaning |
|---|---|
| `[<label>=]<bundle-dir> ...` | x9pki-sdk bundle directories. A bundle with no alternate key (a classic chain) only gets the cases where the server sends no CKS list. If the directory has no `generic-server.key` but has the `bundle.env` that `toolchain/setup-x9pki-toolchain.sh` writes, the use case named there is used. |
| `--impls bc,wolfssl,openssl` | implementations, each used as client and as server (`--clients` / `--servers` to differ). `name=<dir>` takes an adapter directory from anywhere. |
| `--cases "3,2,1:1 2:1 ..."` | `<client list>:<server list>` pairs; `-` = that side sends no CKS. Default: 18 cases - baseline, the diagonal, one side restricting the other, opposite preference orders, disjoint lists, one side classic (`--list-cases`). |
| `--dialect auto,wolfssl` | wire form per pair. `auto` (default) = the X9.146 draft form if both sides speak it, else the first form they share; naming a form also runs every pair that shares it. |
| `--timeout`, `--logs <dir>` | per-handshake timeout (30 s); keep every side's stdout/stderr. |

Ports are picked free, the runner waits for each server's `LISTENING` line rather than sleeping,
every handshake has a timeout, and servers are stopped (with whatever they started) on exit or
Ctrl-C. The exit status is 1 if any cell is outside the *expected* column, which is derived from the
two lists as sets only: `0` if either side sent none, failure if they share no value, otherwise any
shared value.

### Adapter contract

An implementation is a directory holding two executables. Adding one - another library, a newer
wolfSSL, your own build - means writing these two scripts; `run-matrix.sh` is not touched.

```
server <bundle-dir> <use-case> <port> <cks-list>
client <bundle-dir> <use-case> <host> <port> <cks-list>
```

- `<bundle-dir>` / `<use-case>`: the SDK convention - `<use-case>.key`, `<use-case>.cer`,
  `<use-case>.chain` (end entity + issuing CA), `<use-case>-alt.key` (or `<prefix>-alt-<suffix>.key`)
  and `root.cer`. The server authenticates with its use case; the client is told its own use case
  (`generic-client`) but the matrix does server authentication only, so it needs just `root.cer`.
- `<cks-list>`: comma separated values, most preferred first, or `-` for "do not send the extension".
- **Server**: listen on `<port>` (loopback is enough), print a line starting with `LISTENING` on
  stdout once it accepts connections, serve one connection, exit.
- **Client**: one handshake to `<host>:<port>`, validating the server against `root.cer`; exchange a
  line of application data; exit.
- **Both** print one line on stdout and exit with the matching status:

  ```
  RESULT status=ok negotiated_cks=<n>                          exit 0   (0 = classic handshake)
  RESULT status=fail [alert=<name>(<code>) side=local|peer] [error=<text>]   exit 1
  RESULT status=n/a reason=<text-without-spaces>               exit 3
  ```

  `n/a` means "this implementation cannot be given that list" (the wolfSSL example client always
  offers `3,2,1`); the cell is then left out rather than counted as a failure. `negotiated_cks=?` is
  allowed when a side cannot tell; the runner takes the peer's value. `side=local` marks the side
  that raised the alert. Other `key=value` words are kept in the CSV. Everything else goes to stderr.
- Environment given to both: `QTLS_DIALECT` (`draft` or `wolfssl`) and `QTLS_TIMEOUT` (seconds).
- Optional files beside them: `dialects` - the wire forms the implementation speaks, space
  separated (default `draft`); `version` - an executable printing one line for the matrix header.

`adapters/adapter-lib.sh` has helpers (the `RESULT` line, finding the alternate key, running a
program so it dies with the adapter); using it is optional. The three adapters shipped:

| Adapter | Server can express | Client can express | Notes |
|---|---|---|---|
| `bc` | any list of 1, 2, 3; `-` | any list of 1, 2, 3; `-` | `X9146QtlsDemo`; both dialects |
| `wolfssl` | `-`, or all of 1, 2, 3 (it has no list option: with `--altPrivKey` it takes the client's first value) | `3,2,1` only (hard-coded in `client.c`) | example programs from `$WOLFSSL_HOME`; the negotiated value is read from the debug log, so build with `--enable-debug` |
| `openssl` | `-` | `-` | stock `s_server` / `s_client` (`$OPENSSL`, 3.5+ for ML-DSA chains). No X9.146 support - it is the CKS-unaware peer, and the shortest example of an adapter. Not in the default `--impls`. |

### Sample matrix

[`matrix/2026-11-17-bc-wolfssl.md`](matrix/2026-11-17-bc-wolfssl.md) (and `.csv`) is a real run on
2026-11-17: Bouncy Castle and wolfSSL 5.9.4, `--dialect auto,wolfssl`, over two chimera bundles with
the custom EKU OID removed (`bundles-noeku`, see `toolchain/README.md` Defect 2), the same
ECC P-256 chain exactly as the SDK issues it, and two classic chains.
[`matrix/2026-11-11-classic-peers.md`](matrix/2026-11-11-classic-peers.md) adds OpenSSL 3.5.9 for the
classic rows. Regenerate with:

```sh
X=~/Projects/x9pki
./run-matrix.sh --dialect auto,wolfssl --out matrix/<date>-bc-wolfssl \
    $X/bundles-noeku/chimera-eccp256-mldsa44 $X/bundles-noeku/chimera-rsa2048-mldsa44 \
    sdk-as-issued/chimera-eccp256-mldsa44=$X/bundles/chimera-eccp256-mldsa44 $X/bundles/eccp256 $X/bundles/mldsa44
./run-matrix.sh --impls bc,wolfssl,openssl --cases "-:- 3,2,1:- -:3,2,1" --out matrix/<date>-classic-peers \
    $X/bundles-noeku/chimera-eccp256-mldsa44 $X/bundles-noeku/chimera-rsa2048-mldsa44 $X/bundles/eccp256 $X/bundles/mldsa44
```

What the sample shows, beyond "it works":

- **BC and wolfSSL interoperate in both directions** for the classic baseline and CKS 1, 2 and 3 on
  the ECC P-256 and RSA chimera chains, in the wolfSSL wire form. In the draft form they cannot (see
  WOLFSSL-DIVERGENCES.md), so there is no `[draft]` column with wolfSSL in it.
- **Who decides differs.** Client `1,2,3` against server `3,2,1` gives `3` for BC in the draft form
  (Figure 3 takes 3 whenever the peer advertised it), `3` for a BC server in the wolfSSL form (the
  server's order), and `1` for the wolfSSL example server (no list of its own: the client's first).
- **Overlapping lists negotiate within the overlap** in both wire forms: client `3,2,1` against a
  server restricted to `1`, `2` or `2,1` gives 1, 2 and 2. In the draft form that is Bouncy Castle's
  reading of Figure 3 (a value missing from the server's own list is treated like one the client did
  not advertise), not something the figure spells out. This is X9-DISCUSSION.md item 3. The only
  `(!)` cells left are the `sdk-as-issued` ones below.
- **`sdk-as-issued`**: a BC client rejects the SDK's unmodified chimera `generic-server` certificate
  under CKS 2 and 3 (`bad_certificate`: the alternative signature does not cover the custom EKU OID),
  while a wolfSSL client accepts it. CKS 1 and the classic handshake are unaffected.
- A CKS-unaware peer (OpenSSL) and a side that sends no list always end in a classic handshake.
