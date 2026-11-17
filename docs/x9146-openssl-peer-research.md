# Is there an OpenSSL X9.146 (QTLS / CKS) peer? (checked 2026-11-11)

**Answer: no CKS-capable OpenSSL is publicly available. Stock OpenSSL 3.5+ works as a native-only peer (CKS "none").**

## Findings
- `openca.org/ubuntu24-crypto:latest` (the `COPY --from` in x9pki-sdk's Dockerfile) is not pullable: `openca.org` answers 404 as a registry and the name is not on Docker Hub. Its recipe is public in `github.com/openca/docker-dev` (`Docker/Dockerfile.ubuntu24-crypto`, `bin/build-openssl`) and builds OpenSSL 3.5+ (the commented-out lines show `openssl-3.5.0` tarballs / master zip).
- The Docker Hub image `openca/x9pki-dev` (the only openca image, last updated 2025-05-10) ships `/opt/crypto` = **OpenSSL 3.5.0, default + legacy providers only, no oqs provider, no libssl CKS strings**. `altSignatureAlgorithm`/`altSignatureValue` names are present, but the same strings are in the stock 3.5.9 build here (OpenSSL's built-in OID table), so it is not a patched build. It also carries x9pki's `gen-cert.sh` and trust chains.
- GitHub orgs: `x9pki` has only `x9pki-sdk`; `openca` has no QTLS/CKS repo (`docker-dev`, `x9pki-sdk`, `libpki`, `oqs-provider-entrust`, ...). `x9sdk-chimera-tools` is private; no `qtls-demo` yet.
- openssl/openssl issue/PR search for `CKS`, `X9.146`, `altSignatureValue`: 0 hits. Nothing upstream or in open PRs.
- Only public hint: the PKI Consortium Jan 2025 deck "X9 146 QTLS" says OpenCA/Max Pala was working on composite certs + OpenSSL, with wolfSSL and Bouncy Castle providing beta implementations: https://pkic.org/events/2025/pqc-conference-austin-us/THU_BREAKOUT_1230_X9-146-QTLS-20241220.pdf . IETF TLS reg-review thread for the CKS extension (suggested codepoint 9146): https://mailarchive.ietf.org/arch/msg/tls-reg-review/5tp42xgHBg2PFY6F3F_FZnkMGLc/ . wolfSSL: https://www.wolfssl.com/chimera-certificate-standards-compliance/ (these were surfaced by search, not read in full).

## Baseline: stock OpenSSL 3.5.9 (`~/opt/openssl-3.5`) as plain classical peer
`openssl s_server -www -cert generic-server.cer -key generic-server.key -cert_chain generic-server.chain -tls1_3` and `openssl s_client -CAfile root.cer -verify_return_error -tls1_3`, one run per chain in `bundles-noeku/` (8 chimera chains): **all 8 handshake, "Verification: OK"**, using the native key only (secp256r1, brainpoolP256r1, ed25519, rsa_pss_rsae_sha256). The original `bundles/` eccp256 chain (with the custom EKU) also verifies. OpenSSL ignores the unknown alt-signature extensions and CKS. It validates the native chain only (a hybrid-unaware peer). Not tested: client-auth direction, BC demo (sub-task #upesfc not landed).

## Follow-up / ask the maintainer
No CKS OpenSSL, so no follow-up todo. An optional `openssl` matrix adapter (CKS reported as "none") is cheap: use the s_server/s_client commands above. Ask the X9 PKI maintainer whether "our implementation" is an OpenSSL patch/provider, where/when it is published, and which draft revision it targets; and whether `openca.org/ubuntu24-crypto` can be made public.
