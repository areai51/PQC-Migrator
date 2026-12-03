# PQC remediation recipes

Sources (checked 2026-12-03; verify versions against current upstream docs before relying on them):
- NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA); NIST IR 8547 (final, October 2026).
- RFC 9964: ML-DSA for JOSE and COSE (`ML-DSA-44/65/87`).
- OpenSSL 3.5 release notes: https://openssl-library.org/news/openssl-3.5-notes
- Go 1.24 / 1.26 release notes: https://go.dev/doc/go1.24 · https://go.dev/doc/go1.26
- Node.js v24.7.0 release notes: https://nodejs.org/en/blog/release/v24.7.0
- JEP 527 (hybrid key exchange in JSSE): https://openjdk.org/jeps/527
- Cloudflare PQC docs: https://developers.cloudflare.com/ssl/post-quantum-cryptography/
- AWS ELB TLS policies: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
- Anthropic formal-math `lattices`: https://github.com/anthropics/formal-math/tree/main/lattices
- ONCD/NSA/CISA joint statement, 2026-12-02: https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities

## Why now
- **Harvest-now, decrypt-later.** Recorded traffic protected by RSA/ECDH/X25519 key exchange becomes readable once a cryptographically relevant quantum computer exists. Key agreement must migrate first.
- **Signatures** protect live systems after Q-Day. They are not retroactive, but roots, firmware and long-lived certificates have long lead times.
- **Compressed timelines.** The 2026-12-02 joint statement says recent SI advances "do not present an immediate and widespread threat" to cryptography in use, and that industry and government must "expeditiously upgrade". It points to EO 14412 ("Securing the Nation Against Advanced Cryptographic Attacks", June 2026), which accelerates the move to post-quantum readiness. OMB M-26-15 requires federal agencies to submit PQC migration plans. Treat migration as urgent, and design for crypto-agility so a further algorithm swap is cheap.
- **Lattice cryptanalysis (2026).** The `lattices` folder of Anthropic's formal-math repository holds Lean 4 formalizations. Its first paper, "Galactic quasi-polynomial quantum algorithms for integral and module lattices", gives a quantum algorithm that solves search Module-LWE (the problem under ML-KEM and ML-DSA) in quasi-polynomial time, for moduli above a polynomial bound. Its README says "the algorithms are not practical for the parameter sets of ML-KEM and ML-DSA". The results were found by an AI research model and formalized by AI models. Treat them as a research result, not as a practical break. **ML-KEM and ML-DSA remain the right migration targets**, but the asymptotic margin of structured lattices is in question. This repo draws three consequences:
  1. **Hybrid, not pure.** Keep a classical component in key exchange (X25519MLKEM768) and in signatures during the transition. If ML-KEM is weakened, the session stays as strong as X25519. The `pq-nonhybrid` rule flags pure ML-KEM TLS groups.
  2. **Algorithm diversity for long-lived trust.** For roots, firmware and code-signing keys that must last decades, prefer SLH-DSA (FIPS 205, hash-based, with no lattice assumption) over ML-DSA or FN-DSA. FN-DSA (FIPS 206) is not final yet. Keep HQC, the code-based KEM NIST selected in 2025, in mind as a non-lattice backup KEM once it is standardized.
  3. **Crypto-agility is mandatory.** Put every algorithm behind one abstraction and tag stored data with an algorithm id. Then moving to another KEM, or to larger parameters (ML-KEM-1024 / ML-DSA-87), is a config change plus a re-key job.
- **NIST IR 8547** (final, 2026) sets the transition timeline: quantum-vulnerable public-key algorithms are deprecated, then disallowed by 2035. The draft deprecated 112-bit RSA/ECC after 2030; check the final text for the dates your compliance regime uses.

## Target algorithms
| Use | Replace | With |
|---|---|---|
| TLS key exchange | ECDHE/X25519/DHE, `X25519Kyber768Draft00` (0x6399), pure `MLKEM768` | TLS 1.3 + hybrid `X25519MLKEM768` (0x11ec); `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` where FIPS curves are required |
| SSH key exchange | `curve25519-sha256`, `ecdh-sha2-*`, `diffie-hellman-*` | `mlkem768x25519-sha256` (OpenSSH 10 default), `sntrup761x25519-sha512@openssh.com` |
| App-level KEM / encryption | RSA-OAEP, ECIES, DH, NaCl `box` | Hybrid X25519 + ML-KEM-768 (e.g. X-Wing, or HPKE with an ML-KEM hybrid) → KDF → AES-256-GCM |
| Signatures | RSA, ECDSA, Ed25519, DSA | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205, non-lattice) for roots/firmware/code signing; dual-sign or composite during transition |
| JWT/JOSE/COSE | RS*/PS*/ES*/EdDSA | `ML-DSA-65` (RFC 9964) once the library and every verifier support it; keep the alg behind one agile key resolver; HMAC-SHA-256/384 for internal tokens |
| Pre-standard PQ | round-3 Kyber, Dilithium, SPHINCS+ (liboqs `kyber_768`, `dilithium_3`, `sphincs_*`) | ML-KEM, ML-DSA, SLH-DSA. Re-issue keys: the encodings are incompatible |
| Symmetric | AES-128, 3DES, RC4, Blowfish | AES-256-GCM or ChaCha20-Poly1305 |
| Hash | MD5, SHA-1 | SHA-256/384, SHA-3 |

## Runtime and library support
Hybrid TLS by default means `X25519MLKEM768` is offered with no configuration.
- **OpenSSL 3.5.0+**: offers `X25519MLKEM768` and `X25519` key shares by default, and adds ML-KEM, ML-DSA and SLH-DSA. To list the hybrid groups a build supports, run `openssl list -tls-groups` (3.5+).
- **Go 1.24+**: `crypto/tls` offers X25519MLKEM768 by default when `CurvePreferences` is nil (`GODEBUG=tlsmlkem=0` reverts it). `crypto/mlkem` is in the stdlib. **Go 1.26** also enables `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` and adds `crypto/hpke`. ML-DSA is not in the stdlib: use CIRCL (`github.com/cloudflare/circl/sign/mldsa`).
- **Node.js 22.20+ / 24.5+**: these bundle OpenSSL 3.5, so TLS offers X25519MLKEM768 by default. Builds linked against a system OpenSSL depend on that OpenSSL's version. ML-DSA landed in `node:crypto` in **24.6** (`generateKeyPairSync('ml-dsa-65')`, `crypto.sign(null, data, key)`), and ML-KEM in **24.7** (`generateKeyPairSync('ml-kem-768')`, `crypto.encapsulate()` / `crypto.decapsulate()`). WebCrypto exposes ML-KEM and ML-DSA under "Modern Algorithms" (`SubtleCrypto.supports`).
- **Java**: ML-KEM and ML-DSA are in JCA from JDK 24 (JEP 496/497). Hybrid TLS 1.3 key exchange is JEP 527 in **JDK 27**: `X25519MLKEM768` is on by default; `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are available. For older JDKs, Bouncy Castle 1.79+ has the final ML-KEM, ML-DSA and SLH-DSA.
- **.NET 10**: `MLKem`, `MLDsa`, `SlhDsa` and `CompositeMLDsa` in `System.Security.Cryptography`. They need OpenSSL 3.5+ on Linux, or Windows CNG with PQC support. Some APIs are marked `[Experimental]`. Check `MLKem.IsSupported`.
- **Rust**: rustls supports X25519MLKEM768 through the `aws-lc-rs` provider, not `ring`. Whether it is preferred by default depends on the rustls version and the `prefer-post-quantum` feature; check your version's docs. For app-level crypto, use RustCrypto `ml-kem` / `ml-dsa`, or `aws-lc-rs`.
- **Python**: `ssl` uses the OpenSSL it was built against, so 3.5+ gives the hybrid default. Python 3.15 adds `SSLContext.set_groups()`. In pyca/cryptography, ML-KEM and ML-DSA arrived in 47.0 (AWS-LC/BoringSSL builds only); 48.0+ also supports OpenSSL 3.5. `liboqs-python` is for prototypes only.
- **Apple (iOS/macOS 26)**: CryptoKit adds ML-KEM-768/1024 and ML-DSA-65/87. URLSession and Network.framework use hybrid PQ TLS by default.
- **BoringSSL / AWS-LC**: hybrid KEM and ML-DSA.
- **OpenSSH 10.0+**: `mlkem768x25519-sha256` is the default KEX (9.0 made `sntrup761x25519-sha512` the default). Host and user keys are still classical, since OpenSSH has no PQ signature keys yet. Waive `ssh-ed25519` host keys with an expiry instead of removing them.
- **Servers and proxies**: Caddy 2.10+ has the hybrid default. NGINX and HAProxy get it when built on OpenSSL 3.5+. Traefik 3.4.2+ / 2.11.26+ per Cloudflare's support matrix.
- **Browsers**: current Chrome/Edge, Firefox and Safari 26 do hybrid key agreement. No browser does ML-DSA web PKI yet; Chrome is pursuing Merkle Tree Certificates.
- **Cloud**: AWS ALB/NLB PQ policies such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (plus `-FIPS-PQ-` variants, and CNSA 2.0 policies using ML-KEM-1024). AWS KMS has ML-DSA key specs `ML_DSA_44/65/87`.

## Ecosystem recipes
**NGINX**
```nginx
ssl_protocols TLSv1.2 TLSv1.3;           # TLS 1.3 must be allowed; drop 1.2 when clients allow
ssl_ecdh_curve X25519MLKEM768:X25519;     # needs NGINX built on OpenSSL 3.5+
```

**Apache httpd**: `SSLProtocol -all +TLSv1.2 +TLSv1.3` and `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519`.

**HAProxy**: `ssl-default-bind-curves X25519MLKEM768:X25519` and `ssl-min-ver TLSv1.2` (no `ssl-max-ver TLSv1.2`).

**Go**: delete `CurvePreferences`. If you must keep it, list `tls.X25519MLKEM768` first. Remove `MaxVersion: tls.VersionTLS12`. Set `MinVersion: tls.VersionTLS13` where every peer allows it.

**Node.js**: upgrade the runtime (Docker `FROM node:24`, `.nvmrc`, `engines`). Remove `ecdhCurve` pins, or set `ecdhCurve: 'X25519MLKEM768:X25519'`. Remove `maxVersion: 'TLSv1.2'` and `secureProtocol: 'TLSv1_2_method'`.

**Java**: remove `SSLContext.getInstance("TLSv1.2")` and `setProtocols({"TLSv1.2"})` pins. Use `getInstance("TLS")` with JDK 27+, or Bouncy Castle JSSE, for hybrid groups.

**.NET**: do not pin `SslProtocols.Tls12`. Leave it as `None` (OS default) or include `Tls13`.

**Python**: do not cap `maximum_version` at `TLSVersion.TLSv1_2`. Use `ssl.create_default_context()`.

**OpenSSL config** (`openssl.cnf`): `MinProtocol = TLSv1.2`, no `MaxProtocol = TLSv1.2`, and `Groups = X25519MLKEM768:X25519`.

**SSH** (`sshd_config` / `ssh_config`): `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256`. The classical entries on that line are fallbacks and are not reported.

**Containers and toolchains** (`runtime-no-pq`): bump the base image or version file. For example, `node:18` becomes `node:24`, `golang:1.22` becomes `golang:1.26`, and `eclipse-temurin:21` becomes `eclipse-temurin:27` (or add Bouncy Castle JSSE). Then rebuild and run the tests.

**AWS load balancers** (`cloud-tls-policy`): set `ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"`, or the `-FIPS-PQ-` variant. Legacy policies such as `ELBSecurityPolicy-2016-08` cannot negotiate PQ key exchange.

**Cloudflare origin**: Automatic key exchange already prefers X25519MLKEM768 to the origin. Check the origin with `bssl client -connect <origin>:443 -curves X25519MLKEM768`; the output should show `ECDHE curve: X25519MLKEM768`. Don't set the "Post-quantum hybrid" compliance requirement until the origin supports it, or requests fail with error 525. Origins that can't upgrade can sit behind Cloudflare Tunnel.

**Crypto-agility pattern**: route every sign/verify/encrypt call through one module that takes the algorithm from config, and tag stored ciphertexts and signatures with an algorithm id. Then migration becomes a config change plus re-encrypt/re-sign jobs.

**Committed private keys**: rotate and revoke first. Then purge them from history with `git filter-repo` or BFG, and add the patterns to `.gitignore`. A key that was committed is compromised whatever algorithm it uses. Self-signed test fixtures that never protected anything real can be waived by path instead.

**Committed certificates and public keys**: the scanner parses PEM `CERTIFICATE` and `PUBLIC KEY` blocks and reports the key algorithm. Re-issue from the CA as ML-DSA or composite once relying parties can verify it. Until then, waive with an expiry tied to the CA's roadmap.

## TLS cipher lists
`ssl_ciphers` (nginx), `SSLCipherSuite` (Apache), OpenSSL `-cipher` strings such as `ECDHE-RSA-AES128-GCM-SHA256`, and Go `CipherSuites` apply only to TLS ≤ 1.2, and never decide the TLS 1.3 key exchange. The scanner ignores the `ECDHE`/`RSA` parts of suite names and reports only broken ciphers inside them (3DES, RC4, DES). It reports TLS configs that *cap* or *pin* the version at ≤ 1.2 (`tls13-disabled`), because those can never negotiate a PQ group. Key agreement is set by the groups or curves directive (`ssl_ecdh_curve X25519MLKEM768:X25519`). Configure TLS 1.3 suites separately: in nginx with `ssl_conf_command Ciphersuites …`, in Apache with `SSLCipherSuite TLSv1.3 …`.

## Triage: what is usually a false positive
- **Test vectors, fixtures, examples, docs.** Findings under these paths are tagged `test/example` and ordered after code tasks. Confirm, then waive by path: `{ "rule": "*", "path": "test/fixtures/**", "reason": "…" }`.
- **Protocol-mandated hashes.** WebSocket `Sec-WebSocket-Accept` (SHA-1), git object ids, HTTP `Content-MD5`, and S3 ETags are not security uses. Waive the line with `match`: `{ "rule": "weak-hash", "path": "src/ws.js", "match": "createHash('sha1')", "reason": "RFC 6455 mandates SHA-1" }`.
- **Interop-only verification.** Code that verifies third-party classical signatures, such as Apple Pay, OIDC providers' RS256 JWKS, or WebAuthn ES256, can't move until the third party does. Waive it with an `expires` date and keep it behind the agile resolver.
