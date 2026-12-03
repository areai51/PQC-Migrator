# PQC remediation recipes

Sources:
- Anthropic formal-math lattices papers (2026): https://github.com/anthropics/formal-math/tree/main/lattices
- NIST FIPS 203/204/205 and NIST IR 8547.
- Cloudflare PQC docs: https://developers.cloudflare.com/ssl/post-quantum-cryptography/ (support matrix dated 2026-06-24).
- ONCD/NSA/CISA joint statement, 2026-12-02: https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities

Verify these versions against current upstream docs before relying on them.

## Why now
- **Harvest-now, decrypt-later.** Recorded traffic protected by RSA/ECDH/X25519 key exchange becomes readable once a cryptographically relevant quantum computer exists. Key agreement must migrate first.
- **Signatures** protect live systems after Q-Day. They are not retroactive, but roots, firmware and long-lived certificates have long lead times.
- **Compressed timelines.** The 2026-12-02 joint statement says frontier SI models have produced disclosed discoveries that "impact the security of some cryptography currently in use". Its current assessment is that this is "not an immediate and widespread threat". It points to EO 14412 ("Securing the Nation Against Advanced Cryptographic Attacks") to accelerate post-quantum readiness. Treat migration as urgent, and design for crypto-agility so a further algorithm swap is cheap.
- **Lattice cryptanalysis (2026).** Anthropic's formal-math `lattices` papers, formalized in Lean 4 (https://github.com/anthropics/formal-math/tree/main/lattices), give *quasi-polynomial-time quantum algorithms* for module lattices over power-of-two cyclotomic rings. They solve random search Module-LWE (the problem underlying ML-KEM and ML-DSA) for suitable polynomial moduli, and they find NTRU keys of norm below √q (the setting of FN-DSA/Falcon). In the paper's own words, the algorithms "are galactic … not practical for the parameter sets of ML-KEM and ML-DSA". **ML-KEM and ML-DSA remain the right migration targets**, but the asymptotic security margin of structured lattices is now in question. This repo takes three consequences from that:
  1. **Hybrid, not pure.** Keep a classical component in key exchange (X25519MLKEM768) and in signatures during the transition. If ML-KEM is weakened, the session stays as strong as X25519. This is the reason Cloudflare gives for running hybrid only. The `pq-nonhybrid` rule flags pure ML-KEM TLS groups.
  2. **Algorithm diversity for long-lived trust.** For roots, firmware and code-signing keys that must last decades, prefer SLH-DSA (FIPS 205, hash-based, with no lattice assumption) over ML-DSA or FN-DSA. Keep HQC (the code-based KEM NIST selected in 2025) in mind as a non-lattice backup KEM once standardized.
  3. **Crypto-agility is mandatory, not optional.** Put every algorithm behind one abstraction and tag stored data with an algorithm id, so moving from ML-KEM to another KEM, or to larger parameters (ML-KEM-1024 / ML-DSA-87), is a config change plus a re-key job.
  - Papers 2–4 in that folder are reductions (search SVP → SIS/LWE, a converse of the dual attack, PKE from GapSVP classically). They strengthen the worst-case foundations of plain LWE and do not change the remediation above.
- **NIST IR 8547** deprecates 112-bit RSA/ECC by 2030 and disallows quantum-vulnerable public-key algorithms by 2035.

## Target algorithms
| Use | Replace | With |
|---|---|---|
| TLS key exchange | ECDHE/X25519/DHE, `X25519Kyber768Draft00` (0x6399), pure `MLKEM768` | TLS 1.3 + hybrid `X25519MLKEM768` (0x11ec) |
| App-level KEM / encryption | RSA-OAEP, ECIES, DH | Hybrid X25519 + ML-KEM-768 (FIPS 203) → HKDF → AES-256-GCM |
| Signatures | RSA, ECDSA, Ed25519, DSA | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205, non-lattice) for roots/firmware/code signing; dual-sign during transition |
| JWT/JOSE | RS*/PS*/ES*/EdDSA | Keep classical only behind an agile key resolver; adopt ML-DSA JOSE (IETF draft) when the library supports it; for internal tokens, HMAC-SHA-256/384 or ML-DSA |
| Symmetric | AES-128, 3DES, RC4, Blowfish | AES-256-GCM or ChaCha20-Poly1305 |
| Hash | MD5, SHA-1 | SHA-256/384, SHA-3 |

## Runtime/library support (X25519MLKEM768 on by default)
- **OpenSSL 3.5.0+**: hybrid KEM default. ML-DSA from 3.5.0. `SecP256r1MLKEM768` from 3.6.0.
- **Go 1.24+**: `crypto/tls` default. `crypto/mlkem` is in the standard library. Use CIRCL ≥1.5.0 for ML-DSA until it lands in the stdlib.
- **Node.js 22.20.0+ / 24.5.0+** (OpenSSL 3.5): TLS default. ML-DSA and ML-KEM via `crypto.generateKeyPairSync('ml-dsa-65' | 'ml-kem-768')` on 24.5+.
- **Java 27+** (JEP 527): TLS hybrid default. ML-KEM/ML-DSA in JCA since JDK 24 (JEP 496/497).
- **Rust rustls 0.23.27+**: default. Use the `aws-lc-rs` provider.
- **Python**: links whatever OpenSSL it was built against (3.5+ needed). Use `cryptography` ≥ the release that exposes ML-KEM/ML-DSA, or `liboqs-python` for prototypes (OQS is not for production).
- **BoringSSL / AWS-LC**: hybrid KEM and ML-DSA.
- **Servers**: Caddy 2.10+, Traefik 3.4.2+/2.11.26+, NGINX built on OpenSSL 3.5+.
- **Browsers**: Chrome/Edge 131+, Firefox 132+, Safari 26+ do key agreement only. No browser does ML-DSA web PKI; Chrome is pursuing Merkle Tree Certificates.

## Ecosystem recipes
**NGINX**
```nginx
ssl_protocols TLSv1.3;            # keep TLSv1.2 only if legacy clients require it
ssl_ecdh_curve X25519MLKEM768:X25519;
```

**Go**: delete `CurvePreferences`. If you must keep it, list `tls.X25519MLKEM768` first. Set `MinVersion: tls.VersionTLS13`.

**Node.js**: upgrade the runtime. Remove `ecdhCurve` pins, or set `ecdhCurve: 'X25519MLKEM768:X25519'`. Set `minVersion: 'TLSv1.3'`.

**Cloudflare origin**: Automatic key exchange already prefers X25519MLKEM768. Check with `bssl client -connect <origin>:443 -curves X25519MLKEM768`. Don't enable the strict "Post-quantum hybrid" requirement until the origin supports it, or requests fail with error 525. Origins that can't upgrade can sit behind Cloudflare Tunnel.

**Crypto-agility pattern**: route every sign/verify/encrypt call through one module that takes the algorithm from config, and tag stored ciphertexts and signatures with an algorithm id. Then migration becomes a config change plus re-encrypt/re-sign jobs.

**Committed private keys**: rotate and revoke first. Then purge them from history with `git filter-repo` or BFG, and add the patterns to `.gitignore`. A key that was committed is compromised no matter which algorithm it uses.

## TLS cipher lists
`ssl_ciphers` (nginx), `SSLCipherSuite` (Apache), and OpenSSL `-cipher` strings such as `ECDHE-RSA-AES128-GCM-SHA256` apply only to TLS ≤ 1.2. When you move a server to TLS 1.3 only, remove them or leave them unused. Configure TLS 1.3 suites separately: in nginx with `ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;`, in Apache with `SSLCipherSuite TLSv1.3 …`. Key agreement is set by the groups or curves directive (`ssl_ecdh_curve X25519MLKEM768:X25519`), not by the cipher list.
