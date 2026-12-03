---
name: pqc-audit
description: Audit a repository for quantum-vulnerable cryptography (RSA, DSA, DH, ECDH/ECDSA/EdDSA, X25519, classical JWT algs, TLS capped at 1.2, legacy TLS/cloud TLS policies, runtimes without default hybrid TLS, pre-standard Kyber/Dilithium, non-hybrid ML-KEM, SHA-1/MD5, AES-128, committed private keys and classical certificates), write an audit report and a prioritized remediation task list, then run validators that prove each task is fixed. Use for "post-quantum audit", "PQC readiness", "quantum-safe migration", "find RSA/ECC in this repo", "migrate to ML-KEM/ML-DSA", or "check whether the PQC fixes are done".
---

# PQC Audit → Tasks → Validators

A deterministic scanner finds the facts. You judge exposure, fix code, and prove each fix with the validator. Never mark a task done yourself: only `validate` ticks boxes.

The script is zero-dependency Node.js 18+ and sits next to this file:

```bash
PQC="<this-skill-dir>/scripts/pqc.mjs"   # absolute path; invoke as: node "$PQC" <cmd>  (works in bash and zsh)
node "$PQC" scan     [repo=.] [--out pqc-audit]                # baseline: report.md, tasks.md, findings.json
node "$PQC" validate [repo=.] [--out pqc-audit] [--task T-003] # exit 0 = pass, 1 = open/new findings, 2 = usage error
```

Run it from the repo root. Results go to `pqc-audit/`. Re-running `scan` resets the baseline and renumbers tasks, so run it once, then use `validate` from then on. The scanner respects `.gitignore` and skips the skill's own folder (only when installed inside the repo), the output folder, `node_modules`, `vendor`, `dist`, lockfiles and binaries.

What the scanner already filters, so you don't have to:
- Comment-only lines.
- Disabled algorithms (`!MD5`, `-TLSv1`, `no-tlsv11`, `disabledAlgorithms=`).
- The classical parts of TLS ≤ 1.2 cipher-suite names.
- Hybrid groups with their classical fallbacks.
- SSH key file names (`id_rsa`).
- PEM armor without a real key body (regexes, templates, redaction tests).

It parses committed certificates and PEM public keys to report their key algorithm. Every finding carries a `scope`: `code`, or `test` for tests, fixtures, examples and docs.

## Workflow

### 1. Audit
1. Run `node "$PQC" scan`. Read `pqc-audit/report.md` and `pqc-audit/findings.json`.
2. Check the scan covered the repo. The `Coverage` section of `report.md` lists files scanned and anything skipped (files over 1 MB, minified lines). If the count is surprisingly low, you're in the wrong directory.
3. Triage every task by opening the cited lines. The scanner matches patterns line by line. Classify each task:
   - **real**: live crypto use.
   - **false positive**: a doc, test vector, protocol-mandated hash (WebSocket SHA-1, ETag MD5), or unrelated identifier. Waive it (see below); do not edit code to dodge the regex. `test/example`-scope tasks are usually waived by path in one entry.
   - **external constraint**: a peer, HSM, CA, browser, or protocol can't yet do PQ. Plan a hybrid approach or waive it with an expiry date.
4. Search for what a line scanner misses, and add those findings to the assessment:
   - Algorithms chosen at runtime from config or env, such as `alg: process.env.JWT_ALG` or a `KEY_TYPE` setting. Grep for the config keys that feed the crypto calls.
   - Crypto wrapped by a local helper: find the helper once, then check its callers.
   - Crypto in dependencies, KMS/HSM, CA and load balancers outside the repo.
5. Fill in the `## Analyst assessment` section of `report.md`:
   - Which data and traffic is exposed to harvest-now-decrypt-later (long-lived secrets, key exchange on the wire).
   - What is signature-only exposure (urgent before a cryptographically relevant quantum computer, but not retroactive).
   - The dependency and runtime upgrades needed (see `references/remediation.md`).
   - The recommended order of work.

### 2. Plan
`tasks.md` is the plan. There is one task per (rule, file), and each carries severity, locations, the fix, and its validator command. Fix in this order:
1. **critical**: committed private keys. Rotate the key first, then remove it from the repo and from git history.
2. **high**: key exchange and encryption (RSA, DH, ECDH, X25519, EC curves), TLS capped or pinned at ≤ 1.2, legacy cloud TLS policies, and broken ciphers. These are harvest-now-decrypt-later exposure today.
3. **medium**: signatures, JWT algorithms, SSL/TLS 1.0/1.1, SHA-1/MD5, pre-standard Kyber/Dilithium/SPHINCS+, runtimes without default hybrid TLS, classical-only crypto libraries.
4. **low**: AES-128 → AES-256, and pure ML-KEM TLS groups → hybrid.

Within a severity, `code` tasks come before `test/example` tasks.

You may add notes under a task in `tasks.md`. Validation keeps them; it only toggles the `[ ]`/`[x]` boxes.

### 3. Fix
To have the tasks worked through automatically, use the sibling **`pqc-fix`** skill. It runs the fix → test → validate loop for every task, and blocks the ones that need a human decision. To fix by hand instead:

Apply the fix guidance in `tasks.md`, plus the per-ecosystem recipes in `references/remediation.md`. Principles:
- Read the "Why now" section of `references/remediation.md` before recommending targets. New quantum algorithms against module lattices are asymptotic only, not practical against ML-KEM/ML-DSA parameters, but they make three things non-negotiable: hybrid constructions, crypto-agility, and SLH-DSA for long-lived roots.
- Prefer **hybrid** constructions (X25519MLKEM768 for TLS; X25519+ML-KEM-768 for app-level KEM; dual classical+ML-DSA signatures while verifiers catch up).
- Put the algorithm behind one sign/verify/encapsulate abstraction for crypto-agility, instead of swapping call sites one by one.
- Upgrading runtimes is often the whole fix for TLS: OpenSSL 3.5+, Go 1.24+, Node 22.20+/24.5+ and Java 27+ negotiate X25519MLKEM768 by default. App-level ML-DSA/ML-KEM APIs need newer versions than TLS does (for example Node 24.6/24.7); see `references/remediation.md`.
- Keep the build and tests green. Run the project's own test suite after each fix.

### 4. Validate
- After each fix, run `node "$PQC" validate --task T-00N`. It must report `fixed` or `waived`.
- When finished, run `node "$PQC" validate`. It writes `pqc-audit/validation.md`, ticks the boxes in `tasks.md`, and exits non-zero if any task is still open or any **new** finding has appeared (a regression or new classical crypto). An expired waiver stops applying, so the findings it covered count as open again; `validate` warns about it.
- Report the actual validator output to the user. If it fails, say so and list what is open.
- CI gate: commit `pqc-audit/findings.json` as the baseline and run `node path/to/pqc.mjs validate` in CI.
- If the scanner was upgraded after the baseline was written, `validate` prints a rules-version note. "New" findings may then be existing crypto that is newly detectable, not regressions. Review them, then re-run `scan` to re-baseline.
- `validate` exits 2, never 0, if it finds no scannable files while the baseline has tasks. That points to the wrong directory.

## Waivers
Create `.pqc-waivers.json` at the repo root for false positives and accepted risk. Every waiver must give a reason, and accepted risk must also carry an expiry date:

```json
[
  { "rule": "rsa", "path": "test/vectors/**", "reason": "Known-answer test vectors, not live crypto" },
  { "rule": "ecdsa", "path": "src/apple_pay.ts", "reason": "Apple Pay mandates ECDSA P-256; revisit when PQ is offered", "expires": "2027-12-31" },
  { "rule": "weak-hash", "path": "src/ws.js", "match": "createHash('sha1')", "reason": "RFC 6455 Sec-WebSocket-Accept mandates SHA-1" }
]
```

`rule` is a rule id or `*`. `path` is a glob relative to the repo root (`*`, `**`, `?`). The optional `match` limits the waiver to lines containing that substring, so other uses in the same file stay open. Expired waivers stop applying.

## Rule ids
`private-key` · `rsa` · `dh` · `ecdh` · `x25519` · `ec-curve` · `ecdsa` · `eddsa` · `dsa` · `jwt-classical` · `kyber-draft` · `pq-draft` · `pq-nonhybrid` · `tls13-disabled` · `legacy-tls` · `cloud-tls-policy` · `runtime-no-pq` · `legacy-cipher` · `weak-hash` · `aes-128` · `classical-crypto-lib`

## Limits
- Line-based pattern scanning cannot follow data flow. An algorithm name passed through variables, config or a wrapper is found only where the literal appears. It also cannot see crypto hidden behind indirection, in binary dependencies, in vendored dependencies, or in infrastructure outside the repo (load balancers, KMS, HSMs, CAs). Say so in the assessment, and list what must be checked out-of-band. For example, check an origin with `bssl client -connect host:443 -curves X25519MLKEM768`.
- A passing validator means the classical patterns are gone. Whether the replacement is correct still depends on the project's tests and an interop check against real peers.
