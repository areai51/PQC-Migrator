---
name: pqc-audit
description: Audit a repository for quantum-vulnerable cryptography (RSA, DSA, DH, ECDH/ECDSA/EdDSA, X25519, classical JWT algs, pre-TLS-1.3, obsolete Kyber drafts, non-hybrid ML-KEM, SHA-1/MD5, AES-128, committed private keys), write an audit report and a prioritized remediation task list, then run validators that prove each task is fixed. Use for "post-quantum audit", "PQC readiness", "quantum-safe migration", "find RSA/ECC in this repo", "migrate to ML-KEM/ML-DSA", or "check whether the PQC fixes are done".
---

# PQC Audit → Tasks → Validators

A deterministic scanner finds the facts. You judge exposure, fix code, and prove each fix with the validator. Never mark a task done yourself: only `validate` ticks boxes.

The script is zero-dependency Node.js 18+ and sits next to this file:

```bash
PQC="<this-skill-dir>/scripts/pqc.mjs"   # absolute path; invoke as: node "$PQC" <cmd>  (works in bash and zsh)
node "$PQC" scan     [repo=.] [--out pqc-audit]                # baseline: report.md, tasks.md, findings.json
node "$PQC" validate [repo=.] [--out pqc-audit] [--task T-003] # exit 0 = pass, 1 = open/new findings, 2 = usage error
```

Run it from the repo root. Results go to `pqc-audit/`. Re-running `scan` resets the baseline and renumbers tasks, so run it once, then use `validate` from then on. The scanner skips the skill's own folder and the output folder, along with `node_modules`, `vendor`, `dist`, lockfiles and binaries.

## Workflow

### 1. Audit
1. Run `node "$PQC" scan`. Read `pqc-audit/report.md` and `pqc-audit/findings.json`.
2. Triage every task by opening the cited lines. The scanner matches patterns, so it is noisy by design. Classify each task:
   - **real**: live crypto use.
   - **false positive**: a comment, doc, test vector, or unrelated identifier. Waive it (see below); do not edit code to dodge the regex.
   - **external constraint**: a peer, HSM, CA, browser, or protocol can't yet do PQ. Plan a hybrid approach or waive it with an expiry date.
3. Fill in the `## Analyst assessment` section of `report.md`:
   - Which data and traffic is exposed to harvest-now-decrypt-later (long-lived secrets, key exchange on the wire).
   - What is signature-only exposure (urgent before a cryptographically relevant quantum computer, but not retroactive).
   - The dependency and runtime upgrades needed (see `references/remediation.md`).
   - The recommended order of work.

### 2. Plan
`tasks.md` is the plan. There is one task per (rule, file), and each carries severity, locations, the fix, and its validator command. Fix in this order:
1. **critical**: committed private keys. Rotate the key first, then remove it from the repo and from git history.
2. **high**: key exchange and encryption (RSA, DH, ECDH, X25519, EC curves) and broken ciphers. These are harvest-now-decrypt-later exposure today.
3. **medium**: signatures, JWT algorithms, pre-TLS-1.3, SHA-1/MD5, `X25519Kyber768Draft00`, classical-only crypto libraries.
4. **low**: AES-128 → AES-256, and pure ML-KEM TLS groups → hybrid.

You may add notes under a task in `tasks.md`. Validation keeps them; it only toggles the `[ ]`/`[x]` boxes.

### 3. Fix
To have the tasks worked through automatically, use the sibling **`pqc-fix`** skill. It runs the fix → test → validate loop for every task, and blocks the ones that need a human decision. To fix by hand instead:

Apply the fix guidance in `tasks.md`, plus the per-ecosystem recipes in `references/remediation.md`. Principles:
- Read the "Why now" section of `references/remediation.md` before recommending targets. New quantum algorithms against module lattices are asymptotic only, not practical against ML-KEM/ML-DSA parameters, but they make three things non-negotiable: hybrid constructions, crypto-agility, and SLH-DSA for long-lived roots.
- Prefer **hybrid** constructions (X25519MLKEM768 for TLS; X25519+ML-KEM-768 for app-level KEM; dual classical+ML-DSA signatures while verifiers catch up).
- Put the algorithm behind one sign/verify/encapsulate abstraction for crypto-agility, instead of swapping call sites one by one.
- Upgrading runtimes is often the whole fix for TLS: OpenSSL 3.5+, Go 1.24+, Node 22.20+/24.5+, rustls 0.23.27+ and Java 27+ negotiate X25519MLKEM768 by default.
- Keep the build and tests green. Run the project's own test suite after each fix.

### 4. Validate
- After each fix, run `node "$PQC" validate --task T-00N`. It must report `fixed` or `waived`.
- When finished, run `node "$PQC" validate`. It writes `pqc-audit/validation.md`, ticks the boxes in `tasks.md`, and exits non-zero if any task is still open, any waiver has expired, or any **new** finding has appeared (a regression or new classical crypto).
- Report the actual validator output to the user. If it fails, say so and list what is open.
- CI gate: commit `pqc-audit/findings.json` as the baseline and run `node path/to/pqc.mjs validate` in CI.

## Waivers
Create `.pqc-waivers.json` at the repo root for false positives and accepted risk. Every waiver must give a reason, and accepted risk must also carry an expiry date:

```json
[
  { "rule": "rsa", "path": "test/vectors/**", "reason": "Known-answer test vectors, not live crypto" },
  { "rule": "ecdsa", "path": "src/apple_pay.ts", "reason": "Apple Pay mandates ECDSA P-256; revisit when PQ is offered", "expires": "2027-12-31" }
]
```

`rule` is a rule id or `*`. `path` is a glob relative to the repo root (`*`, `**`, `?`). Expired waivers stop applying.

## Rule ids
`private-key` · `rsa` · `dh` · `ecdh` · `x25519` · `ec-curve` · `ecdsa` · `eddsa` · `dsa` · `jwt-classical` · `kyber-draft` · `pq-nonhybrid` · `legacy-tls` · `legacy-cipher` · `weak-hash` · `aes-128` · `classical-crypto-lib`

## Limits
- Pattern-based scanning cannot see crypto hidden behind indirection, in binary dependencies, in vendored dependencies, or in infrastructure outside the repo (load balancers, KMS, HSMs, CAs). Say so in the assessment, and list what must be checked out-of-band. For example, check an origin with `bssl client -connect host:443 -curves X25519MLKEM768`.
- A passing validator means the classical patterns are gone. Whether the replacement is correct still depends on the project's tests and an interop check against real peers.
