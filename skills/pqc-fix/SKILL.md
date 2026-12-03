---
name: pqc-fix
description: Work through the post-quantum remediation tasks produced by pqc-audit (pqc-audit/tasks.md). Fix each open task in severity order, prove it with the project's tests and the pqc validator, block the ones that need a human decision, and finish with a full validation report. Use for "fix the PQC tasks", "complete the post-quantum migration tasks", "work through tasks.md", "/pqc-fix", or after a pqc-audit run.
---

# PQC Fix Loop

This skill completes the tasks in `pqc-audit/tasks.md`. A task is done **only** when the validator says so. You never tick boxes yourself; `validate` does that.

## Inputs
Optional arguments come from the user's request:
- `--task T-003[,T-007]`: only these tasks.
- `--severity critical,high`: only these severities. The default is all.
- `--max-attempts N`: tries per task before blocking it. The default is 3.

## Setup
1. **Find the validator.** This skill ships with its sibling `pqc-audit` skill:
   ```bash
   PQC="<this-skill-dir>/../pqc-audit/scripts/pqc.mjs"   # absolute path; invoke as: node "$PQC" <cmd>  (works in bash and zsh)
   ```
   If that path doesn't exist, the plugin was installed partially. Stop and tell the user to install the whole `pqc-audit` plugin or package.
2. **Get the baseline.** If `pqc-audit/findings.json` doesn't exist, run `node "$PQC" scan` once. Then triage it as the `pqc-audit` skill describes, and fill in the report's analyst assessment.
   - **Never re-run `scan` during the fix loop.** It overwrites the baseline, renumbers the tasks and discards your notes. Use `validate` only.
3. **Find the project's test command.** Look at `package.json` scripts, `Makefile`, `go test ./...`, `pytest`, `cargo test`, `mvn`/`gradle`, and CI config. Run it once now and record the result. Tests that already fail before any fix are pre-existing: note them, and don't count them against a task. If the project has **no tests**, say so in the final report. For each fix, run the cheapest real check for that language instead: `node --check`, `python -m py_compile`, `go vet`, `nginx -t`/`openssl` config parse where available, or a type-check. Never claim the change was test-verified.
4. **Check the working tree.** In a git repo, run `git status`. If there are uncommitted changes that aren't yours, ask before editing. Don't commit unless the user asks.
5. Run `node "$PQC" validate` to get the current open list.

## Loop
Take open tasks in `tasks.md` order (critical → high → medium → low), within the requested filter. For each task:

1. **Read** the task's locations, its `Fix` line, and the matching recipe in `../pqc-audit/references/remediation.md`. Open the code and understand what the crypto is *for*: transport, storage, tokens, signatures, or checksums.
2. **Classify** the task:
   - **False positive.** A comment, docs, a test vector, a non-security checksum, or an unrelated identifier. Add a waiver to `.pqc-waivers.json` with a specific reason. Don't contort code to dodge the regex.
   - **Needs a human decision.** Mark it blocked (step 6) instead of changing it. This applies to:
     - Committed private keys. Rotating the key and rewriting git history are destructive and outward-facing. Block every task on that key file together.
     - A new dependency, or a major runtime or toolchain upgrade.
     - A wire- or format-breaking change for external peers (other services, mobile clients, partners, HSM/KMS/CA, browsers) where you can't keep the old path working at the same time.
     - Accepted-risk waivers. These need the user's approval and an `expires` date.
   - **Fixable.** Everything else.
3. **Fix** the task with the smallest correct change that matches the project's style:
   - Prefer **hybrid** constructions: TLS groups like `X25519MLKEM768:X25519`; a hybrid X25519 + ML-KEM-768 KEM; dual classical + ML-DSA signatures during a transition.
   - Keep compatibility. Verify old *and* new formats, and issue the new one. Tag stored ciphertexts and signatures with an algorithm id.
   - Route crypto through one module where the repo already has one, or where several tasks touch the same concern. Don't patch call sites one by one.
   - For long-lived roots, firmware and code signing, use SLH-DSA. Don't deploy ML-KEM alone.
   - Use only crypto APIs that exist in the project's pinned runtime and library versions. If the fix needs a newer one, block the task (see step 2). If nothing is pinned (no manifest, lockfile, `engines`, or toolchain file), target the installed runtime, and write the minimum version the fix needs as a note under the task (`  - REQUIRES: Node >= 24.5`). Also list it in the final report.
4. **Prove** the fix:
   ```bash
   <project test command>
   node "$PQC" validate --task T-00N
   ```
   Both must pass. Pre-existing test failures from Setup step 3 are excluded. If either fails, read the output, adjust, and retry, up to `--max-attempts`. If a fix breaks other tests, revert it before retrying.
5. **Continue.** One fix often resolves several tasks in the same file, and `validate` ticks them all.
6. **Block.** If you run out of attempts or the task needs a decision, revert any partial change. Then add a note line under the task in `tasks.md`. `validate` keeps these notes.
   ```
     - BLOCKED (pqc-fix): <why, what decision or upgrade is needed, what you tried>
   ```

Don't stop the loop because one task is blocked. Move on to the next one.

## Finish
1. Run the full test suite and `node "$PQC" validate`. Validation fails if a task is still open, a **new** finding has appeared (a regression the fixes introduced), or a waiver has expired. Fix any new findings before reporting.
2. Report to the user, quoting the real validator summary line:
   - Fixed, waived, blocked and still-open counts.
   - Each blocked task, with the decision it needs.
   - The test results compared with the baseline from Setup step 3.
   - Anything that can't be verified from inside the repo, such as an origin's TLS group (`bssl client -connect host:443 -curves X25519MLKEM768`), KMS/HSM keys, or peer interop.
3. If validation still fails, say so plainly. Never describe a failing run as done.
