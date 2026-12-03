# pqc-audit

An agent skill that audits a repository for post-quantum cryptography risk. It finds RSA, DSA, DH, ECDH, ECDSA, EdDSA and X25519; classical JWT algorithms; pre-TLS-1.3 settings; obsolete Kyber drafts; non-hybrid ML-KEM; SHA-1/MD5; AES-128; and committed private keys. It writes an **audit report** and a prioritized **task list**, then works through the tasks (**`pqc-fix`**) and runs **validators** that prove each task is fixed.

It works with **Claude Code** (as a plugin), **pi** (as a package), and any agent that reads the [Agent Skills](https://agentskills.io) `SKILL.md` format, such as Codex, Cursor, Gemini CLI and OpenCode. The scanner and validator are a single zero-dependency Node 18+ script, so the results are deterministic whichever agent drives it.

## Install

**skills.sh (any supported agent)**
```bash
npx skills add areai51/PQC-Migrator
# or: npx skills add https://github.com/areai51/PQC-Migrator
```
This installs the `pqc-audit` and `pqc-fix` skills and configures them for your agent. The skills.sh CLI is documented at [skills.sh/docs/cli](https://skills.sh/docs/cli).

**Claude Code (plugin)**
```bash
/plugin marketplace add areai51/PQC-Migrator
/plugin install pqc-audit@pqc-audit
# then: /pqc-audit:pqc-audit   (audit + tasks)
#       /pqc-audit:pqc-fix     (work through tasks until the validator passes)
```
To update later, run `/plugin marketplace update pqc-audit`.

**pi**
```bash
pi install https://github.com/areai51/PQC-Migrator    # package.json declares "pi": { "skills": ["./skills"] }
# then: /skill:pqc-audit, /skill:pqc-fix   or ask in natural language
```

**Other agents (manual)**: clone the repo and copy **both** `skills/pqc-audit/` and `skills/pqc-fix/`, as sibling folders, into the agent's skills directory (e.g. `~/.codex/skills/`, `.cursor/skills/`, `~/.agents/skills/`), or point the agent at `skills/pqc-audit/SKILL.md`.

```bash
git clone https://github.com/areai51/PQC-Migrator.git
```

**No agent / CI**
```bash
node skills/pqc-audit/scripts/pqc.mjs scan /path/to/repo
node skills/pqc-audit/scripts/pqc.mjs validate /path/to/repo   # exit 0 pass · 1 open/new findings · 2 usage error
```

## What you get

`scan` writes `pqc-audit/` in the target repo:

| File | Contents |
|---|---|
| `report.md` | Severity summary, crypto inventory, an analyst assessment (the agent fills this in), findings and references |
| `tasks.md` | One checkbox task per (rule, file), with locations, fix guidance and the validator command |
| `findings.json` | Machine-readable baseline that `validate` compares against |

`validate` re-scans the repo and checks each task against that baseline. A task is `fixed`, `waived` or `open`. Any finding that is not in the baseline is reported as a regression. The command ticks the boxes in `tasks.md`, keeping any notes the agent added, and writes `validation.md`. Use `--task T-003` to check a single task.

The severities rank quantum exposure:
- **critical**: committed private keys.
- **high**: Shor-breakable key exchange and encryption, which are exposed to harvest-now-decrypt-later today; TLS configs capped at ≤ 1.2 or legacy cloud TLS policies, which can never negotiate a PQ key exchange; and broken ciphers.
- **medium**: classical signatures, SSL/TLS 1.0/1.1, weak hashes, pre-standard Kyber/Dilithium/SPHINCS+, and runtimes too old for default hybrid TLS.
- **low**: AES-128 and non-hybrid ML-KEM.

Each finding is also tagged with a scope: `code`, or `test/example` for tests, fixtures, examples and docs. Code tasks come first within each severity.

### What it detects
- Usage across JS/TS, Python, Go, Java/Kotlin, C#, C/C++, PHP, Ruby, Swift and Rust: key generation, encryption, signing and key agreement.
- Config files: nginx, Apache, HAProxy, Caddy, Envoy, OpenSSL, SSH, Kubernetes ingress, Terraform (KMS, Key Vault, ELB policies) and Java security properties.
- The key algorithm inside committed X.509 certificates and PEM public keys, which the scanner parses.
- Committed private keys, only when the PEM armor wraps a real key body, so regexes, templates and redaction fixtures don't count.
- Runtime versions in Dockerfiles, `.nvmrc`, `.go-version` and `.tool-versions` that predate default hybrid TLS.

### What it skips
- Comment-only lines.
- Lines that disable an algorithm (`!MD5`, `-TLSv1`, `no-tlsv11`, `disabledAlgorithms=`).
- The classical parts of TLS ≤ 1.2 cipher-suite names.
- Hybrid groups with their classical fallbacks (`X25519MLKEM768:X25519`, `mlkem768x25519-sha256,curve25519-sha256`).
- SSH key file names (`id_rsa`).

A labeled corpus in `test/corpus.mjs` covers every rule, with true and false cases per ecosystem. `npm test` runs it.

`pqc-fix` takes the open tasks in severity order. For each one it applies the fix, runs the project's tests and `validate --task`, and retries up to 3 times. It blocks, with a note in `tasks.md`, anything that needs a human decision: committed keys, new dependencies, breaking changes for external peers, accepted-risk waivers. It finishes with a full `validate`. You can limit it with `--task T-003` or `--severity critical,high`.

False positives and accepted risk go in `.pqc-waivers.json`. Each waiver needs a reason and may carry an expiry date and a `match` substring that limits it to specific lines; see `skills/pqc-audit/SKILL.md`.

## Remediation basis

`skills/pqc-audit/references/remediation.md` maps each finding to its fix:
- ML-KEM (FIPS 203), with the hybrid `X25519MLKEM768` for TLS.
- ML-DSA (FIPS 204), and SLH-DSA (FIPS 205) for long-lived roots.
- Runtime versions that enable hybrid key exchange by default (OpenSSL 3.5, Go 1.24/1.26, Node 22.20/24.5, with ML-DSA/ML-KEM APIs from Node 24.6/24.7, JDK 24/27, .NET 10, pyca/cryptography 48, OpenSSH 10).
- Per-ecosystem recipes.

Sources:
- [Cloudflare PQC docs](https://developers.cloudflare.com/ssl/post-quantum-cryptography/).
- The [ONCD/NSA/CISA joint statement of 2026-12-02](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities).
- The [formal-math lattices papers](https://github.com/anthropics/formal-math/tree/main/lattices). These give quasi-polynomial quantum algorithms for module lattices. The algorithms are galactic, "not practical for the parameter sets of ML-KEM and ML-DSA", but they are why this skill insists on hybrids, crypto-agility, and non-lattice SLH-DSA for long-lived trust anchors.

## Limits

This is a line-oriented pattern scanner, not a data-flow analyzer. It cannot see crypto behind indirection, in binary dependencies, or in infrastructure outside the repo: load balancers, KMS, HSMs, CAs. The skill tells the agent to call those out. A passing validator means the classical patterns are gone; whether the replacement is correct still depends on your tests and on interop with real peers.

## Development

```bash
npm test   # node --test: fixtures in test/fixtures/{vuln,clean}
```

The previous Gemini-based auto-fix CLI is preserved in `pqc-migration-agent.zip`.

## License

MIT. See [LICENSE](LICENSE).
