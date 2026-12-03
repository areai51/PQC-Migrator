#!/usr/bin/env node
// pqc.mjs — zero-dependency post-quantum cryptography audit + validator.
//
//   node pqc.mjs scan     [repo] [--out pqc-audit]   baseline: findings.json, report.md, tasks.md
//   node pqc.mjs validate [repo] [--out pqc-audit] [--task T-001]
//
// validate exits 0 when every task is fixed or waived and no new findings
// appeared, 1 otherwise, 2 on usage/config errors.

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// ---------------------------------------------------------------------------
// Rules. Severity reflects quantum exposure:
//   critical  private key material committed to the repo
//   high      Shor-breakable key exchange / encryption (harvest-now-decrypt-later)
//             and already-broken classical primitives
//   medium    Shor-breakable signatures, pre-TLS-1.3, SHA-1, obsolete PQ drafts
//   low       Grover-weakened symmetric sizes
// ---------------------------------------------------------------------------

const KEM_FIX =
  'Replace with ML-KEM-768 (FIPS 203). For TLS, require TLS 1.3 and prefer the hybrid group X25519MLKEM768 (0x11ec) — ' +
  'it is on by default in OpenSSL 3.5+, Go 1.24+, Node.js 22.20+/24.5+, rustls 0.23.27+, BoringSSL/AWS-LC. ' +
  'For app-level encryption use a hybrid KEM (X25519 + ML-KEM-768) feeding a KDF, then AES-256-GCM. Keep the classical half: do not deploy ML-KEM alone.';
const SIG_FIX =
  'Replace with ML-DSA-65 (FIPS 204); for long-lived roots/firmware prefer SLH-DSA (FIPS 205, hash-based — no lattice assumption). Where peers cannot verify ML-DSA yet, ' +
  'ship a hybrid/dual signature (classical + ML-DSA) and isolate the algorithm behind a single sign/verify abstraction (crypto-agility).';

// A line that configures a standardized hybrid PQ group (e.g. `X25519MLKEM768:X25519`, Go's
// CurvePreferences{tls.X25519MLKEM768, tls.X25519}) is the remediation target: the classical
// groups on it are negotiation fallbacks, so rules marked hybridFallbackOk skip such lines.
const HYBRID_GROUP_RE = /(?:x25519|secp256r1|secp384r1|curvesm2)[-_]?mlkem(?:768|1024)/i;

// PEM armor of a private key belongs to the private-key task alone; other rules (rsa, ec…) would
// only duplicate it with a task that cannot be fixed separately.
const PEM_PRIVATE_ARMOR_RE = /-----(?:BEGIN|END) [A-Z ]*PRIVATE KEY-----/;

const RULES = [
  {
    id: 'private-key', severity: 'critical', category: 'artifact',
    title: 'Private key material committed',
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
    fix: 'Remove the key from the repo (and git history), rotate it, load it from a secret store. Re-issue as ML-DSA/ML-KEM or hybrid where the consumer supports it.',
  },
  {
    id: 'rsa', severity: 'high', category: 'asymmetric',
    title: 'RSA (encryption, key transport, or signatures)',
    re: /\bRSA|\bRsa[A-Z_]|\bRsa\b|\brsa(?![a-z])|ssh-rsa/,
    fix: `RSA is broken by Shor's algorithm. Encryption/key transport: ${KEM_FIX} Signatures: ${SIG_FIX}`,
  },
  {
    id: 'dh', severity: 'high', category: 'key-exchange',
    title: 'Finite-field Diffie-Hellman',
    re: /diffie[_-]?hellman|createDiffieHellman|\bdhparams?\b|\bDHE-|\bDH_[A-Za-z]|\bEVP_PKEY_DH\b/i,
    fix: KEM_FIX,
  },
  {
    id: 'ecdh', hybridFallbackOk: true, severity: 'high', category: 'key-exchange',
    title: 'Elliptic-curve Diffie-Hellman (ECDH/ECDHE)',
    re: /\bECDHE?(?!SA)|\becdhe?(?!sa)|createECDH|\bEcdh/,
    fix: KEM_FIX,
  },
  {
    id: 'x25519', hybridFallbackOk: true, severity: 'high', category: 'key-exchange',
    title: 'X25519 / X448 / Curve25519 key exchange (classical-only)',
    // Hybrid groups (X25519MLKEM768, X25519Kyber768…) are excluded here; Kyber drafts have their own rule.
    re: /\b(?:x25519|x448)(?![-_]?(?:ml-?kem|kyber))|curve25519|crypto_box|crypto_kx|nacl\.box/i,
    fix: KEM_FIX,
  },
  {
    id: 'ec-curve', hybridFallbackOk: true, severity: 'high', category: 'asymmetric',
    title: 'NIST / secp elliptic curve (P-256/384/521, secp256k1)',
    re: /\b(?:secp(?:256|384|521)[rk]1|prime256v1)(?![-_]?(?:ml-?kem))|\bP-?(?:256|384|521)\b(?![-_]?(?:ml-?kem))|\bCurveP(?:256|384|521)\b/i,
    fix: `Elliptic curves are broken by Shor's algorithm. Key agreement: ${KEM_FIX} Signatures: ${SIG_FIX}`,
  },
  {
    id: 'ecdsa', severity: 'medium', category: 'signature',
    title: 'ECDSA signatures',
    re: /\bECDSA|\becdsa|\bEcdsa|ecdsa-sha2-/,
    fix: SIG_FIX,
  },
  {
    id: 'eddsa', severity: 'medium', category: 'signature',
    title: 'EdDSA (Ed25519 / Ed448) signatures',
    re: /\bed(?:25519|448)|\bEdDSA\b|ssh-ed25519/i,
    fix: SIG_FIX,
  },
  {
    id: 'dsa', severity: 'medium', category: 'signature',
    title: 'DSA signatures',
    re: /(?<![A-Za-z0-9_-])(?:DSA|dsa)(?![A-Za-z])|ssh-dss/,
    fix: SIG_FIX,
  },
  {
    id: 'jwt-classical', severity: 'medium', category: 'signature',
    title: 'JWT/JWS/COSE classical signature algorithm (RS*/PS*/ES*/EdDSA)',
    re: /['"`](?:RS|PS|ES)(?:256|384|512)K?['"`]|['"`]EdDSA['"`]/,
    fix: 'JOSE/COSE ML-DSA identifiers are still being standardized. Keep the algorithm in one config point, prefer short token lifetimes, and plan an ML-DSA (or hybrid) switch once your JWT library supports it.',
  },
  {
    id: 'kyber-draft', severity: 'medium', category: 'key-exchange',
    title: 'Obsolete pre-standard Kyber hybrid (X25519Kyber768Draft00 / 0x6399)',
    re: /kyber768draft00|x25519kyber|\b0x6399\b|\bkyber(?:512|768|1024)?\b(?![-_]?ml)/i,
    fix: 'Pre-standard Kyber is obsolete and being removed by clients. Switch to the standardized hybrid group X25519MLKEM768 (0x11ec) / ML-KEM (FIPS 203).',
  },
  {
    id: 'pq-nonhybrid', severity: 'low', category: 'key-exchange',
    title: 'Pure ML-KEM TLS group without a classical hybrid component',
    re: /(?<![A-Za-z0-9])MLKEM(?:512|768|1024)\b/,
    fix: 'Prefer the hybrid X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 where FIPS curves are required). ' +
      'Quasi-polynomial quantum algorithms for module lattices are now known (asymptotic, not practical for ML-KEM parameters — ' +
      'see references/remediation.md); hybrid keeps classical security if ML-KEM is weakened. Pure ML-KEM only where CNSA 2.0 mandates it.',
  },
  {
    id: 'legacy-tls', severity: 'medium', category: 'protocol',
    title: 'TLS < 1.3 or SSL allowed (hybrid PQ key exchange requires TLS 1.3)',
    re: /\bSSLv[23]\b|\bTLSv1(?:\.[01])?\b(?!\.[23])|\bTLSv1_[01]\b|\btls1(?:_[01])?_(?:method|version)|VersionTLS1[01]\b|\bTLS1[01]\b|MinVersion:\s*tls\.VersionTLS12/,
    fix: 'Require TLS 1.3 as the minimum (or at least allow it and prefer it) so hybrid X25519MLKEM768 can be negotiated.',
  },
  {
    id: 'legacy-cipher', severity: 'high', category: 'symmetric',
    title: 'Broken classical cipher (DES / 3DES / RC4 / Blowfish)',
    re: /\b(?:3DES|TripleDES|DESede|des-ede3?|RC4|ARCFOUR|Blowfish|bf-cbc)\b|(?<![A-Za-z0-9_-])DES(?:[-_](?:CBC|ECB))?(?![A-Za-z])/i,
    fix: 'Replace with AES-256-GCM or ChaCha20-Poly1305.',
  },
  {
    id: 'weak-hash', severity: 'medium', category: 'hash',
    title: 'MD5 / SHA-1',
    re: /\bmd5\b|\bsha-?1(?![0-9])|\bSHA1\b/i,
    fix: 'Use SHA-256 or stronger (SHA-384 / SHA3 for CNSA 2.0 alignment). Non-security checksums may be waived with a reason.',
  },
  {
    id: 'aes-128', severity: 'low', category: 'symmetric',
    title: 'AES-128 (Grover halves effective strength)',
    re: /\baes[-_]?128\b|\baes128/i,
    fix: 'Use AES-256 (e.g. AES-256-GCM) for data that must stay confidential long-term.',
  },
  {
    id: 'classical-crypto-lib', severity: 'medium', category: 'dependency',
    title: 'Classical-only crypto library dependency',
    re: /(?:require\(\s*|from\s+|import\s+)['"](?:elliptic|tweetnacl|node-forge|jsrsasign|node-rsa|secp256k1)['"]|"(?:elliptic|tweetnacl|node-forge|jsrsasign|node-rsa)"\s*:|^\s*(?:pycryptodome|ecdsa|rsa)\s*(?:[=<>~!]|$)/,
    fix: 'Plan migration to a library with ML-KEM/ML-DSA support (OpenSSL 3.5+, Node.js crypto 24.5+, @noble/post-quantum, Go crypto/mlkem + CIRCL, Bouncy Castle / JDK 24+, RustCrypto ml-kem/ml-dsa, liboqs for prototyping).',
  },
];

const KEYSTORE_EXT = new Set(['.p12', '.pfx', '.jks', '.keystore']);
const TEXT_EXT = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.vue', '.svelte',
  '.py', '.go', '.java', '.kt', '.kts', '.scala', '.groovy', '.rs', '.c', '.h', '.cc', '.cpp', '.cxx', '.hpp',
  '.cs', '.fs', '.rb', '.php', '.swift', '.m', '.mm', '.dart', '.ex', '.exs', '.erl', '.lua', '.pl', '.zig',
  '.sh', '.bash', '.zsh', '.ps1', '.yaml', '.yml', '.json', '.toml', '.ini', '.conf', '.cfg', '.cnf', '.xml',
  '.gradle', '.properties', '.tf', '.hcl', '.env', '.pem', '.key', '.crt', '.cer', '.pub', '.csr', '.sql',
]);
const TEXT_NAMES = new Set([
  'Dockerfile', 'Makefile', 'go.mod', 'requirements.txt', 'Pipfile', 'Gemfile', 'pom.xml', 'Cargo.toml',
  'nginx.conf', 'sshd_config', 'ssh_config', 'authorized_keys', 'known_hosts', '.env',
]);
const SKIP_NAMES = new Set([
  'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'Cargo.lock', 'go.sum', 'poetry.lock',
  'composer.lock', 'Gemfile.lock', 'Pipfile.lock', 'bun.lockb', '.pqc-waivers.json',
]);
const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', 'target', 'vendor', '.venv', 'venv', '__pycache__',
  '.next', '.nuxt', 'coverage', '.terraform', '.gradle', '.idea', '.vscode',
]);
const MAX_FILE_BYTES = 1_000_000;
const MAX_LINE = 2000;
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

// ---------------------------------------------------------------------------

function die(msg) {
  console.error(`pqc: ${msg}`);
  process.exit(2);
}

function parseArgs(argv) {
  const [cmd, ...rest] = argv;
  const opts = { cmd, root: '.', out: 'pqc-audit', task: null };
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === '--out') opts.out = rest[++i];
    else if (a === '--task') opts.task = rest[++i];
    else if (a.startsWith('--')) die(`unknown option ${a}`);
    else opts.root = a;
  }
  if (!['scan', 'validate'].includes(cmd)) {
    die('usage: pqc.mjs scan|validate [repo] [--out pqc-audit] [--task T-001]');
  }
  opts.root = path.resolve(opts.root);
  if (!fs.statSync(opts.root, { throwIfNoEntry: false })?.isDirectory()) die(`not a directory: ${opts.root}`);
  opts.outAbs = path.resolve(opts.root, opts.out);
  return opts;
}

const toPosix = (p) => p.split(path.sep).join('/');

function listFiles(root, excludeAbs) {
  const excluded = (rel) => excludeAbs.some((ex) => {
    const r = toPosix(path.relative(ex, path.join(root, rel)));
    return r === '' || (!r.startsWith('..') && !path.isAbsolute(r));
  });
  let files;
  try {
    // Respect .gitignore when inside a git work tree.
    const outp = execFileSync('git', ['ls-files', '-co', '--exclude-standard', '-z'], {
      cwd: root, stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 256 * 1024 * 1024,
    });
    files = outp.toString('utf8').split('\0').filter(Boolean)
      .filter((f) => !f.split('/').some((seg) => SKIP_DIRS.has(seg)));
  } catch {
    files = [];
    const walk = (dir) => {
      for (const ent of fs.readdirSync(path.join(root, dir), { withFileTypes: true })) {
        const rel = dir ? `${dir}/${ent.name}` : ent.name;
        if (ent.isDirectory()) { if (!SKIP_DIRS.has(ent.name)) walk(rel); }
        else if (ent.isFile()) files.push(rel);
      }
    };
    walk('');
  }
  return files.filter((f) => !excluded(f)).sort();
}

function isScannable(rel) {
  const base = path.posix.basename(rel);
  if (SKIP_NAMES.has(base) || /\.min\.(?:js|css)$/.test(base)) return false;
  return TEXT_EXT.has(path.posix.extname(base).toLowerCase()) || TEXT_NAMES.has(base);
}

// Keep reports shareable: never echo long base64 blobs (keys, secrets).
const redact = (s) => s.replace(/[A-Za-z0-9+/=_-]{40,}/g, '<redacted>').slice(0, 160);

function scan(root, excludeAbs) {
  const findings = [];
  for (const rel of listFiles(root, excludeAbs)) {
    const ext = path.posix.extname(rel).toLowerCase();
    if (KEYSTORE_EXT.has(ext)) {
      findings.push({ rule: 'private-key', file: rel, line: 0, context: `keystore file (${ext})` });
      continue;
    }
    if (!isScannable(rel)) continue;
    const abs = path.join(root, rel);
    let st;
    try { st = fs.statSync(abs); } catch { continue; } // deleted but still tracked
    if (st.size > MAX_FILE_BYTES) continue;
    const buf = fs.readFileSync(abs);
    if (buf.includes(0)) continue; // binary
    const lines = buf.toString('utf8').split(/\r?\n/);
    lines.forEach((text, i) => {
      if (text.length > MAX_LINE) return;
      for (const rule of RULES) {
        if (rule.id !== 'private-key' && PEM_PRIVATE_ARMOR_RE.test(text)) continue;
        if (rule.hybridFallbackOk && HYBRID_GROUP_RE.test(text)) continue;
        if (rule.re.test(text)) findings.push({ rule: rule.id, file: rel, line: i + 1, context: redact(text.trim()) });
      }
    });
  }
  return findings;
}

// --- waivers ---------------------------------------------------------------

function globToRegex(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') {
        i++;
        if (glob[i + 1] === '/') { i++; re += '(?:.*/)?'; } else re += '.*';
      } else re += '[^/]*';
    } else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

function loadWaivers(root) {
  const file = path.join(root, '.pqc-waivers.json');
  if (!fs.existsSync(file)) return [];
  let data;
  try { data = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { die(`.pqc-waivers.json: ${e.message}`); }
  if (!Array.isArray(data)) die('.pqc-waivers.json must be a JSON array');
  const ruleIds = new Set(RULES.map((r) => r.id));
  return data.map((w, i) => {
    if (!w || typeof w.path !== 'string' || !w.path) die(`waiver #${i}: "path" (glob) is required`);
    if (typeof w.reason !== 'string' || w.reason.trim().length < 10) die(`waiver #${i}: "reason" must explain why (>= 10 chars)`);
    if (w.rule && w.rule !== '*' && !ruleIds.has(w.rule)) die(`waiver #${i}: unknown rule "${w.rule}"`);
    if (w.expires && !(Date.parse(w.expires) > 0)) die(`waiver #${i}: "expires" must be an ISO date`);
    return { ...w, rule: w.rule || '*', re: globToRegex(w.path), expired: w.expires ? Date.parse(w.expires) < Date.now() : false };
  });
}

const waiverFor = (f, waivers) =>
  waivers.find((w) => !w.expired && (w.rule === '*' || w.rule === f.rule) && w.re.test(f.file));

// --- tasks -----------------------------------------------------------------

const ruleById = Object.fromEntries(RULES.map((r) => [r.id, r]));
const taskKey = (rule, file) => `${rule}\u0000${file}`;

function buildTasks(findings) {
  const groups = new Map();
  for (const f of findings) {
    const k = taskKey(f.rule, f.file);
    if (!groups.has(k)) groups.set(k, { rule: f.rule, file: f.file, locations: [] });
    groups.get(k).locations.push({ line: f.line, context: f.context });
  }
  return [...groups.values()]
    .sort((a, b) => SEV_ORDER[ruleById[a.rule].severity] - SEV_ORDER[ruleById[b.rule].severity]
      || a.file.localeCompare(b.file) || a.rule.localeCompare(b.rule))
    .map((g, i) => ({
      id: `T-${String(i + 1).padStart(3, '0')}`,
      severity: ruleById[g.rule].severity,
      title: `${ruleById[g.rule].title} in ${g.file}`,
      ...g,
    }));
}

// --- markdown --------------------------------------------------------------

const md = (s) => String(s).replace(/\|/g, '\\|').replace(/`/g, "'");

function countBy(items, key) {
  const m = {};
  for (const it of items) m[key(it)] = (m[key(it)] || 0) + 1;
  return m;
}

function reportMd(meta, findings, tasks, waived) {
  const sev = countBy(tasks, (t) => t.severity);
  const byRule = countBy(findings, (f) => f.rule);
  const L = [];
  L.push('# Post-Quantum Cryptography Audit', '');
  L.push(`- Repository: \`${meta.root}\``, `- Scanned: ${meta.date}`, `- Files with findings: ${new Set(findings.map((f) => f.file)).size}`,
    `- Findings: ${findings.length} (waived: ${waived.length})`, `- Remediation tasks: ${tasks.length} → see \`tasks.md\``, '');
  L.push('## Summary by severity', '', '| Severity | Tasks |', '|---|---|');
  for (const s of Object.keys(SEV_ORDER)) L.push(`| ${s} | ${sev[s] || 0} |`);
  L.push('', 'Severity meaning: **critical** committed private keys · **high** Shor-breakable key exchange/encryption — exposed to *harvest-now, decrypt-later* today — and broken classical ciphers · **medium** classical signatures (must migrate before a cryptographically relevant quantum computer exists), pre-TLS-1.3, SHA-1/MD5, obsolete Kyber drafts · **low** Grover-weakened symmetric sizes, non-hybrid ML-KEM.', '');
  L.push('## Cryptographic inventory', '', '| Rule | Category | Severity | Occurrences |', '|---|---|---|---|');
  for (const r of RULES) if (byRule[r.id]) L.push(`| ${r.title} (\`${r.id}\`) | ${r.category} | ${r.severity} | ${byRule[r.id]} |`);
  L.push('', '## Analyst assessment', '', '<!-- The agent fills this in: real exposure vs. false positives, data lifetimes, which traffic is HNDL-exposed, external constraints (peers, HSMs, CAs, browsers), and recommended migration order. -->', '');
  L.push('## Findings', '');
  for (const t of tasks) {
    L.push(`### ${t.id} · ${t.severity} · ${md(t.title)}`, '');
    for (const loc of t.locations) L.push(`- \`${t.file}:${loc.line}\` — \`${md(loc.context)}\``);
    L.push('');
  }
  if (waived.length) {
    L.push('## Waived findings', '', '| File | Line | Rule | Reason |', '|---|---|---|---|');
    for (const { f, w } of waived) L.push(`| \`${f.file}\` | ${f.line} | ${f.rule} | ${md(w.reason)} |`);
    L.push('');
  }
  L.push('## References', '',
    '- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA); NIST IR 8547 (deprecate RSA/ECC by 2030, disallow by 2035)',
    '- Cloudflare PQC: https://developers.cloudflare.com/ssl/post-quantum-cryptography/',
    '- Quantum algorithms for module/NTRU lattices (galactic; not practical for ML-KEM/ML-DSA parameters — use hybrids + SLH-DSA for long-lived roots): https://github.com/anthropics/formal-math/tree/main/lattices',
    '- ONCD/NSA/CISA joint statement (2026-12-02) on SI-driven cryptanalytic advances and EO 14412: ' +
      'https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities', '');
  return L.join('\n');
}

function tasksMd(tasks, scriptRel) {
  const L = ['# PQC Remediation Tasks', '',
    'Work top to bottom (critical → low). After each task run its validator; tick happens automatically on `validate`.', '',
    `Validate one: \`node ${scriptRel} validate --task T-001\` · Validate all: \`node ${scriptRel} validate\``, ''];
  for (const t of tasks) {
    const r = ruleById[t.rule];
    L.push(`- [ ] **${t.id}** (${t.severity}) ${md(t.title)}`);
    L.push(`  - Locations: ${t.locations.map((l) => `\`${t.file}:${l.line}\``).join(', ')}`);
    L.push(`  - Fix: ${r.fix}`);
    L.push(`  - Done when: \`validate --task ${t.id}\` passes (no \`${t.rule}\` usage left in \`${t.file}\`, or a reasoned waiver in \`.pqc-waivers.json\`) and the project's tests pass.`);
    L.push('');
  }
  return L.join('\n');
}

// --- commands --------------------------------------------------------------

function selfExcludes(root, outAbs) {
  const skillDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  return [outAbs, skillDir];
}

function scriptRelFrom(root) {
  const p = fileURLToPath(import.meta.url);
  const rel = path.relative(root, p);
  return rel.startsWith('..') ? p : toPosix(rel);
}

function cmdScan(opts) {
  const waivers = loadWaivers(opts.root);
  const all = scan(opts.root, selfExcludes(opts.root, opts.outAbs));
  const waived = [];
  const findings = [];
  for (const f of all) {
    const w = waiverFor(f, waivers);
    if (w) waived.push({ f, w }); else findings.push(f);
  }
  const tasks = buildTasks(findings);
  const meta = { root: opts.root, date: new Date().toISOString(), version: 1 };
  fs.mkdirSync(opts.outAbs, { recursive: true });
  fs.writeFileSync(path.join(opts.outAbs, 'findings.json'),
    JSON.stringify({ ...meta, rules: RULES.map(({ id, severity, category, title }) => ({ id, severity, category, title })), findings, tasks }, null, 2));
  fs.writeFileSync(path.join(opts.outAbs, 'report.md'), reportMd(meta, findings, tasks, waived));
  fs.writeFileSync(path.join(opts.outAbs, 'tasks.md'), tasksMd(tasks, scriptRelFrom(opts.root)));
  const sev = countBy(tasks, (t) => t.severity);
  console.log(`pqc scan: ${findings.length} findings → ${tasks.length} tasks ` +
    `(critical ${sev.critical || 0}, high ${sev.high || 0}, medium ${sev.medium || 0}, low ${sev.low || 0}); waived ${waived.length}`);
  console.log(`wrote ${toPosix(path.relative(process.cwd(), opts.outAbs)) || '.'}/{report.md,tasks.md,findings.json}`);
}

function cmdValidate(opts) {
  const baselineFile = path.join(opts.outAbs, 'findings.json');
  if (!fs.existsSync(baselineFile)) die(`no baseline at ${baselineFile}; run "scan" first`);
  const baseline = JSON.parse(fs.readFileSync(baselineFile, 'utf8'));
  const waivers = loadWaivers(opts.root);
  const current = scan(opts.root, selfExcludes(opts.root, opts.outAbs));

  const byKey = new Map();
  for (const f of current) {
    const k = taskKey(f.rule, f.file);
    if (!byKey.has(k)) byKey.set(k, []);
    byKey.get(k).push(f);
  }

  let tasks = baseline.tasks.map((t) => {
    const hits = byKey.get(taskKey(t.rule, t.file)) || [];
    const open = hits.filter((f) => !waiverFor(f, waivers));
    const status = open.length ? 'open' : hits.length ? 'waived' : 'fixed';
    return { ...t, status, remaining: open };
  });
  const known = new Set(baseline.tasks.map((t) => taskKey(t.rule, t.file)));
  let fresh = current.filter((f) => !known.has(taskKey(f.rule, f.file)) && !waiverFor(f, waivers));

  if (opts.task) {
    tasks = tasks.filter((t) => t.id === opts.task);
    if (!tasks.length) die(`unknown task ${opts.task}`);
    fresh = [];
  }

  const expired = waivers.filter((w) => w.expired);
  const open = tasks.filter((t) => t.status === 'open');
  const pass = open.length === 0 && fresh.length === 0;

  // Report
  const L = ['# PQC Validation', '', `- Run: ${new Date().toISOString()}`, `- Baseline: ${baseline.date}`,
    `- Result: **${pass ? 'PASS' : 'FAIL'}**${opts.task ? ` (task ${opts.task} only)` : ''}`, '',
    '| Task | Severity | Status | Title |', '|---|---|---|---|'];
  for (const t of tasks) L.push(`| ${t.id} | ${t.severity} | ${t.status} | ${md(t.title)} |`);
  L.push('');
  for (const t of open) {
    L.push(`## ${t.id} still open`, '');
    for (const f of t.remaining) L.push(`- \`${f.file}:${f.line}\` — \`${md(f.context)}\``);
    L.push('');
  }
  if (fresh.length) {
    L.push('## New findings (not in baseline — regressions or new code)', '');
    for (const f of fresh) L.push(`- ${f.rule} · \`${f.file}:${f.line}\` — \`${md(f.context)}\``);
    L.push('');
  }
  if (expired.length) {
    L.push('## Expired waivers (no longer applied)', '');
    for (const w of expired) L.push(`- ${w.rule} · \`${w.path}\` expired ${w.expires}: ${md(w.reason)}`);
    L.push('');
  }
  fs.writeFileSync(path.join(opts.outAbs, opts.task ? `validation-${opts.task}.md` : 'validation.md'), L.join('\n'));

  // Tick / untick checkboxes in tasks.md without clobbering agent notes.
  const tasksFile = path.join(opts.outAbs, 'tasks.md');
  if (fs.existsSync(tasksFile)) {
    let text = fs.readFileSync(tasksFile, 'utf8');
    for (const t of tasks) {
      const box = t.status === 'open' ? '[ ]' : '[x]';
      text = text.replace(new RegExp(`^- \\[[ x]\\] \\*\\*${t.id}\\*\\*`, 'm'), `- ${box} **${t.id}**`);
    }
    fs.writeFileSync(tasksFile, text);
  }

  // Console summary
  const c = countBy(tasks, (t) => t.status);
  console.log(`pqc validate: ${pass ? 'PASS' : 'FAIL'} — fixed ${c.fixed || 0}, waived ${c.waived || 0}, open ${c.open || 0}, new ${fresh.length}`);
  for (const t of open) {
    console.log(`  OPEN ${t.id} (${t.severity}) ${t.title}`);
    for (const f of t.remaining.slice(0, 5)) console.log(`       ${f.file}:${f.line}  ${f.context}`);
  }
  for (const f of fresh.slice(0, 20)) console.log(`  NEW  ${f.rule} ${f.file}:${f.line}  ${f.context}`);
  if (fresh.length > 20) console.log(`  … ${fresh.length - 20} more new findings in validation.md`);
  for (const w of expired) console.log(`  WARN waiver expired: ${w.rule} ${w.path} (${w.expires})`);
  process.exit(pass ? 0 : 1);
}

const opts = parseArgs(process.argv.slice(2));
if (opts.cmd === 'scan') cmdScan(opts); else cmdValidate(opts);
