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
import { X509Certificate, createPublicKey } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// Bump when detection changes, so validate can tell "newly detectable" from "regression".
const RULES_VERSION = 2;

// ---------------------------------------------------------------------------
// Rules. Severity reflects quantum exposure:
//   critical  private key material committed to the repo
//   high      Shor-breakable key exchange / encryption (harvest-now-decrypt-later),
//             TLS configs that cannot negotiate a PQ key exchange, broken ciphers
//   medium    Shor-breakable signatures, SSL/TLS 1.0/1.1, SHA-1/MD5, pre-standard PQ,
//             runtimes without default hybrid TLS
//   low       Grover-weakened symmetric sizes, non-hybrid ML-KEM TLS groups
//
// A rule matches with `re` (every match is checked for negation such as `!MD5`, `no-tlsv1`)
// or with a custom `test(line, basename)`. Optional fields:
//   hybridFallbackOk  skip lines that configure a standardized hybrid PQ group (classical
//                     groups on such a line are negotiation fallbacks, i.e. the fix itself)
//   suppressedBy      skip when a more specific rule already matched the same line
//   exempt            line-level exemption regex
//   dashNegates       `-TOKEN` (Apache SSLProtocol style) disables instead of enabling
//   scanComments      also match in comment-only lines
// ---------------------------------------------------------------------------

const KEM_FIX =
  'Replace with ML-KEM-768 (FIPS 203). For TLS, require TLS 1.3 and prefer the hybrid group X25519MLKEM768 (0x11ec) — ' +
  'on by default in OpenSSL 3.5+, Go 1.24+, Node.js 22.20+/24.5+ (bundled OpenSSL 3.5), Java 27+ (JEP 527), BoringSSL/AWS-LC, rustls with aws-lc-rs. ' +
  'For app-level encryption use a hybrid KEM (X25519 + ML-KEM-768, e.g. X-Wing) feeding a KDF, then AES-256-GCM. Keep the classical half: do not deploy ML-KEM alone.';
const SIG_FIX =
  'Replace with ML-DSA-65 (FIPS 204); for long-lived roots/firmware prefer SLH-DSA (FIPS 205, hash-based — no lattice assumption). Where peers cannot verify ML-DSA yet, ' +
  'ship a hybrid/dual signature (classical + ML-DSA) and isolate the algorithm behind a single sign/verify abstraction (crypto-agility).';
const TLS13_FIX =
  'Allow TLS 1.3 (remove the ≤1.2 cap/pin) so hybrid X25519MLKEM768 can be negotiated. TLS 1.2 may stay as the minimum for legacy clients.';

// Standardized hybrid groups (TLS) and hybrid KEX (SSH). A line configuring one is the remediation target.
const HYBRID_GROUP_RE = /(?:x25519|secp256r1|secp384r1|curvesm2)[-_]?mlkem(?:768|1024)|mlkem768x25519-sha256|sntrup761x25519-sha512/i;
// PEM armor of a private key belongs to the private-key task alone.
const PEM_PRIVATE_ARMOR_RE = /-----(?:BEGIN|END) [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/;
// TLS ≤ 1.2 cipher-suite names (IANA `TLS_ECDHE_RSA_WITH_…`, OpenSSL `ECDHE-RSA-AES128-GCM-SHA256`) never select the
// TLS 1.3 key exchange, so only legacy-cipher looks inside them. PQ readiness is decided by the groups/curves setting
// and by whether TLS 1.3 is allowed (tls13-disabled).
const SUITE_RE = /\b(?:TLS|SSL)_\w+?_WITH_\w+|(?<![\w-])(?:ECDHE|EECDH|EDH|DHE|ECDH|DH|AECDH|ADH|RSA|PSK)(?:-[A-Za-z0-9]+)*-(?:AES(?:128|256)?|CHACHA20|CAMELLIA(?:128|256)?|ARIA(?:128|256)?|DES|3DES|RC4|SEED|IDEA|NULL)\b(?:-[A-Za-z0-9]+)*/g;
const SUITE_HINT_RE = /_WITH_|-(?:AES|CHACHA20|CAMELLIA|ARIA|DES|3DES|RC4|SEED|IDEA|NULL)/;
// Lines that list algorithms to *disable* (e.g. jdk.tls.disabledAlgorithms=SSLv3, RC4, MD5withRSA).
const DISABLE_LIST_RE = /disabledAlgorithms\s*[=:]/;
// Comment-only lines (C-family, shell/Python/YAML/conf, SQL/Lua, ini, HTML). Preprocessor lines and Rust attributes are code.
const COMMENT_RE = /^\s*(?:\/\/|\/\*|\*(?:\s|\/|$)|#(?![[!]|\s*(?:include|define|if|ifdef|ifndef|elif|else|endif|pragma|undef|import|error|warning|region|endregion)\b)|--\s|;\s|<!--)/;
// Tests, fixtures, examples and docs: findings there are reported with scope "test".
const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|testdata|test[-_]data|testing|spec|specs|fixtures?|__fixtures__|mocks?|__mocks__|examples?|samples?|demos?|docs?|benchmarks?|e2e)(?:\/)|(?:_test\.go|[.-](?:\w+-)?(?:test|spec)\.[cm]?[jt]sx?|_spec\.rb|_test\.py|(?:^|\/)test_[^/]*\.py|Tests?\.(?:java|kt|cs|swift|scala))$/i;

// TLS version tokens.
const TLS_LE12 = String.raw`(?:TLSv1(?:[._][012])?\b(?![._]3)|TLS1(?:_[012])?_VERSION|VersionTLS1[012]\b|\bTLS1_[012]\b|SSLv[23]\b)`;
const MAXCAP_RE = new RegExp(String.raw`(?:max|Max|MAX)\w*(?:[Vv]ersion|[Pp]rotocol|VERSION)\w*\W[^;\n]{0,40}?${TLS_LE12}`);
const PIN12_RE = /TLSv1[._]2\b|TLSv1_2_method|PROTOCOL_TLSv1_2\b|(?:SslProtocols|SecurityProtocolType)\.Tls12\b/;
const PROTO_CTX_RE = /protocol|getInstance|_method\b|ssl_?version|TLSVersion|SslProtocols|SecurityProtocolType/i;
const TLS13_RE = /TLSv?1[._]?3|Tls13|VersionTLS13|TLS1_3/i;
const MIN_RE = /min(?:imum)?[_-]?(?:tls[_-]?|proto(?:col)?[_-]?)?(?:version|ver\b|protocol)/i;

// Runtimes whose TLS stack negotiates X25519MLKEM768 by default only from a given version.
const DOCKER_RE = /^(?:Dockerfile.*|.*\.dockerfile|Containerfile)$/i;
function runtimeWithoutPq(text, base) {
  let m;
  const old = (rt, major, minor) => {
    if (rt === 'node') return major < 22 || major === 23 || (major === 22 && minor !== undefined && minor < 20) || (major === 24 && minor !== undefined && minor < 5);
    if (rt === 'go') return major === 1 && minor !== undefined && minor < 24;
    if (rt === 'java') return major < 27;
    return false;
  };
  const rtOf = (img) => (img === 'node' ? 'node' : img === 'golang' ? 'go' : 'java');
  if (DOCKER_RE.test(base) && (m = /^\s*FROM\s+(?:--\S+\s+)*(?:[\w.-]+\/)*(node|golang|openjdk|eclipse-temurin|amazoncorretto|ibmjava|sapmachine)(?::(\d+)(?:\.(\d+))?)?/i.exec(text))) {
    if (m[2] === undefined) return false; // untagged/latest
    return old(rtOf(m[1].toLowerCase()), +m[2], m[3] === undefined ? undefined : +m[3]);
  }
  if ((base === '.nvmrc' || base === '.node-version') && (m = /^\s*v?(\d+)(?:\.(\d+))?/.exec(text))) return old('node', +m[1], m[2] === undefined ? undefined : +m[2]);
  if (base === '.go-version' && (m = /^\s*(\d+)\.(\d+)/.exec(text))) return old('go', +m[1], +m[2]);
  if (base === '.tool-versions' && (m = /^\s*(nodejs|golang|java)\s+(?:[a-z]+-)?(\d+)(?:\.(\d+))?/.exec(text))) {
    return old({ nodejs: 'node', golang: 'go', java: 'java' }[m[1]], +m[2], m[3] === undefined ? undefined : +m[3]);
  }
  return false;
}

const RULES = [
  {
    id: 'private-key', severity: 'critical', category: 'artifact', scanComments: true,
    title: 'Private key material committed',
    re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-\d/,
    fix: 'Remove the key from the repo (and git history), rotate it, load it from a secret store. Re-issue as ML-DSA/ML-KEM or hybrid where the consumer supports it.',
  },
  {
    id: 'rsa', severity: 'high', category: 'asymmetric',
    title: 'RSA (encryption, key transport, or signatures)',
    re: /(?<![A-Z])RSA(?![a-z])|(?<![A-Za-z0-9]|id_)[Rr]sa(?![a-z])|OAEP|PKCS1v15|PKCS1_v1_5|(?:Marshal|Parse)PKCS1(?:Private|Public)Key|\b(?:public|private)(?:Encrypt|Decrypt)\b|openssl_(?:public|private)_(?:en|de)crypt/,
    fix: `RSA is broken by Shor's algorithm. Encryption/key transport: ${KEM_FIX} Signatures: ${SIG_FIX}`,
  },
  {
    id: 'dh', hybridFallbackOk: true, severity: 'high', category: 'key-exchange', suppressedBy: ['ecdh'],
    title: 'Finite-field Diffie-Hellman',
    re: /[Dd]iffie[_-]?[Hh]ellman|DIFFIE_HELLMAN|\bdhparams?\b|\bDHE[-_]|\bDH_[A-Za-z]|\bEVP_PKEY_DH\b|getInstance\(\s*["'](?:DH|DiffieHellman)["']|PKey::DH\b|\bdh\.(?:generate_parameters|DHParameterNumbers|DHPublicNumbers)|\bffdhe\d{4}\b|\bmodp\d+\b/,
    fix: KEM_FIX,
  },
  {
    id: 'ecdh', hybridFallbackOk: true, severity: 'high', category: 'key-exchange',
    title: 'Elliptic-curve Diffie-Hellman (ECDH/ECDHE)',
    re: /\bECDHE?|(?<![A-Za-z0-9])[Ee]cdhe?(?![Cc]urve|_curve|sa)|ECDiffieHellman|createECDH/,
    fix: KEM_FIX,
  },
  {
    id: 'x25519', hybridFallbackOk: true, severity: 'high', category: 'key-exchange',
    title: 'X25519 / X448 / Curve25519 key exchange (classical-only)',
    // Hybrid groups (X25519MLKEM768, mlkem768x25519…) are excluded; Kyber drafts have their own rule.
    re: /(?<![A-Za-z0-9])(?:x25519|x448)(?![-_]?(?:ml-?kem|kyber))|curve25519(?!\.signing)|\bXDH\b|crypto_box|crypto_kx|crypto_scalarmult|nacl\.(?:box|public)\b|RbNaCl::Box\b/i,
    fix: KEM_FIX,
  },
  {
    id: 'ec-curve', hybridFallbackOk: true, severity: 'high', category: 'asymmetric', suppressedBy: ['ecdsa', 'ecdh', 'eddsa'],
    title: 'NIST / secp / Brainpool elliptic curve (P-256/384/521, secp256k1)',
    re: /(?<![A-Za-z0-9])(?:[Ss][Ee][Cc][Pp](?:192|224|256|384|521)[RrKk]1|prime(?:192|256)v1|brainpoolP\d{3}[rt]1|nistP(?:256|384|521))(?![-_]?(?:ml-?kem|kyber|MLKEM))|\b[Pp]-?(?:256|384|521)\b(?![-_]?ml-?kem)|\bCurveP(?:256|384|521)\b|\bECC_NIST_P\d+|\bEC_SIGN_P\d+|(?:kty|[Kk]ey_?[Tt]ype|getInstance|KeyFactory|[Aa]lgorithm)["']?\s*[:=(,]\s*["']EC(?:-HSM)?["']|\bEVP_PKEY_EC\b|KEY_ALGORITHM_EC\b|KEYTYPE_EC\b|kSecAttrKeyTypeEC|PKey::EC\b|\bEC_KEY\b|\bEC(?:Public|Private)Key\b|\bECKeyPairGenerator\b|\bECGenParameterSpec\b|MarshalECPrivateKey|\bECC\b|generateKeyPair(?:Sync)?\(\s*['"]ec['"]|\bec\.(?:generate_private_key|derive_private_key)/,
    fix: `Elliptic curves are broken by Shor's algorithm. Key agreement: ${KEM_FIX} Signatures: ${SIG_FIX}`,
  },
  {
    id: 'ecdsa', severity: 'medium', category: 'signature',
    title: 'ECDSA signatures',
    re: /(?<!id_)ecdsa|\bP(?:256|384|521)\.Signing\b/i,
    fix: SIG_FIX,
  },
  {
    id: 'eddsa', severity: 'medium', category: 'signature', suppressedBy: ['jwt-classical'],
    title: 'EdDSA (Ed25519 / Ed448) signatures',
    re: /(?<![A-Za-z0-9]|id_)[Ee]d(?:25519|448)|ED25519|ED448|\bEdDSA\b|Curve25519\.Signing|\bnacl\.sign(?:ing)?\b|crypto_sign(?:_\w+)?\s*\(|RbNaCl::SigningKey/,
    fix: SIG_FIX,
  },
  {
    id: 'dsa', severity: 'medium', category: 'signature',
    title: 'DSA signatures',
    re: /(?<![A-Za-z0-9_-])(?:DSA(?![a-z])|dsa(?![A-Za-z]))|withDSA\b|ssh-dss|\bDSS\.new\b|(?:EVP_PKEY|KEYTYPE)_DSA\b/,
    fix: SIG_FIX,
  },
  {
    id: 'jwt-classical', severity: 'medium', category: 'signature',
    title: 'JWT/JWS/COSE classical signature algorithm (RS*/PS*/ES*/EdDSA)',
    re: /['"`](?:RS|PS|ES)(?:256|384|512)K?['"`]|['"`]EdDSA['"`]|SigningMethod(?:RS|PS|ES)(?:256|384|512)|SigningMethodEd(?:DSA|25519)|(?:SignatureAlgorithm|SIG|JWSAlgorithm|jose|Algorithm)\.(?:RS|PS|ES)(?:256|384|512)\b/,
    fix: 'RFC 9964 registers ML-DSA-44/65/87 for JOSE and COSE. Keep the algorithm in one config point (agile key resolver), prefer short token lifetimes, and switch to ML-DSA (or a composite) as soon as your JWT library and all verifiers support it. Internal tokens can use HMAC-SHA-256/384.',
  },
  {
    id: 'kyber-draft', severity: 'medium', category: 'key-exchange',
    title: 'Obsolete pre-standard Kyber (X25519Kyber768Draft00 / 0x6399 / round-3 Kyber)',
    re: /kyber768draft00|(?<![A-Za-z0-9])x25519_?kyber|\b0x6399\b|(?<![A-Za-z0-9])kyber(?:[-_]?(?:512|768|1024))?(?![-_]?ml)/i,
    fix: 'Pre-standard Kyber is not interoperable with ML-KEM and is being removed by clients and libraries. Switch to the hybrid group X25519MLKEM768 (0x11ec) for TLS, or ML-KEM (FIPS 203) in a hybrid KEM for app-level use.',
  },
  {
    id: 'pq-draft', severity: 'medium', category: 'signature',
    title: 'Pre-standard PQ signature (round-3 Dilithium / SPHINCS+)',
    re: /(?<![A-Za-z0-9])(?:dilithium[_-]?[2-5]?|sphincs(?:plus|\+)?)/i,
    fix: 'Round-3 Dilithium/SPHINCS+ are not compatible with the final standards. Move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) and re-issue keys/signatures.',
  },
  {
    id: 'pq-nonhybrid', severity: 'low', category: 'key-exchange',
    title: 'Pure ML-KEM TLS group without a classical hybrid component',
    re: /(?<![A-Za-z0-9])(?:MLKEM|mlkem)(?:512|768|1024)(?![\w.(])/,
    fix: 'Prefer the hybrid X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024 where FIPS curves are required). ' +
      'Quasi-polynomial quantum algorithms for module lattices are now known (asymptotic, not practical for ML-KEM parameters — ' +
      'see references/remediation.md); hybrid keeps classical security if ML-KEM is weakened. Pure ML-KEM only where CNSA 2.0 mandates it.',
  },
  {
    id: 'tls13-disabled', severity: 'high', category: 'protocol',
    title: 'TLS capped or pinned at ≤ 1.2 (no PQ key exchange possible)',
    test: (t) => MAXCAP_RE.test(t) || (PIN12_RE.test(t) && PROTO_CTX_RE.test(t) && !TLS13_RE.test(t) && !MIN_RE.test(t)),
    fix: TLS13_FIX,
  },
  {
    id: 'legacy-tls', severity: 'medium', category: 'protocol', dashNegates: true,
    title: 'SSL / TLS 1.0 / TLS 1.1 enabled',
    re: /SSLv[23]\b|TLSv1(?:[._][01])?\b(?![._][23])|\bTLS1(?:_1)?_VERSION\b|VersionTLS1[01]\b|\bTLS1_[01]\b|\btls1(?:_1)?_(?:method|version)\b|(?:SecurityProtocolType|SslProtocols)\.(?:Ssl3|Tls|Tls11)\b/,
    fix: 'Disable SSL and TLS 1.0/1.1; require TLS 1.2 minimum and allow TLS 1.3 so hybrid X25519MLKEM768 can be negotiated.',
  },
  {
    id: 'cloud-tls-policy', severity: 'high', category: 'protocol',
    title: 'AWS load-balancer TLS policy without hybrid PQ key exchange',
    re: /ELBSecurityPolicy-(?![\w-]*-PQ-)[\w-]+/,
    fix: 'Switch to a PQ policy, e.g. ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 (or the -FIPS-PQ- variant); these negotiate X25519MLKEM768 / SecP256r1MLKEM768 with TLS 1.3 clients.',
  },
  {
    id: 'runtime-no-pq', severity: 'medium', category: 'dependency',
    title: 'Runtime version without default hybrid PQ TLS',
    test: runtimeWithoutPq,
    fix: 'Upgrade to a runtime that negotiates X25519MLKEM768 by default: Node.js ≥ 22.20 or ≥ 24.5 (bundled OpenSSL 3.5), Go ≥ 1.24 (1.26 adds NIST-curve hybrids), Java ≥ 27 (JEP 527) or Bouncy Castle JSSE. ' +
      'If TLS terminates at a PQ-capable proxy instead, waive with that reason.',
  },
  {
    id: 'legacy-cipher', severity: 'high', category: 'symmetric',
    title: 'Broken classical cipher (DES / 3DES / RC4 / RC2 / Blowfish)',
    re: /\b(?:3DES|DESede|DES_EDE3?|RC4|RC2|ARCFOUR|Blowfish|rc4|arcfour|blowfish|bf-cbc)\b|TripleDES|\bdes(?:-ede3?)?-(?:cbc|ecb|cfb|ofb)\b|(?<![A-Za-z0-9])des_ede3?|(?<![A-Za-z0-9])DES(?:[-_/](?:CBC|ECB|EDE3?))?(?![A-Za-z])|\bdes\.New|_WITH_(?:3DES|DES|DES40|RC4|RC2|IDEA)_/,
    fix: 'Replace with AES-256-GCM or ChaCha20-Poly1305.',
  },
  {
    id: 'weak-hash', severity: 'medium', category: 'hash', exempt: /usedforsecurity\s*=\s*False/,
    title: 'MD5 / SHA-1',
    re: /(?<![A-Za-z0-9])(?:md5|MD5|Md5)(?![0-9a-z])|(?<![A-Za-z0-9])(?:sha-?1|SHA-?1|Sha1)(?![0-9a-z])|SHA1with/,
    fix: 'Use SHA-256 or stronger (SHA-384 / SHA3 for CNSA 2.0 alignment). Protocol-mandated or non-security uses (e.g. WebSocket accept, ETags) may be waived with a reason.',
  },
  {
    id: 'aes-128', severity: 'low', category: 'symmetric',
    title: 'AES-128 (Grover halves effective strength)',
    re: /(?<![A-Za-z0-9]|TLS_)(?:aes|AES|Aes)[-_]?128(?![0-9])|\bFernet\b/,
    fix: 'Use AES-256 (e.g. AES-256-GCM) for data that must stay confidential long-term (Fernet is AES-128-CBC). TLS 1.3 suites are not flagged.',
  },
  {
    id: 'classical-crypto-lib', severity: 'medium', category: 'dependency',
    title: 'Classical-only crypto library dependency',
    re: /(?:require\(\s*|from\s+|import\s+)['"](?:elliptic|tweetnacl|node-forge|jsrsasign|node-rsa|secp256k1|eccrypto)['"]|"(?:elliptic|tweetnacl|node-forge|jsrsasign|node-rsa|eccrypto|@noble\/curves|@noble\/ed25519|@noble\/secp256k1)"\s*:|^\s*(?:pycryptodomex?|pycrypto|ecdsa|rsa)\s*(?:[=<>~!;[]|$)|^\s*(?:x25519-dalek|ed25519-dalek|p256|p384|k256)\s*=\s*["{]/,
    fix: 'Plan migration to a library with ML-KEM/ML-DSA support (OpenSSL 3.5+, Node.js crypto 24.7+, @noble/post-quantum, Go crypto/mlkem + CIRCL, pyca/cryptography 48+, .NET 10, Bouncy Castle / JDK 24+, RustCrypto ml-kem/ml-dsa or aws-lc-rs). pycrypto is unmaintained: replace it now.',
  },
];

// Committed certificates / public keys: the key algorithm is read with node:crypto.
const CERT_BLOCK_RE = /-----BEGIN (CERTIFICATE|PUBLIC KEY)-----[\s\S]*?-----END \1-----/g;
const KEYTYPE_RULE = { rsa: 'rsa', 'rsa-pss': 'rsa', ec: 'ec-curve', ed25519: 'eddsa', ed448: 'eddsa', x25519: 'x25519', x448: 'x25519', dsa: 'dsa', dh: 'dh' };

const KEYSTORE_EXT = new Set(['.p12', '.pfx', '.jks', '.keystore', '.ppk']);
const TEXT_EXT = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.vue', '.svelte',
  '.py', '.go', '.java', '.kt', '.kts', '.scala', '.groovy', '.rs', '.c', '.h', '.cc', '.cpp', '.cxx', '.hpp',
  '.cs', '.fs', '.rb', '.php', '.swift', '.m', '.mm', '.dart', '.ex', '.exs', '.erl', '.lua', '.pl', '.zig',
  '.sh', '.bash', '.zsh', '.ps1', '.yaml', '.yml', '.json', '.jsonc', '.toml', '.ini', '.conf', '.cfg', '.cnf', '.xml',
  '.gradle', '.properties', '.security', '.tf', '.tfvars', '.hcl', '.env', '.pem', '.key', '.crt', '.cer', '.pub', '.csr', '.sql',
  '.dockerfile', '.gemspec', '.csproj',
]);
const TEXT_NAMES = new Set([
  'Dockerfile', 'Containerfile', 'Makefile', 'Caddyfile', 'go.mod', 'Pipfile', 'Gemfile', 'pom.xml', 'Cargo.toml',
  'nginx.conf', 'sshd_config', 'ssh_config', 'authorized_keys', 'known_hosts', '.env',
  '.nvmrc', '.node-version', '.go-version', '.tool-versions', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519',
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
const SCOPE_ORDER = { code: 0, test: 1 };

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
  if (!opts.out) die('--out needs a directory');
  opts.outAbs = path.resolve(opts.root, opts.out);
  // The output folder is excluded from scanning; it must never swallow the repo itself.
  if (isWithin(opts.root, opts.outAbs, true)) die(`--out must be a subfolder of the repo or outside it, not ${opts.outAbs}`);
  return opts;
}

const toPosix = (p) => p.split(path.sep).join('/');
// true when `child` is inside `parent` (or equal to it when orEqual).
function isWithin(child, parent, orEqual = false) {
  const r = path.relative(parent, child);
  if (r === '') return orEqual;
  return !r.startsWith('..') && !path.isAbsolute(r);
}

function listFiles(root, excludeAbs) {
  const excluded = (rel) => excludeAbs.some((ex) => isWithin(path.join(root, rel), ex, true));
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
  return TEXT_EXT.has(path.posix.extname(base).toLowerCase()) || TEXT_NAMES.has(base) ||
    DOCKER_RE.test(base) || /^(?:requirements|constraints).*\.(?:txt|in)$/.test(base);
}

// Keep reports shareable: never echo long base64 blobs (keys, secrets).
const redact = (s) => s.replace(/[A-Za-z0-9+/=_-]{40,}/g, '<redacted>').slice(0, 160);

// `!MD5` (cipher strings), `no-tlsv1`, `SSL_OP_NO_TLSv1`, and (for protocol lists) `-TLSv1` disable
// rather than use. A `!` counts only as a cipher-list token (`HIGH:!MD5`), never as a logical not in
// code (`if (!rsa)`, `|| !ecdsa.Verify(...)`).
function negated(text, start, end, dashNegates) {
  const before = text.slice(Math.max(0, start - 8), start);
  if (/(?:^|[\s:,"'])!$/.test(before) && !/^[.(\w]/.test(text.slice(end))) return true;
  if (/(?:^|[^A-Za-z])(?:no|NO|No)[-_]$|OP_NO_$/.test(before)) return true;
  return dashNegates && /(?:^|[\s:,"'])-$/.test(before);
}

function ruleHits(rule, text, base) {
  if (rule.test) return rule.test(text, base);
  if (!rule.dashNegates && !/[!-]|no|NO/.test(text)) return rule.re.test(text); // fast path
  const re = new RegExp(rule.re.source, rule.re.flags.includes('g') ? rule.re.flags : `${rule.re.flags}g`);
  for (const m of text.matchAll(re)) if (!negated(text, m.index, m.index + m[0].length, rule.dashNegates)) return true;
  return false;
}

function certFindings(rel, content, lineOf) {
  const out = [];
  for (const m of content.matchAll(CERT_BLOCK_RE)) {
    let key, what;
    try {
      if (m[1] === 'CERTIFICATE') { key = new X509Certificate(m[0]).publicKey; what = 'X.509 certificate'; }
      else { key = createPublicKey(m[0]); what = 'public key'; }
    } catch { continue; } // unparseable or a PQ algorithm this Node build doesn't know
    const rule = KEYTYPE_RULE[key.asymmetricKeyType];
    if (!rule) continue;
    const d = key.asymmetricKeyDetails || {};
    const detail = d.modulusLength ? ` ${d.modulusLength}-bit` : d.namedCurve ? ` ${d.namedCurve}` : '';
    const line = lineOf(m.index);
    out.push({ rule, file: rel, line, context: `${what}: ${key.asymmetricKeyType}${detail} key`, src: `${what} ${key.asymmetricKeyType}` });
  }
  return out;
}

// A PEM private-key armor is a committed key only when a real base64 body follows it — not when it is a regex,
// a template (`${body}`), a redaction placeholder, a detection needle, or a truncated dummy.
const PEM_BODY_MIN = 48; // shortest real key: Ed25519/X25519 PKCS#8 = 64 base64 chars
function pemHasKeyBody(lines, i) {
  let body = 0;
  const take = (seg) => {
    const t = seg.replace(/^[\s"'`+]+|["'`]?\s*[,+;)]*\s*$/g, '');
    if (/^[A-Za-z0-9+/=]+$/.test(t)) { body += t.length; return true; }
    return t === '' || /^[A-Za-z-]+: /.test(t); // blank or Proc-Type/DEK-Info headers
  };
  const first = lines[i].split(/PRIVATE KEY(?: BLOCK)?-----/).slice(1).join('');
  for (const seg of first.split(/\\[rn]/)) {
    if (seg.includes('-----END')) return body >= PEM_BODY_MIN;
    if (!take(seg)) return body >= PEM_BODY_MIN;
  }
  for (let j = i + 1; j < Math.min(lines.length, i + 200); j++) {
    for (const seg of lines[j].split(/\\[rn]/)) {
      if (seg.includes('-----END')) return body >= PEM_BODY_MIN;
      if (!take(seg)) return body >= PEM_BODY_MIN;
    }
  }
  return body >= PEM_BODY_MIN;
}

function scan(root, excludeAbs) {
  const findings = [];
  const stats = { scanned: 0, tooLarge: [], longLines: 0 };
  for (const rel of listFiles(root, excludeAbs)) {
    const ext = path.posix.extname(rel).toLowerCase();
    const base = path.posix.basename(rel);
    const scope = TEST_PATH_RE.test(rel) ? 'test' : 'code';
    if (KEYSTORE_EXT.has(ext)) {
      findings.push({ rule: 'private-key', file: rel, line: 0, scope, context: `keystore file (${ext})`, src: '' });
      continue;
    }
    if (!isScannable(rel)) continue;
    const abs = path.join(root, rel);
    let st;
    try { st = fs.statSync(abs); } catch { continue; } // deleted but still tracked
    if (!st.isFile()) continue;
    if (st.size > MAX_FILE_BYTES) { stats.tooLarge.push(rel); continue; }
    const buf = fs.readFileSync(abs);
    if (buf.includes(0)) continue; // binary
    stats.scanned++;
    const content = buf.toString('utf8');
    const lines = content.split(/\r?\n/);
    lines.forEach((text, i) => {
      if (text.length > MAX_LINE) { stats.longLines++; return; }
      const comment = COMMENT_RE.test(text);
      const pemPrivate = PEM_PRIVATE_ARMOR_RE.test(text);
      const disableList = DISABLE_LIST_RE.test(text);
      const hybrid = HYBRID_GROUP_RE.test(text);
      const noSuites = SUITE_HINT_RE.test(text) ? text.replace(SUITE_RE, ' ') : text;
      const hit = new Set();
      for (const rule of RULES) {
        if (rule.id === 'private-key') {
          if (rule.re.test(text) && (text.includes('PuTTY-User-Key-File') || pemHasKeyBody(lines, i))) hit.add(rule.id);
          continue;
        }
        if ((comment && !rule.scanComments) || pemPrivate || disableList) continue;
        if (rule.hybridFallbackOk && hybrid) continue;
        if (rule.exempt?.test(text)) continue;
        if (ruleHits(rule, rule.id === 'legacy-cipher' ? text : noSuites, base)) hit.add(rule.id);
      }
      for (const rule of RULES) {
        if (!hit.has(rule.id) || rule.suppressedBy?.some((r) => hit.has(r))) continue;
        findings.push({ rule: rule.id, file: rel, line: i + 1, scope, context: redact(text.trim()), src: text });
      }
    });
    if (content.includes('-----BEGIN CERTIFICATE-----') || content.includes('-----BEGIN PUBLIC KEY-----')) {
      const starts = [0];
      for (let i = 0; i < content.length; i++) if (content[i] === '\n') starts.push(i + 1);
      const lineOf = (idx) => { let lo = 0, hi = starts.length - 1; while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= idx) lo = mid; else hi = mid - 1; } return lo + 1; };
      for (const f of certFindings(rel, content, lineOf)) findings.push({ ...f, scope });
    }
  }
  return { findings, stats };
}

// findings.json never stores raw source lines.
const stripSrc = (f) => { const { src, ...rest } = f; return rest; };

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
    if (w.match !== undefined && (typeof w.match !== 'string' || !w.match)) die(`waiver #${i}: "match" must be a non-empty string`);
    if (w.expires && !(Date.parse(w.expires) > 0)) die(`waiver #${i}: "expires" must be an ISO date`);
    return { ...w, rule: w.rule || '*', re: globToRegex(w.path), expired: w.expires ? Date.parse(w.expires) < Date.now() : false };
  });
}

const waiverFor = (f, waivers) =>
  waivers.find((w) => !w.expired && (w.rule === '*' || w.rule === f.rule) && w.re.test(f.file) &&
    (w.match === undefined || (f.src ?? f.context).includes(w.match)));

// --- tasks -----------------------------------------------------------------

const ruleById = Object.fromEntries(RULES.map((r) => [r.id, r]));
const taskKey = (rule, file) => `${rule}\u0000${file}`;
const scopeLabel = (s) => (s === 'test' ? 'test/example' : 'code');

function buildTasks(findings) {
  const groups = new Map();
  for (const f of findings) {
    const k = taskKey(f.rule, f.file);
    if (!groups.has(k)) groups.set(k, { rule: f.rule, file: f.file, scope: f.scope, locations: [] });
    groups.get(k).locations.push({ line: f.line, context: f.context });
  }
  return [...groups.values()]
    .sort((a, b) => SEV_ORDER[ruleById[a.rule].severity] - SEV_ORDER[ruleById[b.rule].severity]
      || SCOPE_ORDER[a.scope] - SCOPE_ORDER[b.scope] || a.file.localeCompare(b.file) || a.rule.localeCompare(b.rule))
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

function reportMd(meta, findings, tasks, waived, stats) {
  const byRule = countBy(findings, (f) => f.rule);
  const L = [];
  L.push('# Post-Quantum Cryptography Audit', '');
  L.push(`- Repository: \`${meta.root}\``, `- Scanned: ${meta.date} (rules v${meta.rulesVersion})`,
    `- Files scanned: ${stats.scanned}; files with findings: ${new Set(findings.map((f) => f.file)).size}`,
    `- Findings: ${findings.length} (waived: ${waived.length})`, `- Remediation tasks: ${tasks.length} → see \`tasks.md\``, '');
  L.push('## Summary by severity', '', '| Severity | Tasks in code | Tasks in tests/examples/docs |', '|---|---|---|');
  for (const s of Object.keys(SEV_ORDER)) {
    const n = (sc) => tasks.filter((t) => t.severity === s && t.scope === sc).length;
    L.push(`| ${s} | ${n('code')} | ${n('test')} |`);
  }
  L.push('', 'Severity meaning: **critical** committed private keys · **high** Shor-breakable key exchange/encryption — exposed to *harvest-now, decrypt-later* today — TLS that cannot negotiate PQ key exchange, and broken classical ciphers · **medium** classical signatures (must migrate before a cryptographically relevant quantum computer exists), SSL/TLS 1.0/1.1, SHA-1/MD5, pre-standard PQ, runtimes without default hybrid TLS · **low** Grover-weakened symmetric sizes, non-hybrid ML-KEM.', '');
  L.push('Scope **test/example** = the path looks like tests, fixtures, examples or docs. Those tasks are listed after code tasks of the same severity; confirm and waive them by path rather than editing test vectors.', '');
  L.push('## Cryptographic inventory', '', '| Rule | Category | Severity | Occurrences |', '|---|---|---|---|');
  for (const r of RULES) if (byRule[r.id]) L.push(`| ${r.title} (\`${r.id}\`) | ${r.category} | ${r.severity} | ${byRule[r.id]} |`);
  L.push('', '## Coverage', '',
    `- ${stats.scanned} text files scanned; committed X.509 certificates and PEM public keys are parsed for their key algorithm.`,
    '- Comment-only lines are not reported (except private-key armor). Lines that *disable* an algorithm (`!MD5`, `-TLSv1`, `no-tlsv11`, `disabledAlgorithms=`) are not findings.');
  if (stats.tooLarge.length) L.push(`- Skipped ${stats.tooLarge.length} file(s) over ${MAX_FILE_BYTES / 1e6} MB: ${stats.tooLarge.slice(0, 10).map((f) => `\`${f}\``).join(', ')}${stats.tooLarge.length > 10 ? ', …' : ''}`);
  if (stats.longLines) L.push(`- Skipped ${stats.longLines} line(s) longer than ${MAX_LINE} characters (minified/generated code).`);
  L.push('- Not visible to this scan: crypto behind indirection, binary/vendored dependencies, and infrastructure outside the repo (load balancers, KMS/HSM, CAs). Check those out-of-band.', '');
  L.push('## Analyst assessment', '', '<!-- The agent fills this in: real exposure vs. false positives, data lifetimes, which traffic is HNDL-exposed, external constraints (peers, HSMs, CAs, browsers), and recommended migration order. -->', '');
  L.push('## Findings', '');
  for (const t of tasks) {
    L.push(`### ${t.id} · ${t.severity} · ${scopeLabel(t.scope)} · ${md(t.title)}`, '');
    for (const loc of t.locations) L.push(`- \`${t.file}:${loc.line}\` — \`${md(loc.context)}\``);
    L.push('');
  }
  if (waived.length) {
    L.push('## Waived findings', '', '| File | Line | Rule | Reason |', '|---|---|---|---|');
    for (const { f, w } of waived) L.push(`| \`${f.file}\` | ${f.line} | ${f.rule} | ${md(w.reason)} |`);
    L.push('');
  }
  L.push('## References', '',
    '- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA); NIST IR 8547 (transition away from quantum-vulnerable RSA/ECC; disallowed by 2035)',
    '- RFC 9964: ML-DSA for JOSE and COSE',
    '- Cloudflare PQC: https://developers.cloudflare.com/ssl/post-quantum-cryptography/',
    '- Quantum algorithms for module lattices (asymptotic; not practical for ML-KEM/ML-DSA parameters — use hybrids + SLH-DSA for long-lived roots): https://github.com/anthropics/formal-math/tree/main/lattices',
    '- ONCD/NSA/CISA joint statement (2026-12-02) and EO 14412: ' +
      'https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities', '');
  return L.join('\n');
}

function tasksMd(tasks, scriptRel) {
  const L = ['# PQC Remediation Tasks', '',
    'Work top to bottom (critical → low; code before tests/examples). After each task run its validator; tick happens automatically on `validate`.', '',
    `Validate one: \`node ${scriptRel} validate --task T-001\` · Validate all: \`node ${scriptRel} validate\``, ''];
  for (const t of tasks) {
    const r = ruleById[t.rule];
    L.push(`- [ ] **${t.id}** (${t.severity}${t.scope === 'test' ? ', test/example' : ''}) ${md(t.title)}`);
    L.push(`  - Locations: ${t.locations.map((l) => `\`${t.file}:${l.line}\``).join(', ')}`);
    L.push(`  - Fix: ${r.fix}`);
    L.push(`  - Done when: \`validate --task ${t.id}\` passes (no \`${t.rule}\` usage left in \`${t.file}\`, or a reasoned waiver in \`.pqc-waivers.json\`) and the project's tests pass.`);
    L.push('');
  }
  return L.join('\n');
}

// --- commands --------------------------------------------------------------

function selfExcludes(root, outAbs) {
  const script = fileURLToPath(import.meta.url);
  const skillDir = path.resolve(path.dirname(script), '..');
  const ex = [];
  if (isWithin(outAbs, root)) ex.push(outAbs);
  if (isWithin(script, root)) ex.push(script);
  // Skip the installed skill folder only when it really is one and sits strictly inside the repo;
  // never exclude the repo itself (fail-open: zero findings, validate PASS).
  if (isWithin(skillDir, root) && fs.existsSync(path.join(skillDir, 'SKILL.md'))) ex.push(skillDir);
  return ex;
}

function scriptRelFrom(root) {
  const p = fileURLToPath(import.meta.url);
  const rel = path.relative(root, p);
  return rel.startsWith('..') ? p : toPosix(rel);
}

function cmdScan(opts) {
  const waivers = loadWaivers(opts.root);
  const { findings: all, stats } = scan(opts.root, selfExcludes(opts.root, opts.outAbs));
  const waived = [];
  const findings = [];
  for (const f of all) {
    const w = waiverFor(f, waivers);
    if (w) waived.push({ f, w }); else findings.push(f);
  }
  const tasks = buildTasks(findings);
  const meta = { root: opts.root, date: new Date().toISOString(), version: 1, rulesVersion: RULES_VERSION };
  fs.mkdirSync(opts.outAbs, { recursive: true });
  fs.writeFileSync(path.join(opts.outAbs, 'findings.json'),
    JSON.stringify({ ...meta, filesScanned: stats.scanned, rules: RULES.map(({ id, severity, category, title }) => ({ id, severity, category, title })), findings: findings.map(stripSrc), tasks }, null, 2));
  fs.writeFileSync(path.join(opts.outAbs, 'report.md'), reportMd(meta, findings, tasks, waived, stats));
  fs.writeFileSync(path.join(opts.outAbs, 'tasks.md'), tasksMd(tasks, scriptRelFrom(opts.root)));
  const sev = countBy(tasks, (t) => t.severity);
  const testTasks = tasks.filter((t) => t.scope === 'test').length;
  console.log(`pqc scan: ${stats.scanned} files, ${findings.length} findings → ${tasks.length} tasks ` +
    `(critical ${sev.critical || 0}, high ${sev.high || 0}, medium ${sev.medium || 0}, low ${sev.low || 0}; ${testTasks} in tests/examples); waived ${waived.length}`);
  if (stats.scanned === 0) console.error('pqc: WARNING no scannable files found — is this the right directory?');
  console.log(`wrote ${toPosix(path.relative(process.cwd(), opts.outAbs)) || '.'}/{report.md,tasks.md,findings.json}`);
}

function cmdValidate(opts) {
  const baselineFile = path.join(opts.outAbs, 'findings.json');
  if (!fs.existsSync(baselineFile)) die(`no baseline at ${baselineFile}; run "scan" first`);
  const baseline = JSON.parse(fs.readFileSync(baselineFile, 'utf8'));
  const waivers = loadWaivers(opts.root);
  const { findings: current, stats } = scan(opts.root, selfExcludes(opts.root, opts.outAbs));
  // An empty scan would mark every task "fixed": treat it as a wrong directory, not a pass.
  if (stats.scanned === 0 && baseline.tasks.length) die(`no scannable files under ${opts.root}; refusing to mark ${baseline.tasks.length} task(s) fixed`);
  const baseRules = baseline.rulesVersion || 1;
  const rulesNote = baseRules !== RULES_VERSION
    ? `Baseline was produced by rules v${baseRules}; this scanner is v${RULES_VERSION}. "New" findings may be existing crypto that is newly detectable, not regressions. Review them, then re-run scan to re-baseline (renumbers tasks).`
    : null;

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
    return { ...t, scope: t.scope || 'code', status, remaining: open };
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
    `- Files scanned: ${stats.scanned}`,
    `- Result: **${pass ? 'PASS' : 'FAIL'}**${opts.task ? ` (task ${opts.task} only)` : ''}`, ''];
  if (rulesNote && !opts.task) L.push(`> ${rulesNote}`, '');
  L.push('| Task | Severity | Scope | Status | Title |', '|---|---|---|---|---|');
  for (const t of tasks) L.push(`| ${t.id} | ${t.severity} | ${scopeLabel(t.scope)} | ${t.status} | ${md(t.title)} |`);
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
  if (rulesNote && fresh.length && !opts.task) console.log(`  NOTE ${rulesNote}`);
  process.exit(pass ? 0 : 1);
}

const opts = parseArgs(process.argv.slice(2));
if (opts.cmd === 'scan') cmdScan(opts); else cmdValidate(opts);
