import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT = path.join(here, '..', 'skills', 'pqc-audit', 'scripts', 'pqc.mjs');

function copyFixture(name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `pqc-${name}-`));
  fs.cpSync(path.join(here, 'fixtures', name), dir, { recursive: true });
  return dir;
}
const run = (cwd, ...args) => spawnSync(process.execPath, [SCRIPT, ...args], { cwd, encoding: 'utf8' });
const load = (dir) => JSON.parse(fs.readFileSync(path.join(dir, 'pqc-audit', 'findings.json'), 'utf8'));

test('clean fixture: no findings, validate passes', () => {
  const dir = copyFixture('clean');
  assert.equal(run(dir, 'scan').status, 0);
  assert.equal(load(dir).findings.length, 0);
  assert.equal(run(dir, 'validate').status, 0);
});

test('vulnerable fixture: every rule family is detected', () => {
  const dir = copyFixture('vuln');
  assert.equal(run(dir, 'scan').status, 0);
  const rules = new Set(load(dir).findings.map((f) => f.rule));
  for (const r of ['private-key', 'rsa', 'dh', 'ecdh', 'x25519', 'ec-curve', 'ecdsa', 'eddsa', 'dsa',
    'jwt-classical', 'kyber-draft', 'pq-nonhybrid', 'legacy-tls', 'legacy-cipher', 'weak-hash', 'aes-128', 'classical-crypto-lib']) {
    assert.ok(rules.has(r), `missing rule ${r}`);
  }
  for (const f of ['report.md', 'tasks.md']) assert.ok(fs.existsSync(path.join(dir, 'pqc-audit', f)));
  assert.equal(run(dir, 'validate').status, 1, 'unfixed repo must fail validation');
});

test('fix → task flips to fixed; regression → new finding fails; waiver → waived', () => {
  const dir = copyFixture('vuln');
  run(dir, 'scan');
  const tasks = load(dir).tasks;
  const nginx = tasks.filter((t) => t.file === 'nginx.conf');
  assert.ok(nginx.length >= 3);

  // Fix nginx.conf properly.
  fs.writeFileSync(path.join(dir, 'nginx.conf'), 'ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n');
  for (const t of nginx) {
    const r = run(dir, 'validate', '--task', t.id);
    assert.equal(r.status, 0, `${t.id} should be fixed:\n${r.stdout}`);
  }
  const md = fs.readFileSync(path.join(dir, 'pqc-audit', 'tasks.md'), 'utf8');
  assert.match(md, new RegExp(`- \\[x\\] \\*\\*${nginx[0].id}\\*\\*`));

  // Waive the committed test key; a still-open task keeps full validation failing.
  const keyTask = tasks.find((t) => t.rule === 'private-key');
  fs.writeFileSync(path.join(dir, '.pqc-waivers.json'),
    JSON.stringify([{ rule: 'private-key', path: 'server.key', reason: 'Dummy fixture key, never deployed' }]));
  assert.equal(run(dir, 'validate', '--task', keyTask.id).status, 0);

  // Regression: new classical crypto in a new file is reported even if all old tasks were fixed.
  fs.writeFileSync(path.join(dir, 'new.js'), "crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });\n");
  const r = run(dir, 'validate');
  assert.equal(r.status, 1);
  assert.match(r.stdout, /NEW\s+rsa new\.js:1/);
});

test('invalid waiver is a usage error', () => {
  const dir = copyFixture('clean');
  fs.writeFileSync(path.join(dir, '.pqc-waivers.json'), JSON.stringify([{ rule: 'rsa', path: '**' }]));
  assert.equal(run(dir, 'scan').status, 2);
});

test('hybrid group with classical fallback on the same line is the fix, not a finding', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-hybrid-'));
  fs.writeFileSync(path.join(dir, 'nginx.conf'), 'ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n');
  fs.writeFileSync(path.join(dir, 'a.js'), "tls.createServer({ ecdhCurve: 'X25519MLKEM768:X25519', minVersion: 'TLSv1.3' });\n");
  fs.writeFileSync(path.join(dir, 'b.go'), 'var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}}\n');
  fs.writeFileSync(path.join(dir, 'c.conf'), 'ssl_ecdh_curve X25519:prime256v1;\n');
  assert.equal(run(dir, 'scan').status, 0);
  const hits = load(dir).findings.map((f) => `${f.rule}@${f.file}`);
  assert.deepEqual(hits.sort(), ['ec-curve@c.conf', 'x25519@c.conf']);
});

test('committed PEM key yields only the private-key task', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-pem-'));
  fs.writeFileSync(path.join(dir, 'k.pem'), '-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----\n');
  fs.writeFileSync(path.join(dir, 'pub.pem'), '-----BEGIN RSA PUBLIC KEY-----\nMIIBCgKCAQEA\n-----END RSA PUBLIC KEY-----\n');
  assert.equal(run(dir, 'scan').status, 0);
  const hits = [...new Set(load(dir).findings.map((f) => `${f.rule}@${f.file}`))].sort();
  assert.deepEqual(hits, ['private-key@k.pem', 'rsa@pub.pem']);
});
