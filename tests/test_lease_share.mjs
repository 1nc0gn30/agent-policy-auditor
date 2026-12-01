import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const imported = await import('../public/lease_share.js');
const LS = imported.default || globalThis.LeaseShare;

test('parses lease hashes and rejects hostile input', () => {
  assert.equal(LS.parseLeaseHash('#lease=abc_123'), 'abc_123');
  assert.equal(LS.parseLeaseHash('#lease=lease_ab12cd34ef56'), 'lease_ab12cd34ef56');
  assert.equal(LS.parseLeaseHash('#lease=FS:READ.0'), 'FS:READ.0');
  assert.equal(LS.parseLeaseHash('#lease=FS/READ'), null);
  assert.equal(LS.parseLeaseHash('#lease='), null);
  assert.equal(LS.parseLeaseHash('#lease=a b'), null);
  assert.equal(LS.parseLeaseHash('#lease=<script>'), null);
  assert.equal(LS.parseLeaseHash('#other=x'), null);
  assert.equal(LS.parseLeaseHash(''), null);
  assert.equal(LS.parseLeaseHash(null), null);
});

test('builds links and dom ids safely', () => {
  assert.equal(LS.buildLeaseHash('abc_123'), '#lease=abc_123');
  assert.equal(LS.buildLeaseHash(''), '');
  assert.equal(LS.buildLeaseHash('has space'), '');
  assert.equal(LS.buildLeaseHash(null), '');
  assert.equal(LS.domIdFor('abc_123'), 'lease-abc_123');
  assert.equal(LS.domIdFor('FS:READ.0'), 'lease-FS_READ_0');
  assert.equal(LS.domIdFor('???'), null);
  assert.equal(LS.domIdFor(''), null);
});

test('deck wires lease deep links with textContent-safe handlers', () => {
  for (const f of ['public/lease_share.js', 'public/index.html']) {
    assert.ok(fs.existsSync(path.join(ROOT, f)), `missing ${f}`);
  }
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  for (const needle of ['lease_share.js', 'btnCopyLeaseLink', 'Copy Lease Link', 'lease-flash', 'data-lease-id']) {
    assert.ok(html.includes(needle), `index.html missing: ${needle}`);
  }
  const span = html.slice(html.indexOf('function applyLeaseDeepLink'));
  assert.ok(!/\.innerHTML\s*=/.test(span.slice(0, 2600)), 'deep-link path must not use innerHTML');
});
