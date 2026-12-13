// Post-quantum readiness: the bot's per-scan checks (bot/pqc.mjs), the fleet rollup (server/pqc.mjs), the upload schema
// for the scanner's new crypto section, and the page.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pqcChecks, osCheck, legacyCheck, tls13Check, hybridCheck, pqcScore } from '../bot/pqc.mjs';
import { pqcRollup } from '../server/pqc.mjs';
import { checkInventory } from '../server/schema.mjs';

const tls = (over = {}) => ['TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3'].flatMap(protocol => ['client', 'server'].map(role => ({ protocol, role, enabled: over[`${protocol} ${role}`] ?? null, disabledByDefault: null })));
const legacyOff = { 'TLS 1.0 client': 0, 'TLS 1.0 server': 0, 'TLS 1.1 client': 0, 'TLS 1.1 server': 0 };
const status = c => c.status;

test('Windows build: 24H2/25H2 at or after KB5067036 (.7019), later releases, older builds', () => {
  assert.equal(status(osCheck({ build: 26100, ubr: 7019 })), 'ok');
  assert.equal(status(osCheck({ build: 26200, ubr: 7462 })), 'ok');
  assert.equal(status(osCheck({ build: 28000, ubr: 1 })), 'ok');
  assert.equal(status(osCheck({ build: 26100, ubr: 6899 })), 'warn');
  assert.equal(status(osCheck({ build: 22631, ubr: 5000 })), 'bad');
  assert.equal(status(osCheck({ build: 19045, ubr: 6000 })), 'bad');
  assert.equal(status(osCheck(null)), 'unknown');
});

test('TLS 1.0/1.1: off only when all four values say 0; set to 1 is bad; not set is the Windows default', () => {
  assert.equal(status(legacyCheck({ tls: tls(legacyOff) })), 'ok');
  assert.equal(status(legacyCheck({ tls: tls() })), 'warn');
  assert.equal(status(legacyCheck({ tls: tls({ ...legacyOff, 'TLS 1.0 server': 1 }) })), 'bad');
  assert.equal(status(legacyCheck({ tls: tls({ ...legacyOff, 'TLS 1.1 client': 4294967295 }) })), 'bad', '0xffffffff means on');
  assert.match(legacyCheck({ tls: tls({ ...legacyOff, 'TLS 1.1 client': null }) }).detail, /TLS 1\.1 client/);
  assert.equal(status(legacyCheck(undefined)), 'unknown');
});

test('TLS 1.3: on unless the registry turns it off', () => {
  assert.equal(status(tls13Check({ tls: tls() })), 'ok');
  assert.equal(status(tls13Check({ tls: tls({ 'TLS 1.3 client': 0 }) })), 'bad');
});

test('ML-KEM key exchange: on when offered, off-but-available on 26100.8514+, not available before', () => {
  assert.equal(status(hybridCheck({ eccCurves: ['curve25519', 'X25519MLKEM768'] }, { build: 26100, ubr: 8514 })), 'ok');
  assert.equal(status(hybridCheck({ eccCurves: ['curve25519'], eccCurvesPolicy: ['x25519_mlkem768', 'curve25519'] }, { build: 26100, ubr: 8000 })), 'ok', 'the ECC Curve Order policy counts too');
  assert.equal(status(hybridCheck({ eccCurves: ['curve25519', 'NistP256'] }, { build: 26200, ubr: 8600 })), 'warn');
  assert.equal(status(hybridCheck({ eccCurves: ['curve25519'] }, { build: 26100, ubr: 7171 })), 'info');
});

test('score: ok full points, warn half, bad and info none, unknown left out', () => {
  const c = (id, s, weight) => ({ id, status: s, weight });
  assert.equal(pqcScore([c('os', 'ok', 40), c('legacy', 'ok', 30), c('tls13', 'ok', 15), c('hybrid', 'ok', 15)]), 100);
  assert.equal(pqcScore([c('os', 'ok', 40), c('legacy', 'warn', 30), c('tls13', 'ok', 15), c('hybrid', 'info', 15)]), 70);
  assert.equal(pqcScore([c('os', 'ok', 40), c('legacy', 'unknown', 30), c('tls13', 'unknown', 15), c('hybrid', 'unknown', 15)]), 100);
  assert.equal(pqcScore([c('os', 'unknown', 40)]), null);
});

test('a scan from an older scanner is scored on the Windows build only, and says so', () => {
  const r = pqcChecks({ os: { build: 26100, ubr: 7171 } });
  assert.equal(r.score, 100);
  assert.match(r.reason, /scanner 1\.5\.0/);
  const full = pqcChecks({ os: { build: 26100, ubr: 7171 }, crypto: { tls: tls(), eccCurves: ['curve25519'] } });
  assert.equal(full.score, 70); // 40 + 15 (half of legacy) + 15 + 0 (not available yet)
  assert.equal(full.grade, 'warn');
});

const scan = (id, machineId, at, inv) => ({ id, receivedAt: at, inventory: { machineId, collectedAt: at, hardware: { system: { manufacturer: 'Contoso', model: 'Laptop 1' } }, ...inv } });

test('rollup: newest scan per computer, lowest score first, fleet average, deadlines', () => {
  const ready = { os: { build: 26100, ubr: 8600 }, crypto: { tls: tls(legacyOff), eccCurves: ['X25519MLKEM768'] } };
  const results = [
    scan('20261201000000-aaaaaaaa', 'a'.repeat(16), '2026-12-01T00:00:00Z', { os: { build: 22631, ubr: 1 } }),
    scan('20261205000000-aaaaaaab', 'a'.repeat(16), '2026-12-05T00:00:00Z', ready),
    scan('20261204000000-bbbbbbbb', 'b'.repeat(16), '2026-12-04T00:00:00Z', { os: { build: 26100, ubr: 7171 }, crypto: { tls: tls(), eccCurves: ['curve25519'] } }),
  ];
  // A scan the bot already scored keeps the bot's answer.
  results[1].pqc = { ...pqcChecks(ready) };
  const d = pqcRollup(results, Date.parse('2026-12-08T12:00:00Z'));
  assert.deepEqual(d.machines.map(m => m.score), [70, 100]);
  assert.equal(d.score, 85);
  assert.equal(d.ready, 1);
  assert.equal(d.tlsChecked, 2);
  assert.deepEqual(d.deadlines.map(x => [x.date, x.daysLeft]), [['2030-12-31', 1484], ['2031-12-31', 1849]]);
  const legacy = d.checks.find(c => c.id === 'legacy');
  assert.deepEqual([legacy.counts.ok, legacy.counts.warn], [1, 1]);
});

test('the upload schema accepts the scanner 1.5.0 crypto section and rejects anything else in it', () => {
  const base = { schema: 'hm360.inventory/1', clientVersion: '1.5.0', collectedAt: '2026-12-08T00:00:00Z', machineId: '0123456789abcdef' };
  assert.equal(checkInventory({ ...base, crypto: { tls: tls({ 'TLS 1.1 client': 4294967295 }), eccCurves: ['curve25519', 'X25519MLKEM768'], eccCurvesPolicy: [] } }).ok, true);
  assert.equal(checkInventory({ ...base, crypto: { tls: [{ protocol: 'SSL 2.0', role: 'client' }] } }).ok, false);
  assert.equal(checkInventory({ ...base, crypto: { tls: [], computer: 'x' } }).ok, false);
});

test('the scanner reads only SCHANNEL settings and the TLS groups, and is version 1.5.0', () => {
  const ps = readFileSync(new URL('../client/Invoke-HeatMapScan.ps1', import.meta.url), 'utf8');
  assert.match(ps, /\$ClientVersion = '1\.5\.0'/);
  const block = ps.slice(ps.indexOf("$inv.crypto = Part 'crypto'"), ps.indexOf('$hw = [ordered]@{}'));
  assert.match(block, /SCHANNEL\\Protocols/);
  assert.match(block, /Get-TlsEccCurve/);
  assert.doesNotMatch(block, /Set-|New-Item|Remove-|Enable-|Disable-/, 'read-only');
});

test('the page and the results panel are wired in', () => {
  const app = readFileSync(new URL('../public/app.js', import.meta.url), 'utf8');
  const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.match(html, /href="#pqc" data-route="pqc"/);
  assert.match(app, /name === 'pqc' \? await viewPqc\(\)/);
  assert.match(app, /r\.pqc \? h\('div', \{ id: 'sec-pqc' \}, pqcPanel\(r\.pqc\)\)/);
});
