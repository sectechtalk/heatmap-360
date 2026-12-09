import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdtemp, readdir, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createApp, summarize } from '../server/index.mjs';
import { loadConfig } from '../server/config.mjs';
import { createLocalStore } from '../server/datastore.mjs';
import { analyze } from '../bot/analyze.mjs';
import { parseReleaseInfo } from '../bot/windows.mjs';

const fx = n => readFileSync(new URL(`./fixtures/${n}`, import.meta.url), 'utf8');
const inv = JSON.parse(fx('inventory.sample.json'));

async function start(env = {}, extra = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'hm360-srv-'));
  const config = loadConfig({ HM360_DATA_DIR: dir, HM360_PUBLIC_URL: 'https://heatmap.contoso.example', ...env });
  const server = createApp({ config, store: createLocalStore(dir), auth: null, ...extra }).listen(0);
  return { dir, server, base: `http://127.0.0.1:${server.address().port}` };
}
const post = (base, body, type = 'application/json') => fetch(`${base}/api/scans`, { method: 'POST', headers: { 'content-type': type }, body: typeof body === 'string' ? body : JSON.stringify(body) });

test('upload: valid inventory is stored in the inbox with only a token hash', async () => {
  const { dir, server, base } = await start();
  try {
    const r = await post(base, { ...inv, apps: [...inv.apps, { name: 'Tool for jane.doe@contoso.example', version: '1', publisher: 'C:\\Users\\jane\\x' }] });
    assert.equal(r.status, 202);
    const { id, token } = await r.json();
    assert.match(id, /^\d{14}-[0-9a-f]{8}$/);
    const rec = JSON.parse(await readFile(path.join(dir, 'inbox', `${id}.json`), 'utf8'));
    assert.equal(rec.schema, 'hm360.upload/1');
    assert.match(rec.tokenHash, /^[0-9a-f]{64}$/);
    assert.ok(!JSON.stringify(rec).includes(token), 'the token itself is never stored');
    assert.ok(!JSON.stringify(rec).includes('jane'), 'emails and user folders are scrubbed');
  } finally { server.close(); }
});

test('upload: strict validation, size limit and rate limit', async () => {
  const { dir, server, base } = await start({ HM360_UPLOADS_PER_10MIN: '6' });
  try {
    assert.equal((await post(base, { ...inv, extra: 1 })).status, 422);
    assert.equal((await post(base, { ...inv, machineId: 'PC01' })).status, 422);
    assert.equal((await post(base, 'nope', 'text/plain')).status, 422);
    assert.equal((await post(base, { ...inv, apps: Array(3001).fill(inv.apps[0]) })).status, 422, 'too many items');
    assert.equal((await post(base, { ...inv, apps: Array(2000).fill({ name: 'x'.repeat(600), version: '1', publisher: 'p' }) })).status, 413, 'over 1 MB');
    assert.equal((await post(base, inv)).status, 202);
    assert.equal((await post(base, inv)).status, 202);
    const limited = await post(base, inv);
    assert.equal(limited.status, 429);
    assert.ok(Number(limited.headers.get('retry-after')) > 0);
    assert.equal((await readdir(path.join(dir, 'inbox'))).length, 2);
  } finally { server.close(); }
});

test('uploader: token unlocks status and the .mhtml results of that scan only', async () => {
  const { dir, server, base } = await start();
  try {
    const { id, token } = await (await post(base, inv)).json();
    const auth = t => ({ headers: { authorization: `Bearer ${t}` } });
    assert.equal((await fetch(`${base}/api/scans/${id}/status`)).status, 404);
    assert.equal((await fetch(`${base}/api/scans/${id}/status`, auth('x'.repeat(43)))).status, 404);
    assert.equal((await (await fetch(`${base}/api/scans/${id}/status`, auth(token))).json()).state, 'queued');
    assert.equal((await fetch(`${base}/api/scans/${id}/report.mhtml`, auth(token))).status, 409);
    assert.equal((await fetch(`${base}/api/scans/${id}/report.pdf`, auth(token))).status, 404, 'the scan PDF is gone');
    // the bot runs
    const upload = JSON.parse(await readFile(path.join(dir, 'inbox', `${id}.json`), 'utf8'));
    const info = parseReleaseInfo(fx('release-info.html'));
    const result = await analyze(upload, { releaseInfo: async () => info, knownIssuesPage: async () => fx('known-issues.html'), wingetLatest: async () => null, kev: async () => ({ kev: JSON.parse(fx('kev.sample.json')), epss: {} }) });
    await createLocalStore(dir).put(`results/${id}.json`, result);
    assert.equal((await (await fetch(`${base}/api/scans/${id}/status`, auth(token))).json()).state, 'done');
    assert.equal((await fetch(`${base}/api/scans/${id}/report.mhtml`, auth('x'.repeat(43)))).status, 404, 'another token gets nothing');
    const file = await fetch(`${base}/api/scans/${id}/report.mhtml`, auth(token));
    assert.equal(file.status, 200);
    assert.equal(file.headers.get('content-type'), 'message/rfc822');
    assert.match(file.headers.get('content-disposition'), new RegExp(`HeatMap360-${id}\\.mhtml`));
    const text = Buffer.from(await file.arrayBuffer()).toString('utf8');
    assert.match(text, /^From: <Saved by HeatMap 360>\r\n/);
    const html = Buffer.from(text.split('Content-Transfer-Encoding: base64\r\n')[1].split('\r\n\r\n')[1].split('--')[0].replace(/\s/g, ''), 'base64').toString('utf8');
    assert.match(html, /<h1>HeatMap 360 scan results<\/h1>/);
    assert.match(html, /Windows updates/);
    assert.doesNotMatch(html, /<script/i);
  } finally { server.close(); }
});

test('admin pages need sign-in + elevation; dev mode lists and shows scans', async () => {
  const a = await start();
  try {
    assert.equal((await fetch(`${a.base}/api/admin/scans`)).status, 401);
    const me = await (await fetch(`${a.base}/api/me`)).json();
    assert.equal(me.signedIn, false);
    assert.equal((await fetch(`${a.base}/auth/signin`)).status, 503);
  } finally { a.server.close(); }
  const b = await start({ HM360_DEV_ADMIN: '1' });
  try {
    const { id } = await (await post(b.base, inv)).json();
    const upload = JSON.parse(await readFile(path.join(b.dir, 'inbox', `${id}.json`), 'utf8'));
    const result = await analyze(upload, { releaseInfo: async () => { throw new Error('offline'); }, knownIssuesPage: async () => '', wingetLatest: async () => null, kev: async () => { throw new Error('offline'); } });
    await createLocalStore(b.dir).put(`results/${id}.json`, result);
    const list = await (await fetch(`${b.base}/api/admin/scans`)).json();
    assert.equal(list.scans[0].id, id);
    assert.equal(list.scans[0].computer, 'Contoso Laptop 14');
    const one = await (await fetch(`${b.base}/api/admin/scans/${id}`)).json();
    assert.equal(one.tokenHash, undefined);
    assert.equal(one.windows.status, 'unknown');
    assert.equal((await fetch(`${b.base}/api/admin/scans/../../etc`)).status, 404);
  } finally { b.server.close(); }
  assert.equal(loadConfig({ HM360_DEV_ADMIN: '1', NODE_ENV: 'production' }).devAdmin, false);
  assert.equal(loadConfig({ HM360_DEV_ADMIN: '1', HM360_BIND: '0.0.0.0' }).devAdmin, false);
  const box = { HM360_DEV_ADMIN: '1', HM360_BIND: '0.0.0.0', HM360_DEV_ADMIN_CONTAINER: '1' };
  assert.equal(loadConfig(box).devAdmin, true);
  assert.equal(loadConfig({ ...box, NODE_ENV: 'production' }).devAdmin, false);
  assert.equal(loadConfig({ ...box, HM360_DATA_REPO: 'contoso/data' }).devAdmin, false);
  assert.equal(loadConfig({ ...box, HM360_TENANT_ID: 't', HM360_CLIENT_ID: 'c' }).devAdmin, false);
});

test('sign-out works without a live session; a failed elevation check is reported, not shown as "not elevated"', async () => {
  let mode = 'member';
  const fakeAuth = {
    beginSignIn: async () => '/signed-in-elsewhere',
    completeSignIn: async s => { s.user = { oid: '0', upn: 'admin@contoso.example', name: 'Admin' }; },
    elevated: async () => { if (mode === 'expired') throw Object.assign(new Error('Session expired'), { status: 401 }); if (mode === 'down') throw new Error('Graph 503'); return true; },
    signOut: async () => {},
  };
  const { server, base } = await start({}, { auth: fakeAuth });
  try {
    // no session at all (app restarted after scaling to zero): still clears the cookie
    const bare = await fetch(`${base}/auth/signout`, { method: 'POST' });
    assert.equal(bare.status, 200);
    assert.match(bare.headers.get('set-cookie'), /Max-Age=0/);
    const r = await fetch(`${base}/auth/signin`, { redirect: 'manual' });
    const cookie = r.headers.get('set-cookie').split(';')[0];
    await fetch(`${base}/auth/callback?code=x`, { headers: { cookie }, redirect: 'manual' });
    const me = async () => (await fetch(`${base}/api/me`, { headers: { cookie } })).json();
    assert.deepEqual([(await me()).elevated, (await me()).elevationError], [true, null]);
    mode = 'down';
    const down = await me();
    assert.deepEqual([down.signedIn, down.elevated, down.elevationError], [true, false, 'check']);
    // a live session still needs the CSRF token
    assert.equal((await fetch(`${base}/auth/signout`, { method: 'POST', headers: { cookie } })).status, 403);
    mode = 'expired';
    const expired = await me();
    assert.deepEqual([expired.signedIn, expired.elevationError], [false, 'signin']);
    assert.equal((await fetch(`${base}/auth/signout`, { method: 'POST', headers: { cookie, 'x-csrf': expired.csrf } })).status, 200);
    assert.equal((await me()).csrf, null, 'session destroyed');
  } finally { server.close(); }
});

test('scanner download is pre-filled with this server address; pages carry CSP', async () => {
  const { server, base } = await start();
  try {
    const s = await (await fetch(`${base}/client/Invoke-HeatMapScan.ps1`)).text();
    assert.match(s, /\[string\]\$Server = 'https:\/\/heatmap\.contoso\.example'/);
    const page = await fetch(`${base}/`);
    assert.match(page.headers.get('content-security-policy'), /default-src 'self'/);
    assert.match(await page.text(), /HeatMap 360/);
  } finally { server.close(); }
});

test('summarize hides inventory detail', () => {
  assert.deepEqual(summarize({ id: 'x', rejected: 'bad', receivedAt: 'r' }).state, 'rejected');
});

test('settings: only Settings Admins read or change where the findings table lives', async () => {
  let project = false;
  const fakeAuth = {
    beginSignIn: async () => '/x', signOut: async () => {},
    completeSignIn: async s => { s.user = { oid: '0', upn: 'admin@contoso.example', name: 'Admin' }; },
    elevated: async () => true,
    projectAdmin: async () => project,
  };
  const { dir, server, base } = await start({}, { auth: fakeAuth });
  try {
    assert.equal((await fetch(`${base}/api/admin/settings`)).status, 401);
    const r = await fetch(`${base}/auth/signin`, { redirect: 'manual' });
    const cookie = r.headers.get('set-cookie').split(';')[0];
    await fetch(`${base}/auth/callback?code=x`, { headers: { cookie }, redirect: 'manual' });
    let me = await (await fetch(`${base}/api/me`, { headers: { cookie } })).json();
    assert.deepEqual([me.elevated, me.projectAdmin], [true, false]);
    assert.equal((await fetch(`${base}/api/admin/settings`, { headers: { cookie } })).status, 403, 'HeatMap admin alone is not enough');
    project = true;
    me = await (await fetch(`${base}/api/me`, { headers: { cookie } })).json();
    assert.equal(me.projectAdmin, true);
    const put = (body, csrf = me.csrf) => fetch(`${base}/api/admin/settings/findings`, { method: 'PUT', headers: { cookie, 'content-type': 'application/json', ...(csrf ? { 'x-csrf': csrf } : {}) }, body: JSON.stringify(body) });
    assert.equal((await put({ account: 'stheatmap360new' }, null)).status, 403, 'CSRF token required');
    assert.equal((await put({ account: 'Bad/Name' })).status, 400);
    assert.equal((await put({ account: 'stheatmap360new', table: '1x' })).status, 400);
    assert.equal((await put({ account: 'stheatmap360new', key: 'secret' })).status, 400, 'nothing but names');
    const ok = await put({ account: 'stheatmap360new', table: 'findings2' });
    assert.equal(ok.status, 200);
    const saved = JSON.parse(await readFile(path.join(dir, 'settings', 'findings.json'), 'utf8'));
    assert.deepEqual(saved.findings, { account: 'stheatmap360new', table: 'findings2' });
    assert.equal(saved.updatedBy, 'admin@contoso.example');
    const got = await (await fetch(`${base}/api/admin/settings`, { headers: { cookie } })).json();
    assert.equal(got.findings.account, 'stheatmap360new');
  } finally { server.close(); }
});

test('GitHub data store: replacing the settings file sends its current sha; other paths are refused', async () => {
  const { createGitHubStore } = await import('../server/datastore.mjs');
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, method: init.method || 'GET', body: init.body ? JSON.parse(init.body) : null });
    if (!init.method) return Response.json({ sha: 'abc123' });
    return Response.json({});
  };
  const s = createGitHubStore({ owner: 'contoso', repo: 'data', token: 't', fetchImpl });
  await s.put('settings/findings.json', { schema: 'hm360.settings/1' });
  assert.equal(calls.at(-1).method, 'PUT');
  assert.equal(calls.at(-1).body.sha, 'abc123');
  await assert.rejects(s.put('settings/other.json', {}), /refusing/);
});

test('inventory catalog: admins only, empty until the findings job writes a snapshot, then the snapshot', async () => {
  const a = await start();
  try { assert.equal((await fetch(`${a.base}/api/admin/catalog`)).status, 401); } finally { a.server.close(); }
  const { dir, server, base } = await start({ HM360_DEV_ADMIN: '1' });
  try {
    let r = await (await fetch(`${base}/api/admin/catalog`)).json();
    assert.deepEqual([r.generatedAt, r.items], [null, []]);
    const snap = { schema: 'hm360.catalog/1', generatedAt: '2026-11-27T10:00:00.000Z', machines: 1, versions: 1, items: [{ kind: 'driver', name: 'Contoso NIC', versions: [{ version: '1.2', status: 'Not checked', machines: ['0123456789abcdef'] }], history: [], installs: [] }] };
    await createLocalStore(dir).put('catalog/catalog.json', snap);
    r = await (await fetch(`${base}/api/admin/catalog`)).json();
    assert.equal(r.items[0].name, 'Contoso NIC');
    await createLocalStore(dir).put('catalog/catalog.json', { schema: 'other' });
    assert.deepEqual((await (await fetch(`${base}/api/admin/catalog`)).json()).items, [], 'an unknown file is not shown');
  } finally { server.close(); }
});

test('inventory catalog: admins confirm or reject a product match; the page sees it before the job runs again', async () => {
  const { dir, server, base } = await start({ HM360_DEV_ADMIN: '1' });
  try {
    const key = 'app|contoso remote helper|contoso';
    await createLocalStore(dir).put('catalog/catalog.json', { schema: 'hm360.catalog/1', generatedAt: '2026-11-27T10:00:00.000Z', machines: 1, versions: 1,
      items: [{ kind: 'app', name: 'Contoso Remote Helper', product: { key, status: 'proposed', cpe: 'a:contoso:helper', candidates: [] }, versions: [], history: [], installs: [] }] });
    const put = body => fetch(`${base}/api/admin/catalog/products`, { method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    assert.equal((await put({ key, cpe: 'a:contoso:remote helper' })).status, 400, 'product names are checked');
    assert.equal((await put({ key: '../x', cpe: null })).status, 400);
    assert.equal((await put({ key, cpe: 'a:contoso:remote_helper', extra: 1 })).status, 400);
    assert.equal((await put({ key, cpe: 'a:contoso:remote_helper' })).status, 200);
    const saved = JSON.parse(await readFile(path.join(dir, 'settings', 'products.json'), 'utf8'));
    assert.equal(saved.choices[key], 'a:contoso:remote_helper');
    assert.equal((await (await fetch(`${base}/api/admin/catalog`)).json()).items[0].product.choice, 'a:contoso:remote_helper');
    assert.equal((await put({ key, cpe: null })).status, 200);
    assert.equal((await (await fetch(`${base}/api/admin/catalog`)).json()).items[0].product.choice, null);
  } finally { server.close(); }
});

test('local dev-admin mode answers only loopback host names (no DNS rebinding)', async () => {
  const { isLoopbackHost } = await import('../server/index.mjs');
  for (const h of ['localhost', 'localhost:3460', '127.0.0.1:3460', '[::1]:3460', 'LOCALHOST:3460']) assert.equal(isLoopbackHost(h), true, h);
  for (const h of ['', 'evil.contoso.example', 'localhost.contoso.example:3460', '127.0.0.1.nip.io', '10.0.0.5:3460', 'localhost:3460@evil']) assert.equal(isLoopbackHost(h), false, h);
  const { request } = await import('node:http');
  const get = (port, host) => new Promise((resolve, reject) => {
    request({ host: '127.0.0.1', port, path: '/api/admin/scans', headers: { host } }, r => { r.resume(); resolve(r.statusCode); }).on('error', reject).end();
  });
  const b = await start({ HM360_DEV_ADMIN: '1' });
  try {
    const port = b.server.address().port;
    assert.equal(await get(port, `localhost:${port}`), 200);
    assert.equal(await get(port, `rebind.contoso.example:${port}`), 421);
  } finally { b.server.close(); }
  const signedIn = await start({});
  try { assert.equal(await get(signedIn.server.address().port, 'heatmap-360.contoso.example'), 401); } finally { signedIn.server.close(); }
});

test('every response carries the browser isolation headers', async () => {
  const b = await start({});
  try {
    const r = await fetch(`${b.base}/api/health`);
    assert.equal(r.headers.get('cross-origin-opener-policy'), 'same-origin');
    assert.equal(r.headers.get('cross-origin-resource-policy'), 'same-origin');
    assert.match(r.headers.get('permissions-policy'), /camera=\(\)/);
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    assert.match(r.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  } finally { b.server.close(); }
});

test('the runtime image has no npm CLI and takes Debian security fixes', () => {
  const docker = readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
  const final = docker.slice(docker.lastIndexOf('\nFROM '));
  assert.match(final, /apt-get upgrade/);
  assert.match(final, /rm -rf [^\n]*\/usr\/local\/lib\/node_modules\/npm/);
  assert.doesNotMatch(final, /\bnpm (ci|install)\b/);
});

test('the bot workflow pins actions to a commit', () => {
  const yml = readFileSync(new URL('../bot/process.yml', import.meta.url), 'utf8');
  for (const m of yml.matchAll(/uses:\s*(\S+)/g)) assert.match(m[1], /@[0-9a-f]{40}$/, m[1]);
});
