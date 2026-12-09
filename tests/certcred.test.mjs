import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { loadClientCertificate } from '../server/certcred.mjs';

// A throwaway self-signed certificate is made at test time, so no key is ever committed.
let hasOpenssl = true;
try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); } catch { hasOpenssl = false; }
async function makeCert(alg = 'rsa:2048') {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'hm360-cert-'));
  const key = path.join(dir, 'key.pem'), crt = path.join(dir, 'cert.pem');
  const args = ['req', '-x509', '-nodes', '-days', '2', '-subj', '/CN=heatmap-360-signin.contoso.example', '-keyout', key, '-out', crt];
  if (alg.startsWith('ec')) args.splice(3, 0, '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256'); else args.splice(3, 0, '-newkey', alg);
  execFileSync('openssl', args, { stdio: 'ignore' });
  return { key, crt, keyText: await readFile(key, 'utf8'), crtText: await readFile(crt, 'utf8') };
}

test('certificate credential: reads cert + key, gives msal the SHA-256 thumbprint, never the key in errors', { skip: !hasOpenssl && 'openssl is not installed' }, async () => {
  const c = await makeCert();
  const both = loadClientCertificate({ certFile: 'x', read: () => c.crtText + c.keyText });
  assert.match(both.thumbprintSha256, /^[0-9A-F]{64}$/);
  assert.match(both.privateKey, /BEGIN PRIVATE KEY/);
  assert.match(both.x5c, /BEGIN CERTIFICATE/);
  const split = loadClientCertificate({ certFile: c.crt, keyFile: c.key });
  assert.equal(split.thumbprintSha256, both.thumbprintSha256);

  const other = await makeCert();
  assert.throws(() => loadClientCertificate({ certFile: 'x', read: () => c.crtText + other.keyText }), /does not belong/);
  assert.throws(() => loadClientCertificate({ certFile: 'x', read: () => c.keyText }), /no certificate/);
  assert.throws(() => loadClientCertificate({ certFile: 'x', read: () => c.crtText }), /No unencrypted private key/);
  assert.throws(() => loadClientCertificate({ certFile: 'x', read: () => c.crtText + c.keyText, now: () => Date.now() + 10 * 86_400_000 }), /expired/);
  const ec = await makeCert('ec');
  assert.throws(() => loadClientCertificate({ certFile: 'x', read: () => ec.crtText + ec.keyText }), /RSA key/);
  try { loadClientCertificate({ certFile: 'x', read: () => c.crtText + other.keyText }); } catch (e) { assert.doesNotMatch(e.message, /PRIVATE KEY-----/); }
});

test('certificate credential: sign-in is created with the certificate instead of a managed identity', { skip: !hasOpenssl && 'openssl is not installed' }, async () => {
  const { createAuth } = await import('../server/auth.mjs');
  const c = await makeCert();
  const cert = loadClientCertificate({ certFile: 'x', read: () => c.crtText + c.keyText });
  const config = { tenantId: '00000000-0000-4000-8000-000000000001', clientId: '11111111-2222-3333-4444-555555555555', redirectUri: 'https://heatmap-360.contoso.example/auth/callback' };
  const auth = createAuth({ config, clientCertificate: cert });
  assert.equal(typeof auth.beginSignIn, 'function');
  assert.equal(typeof auth.appToken, 'function');
  assert.throws(() => createAuth({ config }), /managed identity .* or HM360_CLIENT_CERT_FILE/);
});
