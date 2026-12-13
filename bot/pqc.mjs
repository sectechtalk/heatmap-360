// Post-quantum (PQC) readiness of one computer, from its scan. Pure functions, no I/O. Report only: HeatMap never
// changes a setting; the fixes belong to Remediation 360 (clients, through Intune) and AD 360 (domain controllers).
//
// Four checks, each worth points toward a 0-100 score:
//   os      Windows has the post-quantum algorithms (ML-KEM, ML-DSA) in CNG: Windows 11 24H2/25H2 at or after
//           KB5067036 (OS build 26100.7019 / 26200.7019), or a later Windows release.                         40 points
//   legacy  TLS 1.0 and 1.1 are turned off for client and server (SCHANNEL registry). A missing value means the
//           Windows default, which still allows them on Windows 11 24H2/25H2.                                  30 points
//   tls13   TLS 1.3 is not turned off. The ML-KEM key exchange groups only work in TLS 1.3.                      15 points
//   hybrid  A post-quantum (ML-KEM) TLS key exchange group is turned on. Off by default; needs OS build
//           26100.8514 or later on 24H2/25H2.                                                                   15 points
// ok earns all of a check's points, warn half, bad and info none. Unknown checks are left out of the score.
//
// Sources (official):
//   https://support.microsoft.com/help/5067036 (KB5067036, OS builds 26200.7019 and 26100.7019)
//   https://techcommunity.microsoft.com/blog/microsoft-security-blog/post-quantum-cryptography-apis-now-generally-available-on-microsoft-platforms/4469093
//   https://learn.microsoft.com/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later
//   https://learn.microsoft.com/windows/win32/secauthn/tls-10-11-deprecation-in-windows
const RANK = { ok: 0, info: 0, unknown: 1, warn: 2, bad: 3 };
const worst = list => list.reduce((w, s) => (RANK[s] > RANK[w] ? s : w), 'ok');

export const PQC_WEIGHTS = { os: 40, legacy: 30, tls13: 15, hybrid: 15 };
export const PQC_MIN = { kb: 'KB5067036', ubr: 7019, hybridUbr: 8514, laterBuild: 28000 };
export const PQC_SOURCES = {
  kb: 'https://support.microsoft.com/help/5067036',
  apis: 'https://techcommunity.microsoft.com/blog/microsoft-security-blog/post-quantum-cryptography-apis-now-generally-available-on-microsoft-platforms/4469093',
  groups: 'https://learn.microsoft.com/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later',
  legacy: 'https://learn.microsoft.com/windows/win32/secauthn/tls-10-11-deprecation-in-windows',
};
// US federal deadlines for moving high-value assets and high-impact systems to post-quantum cryptography
// (NSA advisory, December 2026, on the June 2026 executive order).
export const PQC_DEADLINES = [
  { id: 'kex', label: 'Post-quantum key establishment (ML-KEM)', date: '2030-12-31' },
  { id: 'sig', label: 'Post-quantum digital signatures (ML-DSA)', date: '2031-12-31' },
];

const check = (id, label, status, detail, fix = null) => ({ id, label, status, detail, fix, weight: PQC_WEIGHTS[id] });
const is2xH2 = b => b === 26100 || b === 26200; // Windows 11 24H2 and 25H2 (and Server 2025 on 26100) share updates

export function osCheck(os) {
  const label = 'Windows has the post-quantum algorithms (ML-KEM, ML-DSA)';
  if (!os?.build) return check('os', label, 'unknown', 'The scan did not report the Windows build.');
  const b = os.build, ubr = os.ubr ?? 0, ver = `${b}.${ubr}`;
  if (b >= PQC_MIN.laterBuild) return check('os', label, 'ok', `OS build ${ver} is a later Windows release that includes them.`);
  if (is2xH2(b) && ubr >= PQC_MIN.ubr) return check('os', label, 'ok', `OS build ${ver} includes ${PQC_MIN.kb} (${b}.${PQC_MIN.ubr}) or later.`);
  if (is2xH2(b)) return check('os', label, 'warn', `OS build ${ver} is older than ${PQC_MIN.kb} (${b}.${PQC_MIN.ubr}).`, 'Install the latest Windows cumulative update.');
  return check('os', label, 'bad', `OS build ${ver} is older than Windows 11 24H2, which has no post-quantum algorithms.`, 'Upgrade to Windows 11 24H2 or 25H2 and install the latest cumulative update.');
}

// The SCHANNEL value for one protocol and role: on (explicitly), off (explicitly) or default (not set).
function tlsState(crypto, protocol, role) {
  const e = (crypto.tls || []).find(t => t.protocol === protocol && t.role === role);
  if (!e || e.enabled === null || e.enabled === undefined) return 'default';
  return e.enabled === 0 ? 'off' : 'on';
}

export function legacyCheck(crypto) {
  const label = 'TLS 1.0 and 1.1 turned off';
  if (!crypto) return check('legacy', label, 'unknown', 'Needs scanner 1.5.0 or later.');
  const states = ['TLS 1.0', 'TLS 1.1'].flatMap(p => ['client', 'server'].map(r => ({ name: `${p} ${r}`, s: tlsState(crypto, p, r) })));
  const on = states.filter(x => x.s === 'on'), dflt = states.filter(x => x.s === 'default');
  const fix = 'Set Enabled = 0 under SCHANNEL\\Protocols\\TLS 1.0 and TLS 1.1, Client and Server (an r360 change for clients).';
  if (on.length) return check('legacy', label, 'bad', `Turned on in the registry: ${on.map(x => x.name).join(', ')}.`, fix);
  if (dflt.length) return check('legacy', label, 'warn', `Not set, so the Windows default allows them: ${dflt.map(x => x.name).join(', ')}.`, fix);
  return check('legacy', label, 'ok', 'Turned off for client and server.');
}

export function tls13Check(crypto) {
  const label = 'TLS 1.3 on';
  if (!crypto) return check('tls13', label, 'unknown', 'Needs scanner 1.5.0 or later.');
  const off = ['client', 'server'].filter(r => tlsState(crypto, 'TLS 1.3', r) === 'off');
  if (off.length) return check('tls13', label, 'bad', `Turned off in the registry for the ${off.join(' and ')}. The post-quantum key exchange needs TLS 1.3.`, 'Remove the Enabled = 0 value under SCHANNEL\\Protocols\\TLS 1.3.');
  return check('tls13', label, 'ok', 'On (Windows 11 turns it on by default).');
}

export function hybridCheck(crypto, os) {
  const label = 'Post-quantum TLS key exchange (ML-KEM) turned on';
  if (!crypto) return check('hybrid', label, 'unknown', 'Needs scanner 1.5.0 or later.');
  const groups = [...(crypto.eccCurves || []), ...(crypto.eccCurvesPolicy || [])].filter(g => /ml-?kem/i.test(g));
  if (groups.length) return check('hybrid', label, 'ok', `Offered: ${[...new Set(groups)].join(', ')}.`);
  const b = os?.build ?? 0, ubr = os?.ubr ?? 0;
  const available = b >= PQC_MIN.laterBuild || (is2xH2(b) && ubr >= PQC_MIN.hybridUbr);
  if (available) return check('hybrid', label, 'warn', 'This build has the ML-KEM groups, but they are off (the Windows default).', 'Add x25519_mlkem768 first in the "ECC Curve Order" policy (Network > SSL Configuration Settings).');
  return check('hybrid', label, 'info', `Not available on OS build ${b}.${ubr} yet: Windows 11 24H2/25H2 needs ${b === 26200 ? 26200 : 26100}.${PQC_MIN.hybridUbr} or later.`, 'Install the latest Windows cumulative update, then turn it on.');
}

export function pqcScore(checks) {
  const known = checks.filter(c => c.status !== 'unknown');
  const max = known.reduce((n, c) => n + c.weight, 0);
  if (!max) return null;
  const got = known.reduce((n, c) => n + (c.status === 'ok' ? c.weight : c.status === 'warn' ? c.weight / 2 : 0), 0);
  return Math.round((100 * got) / max);
}

export function pqcChecks(inv) {
  const checks = [osCheck(inv.os), legacyCheck(inv.crypto), tls13Check(inv.crypto), hybridCheck(inv.crypto, inv.os)];
  const score = pqcScore(checks);
  const known = checks.filter(c => c.status !== 'unknown');
  const problems = checks.filter(c => c.status === 'warn' || c.status === 'bad');
  const partial = !inv.crypto ? ' Only the Windows build was checked: the TLS settings need scanner 1.5.0 or later.' : '';
  const reason = score === null ? 'Not enough data to check.'
    : `Score ${score}/100. ${problems.length ? `${problems.map(c => c.label).join('; ')} ${problems.length === 1 ? 'needs' : 'need'} attention.` : 'Ready as far as this computer goes.'}${partial}`;
  return { status: 'checked', grade: known.length ? worst(known.map(c => c.status)) : 'unknown', score, reason, checks, sources: PQC_SOURCES };
}

// ---------- ML-DSA certificate readiness (health check "Can use ML-DSA certificates", bot/health.mjs) ----------
// Post-quantum readiness of one scanned machine: can Windows on it use ML-DSA (FIPS 204) certificates?
// From the build the scanner already reports (no new data is collected). Sources, Microsoft Learn and support pages:
//   Windows 11 24H2 (26100) and 25H2 (26200): ML-DSA in CNG and certificate validation from KB5067036,
//     builds 26100.7019 / 26200.7019 (October 28, 2025) and every later update.
//   Windows Server 2025 (26100): AD CS ML-DSA and validation from KB5087539, build 26100.32860 (May 12, 2026).
// Updates are cumulative, so a higher UBR includes them. Earlier Windows (10, 11 23H2 and older, Server 2022 and older)
// has no ML-DSA support and gets none.
export const MLDSA = {
  client: { builds: [26100, 26200], ubr: 7019, kb: 'KB5067036', url: 'https://support.microsoft.com/help/5067036' },
  server: { builds: [26100], ubr: 32860, kb: 'KB5087539', url: 'https://support.microsoft.com/help/5087539' },
};

const isServer = os => /server/i.test(`${os?.name || ''} ${os?.edition || ''}`);

// Returns { ready: true|false|null, status: 'ok'|'info'|'unknown', detail }.
export function mlDsaReady(os, hotfixes = []) {
  if (!os || !Number.isInteger(os.build)) return { ready: null, status: 'unknown', detail: 'Not reported (the scan did not include the Windows build)' };
  const server = isServer(os);
  const need = server ? MLDSA.server : MLDSA.client;
  const what = server ? 'Windows Server 2025' : 'Windows 11 24H2 or 25H2';
  const ubr = Number.isInteger(os.ubr) ? os.ubr : 0;
  const build = `${os.build}.${ubr}`;
  if (!need.builds.includes(os.build))
    return { ready: false, status: 'info', detail: `No: build ${build} has no ML-DSA support. Needs ${what} with ${need.kb} or later.` };
  const hasKb = (hotfixes || []).some(h => String(h?.id || '').toUpperCase() === need.kb);
  if (ubr >= need.ubr || hasKb) return { ready: true, status: 'ok', detail: `Yes: build ${build} includes ${need.kb} (ML-DSA certificates validate).` };
  return { ready: false, status: 'info', detail: `Not yet: build ${build} is ${what} but older than ${need.kb} (build ${os.build}.${need.ubr}). Install the latest cumulative update.` };
}
