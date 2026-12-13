// PQC readiness page: the post-quantum readiness of every scanned computer, from the newest scan of each. Report only:
// it never changes anything and never contacts a computer. Fixes belong to Remediation 360 (clients, through Intune)
// and AD 360 (domain controllers, TLS on servers, certificate logons); certificates and CAs to Certificates 360.
//
// The bot scores each scan (bot/pqc.mjs, results/<id>.json section "pqc"). A scan the bot processed before it scored
// PQC is scored here with the same code, so older scans still count (only the Windows build check, until the computer
// is scanned again with scanner 1.5.0 or later).
import { pqcChecks, PQC_DEADLINES, PQC_WEIGHTS, PQC_SOURCES } from '../bot/pqc.mjs';
import { latestPerMachine, machineOf } from './exposure.mjs';

const DAY = 86_400_000;
const STATUSES = ['ok', 'warn', 'bad', 'info', 'unknown'];

export function machinePqc(r, now = Date.now()) {
  const p = r.pqc?.status === 'checked' ? r.pqc : pqcChecks(r.inventory);
  return { ...machineOf(r, now), score: p.score ?? null, grade: p.grade, reason: p.reason,
    tlsChecked: Boolean(r.inventory.crypto),
    checks: p.checks.map(c => ({ id: c.id, label: c.label, status: c.status, detail: c.detail, fix: c.fix })) };
}

export function pqcRollup(results, now = Date.now()) {
  const machines = latestPerMachine(results).map(r => machinePqc(r, now)).sort((a, b) => (a.score ?? 101) - (b.score ?? 101));
  const scored = machines.filter(m => m.score !== null);
  const score = scored.length ? Math.round(scored.reduce((n, m) => n + m.score, 0) / scored.length) : null;
  const checks = Object.keys(PQC_WEIGHTS).map(id => {
    const rows = machines.map(m => m.checks.find(c => c.id === id)).filter(Boolean);
    const counts = Object.fromEntries(STATUSES.map(s => [s, rows.filter(c => c.status === s).length]));
    return { id, label: rows[0]?.label ?? id, weight: PQC_WEIGHTS[id], counts, fix: rows.find(c => c.fix)?.fix ?? null };
  });
  const today = Date.parse(new Date(now).toISOString().slice(0, 10));
  const deadlines = PQC_DEADLINES.map(d => ({ ...d, daysLeft: Math.round((Date.parse(d.date) - today) / DAY) }));
  return { generatedAt: new Date(now).toISOString(), score, machines, scored: scored.length, tlsChecked: machines.filter(m => m.tlsChecked).length,
    ready: machines.filter(m => m.score === 100).length, checks, deadlines, sources: PQC_SOURCES };
}
