// Driver makers' own download sources (approved by the owner 2026-12-07): the newest driver a maker publishes for a
// device, so drivers Windows Update calls current are still compared with the maker's latest release.
//   NVIDIA  GeForce/RTX/Quadro cards: NVIDIA's driver lookup service, the one nvidia.com's driver search uses
//           (product IDs from www.nvidia.com/Download/API/lookupValueSearch.aspx, latest driver from gfwsl.geforce.com).
//   Intel   processor graphics and Arc: the Intel Download Center page for that graphics family (www.intel.com).
//   Realtek PCIe network controllers: Realtek's download list for that family (www.realtek.com).
// Read only: only these hosts, plain HTTPS GETs, the answers are parsed as text and never executed. Realtek audio,
// Wi-Fi, Bluetooth and card reader drivers are published only by the PC maker, so they are not looked up here.
import { compareVersions } from './apps.mjs';

const UA = 'HeatMap360-bot/1.0 (+https://github.com/<your-account>/heatmap-360)';
export const DRIVER_HOSTS = new Set(['www.nvidia.com', 'gfwsl.geforce.com', 'www.intel.com', 'www.realtek.com']);

const NVIDIA_PRODUCTS = 'https://www.nvidia.com/Download/API/lookupValueSearch.aspx?TypeID=3';
const nvidiaLookup = (psid, pfid) => 'https://gfwsl.geforce.com/services_toolkit/services/com/nvidia/services/AjaxDriverService.php?' +
  new URLSearchParams({ func: 'DriverManualLookup', psid, pfid, osID: '57', languageCode: '1033', beta: '0', isWHQL: '1', dltype: '-1', dch: '1', upCRD: '0', qnf: '0', sort1: '0', numberOfResults: '1' });

// Intel graphics families and their Download Center pages, newest first.
export const INTEL_GRAPHICS = [
  { match: /\bArc\b/i, id: '785597', path: 'intel-arc-iris-xe-graphics-windows.html', family: 'Intel Arc Graphics' },
  { match: /Iris\s*(\(R\)|®)?\s*Xe|UHD Graphics 7\d\d\b/i, id: '864990', path: 'intel-11th-14th-gen-processor-graphics-windows.html', family: 'Intel 11th-14th Gen Processor Graphics' },
  { match: /UHD Graphics 6\d\d\b|\bHD Graphics 6\d\d\b|Iris\s*(\(R\)|®)?\s*Plus/i, id: '776137', path: 'intel-7th-10th-gen-processor-graphics-windows.html', family: 'Intel 7th-10th Gen Processor Graphics' },
];
const intelPage = g => `https://www.intel.com/content/www/us/en/download/${g.id}/${g.path}`;
export const REALTEK_LAN = 'https://www.realtek.com/Download/List?cate_id=584';

const MONTHS = { january: 1, february: 2, march: 3, april: 4, may: 5, june: 6, july: 7, august: 8, september: 9, october: 10, november: 11, december: 12 };
const plain = html => String(html).replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/&nbsp;/g, ' ').replace(/\s+/g, ' ');
const isoFromWords = s => { const m = String(s || '').match(/\b([A-Z][a-z]+) (\d{1,2}), (\d{4})\b/); return m && MONTHS[m[1].toLowerCase()] ? `${m[3]}-${String(MONTHS[m[1].toLowerCase()]).padStart(2, '0')}-${m[2].padStart(2, '0')}` : null; };

// ---------- NVIDIA ----------

// Windows reports NVIDIA drivers as 32.0.15.9186; NVIDIA calls that 591.86 (the last five digits of the last two parts).
export function nvidiaVersion(windowsVersion) {
  const p = String(windowsVersion || '').split('.');
  if (p.length !== 4 || !p.every(x => /^\d+$/.test(x))) return null;
  const d = (p[2] + p[3].padStart(4, '0')).slice(-5);
  return `${Number(d.slice(0, 3))}.${d.slice(3)}`;
}
export function parseNvidiaProducts(xml) {
  return [...String(xml).matchAll(/<LookupValue ParentID="(\d+)"[^>]*>\s*<Name>([^<]+)<\/Name>\s*<Value>(\d+)<\/Value>/g)]
    .map(m => ({ psid: m[1], name: m[2].trim(), pfid: m[3] }));
}
export const nvidiaCardName = name => String(name || '').replace(/^NVIDIA\s+/i, '').replace(/\s+/g, ' ').trim();
export function parseNvidiaDriver(json) {
  const d = json?.IDS?.[0]?.downloadInfo;
  if (!d || !/^\d+\.\d+$/.test(d.Version || '')) return null;
  const date = Number.isNaN(Date.parse(d.ReleaseDateTime)) ? null : new Date(`${d.ReleaseDateTime} 12:00 UTC`).toISOString().slice(0, 10);
  const link = /^https:\/\/www\.nvidia\.com\/[\w./-]+$/.test(d.DetailsURL || '') ? d.DetailsURL : null;
  return { version: d.Version, date, link, title: decodeURIComponent(d.Name || '') || null };
}

// ---------- Intel ----------

export function parseIntelPage(html) {
  const t = plain(html);
  const v = t.match(/\bVersion\s+(\d+\.\d+\.\d+\.\d+)/);
  return v ? { version: v[1], date: isoFromWords(t.slice(v.index, v.index + 200)) } : null;
}

// ---------- Realtek ----------

// Rows like "Win10/Win11 Auto Installation Program (NDIS) 10.80.50 2026/10/05". Installed 10.63.1014.2022 is package
// 10.63; NetAdapterCx packages (Windows 11) are 11.x.
export function parseRealtekList(html) {
  const t = plain(html);
  return [...t.matchAll(/(Win[^|]{0,120}?)\s(\d+\.\d+(?:\.\d+)?)\s(\d{4})\/(\d{2})\/(\d{2})/g)]
    .filter(m => /auto installation/i.test(m[1]))
    .map(m => ({ label: m[1].trim(), version: m[2], date: `${m[3]}-${m[4]}-${m[5]}` }));
}
export const realtekPackage = v => { const p = String(v || '').split('.'); return p.length >= 2 && /^\d+$/.test(p[0]) && /^\d+$/.test(p[1]) ? `${Number(p[0])}.${Number(p[1])}` : null; };
const realtekShort = v => { const p = String(v).split('.'); return `${Number(p[0])}.${Number(p[1])}`; };

// ---------- the lookup ----------

export function driverVendorFor(item) {
  const name = String(item.name || ''), vendor = String(item.vendor || '');
  if (/nvidia/i.test(vendor + name) && /\b(GeForce|RTX|GTX|Quadro|TITAN)\b/i.test(name) && !/audio|usb|controller/i.test(name)) return 'nvidia';
  if (/intel/i.test(vendor + name) && INTEL_GRAPHICS.some(g => g.match.test(name))) return 'intel';
  if (/realtek/i.test(vendor + name) && /\bPCIe\b.*\b(FE|GbE|2\.5GbE|5GbE|10GbE)\b|\bGaming\b.*GbE/i.test(name)) return 'realtek-lan';
  return null;
}

// { vendor, installed, latest, date, source, family } or null when the maker has no lookup for this device.
export function createDriverVendors({ fetchImpl = (...a) => fetch(...a) } = {}) {
  const memo = new Map();
  const once = (key, fn) => { if (!memo.has(key)) { const p = fn(); memo.set(key, p); p.catch(() => memo.delete(key)); } return memo.get(key); };
  async function get(url, type = 'text') {
    const u = new URL(url);
    if (u.protocol !== 'https:' || !DRIVER_HOSTS.has(u.hostname)) throw new Error(`${u.hostname} is not an allowed driver source`);
    const r = await fetchImpl(url, { headers: { 'user-agent': UA, accept: type === 'json' ? 'application/json' : 'text/html, application/xml' }, signal: AbortSignal.timeout(30_000) });
    if (!r.ok) throw new Error(`${u.hostname} returned HTTP ${r.status}`);
    const body = await r.text();
    if (body.length > 5_000_000) throw new Error(`${u.hostname} answer is too large`);
    return type === 'json' ? JSON.parse(body) : body;
  }
  return {
    async latest(item) {
      const which = driverVendorFor(item);
      if (which === 'nvidia') {
        const installed = nvidiaVersion(item.version);
        if (!installed) return null;
        const card = nvidiaCardName(item.name).toLowerCase();
        const p = (await once('nvidia-products', async () => parseNvidiaProducts(await get(NVIDIA_PRODUCTS)))).find(x => x.name.toLowerCase() === card);
        if (!p) return { vendor: 'NVIDIA', installed, latest: null, note: `NVIDIA's driver search has no product named "${nvidiaCardName(item.name)}".` };
        const d = await once(`nvidia-${p.psid}-${p.pfid}`, async () => parseNvidiaDriver(await get(nvidiaLookup(p.psid, p.pfid), 'json')));
        if (!d) return { vendor: 'NVIDIA', installed, latest: null, note: 'NVIDIA\'s driver search returned no driver for this card.' };
        return { vendor: 'NVIDIA', installed, latest: d.version, date: d.date, source: d.link || 'https://www.nvidia.com/en-us/drivers/', family: d.title };
      }
      if (which === 'intel') {
        const g = INTEL_GRAPHICS.find(x => x.match.test(String(item.name)));
        const d = await once(`intel-${g.id}`, async () => parseIntelPage(await get(intelPage(g))));
        if (!d) return { vendor: 'Intel', installed: item.version, latest: null, note: `Intel's ${g.family} page lists no version.` };
        return { vendor: 'Intel', installed: item.version, latest: d.version, date: d.date, source: intelPage(g), family: g.family };
      }
      if (which === 'realtek-lan') {
        const installed = realtekPackage(item.version);
        if (!installed) return null;
        const major = installed.split('.')[0];
        const rows = (await once('realtek-lan', async () => parseRealtekList(await get(REALTEK_LAN)))).filter(r => r.version.split('.')[0] === major);
        if (!rows.length) return { vendor: 'Realtek', installed, latest: null, note: `Realtek's download list has no ${major}.x driver package.` };
        const top = rows.sort((a, b) => compareVersions(realtekShort(a.version), realtekShort(b.version)) || a.date.localeCompare(b.date)).at(-1);
        return { vendor: 'Realtek', installed, latest: realtekShort(top.version), date: top.date, source: REALTEK_LAN, family: 'Realtek PCIe network controllers' };
      }
      return null;
    },
  };
}

// Combine the Windows Update answer with the maker's: the maker's newer driver makes the version Outdated.
export function withVendor(l, v) {
  if (!v) return l;
  if (!v.latest) return { ...l, note: [l.note, v.note].filter(Boolean).join(' ') };
  const newer = compareVersions(v.latest, v.installed) > 0;
  const said = `${v.vendor}'s latest driver${v.family ? ` (${v.family})` : ''} is ${v.latest}${v.date ? `, released ${v.date}` : ''}; this computer has ${v.installed}.`;
  if (newer) {
    const wu = l.lookup === 'outdated' ? ` ${l.note || ''}` : l.lookup === 'current' ? ' Windows Update offers nothing newer.' : '';
    return { ...l, lookup: 'outdated', latest: v.latest, latestDate: v.date || null, source: v.source, note: `${said} Install it from ${v.vendor}'s site.${wu}`.trim() };
  }
  if (l.lookup === 'outdated') return { ...l, note: `${l.note || ''} ${said}`.trim() };
  return { ...l, lookup: 'current', latest: l.latest ?? v.latest, latestDate: l.latestDate ?? v.date ?? null, source: l.source || v.source, note: `${said} ${l.lookup === 'current' ? l.note || '' : ''}`.trim() };
}
