// Driver makers' download sources (bot/drivers.mjs): parsing and the combined answer. No network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { nvidiaVersion, parseNvidiaProducts, parseNvidiaDriver, parseIntelPage, parseRealtekList, realtekPackage, driverVendorFor, createDriverVendors, withVendor } from '../bot/drivers.mjs';
import { driverLookup } from '../bot/findings.mjs';

const XML = '<?xml version="1.0"?><LookupValueSearch><LookupValues><LookupValue ParentID="120">\r<Name>GeForce RTX 3070 Ti</Name>\r<Value>965</Value>\r</LookupValue>' +
  '<LookupValue ParentID="120">\r<Name>GeForce RTX 3070</Name>\r<Value>933</Value>\r</LookupValue></LookupValues></LookupValueSearch>';
const NV = { Success: '1', IDS: [{ downloadInfo: { Name: 'GeForce%20Game%20Ready%20Driver', Version: '621.47', ReleaseDateTime: 'Tue Dec 01, 2026', DetailsURL: 'https://www.nvidia.com/en-us/drivers/details/288950/' } }] };
const INTEL = '<html><body><h1>Intel® 11th – 14th Gen Processor Graphics - Windows*</h1><span>Latest</span><span> Version 32.0.101.7095 WHQL Certified </span><span>December 4, 2026</span><p>Version 32.0.101.6000</p></body></html>';
const REALTEK = '<tr><td>Win10/Win11 Auto Installation Program (NDIS)</td><td>10.80.50</td><td>2026/10/05</td></tr><tr><td>Win11 Auto Installation Program (NetAdapterCx)</td><td>11.031.50</td><td>2026/10/05</td></tr><tr><td>Win7/Win10/Win11</td><td>2.0.8.3</td><td>2026/07/16</td></tr>';

test('driver makers: version formats and parsers', () => {
  assert.equal(nvidiaVersion('32.0.15.9186'), '591.86');
  assert.equal(nvidiaVersion('31.0.15.5222'), '552.22');
  assert.equal(nvidiaVersion('bad'), null);
  assert.deepEqual(parseNvidiaProducts(XML).map(p => [p.psid, p.name, p.pfid]), [['120', 'GeForce RTX 3070 Ti', '965'], ['120', 'GeForce RTX 3070', '933']]);
  assert.deepEqual(parseNvidiaDriver(NV), { version: '621.47', date: '2026-12-01', link: 'https://www.nvidia.com/en-us/drivers/details/288950/', title: 'GeForce Game Ready Driver' });
  assert.equal(parseNvidiaDriver({ IDS: [{ downloadInfo: { Version: '<script>' } }] }), null);
  assert.deepEqual(parseIntelPage(INTEL), { version: '32.0.101.7095', date: '2026-12-04' });
  assert.deepEqual(parseRealtekList(REALTEK).map(r => r.version), ['10.80.50', '11.031.50']);
  assert.equal(realtekPackage('10.63.1014.2022'), '10.63');
  assert.equal(driverVendorFor({ name: 'NVIDIA GeForce RTX 3070', vendor: 'NVIDIA' }), 'nvidia');
  assert.equal(driverVendorFor({ name: 'NVIDIA High Definition Audio', vendor: 'NVIDIA Corporation' }), null);
  assert.equal(driverVendorFor({ name: 'Intel(R) UHD Graphics 770', vendor: 'Intel Corporation' }), 'intel');
  assert.equal(driverVendorFor({ name: 'Intel(R) SMBus - 7AA3', vendor: 'INTEL' }), null);
  assert.equal(driverVendorFor({ name: 'Realtek PCIe GbE Family Controller', vendor: 'Realtek' }), 'realtek-lan');
  assert.equal(driverVendorFor({ name: 'Realtek High Definition Audio', vendor: 'Realtek Semiconductor Corp.' }), null);
});

test('driver makers: lookups read only the allowed hosts, once per run, and a newer maker driver makes the version Outdated', async () => {
  const asked = [];
  const fetchImpl = async url => {
    asked.push(new URL(url).hostname);
    const body = url.includes('lookupValueSearch') ? XML : url.includes('AjaxDriverService') ? JSON.stringify(NV) : url.includes('intel.com') ? INTEL : url.includes('realtek.com') ? REALTEK : null;
    return { ok: body != null, status: body ? 200 : 404, text: async () => body };
  };
  const v = createDriverVendors({ fetchImpl });
  const gpu = await v.latest({ name: 'NVIDIA GeForce RTX 3070', vendor: 'NVIDIA', version: '32.0.15.9186' });
  assert.equal(gpu.installed, '591.86');
  assert.equal(gpu.latest, '621.47');
  await v.latest({ name: 'NVIDIA GeForce RTX 3070', vendor: 'NVIDIA', version: '32.0.15.9186' });
  assert.deepEqual(asked, ['www.nvidia.com', 'gfwsl.geforce.com'], 'cached for the run');
  const igpu = await v.latest({ name: 'Intel(R) UHD Graphics 770', vendor: 'Intel Corporation', version: '31.0.101.4255' });
  assert.equal(igpu.latest, '32.0.101.7095');
  const lan = await v.latest({ name: 'Realtek PCIe GbE Family Controller', vendor: 'Realtek', version: '10.63.1014.2022' });
  assert.deepEqual([lan.installed, lan.latest, lan.date], ['10.63', '10.80', '2026-10-05']);
  assert.equal(await v.latest({ name: 'Realtek High Definition Audio', vendor: 'Realtek', version: '6.0.9549.1' }), null);
  assert.equal((await v.latest({ name: 'NVIDIA GeForce RTX 9999', vendor: 'NVIDIA', version: '32.0.15.9186' })).latest, null);

  const wuCurrent = driverLookup({ OfferCheckedAt: '2026-12-05T00:00:00Z' });
  const l = withVendor(wuCurrent, gpu);
  assert.equal(l.lookup, 'outdated');
  assert.equal(l.latest, '621.47');
  assert.match(l.note, /NVIDIA's latest driver .* is 621\.47/);
  assert.equal(withVendor(wuCurrent, { ...gpu, latest: '591.86' }).lookup, 'current');
  assert.equal(withVendor(driverLookup({}), { ...gpu, latest: '591.86' }).lookup, 'current', 'the maker answers drivers Windows Update was not asked about');
  assert.equal(withVendor(wuCurrent, null), wuCurrent);
});

test('driver makers: hosts outside the list are refused', async () => {
  const v = createDriverVendors({ fetchImpl: async () => { throw new Error('must not be called'); } });
  // Only the fixed URLs in drivers.mjs are ever fetched; nothing from the scan becomes part of a URL except the
  // NVIDIA IDs, which come from NVIDIA's own product list.
  assert.equal(await v.latest({ name: 'Contoso Widget', vendor: 'Contoso', version: '1.0' }), null);
});
