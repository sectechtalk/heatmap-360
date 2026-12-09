// Favorite pages and a hideable left pane (asked 2026-11-29): a bar above every page with Hide menu / Show menu, a star
// for the open page, and the favorites as links. Both are remembered in this browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = f => readFileSync(new URL(`../public/${f}`, import.meta.url), 'utf8');
const app = read('app.js'), css = read('style.css'), html = read('index.html');
const block = app.slice(app.indexOf('// ---------- favorites and a hideable rail'), app.indexOf('// ---------- router ----------'));

test('index.html has the favorites bar above the page, outside #view', () => {
  assert.match(html, /<div class="topbar" id="topbar" aria-label="Favorites and menu"><\/div><div class="page" id="view">/);
});

test('favorites and the hidden rail are kept in browser storage through prefs, and bad stored data is ignored', () => {
  assert.match(block, /prefs\.get\('favorites', \[\]\)/);
  assert.match(block, /prefs\.set\('favorites', next\)/);
  assert.match(block, /prefs\.get\('railHidden', false\) === true/);
  assert.match(block, /prefs\.set\('railHidden', hidden\)/);
  assert.match(block, /Array\.isArray\(v\) \? v\.filter/);
  assert.match(block, /applyRail\(railHidden\(\)\);/, 'the saved state applies as the app loads');
});

test('both bar buttons show busy wording that follows their state, and put their new label back', () => {
  for (const name of ['railProps', 'starProps']) {
    const def = block.slice(block.indexOf(`const ${name} = {`));
    assert.match(def.slice(0, def.indexOf('onclick')), /busy: /, name);
    assert.match(def, new RegExp(`${name}\\.busy = `), `${name} updates its wording for the next press`);
  }
  assert.match(block, /railBtn\._idle = \[railText\(hidden\)\]/);
  assert.match(block, /star\._idle = \[starText\(now\)\]/);
});

test('favorite links are in-app links (route feedback) and every page load redraws the bar', () => {
  assert.match(block, /h\('a', \{ class: 'fav-link', href: `#\$\{f\.hash\}`/);
  assert.match(app, /renderTopbar\(hash\);/);
  assert.ok(app.indexOf('renderTopbar(hash);') > app.indexOf('async function route()'));
});

test('the hidden rail frees the whole width on a desktop; at phone width the Menu drawer is unchanged', () => {
  assert.match(css, /@media \(min-width: 681px\) \{\s*body\.rail-hidden \.shell \{ grid-template-columns: minmax\(0, 1fr\); \}\s*body\.rail-hidden \.rail \{ display: none; \}/);
  assert.match(css, /@media \(max-width: 680px\) \{ \.rail-btn \{ display: none; \}/);
});
