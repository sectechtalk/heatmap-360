// NEW HIRE > Start here and Project setup (owner, 2026-12-05: every 360 app gets the same NEW HIRE section as Entity 360:
// Start here, Project setup, Feature requests). Static pages, public, no sign-in. Loaded before app.js as a plain script;
// the view functions run later and use app.js's h() and panel() builders, so every string lands as text, never as HTML.
// The older Orientation pages (Overview, How To Guide, Get the scanner, Scanner vs Intune & Defender) fold in here later.

// [step, what to do, page]
const NEWHIRE_FIRST_STEPS = [
  ['Read the Overview', 'What HeatMap 360 is, what it will never do, and how one scan moves through it in six steps.', '#overview'],
  ['Scan one computer', 'Get the scanner downloads one PowerShell script you can read line by line. Run it on a Windows PC, upload the file and fetch the result.', '#scanner'],
  ['Follow one scan end to end', 'The How To Guide walks the same scan through every step and says what each result word means.', '#guide'],
  ['Look at everyone\'s results', 'Scans, High impact and the posture pages need an admin sign-in with an active PIM elevation. Without it you see the public pages only.', '#scans'],
  ['Set up your copy', 'Project setup says how HeatMap 360 runs on this PC, the restart command, and what each part needs.', '#project-setup'],
  ['Ask for something', 'Feature requests files a ticket in r360 with HeatMap 360 already chosen.', '#feedback'],
];

// [section, what it is for]
const NEWHIRE_MENU = [
  ['New hire', 'Start here (this page), Project setup, and Feature requests.'],
  ['Orientation', 'The first pages HeatMap 360 had for new owners: Overview, How To Guide, Get the scanner, and Scanner vs Intune & Defender. Open to everyone.'],
  ['Results', 'Scans and their findings, the inventory catalog, the posture reports (AD, attack paths, Entra, Microsoft 365 and Azure), High impact, the Internet news pages, incident cases and service health. Admins with an active PIM elevation.'],
  ['Tools', 'How to set up the hosted copy, Options, and Settings (signed-in admins).'],
];

// [to do this, PowerShell 7]
const NEWHIRE_LOCAL = [
  ['Open it', 'http://localhost:3460 (published on 127.0.0.1 only)'],
  ['After a merge: pull and rebuild the container', 'cd C:\\src\\heatmap-360; git pull; docker compose up -d --build'],
  ['Watch the log', 'docker compose logs -f hm360'],
  ['Stop it', 'docker compose down'],
  ['Process uploaded scans (runs on the host, not in the container)', 'node bot\\run.mjs --repo data\\exchange'],
  ['Run without Docker (dev admin mode, local data only)', '$env:HM360_DEV_ADMIN = \'1\'; npm start'],
];

// [what, needs]
const NEWHIRE_NEEDS = [
  ['The web app on this PC', 'Docker Desktop, or Node 22 for npm start. Local dev mode needs no sign-in and only answers on 127.0.0.1.'],
  ['The bot and the inventory catalog job', 'Node 22 on the host and the repository checkout. The catalog job signs in with the desktop\'s own az login; no keys.'],
  ['The scanner', 'Windows PowerShell on the computer being scanned. No admin rights, no agent, nothing installed. It never collects computer names, user names, addresses, serial numbers or files.'],
  ['The posture pages (local copy only)', 'Docker for the weekly PingCastle, BloodHound CE, AD Miner, Maester and Monkey365 runs. Each only reads; the cloud ones sign in with read-only apps and certificates.'],
  ['Results pages in the hosted copy', 'An Entra sign-in that is a member of the HeatMap admin group, with the PIM elevation active.'],
  ['Tests before a pull request', 'npm test and npm run check.'],
];

const newhireTable = (head, rows) => h('div', { class: 'table-wrap' }, h('table', {},
  h('thead', {}, h('tr', {}, head.map(c => h('th', { scope: 'col' }, c)))),
  h('tbody', {}, rows.map(([k, ...rest]) => h('tr', {}, h('th', { scope: 'row' }, k), rest.map(c => h('td', {}, c)))))));

function viewStart() {
  return [
    h('div', { class: 'page-head' }, h('div', {}, h('h1', {}, 'Start here'),
      h('p', { class: 'overview-lead' }, 'HeatMap 360 shows how healthy each Windows computer is and whether anything on it is outdated, has a known problem, or is being attacked in the wild. It reads, looks things up in official vendor sources and reports. It never installs, updates or changes anything on a computer.'))),
    panel('Your first hour', 'Each step opens its page', h('ol', { class: 'steps-list' }, NEWHIRE_FIRST_STEPS.map(([title, text, href]) =>
      h('li', {}, h('a', { href }, h('strong', {}, title)), h('p', { class: 'muted small' }, text))))),
    panel('What each menu section is for', null, newhireTable(['Section', 'What it is for'], NEWHIRE_MENU)),
    h('div', { class: 'row' }, h('a', { class: 'btn primary', href: '#project-setup' }, 'Next: Project setup'), h('a', { class: 'btn', href: '#overview' }, 'Read the Overview')),
  ];
}

function viewProjectSetup() {
  return [
    h('div', { class: 'page-head' }, h('div', {}, h('h1', {}, 'Project setup'),
      h('p', { class: 'overview-lead' }, 'How HeatMap 360 runs on this PC, the one command to update and restart it, and what each part needs.'))),
    panel('Run it on this PC', 'Docker Desktop, port 3460', h('p', {}, 'The web app runs in the Docker container hm360 from the repository folder. The bot that processes uploaded scans runs on the host.'),
      newhireTable(['To do this', 'Run this in PowerShell 7'], NEWHIRE_LOCAL)),
    panel('What each part needs', null, newhireTable(['Part', 'Needs'], NEWHIRE_NEEDS)),
    panel('More detail', null, h('ul', {},
      h('li', {}, 'README.md, Run it locally: the same commands with notes.'),
      h('li', {}, 'docs/SETUP.md: the hosted copy (Entra app, PIM groups, data repository token, runner, Container Apps).'),
      h('li', {}, 'docs/DESIGN.md: design and data formats. docs/MCP.md: the read-only MCP server for Claude.'))),
  ];
}
