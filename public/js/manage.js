// The pages for looking after things: machines, files, exceptions, customers, the report, people, activity and settings.
import { $, h, icon, api, get, post, busy, toast, dialog, confirmDialog, form, field, choose, tick, empty, avatar, time, when, dayOf, ago, span, number, count, fileSize, command, OPERATOR, NAME, TZ } from './lib.js';
import { manageDialog, lockedChip, UNLOCK, RESET, LINK } from './account.js';
import { state, can, link, go, sev, SEVERITY, VERDICT, orgPicker, watched, loadCustomers, linkDialog, chip, ROLES, ROLE_SAYS, DID } from './ui.js';
import { exceptionDialog } from './watch.js';

const table = (heads, rows) => h('div', { class: 'scroll' }, h('table', { class: 'table cards' }, h('thead', {}, h('tr', {}, heads.map((x) => h('th', {}, x || h('span', { class: 'sr' }, 'Actions'))))), h('tbody', {}, rows)));
const head = (title, says, ...more) => h('div', { class: 'head' }, h('div', {}, h('h1', {}, title), says && h('p', { class: 'muted' }, says)), ...more);

// ---- machines ----
const installWindows = (server, code, more) => `[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; $f = "$env:ProgramFiles\\collector-setup.ps1"; Invoke-WebRequest -UseBasicParsing '${server}/collector/windows.ps1' -OutFile $f; powershell -NoProfile -ExecutionPolicy RemoteSigned -File $f -Server '${server}' -Code '${code}'${more ? ' -RecordMore' : ''}; Remove-Item $f`;
const previewWindows = (server) => `$f = "$env:TEMP\\collector-preview.ps1"; Invoke-WebRequest -UseBasicParsing '${server}/collector/windows.ps1' -OutFile $f; powershell -NoProfile -ExecutionPolicy RemoteSigned -File $f -Preview`;
const installLinux = (server, code) => `f=$(mktemp) && curl -fsSL '${server}/collector/linux.sh' -o "$f" && sudo sh "$f" install --server '${server}' --code '${code}'; rm -f "$f"`;
const previewLinux = (server) => `f=$(mktemp) && curl -fsSL '${server}/collector/linux.sh' -o "$f" && sudo sh "$f" preview; rm -f "$f"`;

export async function addMachines(org = '') {
  if (state.me.staff && !org) {
    const list = watched();
    if (!list.length) { toast('You do not watch any customers yet.', true); return; }
    const el = dialog('Add machines', form({ class: 'stack', async onsubmit(d) { el.close(); await addMachines(d.org); } }, choose('For which customer', { name: 'org' }, list.map((c) => [c.id, c.name])), h('button', {}, 'Continue')));
    return;
  }
  const { code, server, expiresAt } = await post('machines/code', { org, uses: 25 });
  const body = h('div', { class: 'stack' });
  const tabs = h('div', { class: 'tabs', role: 'group', 'aria-label': 'System' });
  const show = (system, more = true) => {
    tabs.replaceChildren(...[['windows', 'Windows'], ['linux', 'Linux']].map(([id, name]) => h('button', { type: 'button', 'aria-pressed': String(id === system), onclick: () => show(id) }, name)));
    body.replaceChildren(...(system === 'windows' ? [
      h('ol', { class: 'plainlist' }, h('li', {}, 'On the machine, right-click Start and choose Terminal (Admin) or Windows PowerShell (Admin).'), h('li', {}, 'Paste this line and press Enter.'), h('li', {}, 'The machine shows up on this page within a minute or two.')),
      command(installWindows(server, code, more)),
      h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: more, onchange: (e) => show('windows', e.target.checked) }), h('span', {}, 'Let Windows record more', h('small', {}, 'Recommended. Windows does not record started programs by itself, and many attacks show only there. The records include the text of commands, which can hold passwords that people type into them.'))),
      h('details', {}, h('summary', {}, 'First see what would be sent'), h('div', { class: 'stack tight' }, h('p', { class: 'muted' }, 'This installs nothing and sends nothing.'), command(previewWindows(server)))),
    ] : [
      h('ol', { class: 'plainlist' }, h('li', {}, 'Open a terminal on the machine, as somebody who may use sudo.'), h('li', {}, 'Paste this line and press Enter.'), h('li', {}, 'The machine shows up on this page within a minute or two.')),
      command(installLinux(server, code)),
      h('p', { class: 'muted' }, 'For machines with systemd, which is nearly every server. It also reads the usual logs of nginx and Apache. Add --no-web to the first line to leave those out.'),
      h('details', {}, h('summary', {}, 'First see what would be sent'), h('div', { class: 'stack tight' }, h('p', { class: 'muted' }, 'This installs nothing and sends nothing.'), command(previewLinux(server)))),
    ]));
  };
  show('windows');
  dialog('Add machines', tabs, body, h('p', { class: 'muted' }, `The same line works for up to 25 machines, until ${when(expiresAt)}. Keep it private: whoever has it can send made-up entries. The collector only reads logs, changes nothing in them, and takes no orders from this service.`));
}

const STATE = { ok: ['Sending', 'good'], silent: ['Silent', 'warn'], problem: ['Problem', 'bad'] };
function machineDialog(m, refresh) {
  const el = manageDialogFor(m.name, [m.system === 'windows' ? 'Windows' : 'Linux', `collector ${m.version || 'of unknown version'}`, `added ${dayOf(m.createdAt)}`].join(', '), [
    [m.alwaysOn ? 'power' : 'bell', m.alwaysOn ? 'Not always on' : 'Always on', m.alwaysOn ? 'It is a computer that people switch off. Then silence is normal and makes no incident.' : 'It is a server that should never be off. If it goes silent, you get an incident.', m.alwaysOn ? 'Change' : 'Mark',
      (b) => busy(b, async () => { await post(`machines/${m.id}/always-on`, { on: !m.alwaysOn }); el.close(); await refresh(); })],
    ['search', 'Its log entries', 'Everything it sent about security.', 'Search', () => { el.close(); go('search', { host: m.name, org: state.me.staff ? m.orgId : '' }); }],
    ['trash', 'Remove', 'It can send nothing more. What it sent stays. Also uninstall the collector on the machine itself.', 'Remove', () => confirmDialog(`Remove ${m.name}?`, 'It can send nothing more until you add it again.', 'Remove machine', async () => { await post(`machines/${m.id}/remove`); el.close(); toast('Machine removed'); await refresh(); }), true],
  ], h('details', {}, h('summary', {}, 'How to uninstall the collector'), command(m.system === 'windows' ? 'powershell -ExecutionPolicy RemoteSigned -File "$env:ProgramFiles\\Murawatch\\collector.ps1" -Uninstall' : 'sudo sh /opt/murawatch/collector.sh uninstall')));
}
/** The same list of actions as for people, for things. */
function manageDialogFor(title, says, actions, ...more) {
  return dialog(title, h('p', { class: 'muted' }, says), h('ul', { class: 'manage' }, actions.filter(Boolean).map(([name, what, words, label, run, danger]) => h('li', {}, icon(name), h('div', {}, h('b', {}, what), h('span', {}, words)),
    h('button', { class: danger ? 'danger small' : 'ghost small', onclick: (e) => run(e.currentTarget) }, label)))), ...more);
}

export async function machines({ q, set, refresh }) {
  const org = q.get('org') || '';
  const rows = await get('machines', { org });
  const bad = rows.filter((m) => m.state === 'problem' || (m.state === 'silent' && m.alwaysOn)).length;
  return {
    title: 'Machines', live: 60,
    nodes: [
      head('Machines', rows.length ? `${count(rows.length, 'machine')}${bad ? `, ${number(bad)} ${bad === 1 ? 'needs' : 'need'} a look` : ', all fine'}` : null, h('div', { class: 'filters' }, orgPicker(org, (id) => set({ org: id })), can.machines() && h('button', { onclick: (e) => busy(e.currentTarget, () => addMachines(org)) }, icon('plus'), 'Add machines'))),
      h('section', { class: 'card' }, rows.length ? table(['Machine', state.me.staff && 'Customer', 'State', 'Last heard from', 'Last entry', can.machines() && ''].filter((x) => x !== false), rows.map((m) => h('tr', {},
        h('td', {}, h('span', { class: 'who' }, h('b', {}, m.name), h('small', { class: 'muted' }, `${m.system === 'windows' ? 'Windows' : 'Linux'}${m.alwaysOn ? ', always on' : ''}`), m.problem && h('small', {}, m.problem), m.outdated && h('small', {}, 'The collector is out of date. Run the line from \u201cAdd machines\u201d again after uninstalling it.'))),
        state.me.staff && h('td', { 'data-label': 'Customer' }, m.orgName),
        h('td', { 'data-label': 'State' }, m.state === 'silent' && !m.alwaysOn ? chip(m.seenAt ? 'Off' : 'Waiting for it') : chip(...STATE[m.state])),
        h('td', { 'data-label': 'Last heard from' }, time(m.seenAt)), h('td', { 'data-label': 'Last entry' }, time(m.lastEventAt)),
        can.machines() && h('td', { class: 'end' }, h('button', { class: 'ghost small', 'aria-label': `Manage ${m.name}`, onclick: () => machineDialog(m, refresh) }, 'Manage')))))
        : empty('machines', 'No machines yet', 'A small program on each machine sends its security entries here. It takes one line to install, on Windows and on Linux.', can.machines() && h('button', { onclick: (e) => busy(e.currentTarget, () => addMachines(org)) }, 'Add machines'))),
    ],
  };
}

// ---- uploaded files ----
const MOST = 60 * 1024 * 1024;
export async function files({ q, set, refresh }) {
  const org = q.get('org') || (state.me.staff && watched().length === 1 ? watched()[0].id : '');
  const rows = await get('uploads', { org });
  const options = h('div', { class: 'pair' },
    choose('Times in logs that name no time zone', { name: 'tz' }, [[String(TZ), 'As on this computer'], ['0', 'UTC, as on many servers']], String(TZ)),
    field('Machine, if the log does not name it', { name: 'host', maxlength: '100', placeholder: 'The file\u2019s name is used' }));
  async function send(list) {
    if (state.me.staff && !org) { toast('Choose a customer first.', true); return; }
    let sent = 0;
    for (const file of list) {
      try {
        if (file.size > MOST) throw new Error('is larger than 60 MB. Compress it with gzip, or upload it in parts.');
        toast(`Uploading ${file.name}\u2026`);
        const p = new URLSearchParams({ name: file.name, tz: $('select', options).value, host: $('input', options).value, org });
        await api('POST', `/api/uploads?${p}`, file, { raw: true });
        sent += 1;
      } catch (err) { toast(`${file.name}: ${err.message}`, true); }
    }
    if (sent) { if (sent === list.length) toast(`${count(sent, 'file')} uploaded. Reading them now.`); await refresh(); }
  }
  const input = h('input', { type: 'file', multiple: true, onchange: (e) => busy(null, async () => { await send([...e.target.files]); input.value = ''; }) });
  const drop = h('label', { class: 'drop', ondragover: (e) => { e.preventDefault(); drop.classList.add('over'); }, ondragleave: () => drop.classList.remove('over'), ondrop: (e) => { e.preventDefault(); drop.classList.remove('over'); send([...e.dataTransfer.files]); } },
    icon('files'), h('b', {}, 'Choose log files, or drop them here'), h('small', { class: 'muted' }, 'Windows .evtx, Linux auth.log or secure, journalctl as JSON, and access logs of nginx, Apache or IIS. Also as .gz, up to 60 MB each.'), input);
  const STATUS = { reading: ['Reading', 'warn'], done: ['Read', 'good'], failed: ['Not read', 'bad'] };
  return {
    title: 'Files', live: true,
    nodes: [
      head('Files', 'For a first look, or for a machine that cannot send by itself.', h('div', { class: 'filters' }, orgPicker(org, (id) => set({ org: id }), { all: 'Choose a customer' }))),
      can.work() && h('section', { class: 'card pad stack' }, drop, options),
      h('section', { class: 'card' }, rows.length ? table(['File', state.me.staff && !org && 'Customer', 'State', 'Entries', 'Found', can.work() && ''].filter((x) => x !== false), rows.map((f) => h('tr', {},
        h('td', {}, h('span', { class: 'who' }, h('b', {}, f.name), h('small', { class: 'muted' }, [fileSize(f.size), f.byName, ago(f.createdAt)].filter(Boolean).join(', ')), f.firstAt && h('small', { class: 'muted' }, `Covers ${when(f.firstAt)} to ${when(f.lastAt)}`), f.note && h('small', {}, f.note))),
        state.me.staff && !org && h('td', { 'data-label': 'Customer' }, f.orgName),
        h('td', { 'data-label': 'State' }, chip(...STATUS[f.status])),
        h('td', { 'data-label': 'Entries' }, h('span', { class: 'who' }, h('span', {}, `${number(f.read)} read`), h('small', { class: 'muted' }, `${number(f.kept)} about security${f.skipped ? `, ${number(f.skipped)} not understood` : ''}`))),
        h('td', { 'data-label': 'Found' }, f.incidents ? h('span', { class: 'who' }, h('a', { href: link('incidents', { status: 'all', upload: f.id }) }, count(f.incidents, 'incident')), sev(f.worst)) : h('span', { class: 'muted' }, f.status === 'done' ? 'Nothing' : '')),
        can.work() && h('td', { class: 'end' }, f.status !== 'reading' && h('button', { class: 'ghost small', 'aria-label': `Delete ${f.name}`, onclick: () => confirmDialog(`Delete ${f.name}?`, `Its entries${f.incidents ? ` and ${count(f.incidents, 'incident')}` : ''} are deleted too. This cannot be undone.`, 'Delete file', async () => { await post(`uploads/${f.id}/remove`); toast('File deleted'); await refresh(); }) }, 'Delete')))))
        : empty('files', 'No files yet', 'What you upload is checked for the same attacks as what machines send, and kept for as long as the settings say.')),
    ],
  };
}

// ---- exceptions ----
const FIELD = { ip: 'Address', user: 'Account', host: 'Machine', command: 'Command with' };
export async function exceptions({ q, set, refresh }) {
  const org = q.get('org') || '';
  const rows = await get('exceptions', { org });
  const now = Date.now();
  const add = () => { if (state.me.staff && !org) toast('Choose a customer first.', true); else exceptionDialog({ org, after: refresh }); };
  return {
    title: 'Exceptions',
    nodes: [
      head('Exceptions', 'Things that are normal here and make no alert.', h('div', { class: 'filters' }, orgPicker(org, (id) => set({ org: id })), can.work() && h('button', { onclick: add }, icon('plus'), 'Add an exception'))),
      h('section', { class: 'card' }, rows.length ? table(['What is normal', state.me.staff && 'Customer', 'For which alert', 'Used', 'Until', can.work() && ''].filter((x) => x !== false), rows.map((x) => h('tr', {},
        h('td', {}, h('span', { class: 'who' }, h('b', {}, `${FIELD[x.field]} ${x.value}`), h('small', { class: 'muted' }, `${x.reason} \u00b7 ${[x.byName, dayOf(x.createdAt)].filter(Boolean).join(', ')}`))),
        state.me.staff && h('td', { 'data-label': 'Customer' }, x.orgName), h('td', { 'data-label': 'For which alert' }, x.rule ? x.ruleName : 'Every alert'),
        h('td', { 'data-label': 'Used' }, x.hits ? h('span', { class: 'who' }, h('span', {}, count(x.hits, 'time')), h('small', { class: 'muted' }, 'last ', time(x.lastHitAt))) : h('span', { class: 'muted' }, 'Never')),
        h('td', { 'data-label': 'Until' }, !x.expiresAt ? 'Removed' : x.expiresAt < now ? chip('Ended') : dayOf(x.expiresAt)),
        can.work() && h('td', { class: 'end' }, h('button', { class: 'ghost small', onclick: () => confirmDialog('Remove this exception?', `${FIELD[x.field]} ${x.value} makes alerts again from now on.`, 'Remove exception', async () => { await post(`exceptions/${x.id}/remove`); toast('Exception removed'); await refresh(); }) }, 'Remove')))))
        : empty('exceptions', 'No exceptions', 'When an alert turns out to be normal, open its incident and choose \u201cThis is normal here\u201d.')),
    ],
  };
}

// ---- customers, for staff ----
const orgState = (c) => (c.status === 'pending' ? chip('Wants to join', 'warn') : c.status === 'suspended' ? chip('Suspended', 'bad') : c.managed ? chip('We watch', 'good') : chip('Watches by itself'));
function customerDialog(c, refresh) {
  const then = (b, fn, said) => busy(b, async () => { await fn(); el.close(); toast(said); await loadCustomers(); await refresh(); });
  const el = manageDialogFor(c.name, `${c.contact || 'No administrator'}, since ${dayOf(c.createdAt)}`, [
    c.status !== 'active' && ['check', c.status === 'pending' ? 'Open the account' : 'Open it again', c.status === 'pending' ? 'First make sure that this company really asked for it, by phone or in person.' : 'Its people can sign in and its machines can send again.', 'Open', (b) => then(b, () => post(`customers/${c.id}/status`, { status: 'active' }), 'The account is open')],
    c.status === 'active' && c.managed && ['overview', 'What is going on there', 'Its overview, with open incidents and machines.', 'Show', () => { el.close(); go('overview', { org: c.id }); }],
    c.status === 'active' && c.managed && ['eye', 'Stop watching', 'You no longer see its logs and incidents. It keeps the service. Only the customer can let you in again.', 'Stop', () => confirmDialog(`Stop watching ${c.name}?`, 'Its people have to watch by themselves from now on. Tell them first.', 'Stop watching', async () => { await post(`customers/${c.id}/stop-watching`); el.close(); await loadCustomers(); await refresh(); }), true],
    c.status !== 'pending' && ['key', 'Administrators', 'Unlock an account or reset a password for somebody who cannot get in.', 'Show', async (b) => busy(b, async () => { el.close(); adminsDialog(c, await get(`customers/${c.id}/admins`)); })],
    c.status !== 'suspended' && ['lock', c.status === 'pending' ? 'Turn down' : 'Suspend', 'Nobody there can sign in, and its machines can send nothing. Nothing is deleted.', c.status === 'pending' ? 'Turn down' : 'Suspend', (b) => then(b, () => post(`customers/${c.id}/status`, { status: 'suspended' }), 'The account is suspended'), true],
    c.status === 'suspended' && ['trash', 'Erase', 'Deletes the customer with all its people, logs, incidents and files, for good.', 'Erase', () => {
      const sure = dialog(`Erase ${c.name}?`, h('p', {}, 'Everything of this customer is deleted. This cannot be undone.'), form({ class: 'stack', async onsubmit(d) { await post(`customers/${c.id}/erase`, d); sure.close(); el.close(); toast('Customer erased'); await loadCustomers(); await refresh(); } },
        field(`Type \u201c${c.name}\u201d to confirm`, { name: 'name', required: true, autocomplete: 'off' }), h('button', { class: 'danger' }, 'Erase for good')));
    }, true],
  ]);
}
const adminsDialog = (c, admins) => dialog(`Administrators of ${c.name}`, h('ul', { class: 'rows' }, admins.map((p) => h('li', { class: 'pad' }, h('div', { class: 'person' }, avatar(p.name), h('div', { class: 'who' }, h('b', {}, p.name), h('span', {}, p.email)), p.lockedAt && lockedChip()),
  h('div', { class: 'actions' }, p.lockedAt && h('button', { class: 'ghost small', title: UNLOCK, onclick: (e) => busy(e.currentTarget, async () => { await post(`admins/${p.id}/unlock`); toast('Unlocked'); e.target.closest('dialog').close(); }) }, 'Unlock'),
    p.active && h('button', { class: 'ghost small', onclick: () => confirmDialog('Reset this password?', RESET, 'Reset password', async () => { const r = await post(`admins/${p.id}/reset`); linkDialog('Password link', LINK, r.link); }) }, 'Reset password'))))));

export async function customers({ refresh }) {
  await loadCustomers();
  const rows = state.customers;
  const owner = state.me.role === 'owner';
  const add = () => {
    const el = dialog('Add a customer', form({ class: 'stack', async onsubmit(d) { const r = await post('customers', { ...d, managed: Boolean(d.managed) }); el.close(); linkDialog('Customer added', LINK, r.link); await refresh(); } },
      field('Company name', { name: 'company', required: true, maxlength: '120' }), field('Name of its administrator', { name: 'name', required: true, maxlength: '120' }), field('Their work email', { name: 'email', type: 'email', required: true }),
      tick('managed', 'We watch for them', true, 'Agree on this with the customer first. It lets you and your analysts see their logs. They can end it at any time.'), h('div', { class: 'actions' }, h('button', {}, 'Add customer'))));
  };
  return {
    title: 'Customers',
    nodes: [
      head('Customers', owner ? 'For customers who watch by themselves you see these totals only, never their logs.' : 'The customers you watch.', owner && h('button', { onclick: add }, icon('plus'), 'Add a customer')),
      h('section', { class: 'card' }, rows.length ? table(['Customer', '', 'People', 'Machines', 'Entries in 30 days', owner && ''].filter((x) => x !== false).map((x, i) => (i === 1 ? 'State' : x)), rows.map((c) => h('tr', {},
        h('td', {}, h('span', { class: 'who' }, c.managed && c.status === 'active' ? h('a', { href: link('overview', { org: c.id }) }, c.name) : h('b', {}, c.name), h('small', { class: 'muted' }, c.contact), c.lockedAdmins > 0 && h('small', {}, `${count(c.lockedAdmins, 'administrator is', 'administrators are')} locked out`))),
        h('td', { 'data-label': 'State' }, orgState(c)), h('td', { 'data-label': 'People' }, number(c.people)), h('td', { 'data-label': 'Machines' }, number(c.machines)), h('td', { 'data-label': 'Entries in 30 days' }, number(c.entries)),
        owner && h('td', { class: 'end' }, h('button', { class: c.status === 'pending' ? 'small' : 'ghost small', 'aria-label': `Manage ${c.name}`, onclick: () => customerDialog(c, refresh) }, c.status === 'pending' ? 'Decide' : 'Manage')))))
        : empty('customers', 'No customers yet', owner ? 'Add the first one, or send them the address of this page: they can request an account by themselves.' : 'A customer shows up here once it chooses to be watched.')),
    ],
  };
}

// ---- the monthly report ----
const monthName = (m) => new Date(`${m}-15T12:00:00`).toLocaleDateString(undefined, { month: 'long', year: 'numeric' });
export async function report({ q, set }) {
  const org = q.get('org') || (state.me.staff ? watched()[0]?.id || '' : '');
  const today = new Date();
  const months = Array.from({ length: 12 }, (_, i) => { const d = new Date(today.getFullYear(), today.getMonth() - i, 1); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`; });
  const month = months.includes(q.get('month')) ? q.get('month') : months[0];
  const bar = h('div', { class: 'head noprint' }, h('div', {}, h('h1', {}, 'Monthly report')), h('div', { class: 'filters' }, org && orgPicker(org, (id) => set({ org: id }), { all: '' }),
    h('select', { 'aria-label': 'Month', onchange: (e) => set({ month: e.target.value }) }, months.map((m) => h('option', { value: m, selected: m === month }, monthName(m)))), h('button', { onclick: () => print() }, 'Print or save as PDF')));
  if (state.me.staff && !org) return { title: 'Report', nodes: [bar, h('section', { class: 'card' }, empty('report', 'You do not watch any customers yet'))] };
  const r = await get('report', { month, org, tz: TZ });
  const serious = r.severities[2] + r.severities[3];
  const parts = [
    `${NAME} checked ${count(r.events, 'log entry', 'log entries')} from ${count(r.machines, 'machine')} for signs of attacks.`,
    !r.total ? 'It found nothing that needed attention.' : `It opened ${count(r.total, 'incident')}, ${serious ? `${number(serious)} of them serious` : 'none of them serious'}.`,
    r.verdicts.attack ? `${count(r.verdicts.attack, 'incident was confirmed as a real attack', 'incidents were confirmed as real attacks')}.` : r.total && !r.verdicts.open ? 'None turned out to be a real attack.' : '',
    r.verdicts.open ? `${count(r.verdicts.open, 'incident is', 'incidents are')} still open.` : '',
  ];
  return {
    title: 'Report',
    nodes: [bar, h('article', { class: 'card paper' },
      h('header', { class: 'stack tight' }, h('h2', { class: 'wraps big' }, `Security report for ${r.orgName}`), h('p', { class: 'muted' }, `${monthName(r.month)}${r.now < r.to ? ', until today' : ''}. ${r.managed ? `Watched by ${OPERATOR}.` : `Watched by ${r.orgName}.`}`)),
      h('p', { class: 'lead' }, parts.filter(Boolean).join(' ')),
      h('div', { class: 'figures' }, [[number(r.total), 'incidents'], [number(serious), 'serious'], [r.medianTake == null ? 'None yet' : span(r.medianTake), 'usual time until somebody started on a serious one'], [r.medianClose == null ? 'None yet' : span(r.medianClose), 'usual time until a serious one was closed']].map(([n, words]) => h('div', {}, h('strong', {}, n), h('small', { class: 'muted' }, words)))),
      r.refused > 0 && h('p', { class: 'note' }, `${count(r.refused, 'entry was', 'entries were')} turned away because the daily limit was reached. Attacks in them were not seen.`),
      h('section', {}, h('h2', {}, 'Serious incidents'), r.important.length ? h('table', { class: 'table' }, h('thead', {}, h('tr', {}, ['Incident', 'Severity', 'Opened', 'Outcome'].map((x) => h('th', {}, x)))), h('tbody', {}, r.important.map((i) => h('tr', {},
        h('td', { class: 'wraps' }, h('a', { href: `#incident/${i.id}` }, i.title), h('br'), h('small', { class: 'muted' }, i.ref)), h('td', {}, sev(i.severity)), h('td', {}, dayOf(i.createdAt)), h('td', {}, i.status === 'closed' ? VERDICT[i.verdict] : 'Still open'))))) : h('p', { class: 'muted' }, 'None.')),
      r.total > 0 && h('section', {}, h('h2', {}, 'All incidents by severity and outcome'), h('dl', { class: 'mini' }, [4, 3, 2, 1].map((s) => [h('dt', {}, SEVERITY[s]), h('dd', {}, number(r.severities[s - 1]))]), h('dt', {}, VERDICT.attack), h('dd', {}, number(r.verdicts.attack)), h('dt', {}, VERDICT.expected), h('dd', {}, number(r.verdicts.expected)), h('dt', {}, VERDICT.false), h('dd', {}, number(r.verdicts.false)))),
      r.rules.length > 0 && h('section', {}, h('h2', {}, 'What was seen most'), h('dl', { class: 'mini' }, r.rules.map((x) => [h('dt', {}, x.name), h('dd', {}, count(x.n, 'time'))]))),
      h('footer', {}, h('small', { class: 'muted' }, `Made on ${when(r.now)}. This report covers what the logs of the listed machines show. An attack that leaves no trace in them is not in it.`)))],
  };
}

// ---- people ----
export async function team({ refresh }) {
  const rows = await get('team');
  const roles = state.me.staff ? ['analyst', 'owner'] : ['responder', 'viewer', 'admin'];
  const picker = (chosen) => h('fieldset', { class: 'stack tight plainset' }, h('legend', {}, 'What may they do?'), roles.map((r) => h('label', { class: 'check' }, h('input', { type: 'radio', name: 'role', value: r, checked: r === chosen, required: true }), h('span', {}, ROLES[r], h('small', {}, ROLE_SAYS[r])))));
  const add = () => {
    const el = dialog('Add a person', form({ class: 'stack', async onsubmit(d) { const r = await post('team', d); el.close(); linkDialog('Person added', LINK, r.link); await refresh(); } },
      field('Name', { name: 'name', required: true, maxlength: '120' }), field('Work email', { name: 'email', type: 'email', required: true }), picker(roles[0]), h('div', { class: 'actions' }, h('button', {}, 'Add person'))));
  };
  const manage = (p) => {
    const done = async (el, said) => { el.close(); if (said) toast(said); await refresh(); };
    manageDialog(p, ROLES[p.role], [
      p.lockedAt && ['unlock', 'Unlock', UNLOCK, 'Unlock', (b, el) => busy(b, async () => { await post(`team/${p.id}/unlock`); await done(el, 'Unlocked'); })],
      p.active && ['user', 'Change role', `Now: ${ROLES[p.role]}. They have to sign in again afterwards.`, 'Change', (b, el) => { const box = dialog(`Role of ${p.name}`, form({ class: 'stack', async onsubmit(d) { await post(`team/${p.id}/role`, d); box.close(); await done(el, 'Role changed'); } }, picker(p.role), h('div', { class: 'actions' }, h('button', {}, 'Save role')))); }],
      p.active && ['key', p.joined ? 'Reset password' : 'New link', p.joined ? RESET : 'They have not chosen a password yet. This makes a new link, and the old one stops working.', p.joined ? 'Reset' : 'Make link', (b, el) => busy(b, async () => { const r = await post(`team/${p.id}/reset`); await done(el); linkDialog('Password link', LINK, r.link); })],
      p.active && p.twoStep && ['lock', 'Reset two-step sign-in', 'For somebody with a new phone. First make sure that it is really them. They set it up again at the next sign-in.', 'Reset', (b, el) => busy(b, async () => { await post(`team/${p.id}/reset-two-step`); await done(el, 'Two-step sign-in was reset'); })],
      p.active ? ['power', 'Deactivate', 'Signs them out now, and they cannot sign in any more. What they did stays in the history.', 'Deactivate', (b, el) => busy(b, async () => { await post(`team/${p.id}/active`, { active: false }); await done(el, 'Deactivated'); }), true]
        : ['power', 'Reactivate', 'They can sign in again with their present password.', 'Reactivate', (b, el) => busy(b, async () => { await post(`team/${p.id}/active`, { active: true }); await done(el, 'Reactivated'); })],
    ]);
  };
  return {
    title: 'Team',
    nodes: [head('Team', state.me.staff ? `People at ${OPERATOR} who use this service.` : 'People in your company who use this service.', h('button', { onclick: add }, icon('plus'), 'Add a person')),
      h('section', { class: 'card' }, table(['Person', 'Role', 'Last signed in', ''], rows.map((p) => h('tr', {},
        h('td', {}, h('div', { class: 'person' }, avatar(p.name), h('div', { class: 'who' }, h('b', {}, p.name), h('span', {}, p.email)), !p.active ? chip('Deactivated') : p.lockedAt ? lockedChip() : !p.joined ? chip('Has not joined yet', 'warn') : !p.twoStep && chip('No two-step sign-in yet', 'warn'))),
        h('td', { 'data-label': 'Role' }, ROLES[p.role]), h('td', { 'data-label': 'Last signed in' }, time(p.lastLoginAt)), h('td', { class: 'end' }, p.id === state.me.id ? h('span', { class: 'muted' }, 'You') : h('button', { class: 'ghost small', 'aria-label': `Manage ${p.name}`, onclick: () => manage(p) }, 'Manage'))))))],
  };
}

// ---- who did what ----
export async function activity() {
  const rows = await get('audit');
  return {
    title: 'Activity',
    nodes: [head('Activity', state.me.staff ? 'What people did in this service, except inside customers\u2019 accounts. The last 300 entries.' : `What people did in your account, including ${OPERATOR}. The last 300 entries.`),
      h('section', { class: 'card' }, rows.length ? table(['When', 'Who', 'What', 'From'], rows.map((a) => h('tr', {}, h('td', {}, time(a.at, when(a.at))), h('td', { class: 'wraps', 'data-label': 'Who' }, a.actor), h('td', { class: 'wraps', 'data-label': 'What' }, `${DID[a.action] || a.action}${a.detail ? ` ${a.detail}` : ''}`), h('td', { class: 'wraps', 'data-label': 'From' }, a.ip)))) : empty('activity', 'Nothing yet'))],
  };
}

// ---- settings ----
export async function settings({ refresh }) {
  const s = await get('settings');
  const customer = !state.me.staff;
  const notify = h('fieldset', { class: 'card pad stack plainset' }, h('legend', { class: 'sr' }, 'Messages'), h('h2', {}, 'Messages'),
    h('p', {}, s.notifyTo ? `Messages go to ${s.notifyTo}.` : 'Get a message in your team chat when something serious happens.'),
    field(s.notifyTo ? 'New webhook address' : 'Webhook address', { name: 'notifyUrl', type: 'url', placeholder: 'https://', autocomplete: 'off' }, `From Slack, Microsoft Teams, Google Chat or Discord. In the chat, add an incoming webhook to a channel and copy its address here.${s.notifyTo ? ' Leave this empty to keep the present one.' : ''}`),
    choose('From which severity on', { name: 'notifyFrom' }, [['4', 'Critical only'], ['3', 'High and critical'], ['2', 'Medium and above'], ['1', 'Everything']], s.notifyFrom),
    s.notifyTo && tick('notifyOff', 'Send no more messages', false),
    s.notifyTo && h('button', { type: 'button', class: 'ghost fit', onclick: (e) => busy(e.currentTarget, async () => { await post('settings/test'); toast(`A test message was sent to ${s.notifyTo}`); }) }, 'Send a test message'));
  const own = customer && [
    h('fieldset', { class: 'card pad stack plainset' }, h('legend', { class: 'sr' }, 'Company'), h('h2', {}, 'Company'), field('Company name', { name: 'name', required: true, maxlength: '120', value: s.name }),
      field('Keep log entries for how many days', { name: 'keepDays', type: 'number', min: '7', max: '365', required: true, value: String(s.keepDays) }, 'Many break-ins are noticed only after weeks, so 90 days or more is wise. Incidents are kept longer.')),
    h('fieldset', { class: 'card pad stack plainset' }, h('legend', { class: 'sr' }, 'Who watches'), h('h2', {}, 'Who watches'),
      tick('managed', `${s.operator} watches for us`, s.managed, `Their analysts see your logs and incidents, and work on them together with you. Without this, only your own people do. You see in Activity what they did.`)),
  ];
  return {
    title: 'Settings',
    nodes: [head('Settings'), form({
      class: 'stack settings',
      async onsubmit(d) {
        await post('settings', { ...d, notifyFrom: Number(d.notifyFrom), keepDays: Number(d.keepDays), managed: Boolean(d.managed), notifyOff: Boolean(d.notifyOff) });
        toast('Settings saved');
        await refresh();
      },
    }, own, notify, h('div', { class: 'actions start' }, h('button', {}, 'Save settings')))],
  };
}
