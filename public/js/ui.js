import { $, h, svg, icon, api, get, time, exactly, number, count, copyLink, dialog, OPERATOR } from './lib.js';

/** Who is signed in, the words the server uses, and the customers staff may look at. */
export const state = { me: null, stages: [], rules: [], customers: [] };
export const can = {
  work: () => state.me.role !== 'viewer',
  machines: () => ['owner', 'analyst', 'admin'].includes(state.me.role),
  lead: () => ['owner', 'admin'].includes(state.me.role),
};
export const ROLES = { owner: 'Owner', analyst: 'Analyst', admin: 'Administrator', responder: 'Responder', viewer: 'Reader' };
export const ROLE_SAYS = {
  owner: 'Adds customers and analysts, and does everything analysts do', analyst: 'Works on the incidents of customers who are watched',
  admin: 'Everything, including people, machines and settings', responder: 'Works on incidents, uploads files and adds exceptions', viewer: 'Reads everything and changes nothing',
};

/** An address inside this page: #incidents?status=open */
export function link(page, params = {}) {
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== '' && v != null)).toString();
  return `#${page}${q && `?${q}`}`;
}
export const go = (page, params) => { location.hash = link(page, params); };

export const SEVERITY = ['', 'Low', 'Medium', 'High', 'Critical'];
export const sev = (n, words = SEVERITY[n]) => h('span', { class: `sev s${n}` },
  svg('svg', { viewBox: '0 0 16 16', 'aria-hidden': 'true' }, [1, 2, 3, 4].map((i) => svg('rect', { x: (i - 1) * 4, y: 13 - i * 3, width: 3, height: i * 3 + 2, rx: 0.8, class: i <= n ? 'on' : null }))), words);

const STATUS = { new: 'New', working: 'Being worked on', closed: 'Closed' };
export const VERDICT = { attack: 'Real attack', expected: 'Expected activity', false: 'False alarm' };
export const stateWords = (i) => (i.status === 'closed' ? `Closed: ${VERDICT[i.verdict].toLowerCase()}` : i.status === 'new' ? STATUS.new : i.owner ? `With ${i.owner.name || i.owner}` : STATUS.working);
export const statusChip = (i) => h('span', { class: `chip${i.status === 'new' ? ' warn' : i.status === 'closed' ? (i.verdict === 'attack' ? ' bad' : ' good') : ''}` }, i.status === 'closed' ? VERDICT[i.verdict] : STATUS[i.status]);

const stageNames = (ids) => state.stages.filter((s) => ids.includes(s.id)).map((s) => s.name);
export const miniStrip = (ids) => h('span', { class: 'ministrip', role: 'img', title: stageNames(ids).join(', '), 'aria-label': `Steps seen: ${stageNames(ids).join(', ') || 'none'}` }, state.stages.map((s) => h('i', { class: ids.includes(s.id) ? 'on' : null })));
/** `worst` holds the highest severity seen for each step of the attack. */
export const strip = (worst) => h('ol', { class: 'strip' }, state.stages.map((s) => h('li', { class: worst[s.id] ? `on s${worst[s.id]}` : null }, h('i'), h('span', {}, s.name, h('span', { class: 'sr' }, worst[s.id] ? ', seen' : ', not seen')))));

/** One case in a list of incidents. */
export const caseRow = (i) => h('li', {}, h('a', { class: `case${i.status === 'new' ? ' new' : ''}`, href: `#incident/${i.id}` },
  sev(i.severity),
  h('span', {}, h('span', { class: 'title' }, i.title), h('span', { class: 'sub' }, [i.ref, state.me.staff && i.orgName, i.hosts, i.uploadName && `from ${i.uploadName}`, i.alerts > 1 && count(i.alerts, 'finding')].filter(Boolean).join(' \u00b7 '))),
  h('span', { class: 'far' }, miniStrip(i.stages)), h('span', { class: 'state' }, stateWords(i)), time(i.lastAt)));

// ---- log entries in plain words ----
const by = (d) => (d.by ? ` by ${d.by}` : '');
const from = (e) => (e.ip ? ` from ${e.ip}` : e.detail.from ? ` from ${e.detail.from}` : '');
const how = (d) => (d.how ? ` ${d.how}` : '');
const SAY = {
  'login.ok': (e, d) => `${e.user} signed in${how(d)}${from(e)}`,
  'login.failed': (e, d) => `Failed sign-in for ${e.user || 'an empty name'}${how(d)}${from(e)}${d.why ? `: ${d.why}` : ''}`,
  'login.probe': (e, d) => `Somebody tried the name ${e.user || '(empty)'}${how(d)}${from(e)}: ${d.why}`,
  'login.lockout': (e) => `Account ${e.user} was locked after too many wrong passwords${from(e)}`,
  'user.created': (e, d) => `Account ${e.user} was created${by(d)}`,
  'user.deleted': (e, d) => `Account ${e.user} was deleted${by(d)}`,
  'user.enabled': (e, d) => `Account ${e.user} was switched on${by(d)}`,
  'user.password': (e, d) => `The password of ${e.user} was set${by(d)}`,
  'admin.added': (e, d) => `${e.user} was added to ${d.group}${by(d)}`,
  'group.added': (e, d) => `${e.user} was added to ${d.group}${by(d)}`,
  'sudo.denied': (e, d) => `${e.user} was refused administrator rights: ${d.why}${d.command ? `. Command: ${d.command}` : ''}`,
  process: (e, d) => `${e.user || 'Somebody'} ran${d.as && d.as !== e.user ? ` as ${d.as}` : ''}: ${d.command}`,
  script: (e, d) => `PowerShell script: ${d.command}`,
  'service.installed': (e, d) => `Service \u201c${d.service}\u201d was installed: ${d.command}`,
  'task.created': (e, d) => `Scheduled task \u201c${d.task}\u201d was set up${e.user ? ` by ${e.user}` : ''}: ${d.command}`,
  'autorun.added': (e, d) => `Set to start by itself: ${d.command}`,
  'cron.changed': (e, d) => `${e.user} changed the scheduled jobs of ${d.of}`,
  'malware.found': (e, d) => `Malware found: ${d.threat} in ${d.path}`,
  'malware.stays': (e, d) => `Malware could not be removed: ${d.threat} in ${d.path}`,
  'malware.removed': (e, d) => `Malware removed: ${d.threat} in ${d.path}`,
  'protection.off': (e, d) => `${d.what} was switched off`,
  'protection.exception': (e, d) => `Antivirus exception added: ${d.what}`,
  'log.cleared': (e, d) => `The ${d.log} log was deleted${e.user ? ` by ${e.user}` : ''}`,
  'audit.changed': (e) => `${e.user} changed what Windows records`,
  'memory.read': (e, d) => `${d.image} opened the memory where Windows keeps passwords`,
  'ticket.weak': (e, d) => `${e.user} asked for a weakly protected ticket for the service ${d.service}${from(e)}`,
  'directory.copied': (e, d) => `${e.user} asked for a copy of all passwords of the domain ${d.domain}`,
  'web.request': (e, d) => `${d.method} ${d.path} was answered with ${d.status}${from(e)}`,
};
const short = (s, n = 300) => (s.length > n ? `${s.slice(0, n)}\u2026` : s);
export const eventWords = (e) => { try { return SAY[e.kind](e, e.detail); } catch { return e.raw.split('\n')[0]; } };

/** Log entries that open to show the original text and ways to search on from there. */
export function eventList(events, { inner = false, org } = {}) {
  const near = 15 * 60_000;
  const find = (words, params) => h('a', { href: link('search', { org, ...params }) }, words);
  return h('div', { class: inner ? 'inner' : null }, h('ul', { class: 'events' }, events.map((e) => h('li', {}, h('details', {},
    h('summary', {}, h('time', { datetime: new Date(e.at).toISOString() }, exactly(e.at)), !inner && h('span', { class: 'host' }, e.host, e.orgName && state.me.staff && !org ? `, ${e.orgName}` : ''), h('span', {}, short(eventWords(e)))),
    h('div', { class: 'more' },
      h('pre', { class: 'raw', tabindex: '0' }, e.raw),
      h('div', { class: 'facts' }, h('span', {}, 'Search on:'),
        e.host && find(`${e.host} around this time`, { host: e.host, from: e.at - near, to: e.at + near, org: org || (state.me.staff ? e.orgId : '') }),
        e.user && find(`account ${short(e.user, 40)}`, { user: e.user, org: org || (state.me.staff ? e.orgId : '') }),
        e.ip && find(`address ${e.ip}`, { q: e.ip }))))))));
}

// ---- choosing a customer, for staff ----
export const watched = () => state.customers.filter((c) => c.managed && c.status === 'active');
export async function loadCustomers() { if (state.me.staff) state.customers = await get('customers'); }
/** A list of customers for staff, or nothing for customers themselves. */
export function orgPicker(chosen, onchange, { all = 'All customers' } = {}) {
  if (!state.me.staff) return null;
  return h('label', { class: 'field' }, h('span', { class: 'sr' }, 'Customer'), h('select', { name: 'org', onchange: (e) => onchange(e.target.value) },
    all && h('option', { value: '' }, all), watched().map((c) => h('option', { value: c.id, selected: c.id === chosen }, c.name))));
}

export const linkDialog = (title, words, url) => dialog(title, h('p', {}, words), copyLink(url));

// ---- incidents by day ----
const DAY_NAME = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', timeZone: 'UTC' });
const DAY_LONG = new Intl.DateTimeFormat(undefined, { weekday: 'short', day: 'numeric', month: 'short', timeZone: 'UTC' });
/** Columns for 30 days, stacked by severity with the most serious at the bottom, where heights compare best. */
export function dayChart(byDay) {
  const top = Math.max(1, ...byDay.map((d) => d.counts.reduce((a, b) => a + b, 0)));
  const step = [1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000, 10_000].find((s) => top / s <= 4) || Math.ceil(top / 4);
  const max = Math.ceil(top / step) * step;
  const order = [4, 3, 2, 1].filter((s) => byDay.some((d) => d.counts[s - 1]));
  const tip = h('div', { class: 'tip', hidden: true, 'aria-hidden': 'true' });
  const plot = h('div', { role: 'img', 'aria-label': 'New incidents for each of the last 30 days, by severity. The table below holds the same numbers.' });
  const box = h('div', { class: 'chart' }, h('ul', { class: 'legend' }, order.map((s) => h('li', {}, sev(s)))), plot, tip,
    h('details', {}, h('summary', {}, 'Show as a table'), h('div', { class: 'scroll' }, h('table', { class: 'table' }, h('thead', {}, h('tr', {}, h('th', {}, 'Day'), [4, 3, 2, 1].map((s) => h('th', { class: 'num' }, SEVERITY[s])))),
      h('tbody', {}, [...byDay].reverse().filter((d) => d.counts.some(Boolean)).map((d) => h('tr', {}, h('td', {}, DAY_LONG.format(d.day)), [4, 3, 2, 1].map((s) => h('td', { class: 'num' }, number(d.counts[s - 1]))))))))));

  function draw(width) {
    const H = 176; const left = 26; const bottom = 22; const head = 8;
    const y = (v) => head + (H - bottom - head) * (1 - v / max);
    const slot = (width - left) / byDay.length;
    const bar = Math.min(24, Math.max(3, slot * 0.64));
    const every = Math.ceil(56 / slot);
    const lines = [];
    for (let v = 0; v <= max; v += step) lines.push(svg('line', { x1: left, x2: width, y1: y(v), y2: y(v), class: v ? 'grid' : 'base' }), svg('text', { x: left - 6, y: y(v) + 4, 'text-anchor': 'end' }, String(v)));
    const columns = byDay.flatMap((d, i) => {
      const x = left + i * slot + (slot - bar) / 2;
      const parts = order.filter((s) => d.counts[s - 1]);
      let sum = 0;
      return parts.map((s, k) => {
        const lower = y(sum) - (k ? 2 : 0); // a gap keeps neighbours apart without an outline
        sum += d.counts[s - 1];
        const upper = Math.min(y(sum), lower - 1.5);
        const r = k === parts.length - 1 ? Math.min(4, bar / 2, lower - upper) : 0;
        return svg('path', { class: `v${s}`, d: `M${x} ${lower}V${upper + r}q0 ${-r} ${r} ${-r}h${bar - 2 * r}q${r} 0 ${r} ${r}V${lower}Z` });
      });
    });
    const names = byDay.map((d, i) => ((byDay.length - 1 - i) % every ? null : svg('text', { x: Math.min(left + (i + 0.5) * slot, width - 18), y: H - 5, 'text-anchor': 'middle' }, DAY_NAME.format(d.day))));
    const hits = byDay.map((d, i) => svg('rect', { class: 'hit', x: left + i * slot, y: head, width: slot, height: H - bottom - head, 'data-i': i }));
    plot.replaceChildren(svg('svg', { class: 'plot', viewBox: `0 0 ${width} ${H}`, 'aria-hidden': 'true' }, lines, columns, names, hits));
  }
  plot.addEventListener('pointermove', (e) => {
    const d = byDay[e.target.dataset?.i];
    tip.hidden = !d;
    if (!d) return;
    const said = [4, 3, 2, 1].filter((s) => d.counts[s - 1]).map((s) => `${SEVERITY[s]}: ${number(d.counts[s - 1])}`);
    tip.textContent = [DAY_LONG.format(d.day), ...(said.length ? said : ['No incidents'])].join('\n');
    const r = e.target.getBoundingClientRect();
    const b = box.getBoundingClientRect();
    tip.style.left = `${Math.min(Math.max(r.left + r.width / 2 - b.left, 60), b.width - 60)}px`;
    tip.style.top = `${r.top - b.top + 4}px`;
  });
  plot.addEventListener('pointerleave', () => { tip.hidden = true; });
  let width = 0;
  new ResizeObserver(([entry]) => {
    const now = Math.round(entry.contentRect.width);
    if (now > 60 && now !== width) { width = now; draw(now); }
  }).observe(plot);
  return box;
}

// ---- what people did, in words ----
export const DID = {
  login: 'Signed in', 'login.failed': 'Failed to sign in', 'account.locked': 'Account locked:', 'account.unlocked': 'Unlocked', 'account.recovered': 'Recovered on the server:',
  'two_step.on': 'Set up two-step sign-in', 'password.set': 'Chose a password', 'password.changed': 'Changed their password',
  'team.added': 'Added', 'team.role': 'Changed the role of', 'team.reset_password': 'Reset the password of', 'team.reset_two_step': 'Reset the two-step sign-in of', 'team.deactivated': 'Deactivated', 'team.reactivated': 'Reactivated',
  'platform.setup': 'Set up this service', 'org.signup': 'Requested an account:', 'org.created': 'Added the customer', 'org.active': 'Opened the account', 'org.suspended': 'Suspended the account', 'org.erased': 'Erased the customer',
  'org.settings': 'Changed the settings', 'org.watching_on': `Let ${OPERATOR} watch`, 'org.watching_off': `Ended watching by ${OPERATOR}`,
  'incident.taken': 'Started on', 'incident.closed': 'Closed', 'incident.reopened': 'Opened again', 'incident.assigned': 'Handed', 'exception.added': 'Added an exception:', 'exception.removed': 'Removed the exception:',
  'upload.added': 'Uploaded', 'upload.removed': 'Deleted the file', 'machine.code': 'Made a code to add machines', 'machine.joined': 'Machine joined', 'machine.left': 'The collector was uninstalled',
  'machine.removed': 'Removed the machine', 'machine.always_on': 'Marked as always on:', 'machine.not_always_on': 'Marked as not always on:',
};

/** Signs out, and forgets nothing else: the look and similar choices belong to the computer. */
export async function signOut() { await api('POST', '/api/logout').catch(() => {}); location.replace('/'); }
export const typing = () => [...document.querySelectorAll('main textarea, main input[type=text], main input:not([type])')].some((x) => x.value !== x.defaultValue && !x.readOnly) || Boolean($('main details[open]') || $('dialog[open]'));
export const chip = (words, kind = '', name) => h('span', { class: `chip ${kind}` }, name && icon(name), words);
