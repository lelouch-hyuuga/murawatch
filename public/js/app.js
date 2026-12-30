// The frame around all pages: menu, addresses, and keeping what is shown up to date.
import { $, h, icon, avatar, brand, get, toast, empty, NAME, OPERATOR } from './lib.js';
import { accountDialog, signOutWhenIdle } from './account.js';
import { state, can, ROLES, SEVERITY, loadCustomers, signOut, typing } from './ui.js';
import { overview, incidents, incident, search } from './watch.js';
import { machines, files, customers, exceptions, report, team, activity, settings } from './manage.js';

const root = $('#root');
const PAGES = { overview, incidents, incident, search, machines, files, customers, exceptions, report, team, activity, settings, more };

const menu = () => [
  ['overview', 'Overview'], ['incidents', 'Incidents'], ['search', 'Search'], ['machines', 'Machines'],
  ['files', 'Files'], state.me.staff && ['customers', 'Customers'], null,
  ['exceptions', 'Exceptions'], ['report', 'Report'], can.lead() && ['team', 'Team'], can.lead() && ['activity', 'Activity'], can.lead() && ['settings', 'Settings'],
].filter((x) => x !== false);
const ON_PHONE = 4; // the rest is behind "More"

const main = h('main', { id: 'main', tabindex: '-1' });
const nav = h('nav', { 'aria-label': 'Pages' });

/** On a phone, the pages that do not fit into the bar at the bottom. */
async function more() {
  return { title: 'More', nodes: [h('h1', {}, 'More'), h('section', { class: 'card' }, h('ul', { class: 'rows' }, menu().filter(Boolean).slice(ON_PHONE).map(([id, name]) => h('li', {}, h('a', { class: 'case person', href: `#${id}` }, icon(id), name)))))] };
}

// ---- addresses: #page/id?what=ever ----
function where() {
  const [path, query = ''] = decodeURI(location.hash.slice(1)).split('?');
  const [page, id = ''] = path.split('/');
  return { page: Object.hasOwn(PAGES, page) ? page : 'overview', id, q: new URLSearchParams(query) };
}
let turn = 0;
let shown = {};
async function draw({ moved = false } = {}) {
  const mine = (turn += 1);
  const at = where();
  const set = (change) => {
    for (const [k, v] of Object.entries(change)) if (v === '' || v == null) at.q.delete(k); else at.q.set(k, v);
    const q = at.q.toString();
    location.hash = `#${at.page}${at.id && `/${at.id}`}${q && `?${q}`}`;
  };
  let view;
  try {
    view = await PAGES[at.page]({ ...at, set, refresh: () => draw() });
  } catch (err) {
    view = { title: 'Not shown', nodes: [h('section', { class: 'card' }, empty('cross', err.message, null, err.status !== 404 && h('button', { onclick: () => draw() }, 'Try again'), err.status === 404 && h('a', { class: 'button', href: '#overview' }, 'Go to the overview')))] };
  }
  if (mine !== turn) return; // somebody has already gone on to another page
  shown = { ...view, page: at.page, at: Date.now() };
  main.replaceChildren(...view.nodes.flat().filter(Boolean));
  title();
  for (const a of nav.querySelectorAll('a')) {
    const on = a.hash === `#${view.nav || at.page}`;
    if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  if (moved) { scrollTo(0, 0); main.focus({ preventScroll: true }); }
}

// ---- news from the server ----
let pulse = null;
const title = () => { const n = pulse ? pulse.open[3] + pulse.open[4] : 0; document.title = `${n ? `(${n}) ` : ''}${shown.title || ''} | ${NAME}`; };
async function beat() {
  if (document.hidden && pulse && Date.now() - beat.at < 55_000) return; // slower while nobody looks
  beat.at = Date.now();
  let now;
  try { now = await get('pulse'); } catch (err) { if (err.status === 401) location.replace('/#idle'); return; }
  const before = pulse;
  pulse = now;
  const open = now.open.reduce((a, b) => a + b, 0);
  const n = $('.n', nav);
  if (n) {
    n.textContent = open > 99 ? '99+' : String(open);
    n.hidden = !open;
    n.classList.toggle('hot', now.open[3] + now.open[4] > 0);
    n.title = `${open} open`;
  }
  title();
  if (!before) return;
  if (now.fresh && now.fresh.id !== before.fresh?.id && now.fresh.at > (before.fresh?.at || 0)) toast(`New, ${SEVERITY[now.fresh.severity].toLowerCase()}: ${now.fresh.title}`);
  const changed = now.latest !== before.latest || open !== before.open.reduce((a, b) => a + b, 0) || now.reading !== before.reading;
  const due = typeof shown.live === 'number' && Date.now() - shown.at > shown.live * 1000;
  // What somebody is typing or reading must not disappear under their hands.
  if ((shown.live && changed) || due) { if (typing()) news(); else await draw(); }
}
function news() {
  if ($('#news')) return;
  main.prepend(h('p', { id: 'news', class: 'note' }, 'There is something new. ', h('button', { class: 'link', onclick: () => draw() }, 'Show it now')));
}

// ---- the look ----
function appearance() {
  let now = 'auto';
  try { now = localStorage.getItem('theme') || 'auto'; } catch { /* storage is switched off */ }
  const box = h('div', { class: 'tabs', role: 'group', 'aria-label': 'Appearance' });
  const paint = () => box.replaceChildren(...[['auto', 'As on this computer'], ['light', 'Light'], ['dark', 'Dark']].map(([id, name]) => h('button', { type: 'button', 'aria-pressed': String(id === now), onclick: () => {
    now = id;
    try { localStorage.setItem('theme', id); } catch { /* then it lasts until the page is closed */ }
    dispatchEvent(new Event('theme'));
    paint();
  } }, name)));
  paint();
  return box;
}

async function start() {
  try {
    state.me = await get('me');
  } catch (err) {
    if (err.status === 401) { location.replace('/'); return; }
    throw err;
  }
  const [words] = await Promise.all([get('words'), loadCustomers()]);
  Object.assign(state, words);
  const { me } = state;
  nav.append(...menu().map((x, i) => (x ? h('a', { href: `#${x[0]}`, class: i >= ON_PHONE ? 'later' : null }, icon(x[0]), x[1], x[0] === 'incidents' && h('span', { class: 'n', hidden: true })) : h('hr'))), h('a', { href: '#more', class: 'onlyphone' }, icon('more'), 'More'));
  const account = () => { const el = accountDialog(me, `${ROLES[me.role]}${me.orgName ? ` at ${me.orgName}` : `, ${OPERATOR}`}`); el.insertBefore(h('div', { class: 'stack tight' }, h('h3', {}, 'Appearance'), appearance()), $('h3', el)); };
  root.replaceChildren(h('div', { class: 'frame' }, h('header', { class: 'side' }, brand(me.staff ? OPERATOR : me.orgName), nav,
    h('div', { class: 'account' }, h('button', { class: 'myself', onclick: account }, avatar(me.name), h('span', {}, h('b', {}, me.name), h('small', {}, ROLES[me.role]))), h('button', { 'aria-label': 'Sign out', title: 'Sign out', onclick: signOut }, icon('out')))), main));
  addEventListener('hashchange', () => { $('dialog[open]')?.close(); draw({ moved: true }); });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) beat(); });
  await Promise.all([draw(), beat()]);
  setInterval(beat, 10_000);
  signOutWhenIdle();
}

start().catch((err) => root.replaceChildren(h('main', {}, h('section', { class: 'card' }, empty('cross', 'This page could not be opened', err.message, h('button', { onclick: () => location.reload() }, 'Try again'))))));
