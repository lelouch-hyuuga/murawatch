// The pages for watching: overview, incidents and search.
import { $, h, icon, get, post, busy, toast, dialog, form, field, choose, tick, empty, time, exactly, when, ago, span, number, count, OPERATOR, TZ } from './lib.js';
import { state, can, link, go, sev, SEVERITY, VERDICT, stateWords, statusChip, strip, caseRow, eventList, orgPicker, watched, dayChart, chip } from './ui.js';
import { addMachines } from './manage.js';

const cardHead = (title, ...more) => h('div', { class: 'cardhead' }, h('h2', {}, title), ...more);
const caseList = (items) => h('ul', { class: 'rows' }, items.map(caseRow));

// ---- overview ----
function banner(o) {
  const serious = o.open[2] + o.open[3];
  const [title, words] = o.waiting ? [`${count(o.waiting, 'serious incident')} ${o.waiting === 1 ? 'is' : 'are'} waiting for somebody`, 'Open the first one below and choose \u201cStart working on it\u201d, so that others can see it is taken.']
    : serious ? [`${count(serious, 'serious incident')} ${serious === 1 ? 'is' : 'are'} being worked on`, 'Nothing else serious is waiting.']
      : ['Nothing serious is open', o.machines.total ? `${count(o.machines.total, 'machine')} watched. New incidents show up here by themselves.` : 'New incidents show up here by themselves.'];
  return h('section', { class: `card now ${serious ? 'busy' : 'calm'}` }, h('h1', {}, title), h('p', { class: 'muted' }, words));
}

/** What is left to do before a new customer is really protected. Goes away once all of it is done. */
function firstSteps(o) {
  const steps = [
    [o.machines.total > 0, 'Add your machines', 'Servers first, then the computers people work on.', can.machines() && h('button', { class: 'small', onclick: () => addMachines() }, 'Add machines')],
    [o.uploads > 0 || o.machines.total > 0, 'Or upload a log file', 'Good for a first look, or to check a machine after something odd happened.', can.work() && h('a', { class: 'button small ghost', href: '#files' }, 'Upload a file')],
    [o.setup.notify, 'Get a message when something is serious', 'In Slack, Microsoft Teams, Google Chat or Discord.', can.lead() && h('a', { class: 'button small ghost', href: '#settings' }, 'Set up')],
    [o.setup.team, 'Add a second person', 'So that somebody can react when you are away.', can.lead() && h('a', { class: 'button small ghost', href: '#team' }, 'Add a person')],
  ];
  if (steps.every(([done]) => done)) return null;
  return h('section', { class: 'card' }, cardHead('Getting started', h('small', {}, `${steps.filter(([done]) => done).length} of ${steps.length} done`)),
    h('ul', { class: 'todo' }, steps.map(([done, title, says, button]) => h('li', { class: done ? 'ok' : null }, icon('check'), h('div', {}, h('b', {}, title), h('small', {}, says)), done ? h('small', {}, 'Done') : button))));
}

const facts = (o, org) => h('section', { class: 'card pad stack' }, h('h2', {}, 'Machines and entries'),
  h('dl', { class: 'mini' },
    h('dt', {}, 'Machines sending'), h('dd', {}, `${number(o.machines.total - o.machines.silent - o.machines.problem)} of ${number(o.machines.total)}`),
    o.machines.look > 0 && [h('dt', {}, 'Need a look'), h('dd', {}, h('a', { href: link('machines', { org }) }, number(o.machines.look)))],
    h('dt', {}, 'Entries checked today'), h('dd', {}, number(o.today)),
    h('dt', {}, 'In the last 30 days'), h('dd', {}, number(o.month)),
    h('dt', {}, 'Usual time until somebody starts'), h('dd', {}, o.medianTake == null ? 'No cases yet' : span(o.medianTake))),
  o.refused > 0 && h('p', { class: 'note' }, `${number(o.refused)} entries were turned away today, because the limit of ${number(o.limit)} a day for each customer was reached. Attacks in them are not seen.`));

export async function overview({ q, set }) {
  const org = q.get('org') || '';
  const [o, open] = await Promise.all([get('overview', { tz: TZ, org }), get('incidents', { status: 'open', org })]);
  const name = org && watched().find((c) => c.id === org)?.name;
  return {
    title: 'Overview', live: true,
    nodes: [
      state.me.staff && h('div', { class: 'head' }, h('div', {}, h('b', {}, name || 'All customers you watch')), h('div', { class: 'filters' }, orgPicker(org, (id) => set({ org: id })))),
      banner(o),
      o.setup && firstSteps(o),
      h('nav', { class: 'card levels', 'aria-label': 'Open incidents by severity' }, [4, 3, 2, 1].map((s) => h('a', { href: link('incidents', { severity: `=${s}`, org }) }, sev(s), h('strong', {}, number(o.open[s - 1])), h('small', {}, 'open')))),
      h('div', { class: 'half' },
        h('section', { class: 'card' }, cardHead('New incidents by day', h('small', {}, 'Last 30 days, without uploaded files')), dayChart(o.byDay)),
        facts(o, org)),
      h('section', { class: 'card' }, cardHead('Open incidents', open.total > 6 && h('a', { href: link('incidents', { org }) }, `Show all ${number(open.total)}`)),
        open.items.length ? caseList(open.items.slice(0, 6)) : empty('check', 'No open incidents')),
      o.customers && h('section', { class: 'card' }, cardHead('Customers', h('small', {}, 'Most serious first')), o.customers.length ? customerTable(o.customers) : empty('customers', 'You do not watch any customers yet', 'A customer shows up here once it chooses to be watched.')),
    ],
  };
}

const customerTable = (rows) => h('div', { class: 'scroll' }, h('table', { class: 'table cards' }, h('thead', {}, h('tr', {}, ['Customer', 'Most serious', 'Open', 'Waiting', 'Machines', 'Last heard from'].map((x, i) => h('th', { class: [2, 3].includes(i) ? 'num' : null }, x)))),
  h('tbody', {}, rows.map((c) => h('tr', {}, h('td', {}, h('a', { href: link('overview', { org: c.id }) }, c.name)), h('td', { 'data-label': 'Most serious' }, c.worst ? sev(c.worst) : h('span', { class: 'muted' }, 'Nothing open')),
    h('td', { class: 'num', 'data-label': 'Open' }, number(c.open)), h('td', { class: 'num', 'data-label': 'Waiting' }, number(c.waiting)),
    h('td', { 'data-label': 'Machines' }, h('span', {}, number(c.machines), c.look > 0 && h('span', {}, ' ', chip(`${number(c.look)} ${c.look === 1 ? 'needs' : 'need'} a look`, 'warn')))), h('td', { 'data-label': 'Last heard from' }, c.machines ? time(c.seenAt) : h('span', { class: 'muted' }, 'No machines')))))));

// ---- the list of incidents ----
const LEVELS = [['', 'Any severity'], ['4', 'Critical'], ['3', 'High and above'], ['2', 'Medium and above']];
export async function incidents({ q, set }) {
  const status = q.get('status') || 'open';
  const severity = q.get('severity') || '';
  const org = q.get('org') || '';
  const page = Number(q.get('page')) || 0;
  const upload = q.get('upload') || '';
  const mine = q.get('mine') || '';
  const r = await get('incidents', { status, severity, org, page, upload, mine, q: q.get('q') || '' });
  const levels = severity.startsWith('=') ? [...LEVELS, [severity, `Only ${SEVERITY[severity[1]]?.toLowerCase()}`]] : LEVELS;
  const filtered = severity || q.get('q') || upload || mine;
  return {
    title: 'Incidents', live: true,
    nodes: [
      h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Incidents')), h('div', { class: 'tabs', role: 'group', 'aria-label': 'Which incidents' },
        [['open', 'Open'], ['closed', 'Closed'], ['all', 'All']].map(([id, name]) => h('button', { 'aria-pressed': String(status === id), onclick: () => set({ status: id === 'open' ? '' : id, page: '' }) }, name)))),
      h('div', { class: 'filters' },
        form({ class: 'grow', role: 'search', onsubmit: (d) => set({ q: d.q, page: '' }) }, h('input', { type: 'search', name: 'q', value: q.get('q') || '', placeholder: 'Machine, account, address or number', 'aria-label': 'Search incidents' })),
        h('select', { 'aria-label': 'Severity', onchange: (e) => set({ severity: e.target.value, page: '' }) }, levels.map(([v, name]) => h('option', { value: v, selected: v === severity }, name))),
        orgPicker(org, (id) => set({ org: id, page: '' })),
        can.work() && h('select', { 'aria-label': 'Whose', onchange: (e) => set({ mine: e.target.value, page: '' }) }, [['', 'Everybody\u2019s'], ['1', 'Mine']].map(([v, name]) => h('option', { value: v, selected: v === mine }, name)))),
      upload && h('p', { class: 'note' }, 'Only incidents from one uploaded file. ', h('button', { class: 'link', onclick: () => set({ upload: '' }) }, 'Show all incidents')),
      h('section', { class: 'card' }, r.items.length ? caseList(r.items) : filtered ? empty('search', 'No incidents match', 'Change the filters above.') : status === 'open' ? empty('check', 'No open incidents', 'New ones show up here by themselves.') : empty('incidents', 'No incidents yet')),
      r.total > r.pageSize && h('div', { class: 'pager' }, h('button', { class: 'ghost', disabled: page === 0, onclick: () => set({ page: page - 1 || '' }) }, 'Previous'),
        h('span', { class: 'muted' }, `${number(page * r.pageSize + 1)} to ${number(Math.min(r.total, (page + 1) * r.pageSize))} of ${number(r.total)}`),
        h('button', { class: 'ghost', disabled: (page + 1) * r.pageSize >= r.total, onclick: () => set({ page: page + 1 }) }, 'Next')),
    ],
  };
}

// ---- one incident ----
const FIRST = 6; // steps shown at once, the most urgent ones
let allSteps = ''; // the incident whose steps are all shown
const KINDS = { host: 'Machines', user: 'Accounts', ip: 'Addresses' };

function closeDialog(i, refresh) {
  const el = dialog(`Close ${i.ref}`, form({
    class: 'stack',
    async onsubmit(d) {
      await post(`incidents/${i.id}/status`, { status: 'closed', ...d });
      el.close();
      toast('Incident closed');
      await refresh();
    },
  }, h('fieldset', { class: 'stack tight plainset' }, h('legend', {}, 'What was it?'), [
    ['attack', VERDICT.attack, 'Somebody attacked, and it is dealt with.'], ['expected', VERDICT.expected, 'It truly happened, but it was one of us, such as an administrator or a test.'], ['false', VERDICT.false, 'It did not happen the way it is described here.'],
  ].map(([value, name, says]) => h('label', { class: 'check' }, h('input', { type: 'radio', name: 'verdict', value, required: true }), h('span', {}, name, h('small', {}, says))))),
  field('What did you find and do?', { tag: 'textarea', name: 'note', rows: '4', maxlength: '5000' }, 'For the report, and for whoever sees this again.'),
  h('div', { class: 'actions' }, h('button', {}, 'Close incident'))));
}

export function exceptionDialog({ org, rule, ruleName, options = [], after }) {
  const fields = { ip: 'Address or range', user: 'Account', host: 'Machine', command: 'Part of a command' };
  const known = options.filter(([, value]) => value);
  const picks = known.length ? known : Object.keys(fields).map((f) => [f, '']);
  const value = h('input', { name: 'value', required: true, maxlength: '500', value: picks[0][1] });
  const kind = h('select', { name: 'field', onchange: () => { value.value = known.find(([f]) => f === kind.value)?.[1] || ''; } }, [...new Map([...picks, ['command', '']].map((p) => [p[0], p])).keys()].map((f) => h('option', { value: f }, fields[f])));
  const el = dialog('Add an exception', h('p', {}, 'Tell the service that something is normal here. From now on it makes no alert for it. What is already open stays open.'), form({
    class: 'stack',
    async onsubmit(d) {
      await post('exceptions', { ...d, org, days: Number(d.days) });
      el.close();
      toast('Exception added');
      await after?.();
    },
  }, h('div', { class: 'pair' }, h('label', { class: 'field' }, h('span', {}, 'What is normal'), kind), h('label', { class: 'field' }, h('span', {}, 'Which one'), value)),
  choose('For which alert', { name: 'rule' }, [...(rule ? [[rule, ruleName]] : [['', 'Every alert (addresses and commands only)']]), ...(rule ? [['', 'Every alert (addresses and commands only)']] : []), ...state.rules.filter((r) => r.id !== rule).map((r) => [r.id, r.name])], rule),
  field('Why is it normal?', { name: 'reason', required: true, maxlength: '500', placeholder: 'For example: backup server, checked with IT' }),
  choose('For how long', { name: 'days' }, [['30', '30 days'], ['90', '90 days'], ['365', '1 year'], ['0', 'Until somebody removes it']], '90', 'Exceptions that nobody looks at again are where attackers hide.'),
  h('div', { class: 'actions' }, h('button', {}, 'Add exception'))));
}

function alertItem(a, i, refresh) {
  const box = h('div');
  const show = h('button', { class: 'link', async onclick(e) {
    if (box.childElementCount) { box.replaceChildren(); show.textContent = label; return; }
    await busy(e.currentTarget, async () => {
      const events = await get(`alerts/${a.id}/events`);
      box.replaceChildren(events.length ? h('details', { open: true }, h('summary', { class: 'sr' }, 'Log entries'), eventList(events, { inner: true, org: state.me.staff ? i.orgId : '' })) : h('p', { class: 'muted' }, 'These entries are older than the time they are kept.'));
      show.textContent = 'Hide log entries';
    });
  } });
  const label = a.shown > 1 ? `Show log entries (${a.count > a.shown ? `${a.shown} of ${number(a.count)}` : a.shown})` : 'Show log entry';
  show.textContent = label;
  return h('li', { class: `s${a.severity}` }, h('time', { datetime: new Date(a.firstAt).toISOString(), title: exactly(a.firstAt) }, new Date(a.firstAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })),
    h('div', { class: 'body' }, h('b', { class: 'wraps' }, a.title), h('p', {}, a.say), h('p', { class: 'means' }, a.means),
      h('div', { class: 'tools' }, sev(a.severity), show, a.techniques.map((t) => h('a', { href: t.url, target: '_blank', rel: 'noopener noreferrer', title: `${t.name} (${t.tactic})` }, `ATT&CK ${t.id}`)),
        can.work() && h('button', { class: 'link noprint', onclick: () => exceptionDialog({ org: state.me.staff ? i.orgId : '', rule: a.rule, ruleName: state.rules.find((r) => r.id === a.rule)?.name || a.title, options: [['ip', a.ip], ['user', a.user], ['host', a.host]], after: refresh }) }, 'This is normal here')), box));
}

export async function incident({ id, refresh }) {
  const [i, people] = await Promise.all([get(`incidents/${id}`), can.work() ? get(`incidents/${id}/people`) : []]);
  const open = i.status !== 'closed';
  const worst = {};
  for (const a of i.alerts) for (const t of a.techniques) if (t.stage) worst[t.stage] = Math.max(worst[t.stage] || 0, a.severity);
  const act = (button, path, body, said) => busy(button, async () => { await post(`incidents/${i.id}/${path}`, body); if (said) toast(said); await refresh(); });
  const search = (kind, value) => link('search', { ...(kind === 'ip' ? { q: value } : { [kind]: value }), org: state.me.staff ? i.orgId : '' });
  let lastDay = '';
  const story = i.alerts.flatMap((a) => {
    const day = new Date(a.firstAt).toLocaleDateString(undefined, { dateStyle: 'full' });
    const head = day !== lastDay && h('li', { class: 'day' }, h('b', {}, day));
    lastDay = day;
    return [head, alertItem(a, i, refresh)];
  });

  const buttons = can.work() && h('div', { class: 'actions noprint' },
    i.status === 'new' && h('button', { onclick: (e) => act(e.currentTarget, 'status', { status: 'working' }, 'It is yours now') }, 'Start working on it'),
    open && h('label', {}, h('span', { class: 'sr' }, 'Hand to'), h('select', { onchange: (e) => act(e.currentTarget, 'assign', { userId: e.target.value }, 'Handed over') },
      h('option', { value: '', selected: !i.owner }, 'With nobody'), i.owner && !people.some((p) => p.id === i.owner.id) && h('option', { value: i.owner.id, selected: true, disabled: true }, `With ${i.owner.name}${i.owner.staff ? `, ${OPERATOR}` : ''}`),
      people.map((p) => h('option', { value: p.id, selected: p.id === i.owner?.id }, `With ${p.name}`)))),
    open && h('button', { class: i.status === 'new' ? 'ghost' : null, onclick: () => closeDialog(i, refresh) }, 'Close'),
    !open && h('button', { class: 'ghost', onclick: (e) => act(e.currentTarget, 'status', { status: 'working' }, 'Opened again') }, 'Open again'),
    h('button', { class: 'ghost', onclick: () => print() }, 'Print'));

  const steps = h('section', { class: 'card pad stack tight' }, h('h2', {}, 'What to do'), i.steps.length ? h('ul', { class: 'steps' }, i.steps.filter((s, n) => allSteps === i.id || n < FIRST || s.done).map((s) => h('li', {}, h('label', { class: s.done ? 'done' : null },
    h('input', { type: 'checkbox', checked: Boolean(s.done), disabled: !can.work(), onchange: (e) => act(e.currentTarget, 'step', { step: s.id, done: e.target.checked }) }),
    h('span', {}, s.text, s.done && h('small', { class: 'muted' }, `${s.done.by}, ${when(s.done.at)}`)))))) : h('p', { class: 'muted' }, 'Nothing special. Look at it and close it.'),
    allSteps !== i.id && i.steps.slice(FIRST).some((s) => !s.done) && h('button', { class: 'link fit', onclick: () => { allSteps = i.id; refresh(); } }, `Show ${count(i.steps.slice(FIRST).filter((s) => !s.done).length, 'more step')}`));

  const talk = h('section', { class: 'card pad stack' }, h('h2', {}, 'Notes and history'),
    i.notes.length ? h('ul', { class: 'talk' }, i.notes.map((n) => (n.kind === 'note'
      ? h('li', { class: `said${n.internal ? ' internal' : ''}` }, h('small', {}, `${n.author}${n.team ? `, ${n.team}` : ''}, `, time(n.at), n.internal ? ` \u00b7 only for ${OPERATOR}` : ''), h('p', {}, n.body))
      : h('li', { class: 'did' }, h('span', {}, `${n.author}${n.team ? `, ${n.team}` : ''}: ${n.body} `, time(n.at)))))) : h('p', { class: 'muted' }, 'Nobody has written anything yet.'),
    can.work() && form({ class: 'stack tight noprint', async onsubmit(d, el) { await post(`incidents/${i.id}/note`, { body: d.body, internal: Boolean(d.internal) }); el.reset(); await refresh(); } },
      h('textarea', { name: 'body', rows: '3', required: true, maxlength: '5000', placeholder: 'What did you find out?', 'aria-label': 'New note' }),
      state.me.staff && tick('internal', `Only for ${OPERATOR}`, false, `${i.orgName} does not see this note.`),
      h('div', { class: 'actions' }, h('button', { class: 'ghost' }, 'Add note'))));

  const groups = Object.entries(KINDS).map(([kind, name]) => [kind, name, i.things.filter((t) => t.kind === kind)]).filter(([, , list]) => list.length);
  return {
    title: `${i.ref} ${i.title}`, live: true, nav: 'incidents',
    nodes: [
      h('a', { class: 'crumb noprint', href: '#incidents' }, icon('back'), 'Incidents'),
      h('div', { class: 'head' }, h('div', {}, h('h1', { class: 'wraps' }, i.title)), buttons),
      h('div', { class: 'facts' }, sev(i.severity), statusChip(i), h('span', {}, i.ref), state.me.staff && h('b', {}, i.orgName), i.status !== 'new' && h('span', {}, open ? stateWords(i) : `Closed ${when(i.closedAt)}`),
        h('span', {}, i.lastAt - i.firstAt > 60_000 ? `${when(i.firstAt)}, over ${span(i.lastAt - i.firstAt)}` : when(i.firstAt)), i.upload && h('span', {}, `From the file ${i.upload.name}`)),
      i.noise && h('p', { class: 'note' }, 'Guesses like these reach every machine on the internet all day. They are collected in one incident, so that they do not bury the rest.'),
      h('section', { class: 'card pad stack' }, h('h2', {}, 'How far it got'), strip(worst)),
      h('div', { class: 'twocol' },
        h('div', {}, h('section', { class: 'card' }, cardHead('What happened'), h('ol', { class: 'story' }, story)), talk),
        h('div', { class: 'second' }, steps,
          groups.length > 0 && h('section', { class: 'card pad stack tight' }, h('h2', {}, 'Involved'), h('dl', { class: 'things' }, groups.map(([kind, name, list]) => [h('dt', {}, name), h('dd', {}, list.map((t) => h('a', { href: search(kind, t.value) }, t.value)))]))),
          i.related.length > 0 && h('section', { class: 'card pad stack tight' }, h('h2', {}, 'Same address or account'), h('ul', { class: 'talk' }, i.related.map((x) => h('li', {}, h('a', { class: 'wraps', href: `#incident/${x.id}` }, x.title), h('small', {}, [x.ref, state.me.staff && x.orgId !== i.orgId && x.orgName, SEVERITY[x.severity], ago(x.lastAt)].filter(Boolean).join(' \u00b7 ')))))))),
    ],
  };
}

// ---- search in log entries ----
const GROUPS = [['', 'All kinds'], ['signin', 'Sign-ins'], ['accounts', 'Accounts and rights'], ['programs', 'Programs and services'], ['protection', 'Antivirus and logs'], ['domain', 'Windows domain'], ['web', 'Websites']];
const PERIODS = [['', 'Any time'], ['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days']];
export async function search({ q, set }) {
  const org = q.get('org') || (state.me.staff && watched().length === 1 ? watched()[0].id : '');
  const words = q.get('q') || '';
  const at = Object.fromEntries(['host', 'user', 'group', 'from', 'to', 'days'].map((k) => [k, q.get(k) || '']));
  const ready = !state.me.staff || org || /^[0-9a-f:.]{3,45}$/i.test(words);
  const ask = (before) => get('events', { org, q: words, host: at.host, user: at.user, group: at.group, from: at.from || (at.days && Date.now() - at.days * 86_400_000), to: at.to, before });
  const [first, hosts] = await Promise.all([ready ? ask() : null, !state.me.staff || org ? get('hosts', { org }) : []]);
  const list = h('div');
  const show = (r) => {
    $('.pager', list)?.remove();
    list.append(eventList(r.items, { org }), ...(r.next ? [h('div', { class: 'pager pad' }, h('span', { class: 'muted' }, 'Newest first'), h('button', { class: 'ghost', onclick: (e) => busy(e.currentTarget, async () => show(await ask(r.next))) }, 'Show older entries'))] : []));
  };
  if (first?.items.length) show(first);
  if (at.host && !hosts.includes(at.host)) hosts.unshift(at.host);
  return {
    title: 'Search',
    nodes: [
      h('div', { class: 'head' }, h('div', {}, h('h1', {}, 'Search log entries'), h('p', { class: 'muted' }, 'Everything about security that your machines sent and that was in uploaded files.'))),
      h('div', { class: 'filters' },
        form({ class: 'grow searchbar', role: 'search', onsubmit: (d) => set({ q: d.q }) }, h('input', { type: 'search', name: 'q', value: words, placeholder: 'Address, account, machine or any words', 'aria-label': 'Search for' }), h('button', {}, 'Search')),
        orgPicker(org, (id) => set({ org: id, host: '' }), { all: watched().length === 1 ? '' : 'Choose a customer' }),
        h('select', { 'aria-label': 'Machine', onchange: (e) => set({ host: e.target.value }) }, h('option', { value: '' }, 'All machines'), hosts.map((x) => h('option', { value: x, selected: x === at.host }, x))),
        h('select', { 'aria-label': 'Kind', onchange: (e) => set({ group: e.target.value }) }, GROUPS.map(([v, name]) => h('option', { value: v, selected: v === at.group }, name))),
        h('select', { 'aria-label': 'Time', onchange: (e) => set({ days: e.target.value, from: '', to: '' }) }, at.from && h('option', { value: '', selected: true }, 'Around one moment'), PERIODS.map(([v, name]) => h('option', { value: v, selected: !at.from && v === at.days }, name)))),
      (at.user || at.from) && h('div', { class: 'facts' },
        at.user && h('span', {}, 'Account ', h('b', { class: 'wraps' }, at.user), ' ', h('button', { class: 'link', onclick: () => set({ user: '' }) }, 'Any account')),
        at.from && h('span', {}, `From ${exactly(Number(at.from))} to ${exactly(Number(at.to))} `, h('button', { class: 'link', onclick: () => set({ from: '', to: '' }) }, 'Any time'))),
      first?.partly && h('p', { class: 'note' }, 'Only the newest 100,000 entries were looked through. Choose a machine, a kind or a shorter time to reach older ones.'),
      h('section', { class: 'card' }, !ready ? empty('search', 'Choose a customer, or enter a full address', 'An address such as 203.0.113.77 is searched across all customers you watch.')
        : first.items.length ? list : empty('search', 'Nothing found', words || Object.values(at).some(Boolean) ? 'Try fewer words, another machine or a longer time.' : 'Entries show up here as soon as a machine sends some or a file was read.')),
    ],
  };
}
export { go };
