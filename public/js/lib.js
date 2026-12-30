export const $ = (sel, root = document) => root.querySelector(sel);

/** Builds DOM without innerHTML. Log entries hold text that attackers chose, so nothing may ever become markup. */
export function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k in el && typeof v !== 'string') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...kids.flat(9).filter(Boolean)); // also drops the 0 of `flag && element`, so write numbers as text
  return el;
}
export function svg(tag, attrs = {}, ...kids) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) el.setAttribute(k, v);
  el.append(...kids.flat(9).filter(Boolean));
  return el;
}

const ICONS = {
  overview: 'M4 13h6V4H4zM14 9h6V4h-6zM14 20h6v-7h-6zM4 20h6v-3H4z',
  incidents: 'M12 4l9 16H3L12 4ZM12 10v4.5M12 17v.3',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14ZM16 16l4.500 4.500',
  machines: 'M3 5h18v11H3zM9 20h6M12 16v4',
  files: 'M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6',
  customers: 'M4 21V5l8-2v18M12 8l8 2v11M2 21h20M8 8v.5M8 12v.5M8 16v.5M16 13v.5M16 17v.5',
  team: 'M9 11a3.500 3.500 0 1 0 0-7 3.500 3.500 0 0 0 0 7ZM2.500 20c.6-3.600 3.200-5.500 6.500-5.500s5.900 1.900 6.500 5.500M16 4.300a3.500 3.500 0 0 1 0 6.400M18 14.800c1.900.8 3.100 2.500 3.500 5.200',
  activity: 'M8 6h12M8 12h12M8 18h12M4 6v.3M4 12v.3M4 18v.3',
  settings: 'M4 7h8M18 7h2M4 17h2M12 17h8M15 4a3 3 0 1 0 0 6 3 3 0 0 0 0-6ZM9 14a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z',
  exceptions: 'M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16ZM8 12h8',
  report: 'M5 3h14v18H5zM9 16v-4M12 16V8M15 16v-6',
  more: 'M5 12v.3M12 12v.3M19 12v.3',
  user: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM4.500 20.500c.8-4 3.800-6 7.500-6s6.700 2 7.500 6',
  key: 'M8 11a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM11 12l9-9M16 7l3 3',
  lock: 'M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 0 1 7 0v3',
  unlock: 'M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 0 1 6.800-1.200',
  power: 'M12 3v9M6.500 7a8 8 0 1 0 11 0',
  out: 'M10 4H5v16h5M15 8l4 4-4 4M19 12H9',
  plus: 'M12 5v14M5 12h14',
  check: 'M5 12.500l4.500 4.500L19 7',
  cross: 'M6 6l12 12M18 6L6 18',
  dot: 'M12 10.500a1.500 1.500 0 1 0 0 3 1.500 1.500 0 0 0 0-3Z',
  back: 'M20 12H4M10 6l-6 6 6 6',
  next: 'M9 5l7 7-7 7',
  bell: 'M6 16V11a6 6 0 0 1 12 0v5l1.500 2h-15L6 16ZM10 20.500h4',
  eye: 'M2.500 12S6 5.500 12 5.500 21.500 12 21.500 12 18 18.500 12 18.500 2.500 12 2.500 12ZM12 9.500a2.500 2.500 0 1 0 0 5 2.500 2.500 0 0 0 0-5Z',
  theme: 'M12 4a8 8 0 1 0 0 16V4Z',
  trash: 'M5 7h14M9 7V4h6v3M7 7l1 13h8l1-13',
};
export const icon = (name) => svg('svg', { viewBox: '0 0 24 24', class: 'icon', 'aria-hidden': 'true' }, svg('path', { d: ICONS[name] || ICONS.dot }));

export const NAME = document.documentElement.dataset.name || 'Murawatch';
export const OPERATOR = document.documentElement.dataset.operator || '';

/** The sign of the product: a line of steps with one that stands out. */
export const mark = () => svg('svg', { viewBox: '0 0 32 32', class: 'mark', 'aria-hidden': 'true' }, [4, 9.5, 15, 20.5, 26].map((x, i) => svg('rect', { x, y: i === 2 ? 5 : 11, width: 3, height: i === 2 ? 22 : 10, rx: 1.5, class: i === 2 ? 'hot' : null })));
export const brand = (sub) => h('div', { class: 'brand' }, mark(), h('div', {}, h('strong', {}, NAME), sub && h('span', {}, sub)));

export function avatar(name) {
  const words = String(name || '?').trim().split(/\s+/);
  return h('span', { class: 'avatar', 'aria-hidden': 'true' }, [words[0], words.length > 1 ? words.at(-1) : ''].map((w) => [...w][0] || '').join('').toUpperCase());
}
export const empty = (name, title, words, ...more) => h('div', { class: 'empty' }, icon(name), h('b', {}, title), words && h('p', {}, words), ...more);

export async function api(method, path, body, { raw } = {}) {
  const headers = {};
  if (method === 'POST') headers['Content-Type'] = raw ? 'application/octet-stream' : 'application/json';
  let res;
  try {
    res = await fetch(path, { method, headers, body: raw ? body : method === 'POST' ? JSON.stringify(body || {}) : undefined });
  } catch {
    throw Object.assign(new Error('No connection. Check your internet and try again.'), { status: 0 });
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.error || 'Something went wrong. Try again.'), { status: res.status });
  return data;
}
export const get = (path, params = {}) => {
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== '' && v != null)).toString();
  return api('GET', `/api/${path}${q && `?${q}`}`);
};
export const post = (path, body) => api('POST', `/api/${path}`, body);

let toastTimer;
export function toast(message, bad = false) {
  let el = $('#toast');
  if (!el) document.body.append((el = h('div', { id: 'toast', role: 'status' })));
  // A modal dialog covers the page, so show the message inside it.
  ($('dialog[open]') || document.body).append(el);
  el.textContent = message;
  el.className = `show${bad ? ' bad' : ''}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = ''; }, bad ? 7000 : 3500);
}

export function dialog(title, ...kids) {
  const el = h('dialog', { 'aria-label': title },
    h('div', { class: 'dialog-head' }, h('h2', {}, title), h('button', { class: 'ghost small', type: 'button', onclick: () => el.close() }, 'Close')), ...kids);
  el.addEventListener('close', () => el.remove());
  document.body.append(el);
  el.showModal();
  return el;
}
/** Asks before something that cannot be taken back. */
export const confirmDialog = (title, words, label, run) => {
  const el = dialog(title, h('p', {}, words), h('div', { class: 'actions' }, h('button', { type: 'button', class: 'ghost', onclick: () => el.close() }, 'Cancel'),
    h('button', { type: 'button', class: 'danger', onclick: (e) => busy(e.currentTarget, async () => { await run(); el.close(); }) }, label)));
  return el;
};

async function copyText(text, box) {
  try { await navigator.clipboard.writeText(text); } catch { box.select?.(); document.execCommand('copy'); }
}
export function copyLink(link) {
  const box = h('input', { readonly: true, value: link, 'aria-label': 'Link', onfocus: () => box.select() });
  return h('div', { class: 'copy' }, box, h('button', { type: 'button', async onclick() { await copyText(link, box); toast('Link copied'); } }, 'Copy link'));
}
export function command(text) {
  const box = h('textarea', { class: 'command', readonly: true, rows: '4', spellcheck: 'false', 'aria-label': 'Command', onfocus: () => box.select() }, text);
  return h('div', { class: 'commandbox' }, box, h('button', { type: 'button', class: 'small', async onclick() { await copyText(text, box); toast('Command copied'); } }, 'Copy command'));
}

/** Runs an action from a button or form, blocking double clicks and showing any failure. */
export async function busy(button, fn) {
  if (button?.disabled) return undefined;
  if (button) button.disabled = true;
  try {
    return await fn();
  } catch (err) {
    toast(err.message, true);
    return undefined;
  } finally {
    if (button) button.disabled = false;
  }
}

export function field(label, props = {}, hint) {
  const input = h(props.tag || 'input', { ...props, tag: null, options: null }, props.options || []);
  return h('label', { class: 'field' }, h('span', {}, label), input, hint && h('small', {}, hint));
}
/** `options` holds [value, text] pairs. */
export const choose = (label, props, options, chosen, hint) => field(label, { ...props, tag: 'select', options: options.map(([value, text]) => h('option', { value, selected: String(value) === String(chosen ?? '') }, text)) }, hint);
export const tick = (name, label, on, hint) => h('label', { class: 'check' }, h('input', { type: 'checkbox', name, checked: Boolean(on) }), h('span', {}, label, hint && h('small', {}, hint)));

export const form = (props, ...kids) => {
  const el = h('form', { ...props, onsubmit: null }, ...kids);
  el.addEventListener('submit', (e) => {
    e.preventDefault();
    busy($('button[type=submit], button:not([type])', el), () => props.onsubmit(Object.fromEntries(new FormData(el)), el));
  });
  return el;
};

const dt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const dts = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
const day = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
export const when = (ms) => (ms ? dt.format(ms) : '');
export const exactly = (ms) => dts.format(ms);
export const dayOf = (ms) => day.format(ms);
/** "12 minutes", for how long something took. */
export function span(ms) {
  const n = Math.max(0, ms);
  const say = (value, word) => { const v = Math.round(value); return `${v} ${word}${v === 1 ? '' : 's'}`; };
  if (n < 60_000) return say(n / 1000, 'second');
  if (n < 5_400_000) return say(n / 60_000, 'minute');
  if (n < 172_800_000) return say(n / 3_600_000, 'hour');
  return say(n / 86_400_000, 'day');
}
export const ago = (ms) => (!ms ? 'never' : Date.now() - ms < 45_000 ? 'just now' : `${span(Date.now() - ms)} ago`);
export const time = (ms, words = ago(ms)) => h('time', { datetime: new Date(ms || 0).toISOString(), title: ms ? exactly(ms) : null }, words);
export const fileSize = (n) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
export const number = (n) => Number(n || 0).toLocaleString();
export const count = (n, word, many = `${word}s`) => `${number(n)} ${n === 1 ? word : many}`;
export const TZ = -new Date().getTimezoneOffset();
