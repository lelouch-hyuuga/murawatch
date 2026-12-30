import { createHash } from 'node:crypto';
import { cleanIp } from './net.js';
import { fromWindows } from './windows.js';
import { webAttack, isLoginPage } from '../detect/web.js';

const MAX_LINE = 8192;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const DAY = 86_400_000;

// ---- Linux: sign-ins, sudo and accounts ----
// Attackers choose the names they try, and may put "from 1.2.3.4" in one. The real address is always the last, so names are matched greedily.
const FROM = 'from (\\S+)(?: port \\d+)?(?: ssh\\d)?(?: \\[preauth\\])?(?:: .*)?$';
const UNIX = [
  [/^sshd/, new RegExp(`^Failed (\\S+) for (?:invalid user )?(.*) ${FROM}`), ([, how, user, ip]) => ({ kind: 'login.failed', user, ip, detail: { how: `by SSH (${how})` } })],
  [/^sshd/, new RegExp(`^Accepted (\\S+) for (.*) ${FROM}`), ([, how, user, ip]) => ({ kind: 'login.ok', user, ip, detail: { how: `by SSH (${how})`, method: how } })],
  [/^sshd/, new RegExp(`^Invalid user (.*) ?${FROM}`), ([, user, ip]) => ({ kind: 'login.probe', user, ip, detail: { how: 'by SSH', why: 'no such account' } })],
  [/^sshd/, /^(?:Connection closed by|Disconnected from|Connection reset by) authenticating user (.*) (\S+) port \d+(?: \[preauth\])?$/, ([, user, ip]) => ({ kind: 'login.probe', user, ip, detail: { how: 'by SSH', why: 'gave up before signing in' } })],
  [/^sshd/, new RegExp(`^error: maximum authentication attempts exceeded for (?:invalid user )?(.*) ${FROM}`), ([, user, ip]) => ({ kind: 'login.probe', user, ip, detail: { how: 'by SSH', why: 'too many tries' } })],
  [/^sudo/, /^\s*(\S+) : (?:(.{1,80}?) ; )?TTY=\S+ ; PWD=(.*?) ; USER=(\S+)(?: ; [A-Z]+=[^;]*)* ; COMMAND=(.*)$/, ([, user, problem, , as, command]) => (problem
    ? { kind: 'sudo.denied', user, detail: { why: problem, command, as } }
    : { kind: 'process', user, detail: { command, as, how: 'with sudo' } })],
  [/^su$/, /^FAILED SU \(to (\S+)\) (\S+) on/i, ([, as, user]) => ({ kind: 'sudo.denied', user, detail: { why: `could not switch to ${as}`, as } })],
  [/^su$/, /^pam_unix\(su(?:-l)?:auth\): authentication failure;.*?\bruser=(\S*).*?\buser=(\S+)/, ([, user, as]) => ({ kind: 'sudo.denied', user, detail: { why: `could not switch to ${as}`, as } })],
  [/^useradd/, /^new user: name=([^,]+), UID=(\d+), GID=\d+, home=([^,]*), shell=([^,]*)/, ([, user, uid, home, shell]) => ({ kind: 'user.created', user, detail: { uid: Number(uid), home, shell, service: Number(uid) > 0 && Number(uid) < 1000 && /nologin|false$/.test(shell) } })],
  [/^userdel/, /^delete user '([^']+)'/, ([, user]) => ({ kind: 'user.deleted', user, detail: {} })],
  [/^(?:usermod|gpasswd|useradd)/, /^(?:add '([^']+)' to group '([^']+)'|user (\S+) added by \S+ to group (\S+))/, (m) => {
    const [user, group] = m[1] ? [m[1], m[2]] : [m[3], m[4]];
    return { kind: /^(?:sudo|wheel|root|admin|adm|docker|lxd|disk|shadow)$/.test(group) ? 'admin.added' : 'group.added', user, detail: { group, full: /^(?:sudo|wheel|root|admin|docker|lxd)$/.test(group) } };
  }],
  [/^(?:passwd|chpasswd)/, /password changed for (\S+)/, ([, user]) => ({ kind: 'user.password', user, detail: {} })],
  [/^crontab/i, /^\((\S+)\) REPLACE \((\S+)\)/, ([, user, of]) => ({ kind: 'cron.changed', user, detail: { of } })],
];

function fromUnix({ ident, message, at, host, uid }) {
  const text = message.slice(0, MAX_LINE);
  for (const [program, pattern, make] of UNIX) {
    const m = program.test(ident) && pattern.exec(text);
    if (!m) continue;
    const out = make(m);
    return { tag: '', ...out, user: String(out.user || '').slice(0, 200), ip: cleanIp(out.ip), at, host, uid, raw: `${ident}: ${text}`.slice(0, 4000) };
  }
  return null;
}

/** "Dec 23 02:14:07" names neither year nor time zone, so both come from outside. */
function shortTime([, month, day, h, m, s], { now, offset }) {
  const make = (year) => Date.UTC(year, MONTHS.indexOf(month), Number(day), Number(h), Number(m), Number(s)) - offset * 60_000;
  const year = new Date(now + offset * 60_000).getUTCFullYear();
  const at = make(year);
  return at > now + DAY ? make(year - 1) : at;
}

// ---- web servers ----
/** Takes a line of an Apache or nginx access log apart from left to right, so that no line, however odd, takes long. */
function splitAccess(line) {
  const parts = [];
  let i = 0;
  while (i < line.length && parts.length < 14) {
    const open = line[i];
    if (open === ' ') { i += 1; continue; }
    if (open === '"') {
      let j = i + 1;
      while (j < line.length && line[j] !== '"') j += line[j] === '\\' ? 2 : 1;
      parts.push(line.slice(i + 1, j));
      i = j + 1;
    } else {
      const j = line.indexOf(open === '[' ? ']' : ' ', i);
      const end = j < 0 ? line.length : j;
      parts.push(open === '[' ? line.slice(i, end + 1) : line.slice(i, end));
      i = end + 1;
    }
  }
  return parts;
}

function fromAccess(line, ctx) {
  let parts = splitAccess(line);
  if (parts[4]?.startsWith('[')) parts = parts.slice(1); // some servers put the site's name first
  const [ip, , user, stamp, request, status, size, , agent] = parts;
  const t = /^\[(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})\]$/.exec(stamp || '');
  if (!t || !/^\d{3}$/.test(status || '')) return undefined;
  const shift = (Number(t[8]) * 60 + Number(t[9])) * (t[7] === '-' ? -1 : 1);
  const at = Date.UTC(t[3], MONTHS.indexOf(t[2]), t[1], t[4], t[5], t[6]) - shift * 60_000;
  const [method = '', path = ''] = (request || '').split(' ');
  return webEvent({ ip, user, at, method, path, status: Number(status), size: Number(size) || 0, agent: agent || '', raw: line }, ctx);
}

function fromIis(line, ctx) {
  const v = line.split(' ');
  const get = (name) => { const s = v[ctx.iis.indexOf(name)]; return s === undefined || s === '-' ? '' : s; };
  const at = Date.parse(`${get('date')}T${get('time')}Z`);
  if (!Number.isFinite(at)) return undefined;
  const query = get('cs-uri-query');
  return webEvent({
    ip: get('c-ip'), user: get('cs-username'), at, method: get('cs-method'), path: get('cs-uri-stem') + (query && `?${query}`),
    status: Number(get('sc-status')) || 0, size: Number(get('sc-bytes')) || 0, agent: get('cs(User-Agent)').replaceAll('+', ' '), raw: line,
  }, ctx);
}

/** Ordinary page views are counted but not kept: they would fill the disk and say nothing about an attack. */
function webEvent({ ip, user, at, method, path, status, size, agent, raw }, ctx) {
  const attack = webAttack({ path, agent });
  const login = method === 'POST' && isLoginPage(path);
  if (!attack && !login && status < 400 && ['GET', 'HEAD', 'OPTIONS'].includes(method)) return null;
  return {
    kind: 'web.request', user: user === '-' ? '' : String(user || '').slice(0, 200), ip: cleanIp(ip), at, host: ctx.host, tag: path.split('?')[0].slice(0, 200),
    detail: { method: method.slice(0, 12), path: path.slice(0, 2000), status, size, agent: agent.slice(0, 300), attack, login }, raw: raw.slice(0, 4000),
  };
}

// ---- any line ----
const SHORT = /^(?:<\d{1,3}>)?([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S+) ([^\s:[]+)(?:\[\d+\])?: ?(.*)$/;
const LONG = /^(?:<\d{1,3}>\d? ?)?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})) (\S+) ([^\s:[]+)(?:\[\d+\])?: ?(.*)$/;

/**
 * Reads log lines of every supported kind. `offset` is the log's distance from UTC in minutes, for logs that do not
 * say, and `host` names the machine where the lines do not. Calling it returns an event, null for a line that was
 * understood but is of no interest, or undefined for a line that was not understood.
 */
export function lineReader({ now = Date.now(), offset = 0, host = '' } = {}) {
  const ctx = { now, offset, host, iis: null };
  const seen = new Map();
  /** The same line can truly occur twice, so repeats are numbered. The time in front keeps the database's index in order, which makes storing much faster. */
  const uidOf = (line, at) => {
    const hash = createHash('sha256').update(line).digest('base64url').slice(0, 24);
    const n = (seen.get(hash) || 0) + 1;
    seen.set(hash, n);
    return `${(Number.isFinite(at) ? at : 0).toString(36)}.${hash}${n > 1 ? `.${n}` : ''}`;
  };

  return (full) => {
    const line = full.length > MAX_LINE * 4 ? full.slice(0, MAX_LINE * 4) : full;
    if (line[0] === '{') {
      let v;
      try { v = JSON.parse(line); } catch { return undefined; }
      if (typeof v.channel === 'string') {
        const time = typeof v.time === 'number' ? v.time : Date.parse(v.time);
        if (!Number.isFinite(time) || !Number.isInteger(v.id) || typeof (v.data ?? {}) !== 'object') return undefined;
        return fromWindows({ ...v, time, record: Number(v.record) || 0 });
      }
      if (v.__REALTIME_TIMESTAMP && v.MESSAGE !== undefined) { // journalctl -o json
        const message = Array.isArray(v.MESSAGE) ? Buffer.from(v.MESSAGE.filter(Number.isInteger)).toString() : String(v.MESSAGE ?? '');
        return fromUnix({ ident: String(v.SYSLOG_IDENTIFIER || v._COMM || ''), message, at: Math.floor(Number(v.__REALTIME_TIMESTAMP) / 1000), host: String(v._HOSTNAME || host), uid: String(v.__CURSOR || uidOf(line)).slice(0, 300) });
      }
      return undefined;
    }
    if (line[0] === '#') { // the header of a Windows web server (IIS) log
      if (line.startsWith('#Fields:')) ctx.iis = line.slice(8).trim().split(/\s+/);
      return line.startsWith('#') && ctx.iis ? null : undefined;
    }
    const short = SHORT.exec(line);
    if (short && MONTHS.includes(short[1])) {
      const at = shortTime(short, ctx);
      return fromUnix({ ident: short[7], message: short[8], at, host: short[6], uid: uidOf(line, at) });
    }
    const long = LONG.exec(line);
    if (long) return fromUnix({ ident: long[3], message: long[4], at: Date.parse(long[1]), host: long[2], uid: uidOf(line, Date.parse(long[1])) });
    const web = ctx.iis ? fromIis(line, ctx) : fromAccess(line, ctx);
    return web ? { ...web, uid: uidOf(line, web.at) } : web;
  };
}
