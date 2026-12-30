import { HttpError } from './http.js';
import { optional, oneOf, whole } from './input.js';
import { ipRange } from './parse/net.js';
import { ruleName } from './incidents.js';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const PAGE = 100;
const LOOK_AT = 100_000; // entries a text search reads at the most, so that one search cannot hold up everybody else
export const SILENT_AFTER = 30 * 60_000;
const GROUPS = {
  signin: ['login.ok', 'login.failed', 'login.probe', 'login.lockout'],
  accounts: ['user.created', 'user.deleted', 'user.enabled', 'user.password', 'admin.added', 'group.added', 'sudo.denied'],
  programs: ['process', 'script', 'service.installed', 'task.created', 'autorun.added', 'cron.changed'],
  protection: ['malware.found', 'malware.stays', 'malware.removed', 'protection.off', 'protection.exception', 'log.cleared', 'audit.changed', 'memory.read'],
  domain: ['ticket.weak', 'directory.copied'],
  web: ['web.request'],
};
const median = (list) => { const s = [...list].sort((a, b) => a - b); return s.length ? s[Math.floor((s.length - 1) / 2)] : null; };

/** Looking at the data: the overview, search and the monthly report. */
export function insightRoutes({ db, route, sees, seesOnly, orgFor, config }) {
  // Asked every few seconds by open pages, so it stays small and does not count as somebody being there.
  route('GET', '/api/pulse', 'user', ({ user }) => {
    const see = sees(user);
    const open = [0, 0, 0, 0, 0];
    let latest = 0;
    for (const r of db.all(`SELECT severity, COUNT(*) AS n, MAX(updated_at) AS latest FROM incidents WHERE ${see.sql} AND status <> 'closed' GROUP BY severity`, ...see.args)) {
      open[r.severity] = r.n;
      latest = Math.max(latest, r.latest);
    }
    const fresh = db.get(`SELECT id, title, severity, created_at AS at FROM incidents WHERE ${see.sql} AND status = 'new' AND upload_id IS NULL AND severity >= 3 ORDER BY created_at DESC LIMIT 1`, ...see.args);
    return { open, latest, fresh: fresh || null, reading: db.get(`SELECT COUNT(*) AS n FROM uploads WHERE ${see.sql} AND status = 'reading'`, ...see.args).n };
  }, { quiet: true });

  const machineStates = (see, now) => db.get(
    `SELECT COUNT(*) AS total, COALESCE(SUM(problem <> ''), 0) AS problem, COALESCE(SUM(problem = '' AND (seen_at IS NULL OR seen_at < ?)), 0) AS silent,
            COALESCE(SUM(problem <> '' OR (always_on = 1 AND (seen_at IS NULL OR seen_at < ?))), 0) AS look FROM sources WHERE ${see.sql} AND removed_at IS NULL`, now - SILENT_AFTER, now - SILENT_AFTER, ...see.args);

  route('GET', '/api/overview', 'user', ({ user, query }) => {
    const now = Date.now();
    const shift = whole(query.get('tz') || 0, -900, 900, 'Unknown time zone.') * 60_000;
    const see = seesOnly(user, query.get('org'), 'org_id');
    const days = 30;
    const firstDay = Math.floor((now + shift) / DAY) - days + 1;
    const byDay = Array.from({ length: days }, (_, i) => ({ day: (firstDay + i) * DAY, counts: [0, 0, 0, 0] }));
    for (const r of db.all(`SELECT CAST((created_at + ?) / ${DAY} AS INTEGER) AS day, severity, COUNT(*) AS n FROM incidents WHERE ${see.sql} AND upload_id IS NULL AND created_at >= ? GROUP BY 1, 2`, shift, ...see.args, firstDay * DAY - shift)) {
      if (byDay[r.day - firstDay]) byDay[r.day - firstDay].counts[r.severity - 1] = r.n;
    }
    const open = [0, 0, 0, 0];
    for (const r of db.all(`SELECT severity, COUNT(*) AS n FROM incidents WHERE ${see.sql} AND status <> 'closed' GROUP BY severity`, ...see.args)) open[r.severity - 1] = r.n;
    const takes = db.all(`SELECT taken_at - created_at AS ms FROM incidents WHERE ${see.sql} AND upload_id IS NULL AND severity >= 3 AND taken_at IS NOT NULL AND created_at >= ?`, ...see.args, now - days * DAY);
    const today = db.get(`SELECT COALESCE(SUM(events), 0) AS events, COALESCE(SUM(refused), 0) AS refused FROM usage WHERE ${see.sql} AND day = ?`, ...see.args, new Date(now).toISOString().slice(0, 10));
    const month = db.get(`SELECT COALESCE(SUM(events), 0) AS n FROM usage WHERE ${see.sql} AND day >= ?`, ...see.args, new Date(now - days * DAY).toISOString().slice(0, 10)).n;
    const out = {
      open, byDay, today: today.events, refused: today.refused, month, limit: config.entriesPerDay, machines: machineStates(see, now), medianTake: median(takes.map((t) => t.ms)),
      waiting: db.get(`SELECT COUNT(*) AS n FROM incidents WHERE ${see.sql} AND status = 'new' AND severity >= 3`, ...see.args).n,
      uploads: db.get(`SELECT COUNT(*) AS n FROM uploads WHERE ${see.sql}`, ...see.args).n,
    };
    if (user.orgId) {
      const org = orgFor(user);
      out.setup = { notify: Boolean(org.notify_url), team: db.get('SELECT COUNT(*) AS n FROM users WHERE org_id = ? AND active = 1', org.id).n > 1 };
    } else if (!query.get('org')) {
      out.customers = db.all(
        `SELECT o.id, o.name, (SELECT MAX(i.severity) FROM incidents i WHERE i.org_id = o.id AND i.status <> 'closed') AS worst,
                (SELECT COUNT(*) FROM incidents i WHERE i.org_id = o.id AND i.status <> 'closed') AS open,
                (SELECT COUNT(*) FROM incidents i WHERE i.org_id = o.id AND i.status = 'new' AND i.severity >= 3) AS waiting,
                (SELECT COUNT(*) FROM sources s WHERE s.org_id = o.id AND s.removed_at IS NULL) AS machines,
                (SELECT COUNT(*) FROM sources s WHERE s.org_id = o.id AND s.removed_at IS NULL AND (s.problem <> '' OR (s.always_on = 1 AND (s.seen_at IS NULL OR s.seen_at < ?)))) AS look,
                (SELECT MAX(s.seen_at) FROM sources s WHERE s.org_id = o.id AND s.removed_at IS NULL) AS seenAt
           FROM orgs o WHERE o.managed = 1 AND o.status = 'active' ORDER BY worst DESC NULLS LAST, waiting DESC, o.name COLLATE NOCASE`, now - SILENT_AFTER);
    }
    return out;
  });

  // ---- search ----
  route('GET', '/api/events', 'user', ({ user, query }) => {
    const q = optional(query.get('q'), 200);
    const range = ipRange(q);
    const exact = range && !q.includes('/');
    // Across all customers only an exact address can be searched: that is quick, and it is what one wants to know there.
    if (!user.orgId && !query.get('org') && !exact) throw new HttpError(400, 'Choose a customer first. Only a full address can be searched for across all customers.');
    const see = seesOnly(user, query.get('org'), 'e.org_id');
    const where = [see.sql];
    const args = [...see.args];
    const add = (sql, ...values) => { where.push(sql); args.push(...values); };
    const until = query.get('to') ? whole(query.get('to'), 0, 8.64e15, 'Unknown time.') : Date.now() + DAY;
    add('e.at BETWEEN ? AND ?', query.get('from') ? whole(query.get('from'), 0, 8.64e15, 'Unknown time.') : 0, until);
    if (query.get('host')) add('e.host = ?', optional(query.get('host'), 200));
    if (query.get('user')) add('e.user = ?', optional(query.get('user'), 200));
    if (query.get('upload')) add('e.upload_id = ?', optional(query.get('upload'), 40));
    if (query.get('group')) {
      const kinds = GROUPS[oneOf(query.get('group'), Object.keys(GROUPS), 'Unknown kind.')];
      add(`e.kind IN (${kinds.map(() => '?')})`, ...kinds);
    }
    if (exact) add('e.ip = ?', q.toLowerCase());
    if (query.get('before')) { // the last entry of the page before
      const [at, id] = query.get('before').split('.').map(Number);
      if (!Number.isInteger(at) || !Number.isInteger(id)) throw new HttpError(400, 'Unknown page.');
      add('(e.at, e.id) < (?, ?)', at, id);
    }
    const words = exact ? [] : q.split(/\s+/).filter(Boolean).slice(0, 5);
    const inner = `SELECT e.id, e.org_id, e.at, e.host, e.kind, e.user, e.ip, e.detail, e.raw FROM events e WHERE ${where.join(' AND ')} ORDER BY e.at DESC, e.id DESC LIMIT ${LOOK_AT}`;
    const match = words.map(() => "(x.raw LIKE ? ESCAPE '\\' OR x.user LIKE ? ESCAPE '\\' OR x.host LIKE ? ESCAPE '\\' OR x.detail LIKE ? ESCAPE '\\')").join(' AND ') || '1';
    const likes = words.flatMap((w) => Array(4).fill(`%${w.replace(/[\\%_]/g, '\\$&')}%`));
    const rows = db.all(`SELECT x.id, x.org_id AS orgId, x.at, x.host, x.kind, x.user, x.ip, x.detail, x.raw, (SELECT name FROM orgs WHERE id = x.org_id) AS orgName FROM (${inner}) x WHERE ${match} LIMIT ${PAGE + 1}`, ...args, ...likes);
    const items = rows.slice(0, PAGE).map(({ detail, ...e }) => ({ ...e, detail: JSON.parse(detail) }));
    // Honest about a search that stopped early.
    const partly = Boolean(words.length) && rows.length <= PAGE && db.get(`SELECT COUNT(*) AS n FROM (${inner.replace('SELECT e.id, e.org_id, e.at, e.host, e.kind, e.user, e.ip, e.detail, e.raw', 'SELECT e.id')})`, ...args).n === LOOK_AT;
    return { items, next: rows.length > PAGE ? `${items.at(-1).at}.${items.at(-1).id}` : null, partly };
  });

  route('GET', '/api/hosts', 'user', ({ user, query }) => {
    const org = orgFor(user, query.get('org'));
    return db.all("SELECT DISTINCT host FROM events WHERE org_id = ? AND host <> '' AND at > ? ORDER BY host LIMIT 500", org.id, Date.now() - 30 * DAY).map((r) => r.host);
  });

  // ---- the monthly report ----
  route('GET', '/api/report', 'user', ({ user, query }) => {
    const org = orgFor(user, query.get('org'));
    const m = /^(20\d\d)-(0[1-9]|1[0-2])$/.exec(query.get('month') || '');
    if (!m) throw new HttpError(400, 'Choose a month.');
    const shift = whole(query.get('tz') || 0, -900, 900, 'Unknown time zone.') * 60_000;
    const from = Date.UTC(Number(m[1]), Number(m[2]) - 1, 1) - shift;
    const to = Date.UTC(Number(m[1]), Number(m[2]), 1) - shift;
    const rows = db.all(
      `SELECT id, ref, title, severity, status, verdict, created_at AS createdAt, taken_at AS takenAt, closed_at AS closedAt FROM incidents
        WHERE org_id = ? AND upload_id IS NULL AND created_at >= ? AND created_at < ? ORDER BY severity DESC, created_at`, org.id, from, to);
    const count = (test) => rows.filter(test).length;
    const serious = rows.filter((r) => r.severity >= 3);
    const usage = db.get('SELECT COALESCE(SUM(events), 0) AS events, COALESCE(SUM(refused), 0) AS refused FROM usage WHERE org_id = ? AND day LIKE ?', org.id, `${m[0]}-%`);
    return {
      orgName: org.name, month: m[0], managed: Boolean(org.managed), from, to, now: Date.now(), ...usage,
      machines: db.get('SELECT COUNT(*) AS n FROM sources WHERE org_id = ? AND created_at < ? AND (removed_at IS NULL OR removed_at >= ?)', org.id, to, from).n,
      total: rows.length, severities: [1, 2, 3, 4].map((s) => count((r) => r.severity === s)),
      verdicts: { attack: count((r) => r.verdict === 'attack'), expected: count((r) => r.verdict === 'expected'), false: count((r) => r.verdict === 'false'), open: count((r) => r.status !== 'closed') },
      medianTake: median(serious.filter((r) => r.takenAt).map((r) => r.takenAt - r.createdAt)), medianClose: median(serious.filter((r) => r.closedAt).map((r) => r.closedAt - r.createdAt)),
      important: rows.filter((r) => r.severity >= 3 || r.verdict === 'attack').slice(0, 60),
      rules: db.all('SELECT rule, COUNT(*) AS n FROM alerts WHERE org_id = ? AND upload_id IS NULL AND created_at >= ? AND created_at < ? GROUP BY rule ORDER BY n DESC, rule LIMIT 8', org.id, from, to).map((r) => ({ name: ruleName(r.rule), n: r.n })),
    };
  });
}
