import { newId } from '../security.js';
import { isOutside, ipRange } from '../parse/net.js';
import { RULES, RULE, prepare, tellsApart } from './rules.js';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const QUIET = 4 * HOUR; // how long after its last event an alert still takes in new ones
const MOST_LINKS = 60; // events shown as evidence for one alert
const COUNT_MOST = 2000;
/** How recent an incident must be for an alert that shares an address, person or machine with it to join it. */
const NEAR = { ip: DAY, user: DAY, host: 4 * HOUR };

const BY_KIND = new Map();
for (const rule of RULES) for (const kind of rule.on) BY_KIND.set(kind, [...(BY_KIND.get(kind) || []), rule]);

/** References start with the customer's name, because people read them out on the phone. */
const refPrefix = (name) => name.normalize('NFKD').replace(/\p{M}/gu, '').toUpperCase().match(/[A-Z0-9]{3,}/)?.[0].slice(0, 10) || 'CASE';

/** `onIncident` hears of every incident that is new or has become more serious, after it is stored. */
export function createEngine(db, { onIncident = () => {} } = {}) {
  /** Counts events, looking at `most` of the newest at the most, so that a flood of events stays cheap. */
  function counter(scope) {
    return ({ kinds, ip, host, user, since, until, distinct, outside, tagged, login, attack, attacked, answered, refused }, most) => {
      const where = ['org_id = ?', 'upload_id IS ?', 'trusted = 0', `kind IN (${kinds.map(() => '?')})`];
      const args = [scope.orgId, scope.uploadId, ...kinds];
      const add = (sql, ...values) => { where.push(sql); args.push(...values); };
      if (ip !== undefined) add('ip = ?', ip);
      if (host !== undefined) add('host = ?', host);
      if (user !== undefined) add('user = ?', user);
      if (since !== undefined) add('at >= ?', since);
      if (until !== undefined) add('at <= ?', until);
      if (outside) add('outside = 1');
      if (tagged) add("tag <> ''");
      if (login) add("json_extract(detail, '$.login') = 1");
      if (attack) add("json_extract(detail, '$.attack') = ?", attack);
      if (attacked) add("json_extract(detail, '$.attack') <> ''");
      if (answered) add("json_extract(detail, '$.status') IN (200, 500)");
      if (refused) add("json_extract(detail, '$.status') IN (401, 403, 404)");
      const from = `FROM events WHERE ${where.join(' AND ')} ORDER BY at DESC, id DESC LIMIT ?`;
      return {
        count: () => db.get(`SELECT COUNT(${distinct ? `DISTINCT ${{ user: 'user', tag: 'tag', ip: 'ip' }[distinct]} COLLATE NOCASE` : '*'}) AS n FROM (SELECT ${distinct ? { user: 'user', tag: 'tag', ip: 'ip' }[distinct] : 'id'} ${from})`, ...args, most).n,
        rows: () => db.all(`SELECT id, at ${from}`, ...args, most),
      };
    };
  }

  function activeAlert(scope, rule, key, at) {
    const quiet = rule.quiet || QUIET;
    return db.get(
      `SELECT a.* FROM alerts a JOIN incidents i ON i.id = a.incident_id
        WHERE a.org_id = ? AND a.rule = ? AND a.key = ? AND a.upload_id IS ? AND i.status <> 'closed' AND a.last_at > ? AND a.first_at < ?
        ORDER BY a.last_at DESC LIMIT 1`, scope.orgId, rule.id, key, scope.uploadId, at - quiet, at + quiet);
  }

  const link = (alertId, eventId) => { if (eventId) db.run('INSERT OR IGNORE INTO alert_events VALUES (?,?)', alertId, eventId); };

  /** Adds one more event to an alert that is still recent. */
  function extend(scope, rule, alert, e, hit) {
    const count = alert.count + 1;
    const facts = { ...JSON.parse(alert.facts), ...hit.facts };
    if (rule.burst?.distinct && (count < 100 || count % 50 === 0)) {
      facts.found = scope.look({ ...rule.burst.where(e), distinct: rule.burst.distinct, since: Math.min(alert.first_at, e.at), until: Math.max(alert.last_at, e.at) }, COUNT_MOST).count();
    }
    const severity = Math.max(alert.severity, hit.severity ?? rule.severity);
    const f = { ...facts, count, severity };
    const fresh = rule.burst || severity > alert.severity;
    db.run('UPDATE alerts SET count = ?, facts = ?, severity = ?, title = ?, say = ?, first_at = MIN(first_at, ?), last_at = MAX(last_at, ?) WHERE id = ?',
      count, JSON.stringify(facts), severity, fresh ? rule.title(e, f) : alert.title, fresh ? rule.say(e, f) : alert.say, e.at, e.at, alert.id);
    if (count <= MOST_LINKS) link(alert.id, e.id);
    settle(scope, alert.incident_id, { rule, severity, title: rule.title(e, f), at: e.at, e });
  }

  function raise(scope, rule, e, hit) {
    const severity = hit.severity ?? rule.severity;
    const evidence = hit.evidence ? scope.look(hit.evidence, MOST_LINKS).rows() : [];
    const count = hit.count ?? 1;
    const f = { ...hit.facts, count, severity };
    const title = rule.title(e, f);
    const incidentId = findIncident(scope, rule, hit.key, e) || openIncident(scope, rule, hit.key, { title, severity, at: e.at });
    const id = newId();
    db.run(
      `INSERT INTO alerts (id, org_id, incident_id, upload_id, rule, key, title, say, severity, mitre, host, user, ip, count, facts, first_at, last_at, created_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      id, scope.orgId, incidentId, scope.uploadId, rule.id, hit.key, title, rule.say(e, f), severity, (hit.mitre || rule.mitre).join(' '), e.host, e.user, rule.noise ? '' : e.ip,
      count, JSON.stringify(hit.facts || {}), Math.min(e.at, ...evidence.map((r) => r.at)), e.at, Date.now());
    for (const row of evidence) link(id, row.id);
    link(id, e.id);
    settle(scope, incidentId, { rule, severity, title, at: Math.min(e.at, ...evidence.map((r) => r.at)), until: e.at, e, added: true });
    return id;
  }

  /** The open incident this alert belongs to: the same address first, then the same person, then the same machine. */
  function findIncident(scope, rule, key, e) {
    if (rule.noise) {
      return db.get("SELECT id FROM incidents WHERE org_id = ? AND upload_id IS ? AND noise_key = ? AND status <> 'closed' AND last_at > ? ORDER BY last_at DESC LIMIT 1",
        scope.orgId, scope.uploadId, `${rule.id}|${key}`, e.at - DAY)?.id;
    }
    for (const [kind, value] of thingsOf(e)) {
      const near = NEAR[kind];
      const row = db.get(
        `SELECT i.id FROM incident_things t JOIN incidents i ON i.id = t.incident_id
          WHERE t.kind = ? AND t.value = ? AND i.org_id = ? AND i.upload_id IS ? AND i.noise_key IS NULL AND i.status <> 'closed' AND i.last_at > ? AND i.first_at < ?
          ORDER BY i.last_at DESC LIMIT 1`, kind, value, scope.orgId, scope.uploadId, e.at - near, e.at + near);
      if (row) return row.id;
    }
    return undefined;
  }
  const thingsOf = (e) => [['ip', e.ip], ['user', tellsApart(e.user) ? e.user : ''], ['host', e.host]].filter(([, value]) => value);

  function openIncident(scope, rule, key, { title, severity, at }) {
    const org = db.get('SELECT name, next_ref FROM orgs WHERE id = ?', scope.orgId);
    db.run('UPDATE orgs SET next_ref = next_ref + 1 WHERE id = ?', scope.orgId);
    const id = newId();
    const now = Date.now();
    db.run('INSERT INTO incidents (id, org_id, ref, upload_id, noise_key, title, severity, first_at, last_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
      id, scope.orgId, `${refPrefix(org.name)}-${String(org.next_ref).padStart(4, '0')}`, scope.uploadId, rule.noise ? `${rule.id}|${key}` : null, title, severity, at, at, now, now);
    scope.told.set(id, 'new');
    return id;
  }

  /** Keeps the incident's dates, title and severity in step with its alerts. It is named after the most serious one. */
  function settle(scope, id, { rule, severity, title, at, until = at, e, added = false }) {
    const now = db.get('SELECT severity FROM incidents WHERE id = ?', id);
    const worse = severity > now.severity;
    db.run('UPDATE incidents SET first_at = MIN(first_at, ?), last_at = MAX(last_at, ?), severity = MAX(severity, ?), title = CASE WHEN ? THEN ? ELSE title END, updated_at = ? WHERE id = ?',
      at, until, severity, worse ? 1 : 0, title, Date.now(), id);
    if (worse && !scope.told.has(id)) scope.told.set(id, 'worse');
    if (added && !rule.noise) for (const [kind, value] of thingsOf(e)) db.run('INSERT OR IGNORE INTO incident_things VALUES (?,?,?)', id, kind, value);
  }

  function exceptionsOf(orgId, now) {
    return db.all('SELECT id, rule, field, value FROM exceptions WHERE org_id = ? AND (expires_at IS NULL OR expires_at > ?)', orgId, now).map((x) => {
      const value = x.value.toLowerCase();
      const range = x.field === 'ip' ? ipRange(x.value) : null;
      return {
        ...x,
        test: {
          ip: (e) => Boolean(e.ip && range?.(e.ip)),
          user: (e) => e.user.toLowerCase() === value,
          host: (e) => e.host.toLowerCase() === value,
          command: (e) => String(e.detail.command || '').toLowerCase().includes(value),
        }[x.field],
      };
    });
  }

  function judge(scope, e, rule) {
    if (rule.when && !rule.when(e)) return;
    if (rule.burst) {
      const { key: keyOf, need, within, distinct, where } = rule.burst;
      const key = keyOf(e);
      const open = activeAlert(scope, rule, key, e.at);
      if (open) { extend(scope, rule, open, e, {}); return; }
      // Events that led to an alert somebody has closed do not count again.
      const settled = db.get("SELECT MAX(a.last_at) AS at FROM alerts a JOIN incidents i ON i.id = a.incident_id WHERE a.org_id = ? AND a.rule = ? AND a.key = ? AND a.upload_id IS ? AND i.status = 'closed' AND a.last_at <= ?",
        scope.orgId, rule.id, key, scope.uploadId, e.at).at;
      const window = { ...where(e), since: Math.max(e.at - within, settled ? settled + 1 : 0), until: e.at };
      const found = scope.look({ ...window, distinct }, distinct ? COUNT_MOST : need).count();
      if (found < need) return;
      raise(scope, rule, e, { key, evidence: window, count: scope.look(window, COUNT_MOST).count(), facts: distinct ? { found } : {} });
      return;
    }
    const hit = rule.check(e, scope.ctx);
    if (!hit) return;
    const open = activeAlert(scope, rule, hit.key, e.at);
    if (open) extend(scope, rule, open, e, hit); else raise(scope, rule, e, hit);
  }

  function scopeFor(orgId, uploadId) {
    const scope = { orgId, uploadId, told: new Map() };
    scope.look = counter(scope);
    scope.ctx = { live: !uploadId, count: (where, most) => scope.look(where, most).count() };
    return scope;
  }
  const announce = (scope) => { for (const [id, why] of scope.told) onIncident(id, why); };

  return {
    /** Stores events and checks them against the rules. Events that were already stored are ignored. */
    ingest({ orgId, origin, uploadId = null, now = Date.now() }, events) {
      const scope = scopeFor(orgId, uploadId);
      let added = 0;
      db.tx(() => {
        const exceptions = exceptionsOf(orgId, now);
        const hits = new Map();
        for (const event of [...events].sort((a, b) => a.at - b.at)) {
          const e = prepare(event);
          if (!uploadId && e.at > now + HOUR) e.at = now; // a wrong clock must not put events in the future
          const outside = isOutside(e.ip) ? 1 : 0;
          const known = exceptions.filter((x) => x.test(e));
          const trusted = known.some((x) => !x.rule);
          const { changes, lastInsertRowid } = db.run(
            `INSERT OR IGNORE INTO events (org_id, origin, upload_id, uid, at, received_at, host, kind, user, ip, tag, outside, trusted, detail, raw)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
            orgId, origin, uploadId, e.uid, e.at, now, e.host, e.kind, e.user, e.ip, e.tag || '', outside, trusted ? 1 : 0, JSON.stringify(e.detail), e.raw);
          if (!changes) continue;
          added += 1;
          e.id = Number(lastInsertRowid);
          for (const x of known) if (!x.rule) hits.set(x.id, (hits.get(x.id) || 0) + 1);
          if (trusted) continue;
          for (const rule of BY_KIND.get(e.kind) || []) {
            const excuse = known.find((x) => x.rule === rule.id);
            if (excuse) hits.set(excuse.id, (hits.get(excuse.id) || 0) + 1);
            else judge(scope, e, rule);
          }
        }
        for (const [id, count] of hits) db.run('UPDATE exceptions SET hits = hits + ?, last_hit_at = ? WHERE id = ?', count, now, id);
      });
      announce(scope);
      return { added };
    },

    /** Raises an alert for machines that should always be on and have stopped sending. */
    checkSilence(now = Date.now(), after = 30 * 60_000) {
      const quiet = db.all(
        `SELECT s.id, s.org_id, s.name FROM sources s JOIN orgs o ON o.id = s.org_id
          WHERE o.status = 'active' AND s.removed_at IS NULL AND s.always_on = 1 AND s.silent = 0 AND s.seen_at < ?`, now - after);
      for (const s of quiet) {
        const scope = scopeFor(s.org_id, null);
        db.tx(() => {
          db.run('UPDATE sources SET silent = 1 WHERE id = ?', s.id);
          raise(scope, RULE.machine_silent, { at: now, host: s.name, user: '', ip: '', detail: {} }, { key: s.id });
        });
        announce(scope);
      }
      return quiet.length;
    },
  };
}
