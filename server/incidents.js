import { newId } from './security.js';
import { HttpError } from './http.js';
import { text, optional, oneOf, whole } from './input.js';
import { ipRange } from './parse/net.js';
import { RULE, RULES, ACTS } from './detect/rules.js';
import { STAGES, techniqueInfo, ATTACK_VERSION } from './detect/mitre.js';

const DAY = 86_400_000;
const PAGE = 50;
const VERDICTS = ['attack', 'expected', 'false'];
const VERDICT_WORDS = { attack: 'a real attack', expected: 'expected activity', false: 'a false alarm' };
const STEP_ORDER = Object.keys(ACTS);
const FIELD_WORDS = { ip: 'address', user: 'account', host: 'machine', command: 'command' };

/** Incidents with everything one can do about them, and the exceptions that keep harmless things quiet. */
export function incidentRoutes({ db, config, route, sees, seesOnly, orgFor }) {
  const stagesOf = (mitre) => {
    const found = new Set(String(mitre || '').split(/[ ,]+/).map((id) => techniqueInfo(id)?.stage).filter(Boolean));
    return STAGES.filter((s) => found.has(s.id)).map((s) => s.id);
  };

  function findIncident(user, id) {
    const see = sees(user, 'i.org_id');
    const row = db.get(`SELECT i.*, o.name AS org_name, o.managed FROM incidents i JOIN orgs o ON o.id = i.org_id WHERE i.id = ? AND ${see.sql}`, id, ...see.args);
    if (!row) throw new HttpError(404, 'That incident was not found.');
    return row;
  }

  // Said once here, because the pages use these words in many places.
  route('GET', '/api/words', 'user', () => ({
    stages: STAGES.map(({ id, name }) => ({ id, name })), attackVersion: ATTACK_VERSION,
    rules: RULES.map((r) => ({ id: r.id, name: ruleName(r.id) })),
  }));

  route('GET', '/api/incidents', 'user', ({ user, query }) => {
    const see = seesOnly(user, query.get('org'), 'i.org_id');
    const where = [see.sql];
    const args = [...see.args];
    const status = oneOf(query.get('status') || 'open', ['open', 'new', 'working', 'closed', 'all'], 'Unknown status.');
    if (status === 'open') where.push("i.status <> 'closed'");
    else if (status !== 'all') { where.push('i.status = ?'); args.push(status); }
    if (query.get('severity')) { // "3" for high and above, "=3" for high alone
      const [, only, level] = /^(=?)([1-4])$/.exec(query.get('severity')) || [];
      if (!level) throw new HttpError(400, 'Unknown severity.');
      where.push(only ? 'i.severity = ?' : 'i.severity >= ?');
      args.push(Number(level));
    }
    if (query.get('mine')) { where.push('i.owner_id = ?'); args.push(user.id); }
    if (query.get('upload')) { where.push('i.upload_id = ?'); args.push(query.get('upload')); }
    for (const word of optional(query.get('q'), 100).split(/\s+/).filter(Boolean).slice(0, 4)) {
      where.push("(i.title LIKE ? ESCAPE '\\' OR i.ref LIKE ? ESCAPE '\\' OR EXISTS (SELECT 1 FROM alerts a WHERE a.incident_id = i.id AND (a.host LIKE ? ESCAPE '\\' OR a.user LIKE ? ESCAPE '\\' OR a.ip LIKE ? ESCAPE '\\')))");
      const like = `%${word.replace(/[\\%_]/g, '\\$&')}%`;
      args.push(like, like, like, like, like);
    }
    const page = whole(query.get('page') || 0, 0, 10_000, 'Unknown page.');
    const from = `FROM incidents i WHERE ${where.join(' AND ')}`;
    const rows = db.all(
      `SELECT i.id, i.org_id AS orgId, i.ref, i.title, i.severity, i.status, i.verdict, i.first_at AS firstAt, i.last_at AS lastAt, i.closed_at AS closedAt, i.noise_key IS NOT NULL AS noise,
              (SELECT name FROM orgs WHERE id = i.org_id) AS orgName, (SELECT name FROM users WHERE id = i.owner_id) AS owner, (SELECT name FROM uploads WHERE id = i.upload_id) AS uploadName,
              (SELECT COUNT(*) FROM alerts a WHERE a.incident_id = i.id) AS alerts,
              (SELECT GROUP_CONCAT(a.mitre, ' ') FROM alerts a WHERE a.incident_id = i.id) AS mitre,
              (SELECT GROUP_CONCAT(host, ', ') FROM (SELECT DISTINCT a.host FROM alerts a WHERE a.incident_id = i.id AND a.host <> '' LIMIT 3)) AS hosts
         ${from} ORDER BY ${status === 'closed' ? 'i.closed_at DESC' : "i.status = 'closed', i.severity DESC, i.last_at DESC"}, i.id LIMIT ? OFFSET ?`, ...args, PAGE, page * PAGE);
    return {
      items: rows.map(({ mitre, ...r }) => ({ ...r, stages: stagesOf(mitre) })),
      total: db.get(`SELECT COUNT(*) AS n ${from}`, ...args).n, page, pageSize: PAGE,
    };
  });

  route('GET', '/api/incidents/:id', 'user', ({ user, params }) => {
    const i = findIncident(user, params.id);
    const alerts = db.all('SELECT a.*, (SELECT COUNT(*) FROM alert_events l WHERE l.alert_id = a.id) AS shown FROM alerts a WHERE a.incident_id = ? ORDER BY a.first_at, a.created_at, a.rowid', i.id);
    const things = db.all("SELECT kind, value FROM incident_things WHERE incident_id = ? ORDER BY kind, value LIMIT 60", i.id);
    const done = JSON.parse(i.steps);
    const wanted = new Set(alerts.flatMap((a) => RULE[a.rule]?.act || []));
    if (wanted.has('isolate_now')) wanted.delete('isolate');
    if (i.severity > 1) wanted.delete('no_action');
    const see = sees(user, 'x.org_id');
    // The same address at another customer is worth knowing for those who watch several. Customers only ever find their own incidents here.
    const related = db.all(
      `SELECT DISTINCT x.id, x.ref, x.title, x.severity, x.status, o.name AS orgName, x.last_at AS lastAt FROM incident_things t
         JOIN incident_things s ON s.kind = t.kind AND s.value = t.value AND s.incident_id <> t.incident_id JOIN incidents x ON x.id = s.incident_id JOIN orgs o ON o.id = x.org_id
        WHERE t.incident_id = ? AND (t.kind = 'ip' OR x.org_id = ?) AND ${see.sql} ORDER BY x.last_at DESC LIMIT 8`, i.id, i.org_id, ...see.args);
    return {
      id: i.id, ref: i.ref, orgId: i.org_id, orgName: i.org_name, managed: Boolean(i.managed), title: i.title, severity: i.severity, status: i.status, verdict: i.verdict,
      firstAt: i.first_at, lastAt: i.last_at, createdAt: i.created_at, takenAt: i.taken_at, closedAt: i.closed_at, noise: Boolean(i.noise_key),
      owner: i.owner_id ? db.get('SELECT id, name, org_id IS NULL AS staff FROM users WHERE id = ?', i.owner_id) : null,
      upload: i.upload_id ? db.get('SELECT id, name FROM uploads WHERE id = ?', i.upload_id) : null,
      stages: stagesOf(alerts.map((a) => a.mitre).join(' ')),
      alerts: alerts.map((a) => ({
        id: a.id, rule: a.rule, title: a.title, say: a.say, means: RULE[a.rule]?.means || '', severity: a.severity, host: a.host, user: a.user, ip: a.ip, count: a.count, shown: a.shown, firstAt: a.first_at, lastAt: a.last_at,
        techniques: a.mitre.split(' ').map(techniqueInfo).filter(Boolean), stage: stagesOf(a.mitre)[0] || '',
      })),
      things, related,
      steps: STEP_ORDER.filter((id) => wanted.has(id)).map((id) => ({ id, text: ACTS[id], done: done[id] || null })),
      notes: db.all(`SELECT id, author, team, kind, internal, body, at FROM notes WHERE incident_id = ? ${user.orgId ? 'AND internal = 0' : ''} ORDER BY id`, i.id),
    };
  });

  /** People who may take an incident on: those who can open it and are not just reading along. */
  route('GET', '/api/incidents/:id/people', 'work', ({ user, params }) => {
    findIncident(user, params.id);
    return db.all("SELECT id, name FROM users WHERE org_id IS ? AND active = 1 AND role <> 'viewer' ORDER BY name", user.orgId);
  });

  const now = () => Date.now();
  const write = (i, user, kind, body, internal = 0) => db.run('INSERT INTO notes (incident_id, author, team, kind, internal, body, at) VALUES (?,?,?,?,?,?,?)',
    i.id, user.name, user.orgId ? '' : config.operator, kind, internal, body, now());
  const touch = (i) => db.run('UPDATE incidents SET updated_at = ? WHERE id = ?', now(), i.id);

  route('POST', '/api/incidents/:id/status', 'work', ({ user, params, body, ip }) => {
    const i = findIncident(user, params.id);
    const status = oneOf(body.status, ['working', 'closed'], 'Unknown status.');
    const verdict = status === 'closed' ? oneOf(body.verdict, VERDICTS, 'Choose what it turned out to be.') : '';
    const note = optional(body.note, 5000);
    if (i.status === status) throw new HttpError(409, status === 'closed' ? 'Somebody has already closed this incident.' : 'Somebody is already working on this incident.');
    db.tx(() => {
      db.run('UPDATE incidents SET status = ?, verdict = ?, closed_at = ?, taken_at = COALESCE(taken_at, ?), owner_id = COALESCE(owner_id, ?), updated_at = ? WHERE id = ?',
        status, verdict, status === 'closed' ? now() : null, now(), user.id, now(), i.id);
      write(i, user, 'status', status === 'closed' ? `Closed as ${VERDICT_WORDS[verdict]}.` : i.status === 'closed' ? 'Opened again.' : 'Started working on it.');
      if (note) write(i, user, 'note', note);
      db.audit({ orgId: i.org_id, actor: user.email, action: status === 'closed' ? 'incident.closed' : i.status === 'closed' ? 'incident.reopened' : 'incident.taken', detail: `${i.ref}${verdict && ` (${VERDICT_WORDS[verdict]})`}`, ip });
    });
    return { ok: true };
  });

  route('POST', '/api/incidents/:id/assign', 'work', ({ user, params, body, ip }) => {
    const i = findIncident(user, params.id);
    if (i.status === 'closed') throw new HttpError(409, 'This incident is closed. Open it again first.');
    const person = body.userId ? db.get("SELECT id, name, email FROM users WHERE id = ? AND org_id IS ? AND active = 1 AND role <> 'viewer'", body.userId, user.orgId) : null;
    if (body.userId && !person) throw new HttpError(404, 'That person was not found.');
    if ((person?.id ?? null) === i.owner_id) return { ok: true };
    db.tx(() => {
      db.run("UPDATE incidents SET owner_id = ?, status = 'working', taken_at = COALESCE(taken_at, ?), updated_at = ? WHERE id = ?", person?.id ?? null, now(), now(), i.id);
      write(i, user, 'assign', person ? `Handed to ${person.name}.` : 'Handed to nobody.');
      db.audit({ orgId: i.org_id, actor: user.email, action: 'incident.assigned', detail: `${i.ref} to ${person?.name || 'nobody'}`, ip });
    });
    return { ok: true };
  });

  route('POST', '/api/incidents/:id/note', 'work', ({ user, params, body }) => {
    const i = findIncident(user, params.id);
    const words = text(body.body, 5000, 'Note');
    write(i, user, 'note', words, body.internal && !user.orgId ? 1 : 0);
    touch(i);
    return { ok: true };
  });

  route('POST', '/api/incidents/:id/step', 'work', ({ user, params, body }) => {
    const i = findIncident(user, params.id);
    const step = oneOf(body.step, STEP_ORDER, 'Unknown step.');
    const steps = JSON.parse(i.steps);
    if (body.done) steps[step] = { by: user.name, at: now() }; else delete steps[step];
    db.run('UPDATE incidents SET steps = ?, updated_at = ? WHERE id = ?', JSON.stringify(steps), now(), i.id);
    return { ok: true };
  });

  const EVENT = 'e.id, e.org_id AS orgId, e.at, e.host, e.kind, e.user, e.ip, e.detail, e.raw';
  const eventOf = ({ detail, ...e }) => ({ ...e, detail: JSON.parse(detail) });

  route('GET', '/api/alerts/:id/events', 'user', ({ user, params }) => {
    const see = sees(user, 'a.org_id');
    if (!db.get(`SELECT 1 FROM alerts a WHERE a.id = ? AND ${see.sql}`, params.id, ...see.args)) throw new HttpError(404, 'That alert was not found.');
    return db.all(`SELECT ${EVENT} FROM alert_events l JOIN events e ON e.id = l.event_id WHERE l.alert_id = ? ORDER BY e.at, e.id LIMIT 200`, params.id).map(eventOf);
  });

  // ---- exceptions: things a customer knows to be harmless ----
  route('GET', '/api/exceptions', 'user', ({ user, query }) => {
    const see = seesOnly(user, query.get('org'), 'x.org_id');
    return db.all(
      `SELECT x.id, x.org_id AS orgId, o.name AS orgName, x.rule, x.field, x.value, x.reason, x.hits, x.last_hit_at AS lastHitAt, x.created_at AS createdAt, x.expires_at AS expiresAt, u.name AS byName
         FROM exceptions x JOIN orgs o ON o.id = x.org_id LEFT JOIN users u ON u.id = x.by_user WHERE ${see.sql} ORDER BY x.created_at DESC LIMIT 500`, ...see.args).map((x) => ({ ...x, ruleName: ruleName(x.rule) }));
  });

  route('POST', '/api/exceptions', 'work', ({ user, body, ip }) => {
    const org = orgFor(user, body.org);
    const field = oneOf(body.field, Object.keys(FIELD_WORDS), 'Choose what the exception is about.');
    const value = text(body.value, 500, 'The address, account, machine or command');
    const reason = text(body.reason, 500, 'A reason');
    const rule = body.rule ? oneOf(body.rule, Object.keys(RULE), 'Unknown alert.') : null;
    const days = whole(body.days ?? 90, 0, 365, 'Choose how long the exception lasts.');
    if (field === 'ip') {
      const range = ipRange(value);
      if (!range) throw new HttpError(400, 'Enter an address such as 192.168.1.20, or a range such as 192.168.1.0/24.');
      if (range.bits < (range.kind === 4 ? 16 : 48)) throw new HttpError(400, 'That range is too wide. It would hide attacks as well.');
    }
    if (field === 'command' && value.length < 8) throw new HttpError(400, 'Enter at least 8 letters of the command, or too much would be ignored.');
    // One account or machine that no rule looks at any more would be the perfect hiding place.
    if (!rule && ['user', 'host'].includes(field)) throw new HttpError(400, 'Choose which alert to leave out. A whole account or machine cannot be ignored.');
    if (db.get('SELECT COUNT(*) AS n FROM exceptions WHERE org_id = ?', org.id).n >= 300) throw new HttpError(409, 'There are already 300 exceptions. Remove some first.');
    const id = newId();
    db.run('INSERT INTO exceptions (id, org_id, rule, field, value, reason, by_user, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)', id, org.id, rule, field, value, reason, user.id, now(), days ? now() + days * DAY : null);
    db.audit({ orgId: org.id, actor: user.email, action: 'exception.added', detail: `${FIELD_WORDS[field]} ${value}, ${ruleName(rule)}: ${reason}`, ip });
    return { id };
  });

  route('POST', '/api/exceptions/:id/remove', 'work', ({ user, params, ip }) => {
    const see = sees(user);
    const x = db.get(`SELECT * FROM exceptions WHERE id = ? AND ${see.sql}`, params.id, ...see.args);
    if (!x) throw new HttpError(404, 'That exception was not found.');
    db.run('DELETE FROM exceptions WHERE id = ?', x.id);
    db.audit({ orgId: x.org_id, actor: user.email, action: 'exception.removed', detail: `${FIELD_WORDS[x.field]} ${x.value}, ${ruleName(x.rule)}`, ip });
    return { ok: true };
  });

}

const NAMES = {
  guess_worked: 'Guessed password', guess_inside: 'Password guessing from inside', spray_inside: 'Many accounts tried', guess_internet: 'Password guessing from the internet', lockouts: 'Many accounts locked',
  root_password: 'root signed in with a password', new_address: 'Sign-in from a new address', account_created: 'New account', admin_added: 'New administrator', log_cleared: 'Windows logs deleted', audit_changed: 'Audit settings changed',
  malware_found: 'Malware found', protection_off: 'Antivirus switched off', protection_exception: 'Antivirus exception added', service_bad: 'Suspicious service', task_bad: 'Suspicious scheduled task', autorun_bad: 'Suspicious autostart',
  memory_read: 'Passwords read from memory', service_tickets: 'Tickets for service accounts', directory_copied: 'Domain passwords copied', sudo_denied: 'Refused administrator rights', office_ran_code: 'Document started a program', exploring: 'Exploring the machine',
  web_shell: 'Hidden control page', web_secret: 'Secret file handed out', web_files: 'Web attack answered', web_database: 'Database attack on a website', web_guess: 'Password guessing on a website', web_probe: 'Automatic web attacks', web_scan: 'Search for hidden pages',
  machine_silent: 'Machine went silent',
};
/** What an alert of this kind is called, without the names in its title. */
export const ruleName = (id) => (id ? NAMES[id] || RULE[id]?.command?.title || id : 'every alert');
