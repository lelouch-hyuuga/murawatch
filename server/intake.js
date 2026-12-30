import { createHash, randomBytes } from 'node:crypto';
import { statfs } from 'node:fs/promises';
import { gunzip } from 'node:zlib';
import { promisify } from 'node:util';
import { newId, newToken, hashToken } from './security.js';
import { HttpError, readBody } from './http.js';
import { text, optional, oneOf, whole } from './input.js';
import { lineReader } from './parse/lines.js';
import { fromWindows } from './parse/windows.js';
import { isEvtx, readEvtx } from './parse/evtx.js';
import { SILENT_AFTER } from './insight.js';

const inflate = promisify(gunzip);
const MB = 1024 * 1024;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const BATCH = 250; // events stored at a time. Others get their turn in between
const MAX_UPLOAD = 60 * MB;
const MAX_INFLATED = 300 * MB;
const MAX_SENT = 2 * MB;
const MAX_SENT_INFLATED = 24 * MB;
const MAX_LINES = 5000;
const FAR_FUTURE = 2 * DAY;
export const COLLECTOR_VERSION = '1.0';
const breathe = () => new Promise(setImmediate);
const isGzip = (b) => b.length > 2 && b[0] === 0x1f && b[1] === 0x8b;

async function unzip(buf, most) {
  try {
    return await inflate(buf, { maxOutputLength: most });
  } catch (err) {
    throw new HttpError(err.code === 'ERR_BUFFER_TOO_LARGE' ? 413 : 400, err.code === 'ERR_BUFFER_TOO_LARGE' ? 'That file is too large once it is unpacked.' : 'That compressed file is damaged.');
  }
}

/** The lines of a text file, without turning the whole file into one huge string. */
function* linesOf(buf) {
  if (buf[0] === 0xff && buf[1] === 0xfe) { // UTF-16, as PowerShell writes it
    for (const line of buf.toString('utf16le', 2, Math.min(buf.length, 200 * MB)).split('\n')) yield line.replace(/\r$/, '');
    return;
  }
  let at = buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf ? 3 : 0;
  while (at < buf.length) {
    const end = buf.indexOf(10, at);
    const stop = end < 0 ? buf.length : end;
    yield buf.toString('utf8', at, Math.min(buf[stop - 1] === 13 && stop > at ? stop - 1 : stop, at + 64 * 1024));
    at = stop + 1;
  }
}

/** Takes log entries in, from machines and from uploaded files. */
export function createIntake({ db, engine, config }) {
  db.run("UPDATE uploads SET status = 'failed', note = 'This was interrupted. Upload the file again.' WHERE status = 'reading'");
  let stopping = false;
  let queue = Promise.resolve();

  async function requireSpace() {
    const disk = await statfs(config.dataDir);
    if (disk.bavail * disk.bsize < config.minFreeBytes) {
      console.error(new Date().toISOString(), 'Entries refused: the disk is nearly full');
      throw new HttpError(507, 'Entries cannot be received right now. Try again later.');
    }
  }

  const dayOf = (now) => new Date(now).toISOString().slice(0, 10);
  const count = (orgId, column, n, now = Date.now()) => db.run(`INSERT INTO usage (org_id, day, ${column}) VALUES (?,?,?) ON CONFLICT (org_id, day) DO UPDATE SET ${column} = ${column} + excluded.${column}`, orgId, dayOf(now), n);

  async function store(target, events) {
    let added = 0;
    for (let i = 0; i < events.length; i += BATCH) {
      added += engine.ingest(target, events.slice(i, i + BATCH)).added;
      await breathe();
    }
    return added;
  }

  // ---- uploads ----
  async function readUpload(upload, buf, { offset, host }) {
    const seen = { read: 0, kept: 0, skipped: 0, first: null, last: null };
    let events = [];
    const target = { orgId: upload.orgId, origin: `u:${upload.id}`, uploadId: upload.id };
    const flush = async () => { seen.kept += await store(target, events); events = []; };
    const take = (e) => {
      seen.read += 1;
      if (e === undefined) { seen.skipped += 1; return; }
      if (!e || !Number.isFinite(e.at) || e.at <= 0 || e.at > Date.now() + FAR_FUTURE) return;
      seen.first = Math.min(seen.first ?? e.at, e.at);
      seen.last = Math.max(seen.last ?? e.at, e.at);
      events.push(e);
    };
    const report = { damaged: 0 };
    const reader = isEvtx(buf) ? null : lineReader({ now: Date.now(), offset, host });
    let n = 0;
    for (const item of reader ? linesOf(buf) : readEvtx(buf, report)) {
      if (reader && !item.trim()) continue;
      take(reader ? reader(item) : fromWindows(item));
      n += 1;
      if (events.length >= BATCH) await flush();
      if (n % 500 === 0) await breathe();
      if (stopping) return;
    }
    await flush();
    seen.skipped += report.damaged;
    seen.read += report.damaged;
    const understood = seen.read - seen.skipped;
    const note = !seen.read ? 'The file is empty.'
      : !understood ? 'Nothing in this file looks like a log this service can read.'
        : seen.skipped > seen.read / 2 ? 'More than half of the lines could not be read, so attacks may be missing.' : '';
    db.run('UPDATE uploads SET status = ?, note = ?, read = ?, kept = ?, skipped = ?, first_at = ?, last_at = ? WHERE id = ?', understood ? 'done' : 'failed', note, seen.read, seen.kept, seen.skipped, seen.first, seen.last, upload.id);
    count(upload.orgId, 'events', seen.read);
  }

  /** One file at a time, however many arrive, so that memory and everybody else's pages stay safe. */
  function enqueue(upload, buf, options) {
    queue = queue.then(async () => {
      if (stopping) return;
      try {
        await readUpload(upload, isGzip(buf) ? await unzip(buf, MAX_INFLATED) : buf, options);
      } catch (err) {
        if (!(err instanceof HttpError)) console.error(new Date().toISOString(), 'upload', err);
        db.run("UPDATE uploads SET status = 'failed', note = ? WHERE id = ?", err instanceof HttpError ? err.message : 'This file could not be read.', upload.id);
      }
    });
  }

  return { requireSpace, count, dayOf, store, enqueue, idle: () => queue, async stop() { stopping = true; await queue; } };
}

export function intakeRoutes({ db, config, limiter, route, intake, sees, seesOnly, orgFor }) {
  // ---- files ----
  route('GET', '/api/uploads', 'user', ({ user, query }) => {
    const see = seesOnly(user, query.get('org'), 'p.org_id');
    return db.all(
      `SELECT p.id, p.org_id AS orgId, o.name AS orgName, p.name, p.size, p.status, p.note, p.read, p.kept, p.skipped, p.first_at AS firstAt, p.last_at AS lastAt, p.created_at AS createdAt, u.name AS byName,
              (SELECT COUNT(*) FROM incidents i WHERE i.upload_id = p.id) AS incidents, (SELECT MAX(i.severity) FROM incidents i WHERE i.upload_id = p.id) AS worst
         FROM uploads p JOIN orgs o ON o.id = p.org_id LEFT JOIN users u ON u.id = p.by_user WHERE ${see.sql} ORDER BY p.created_at DESC LIMIT 100`, ...see.args);
  });

  route('POST', '/api/uploads', 'work', async ({ req, user, query, ip }) => {
    const org = orgFor(user, query.get('org'));
    const name = text(query.get('name'), 200, 'File name').replace(/^.*[\\/]/, '');
    const offset = whole(query.get('tz') || 0, -900, 900, 'Unknown time zone.');
    if (!limiter.allow(`upload:${org.id}`, 30, HOUR)) throw new HttpError(429, 'Too many files in one hour. Try again later.');
    await intake.requireSpace();
    const buf = await readBody(req, MAX_UPLOAD);
    if (!buf.length) throw new HttpError(400, 'That file is empty.');
    orgFor(user, query.get('org')); // the customer may have ended our access while the file was arriving
    const upload = { id: newId(), orgId: org.id };
    const sha256 = createHash('sha256').update(buf).digest('hex');
    const same = db.get("SELECT name FROM uploads WHERE org_id = ? AND sha256 = ? AND status <> 'failed'", org.id, sha256);
    if (same) throw new HttpError(409, `This file was already uploaded, as \u201c${same.name}\u201d.`);
    db.run('INSERT INTO uploads (id, org_id, name, size, sha256, by_user, created_at) VALUES (?,?,?,?,?,?,?)', upload.id, org.id, name, buf.length, sha256, user.id, Date.now());
    db.audit({ orgId: org.id, actor: user.email, action: 'upload.added', detail: name, ip });
    // Web server logs do not say which machine they come from, so the file's name stands in.
    intake.enqueue(upload, buf, { offset, host: optional(query.get('host'), 100) || name.replace(/\.(?:gz|log|txt|evtx|json|\d+)(?=\.|$)/gi, '') });
    return { id: upload.id };
  }, { raw: true });

  route('POST', '/api/uploads/:id/remove', 'work', ({ user, params, ip }) => {
    const see = sees(user);
    const p = db.get(`SELECT * FROM uploads WHERE id = ? AND ${see.sql}`, params.id, ...see.args);
    if (!p) throw new HttpError(404, 'That file was not found.');
    if (p.status === 'reading') throw new HttpError(409, 'Wait until the file has been read.');
    db.tx(() => {
      db.run('DELETE FROM alert_events WHERE alert_id IN (SELECT id FROM alerts WHERE org_id = ? AND upload_id = ?)', p.org_id, p.id);
      db.run('DELETE FROM alerts WHERE org_id = ? AND upload_id = ?', p.org_id, p.id);
      for (const table of ['notes', 'incident_things']) db.run(`DELETE FROM ${table} WHERE incident_id IN (SELECT id FROM incidents WHERE upload_id = ?)`, p.id);
      db.run('DELETE FROM incidents WHERE upload_id = ?', p.id);
      db.run('DELETE FROM events WHERE origin = ?', `u:${p.id}`);
      db.run('DELETE FROM uploads WHERE id = ?', p.id);
    });
    db.audit({ orgId: p.org_id, actor: user.email, action: 'upload.removed', detail: p.name, ip });
    return { ok: true };
  });

  // ---- machines ----
  route('GET', '/api/machines', 'user', ({ user, query }) => {
    const see = seesOnly(user, query.get('org'), 's.org_id');
    const now = Date.now();
    return db.all(
      `SELECT s.id, s.org_id AS orgId, o.name AS orgName, s.name, s.system, s.version, s.always_on AS alwaysOn, s.problem, s.created_at AS createdAt, s.seen_at AS seenAt, s.last_event_at AS lastEventAt
         FROM sources s JOIN orgs o ON o.id = s.org_id WHERE ${see.sql} AND s.removed_at IS NULL ORDER BY o.name COLLATE NOCASE, s.name LIMIT 2000`, ...see.args)
      .map((s) => ({ ...s, state: s.problem ? 'problem' : !s.seenAt || s.seenAt < now - SILENT_AFTER ? 'silent' : 'ok', outdated: s.version !== COLLECTOR_VERSION }));
  });

  const machine = (user, id) => {
    const see = sees(user);
    const s = db.get(`SELECT * FROM sources WHERE id = ? AND removed_at IS NULL AND ${see.sql}`, id, ...see.args);
    if (!s) throw new HttpError(404, 'That machine was not found.');
    return s;
  };

  route('POST', '/api/machines/code', 'machines', ({ user, body, ip }) => {
    const org = orgFor(user, body.org);
    const uses = whole(body.uses ?? 25, 1, 500, 'Choose for how many machines.');
    const code = randomBytes(18).toString('base64url');
    const lasts = 3 * DAY;
    db.run('INSERT INTO join_codes VALUES (?,?,?,?,?)', hashToken(code), org.id, uses, Date.now() + lasts, user.id);
    db.audit({ orgId: org.id, actor: user.email, action: 'machine.code', detail: `(for up to ${uses}, 3 days)`, ip });
    return { code, server: config.baseUrl, expiresAt: Date.now() + lasts };
  });

  route('POST', '/api/machines/:id/always-on', 'machines', ({ user, params, body, ip }) => {
    const s = machine(user, params.id);
    db.run('UPDATE sources SET always_on = ?, silent = 0 WHERE id = ?', body.on ? 1 : 0, s.id);
    db.audit({ orgId: s.org_id, actor: user.email, action: body.on ? 'machine.always_on' : 'machine.not_always_on', detail: s.name, ip });
    return { ok: true };
  });

  route('POST', '/api/machines/:id/remove', 'machines', ({ user, params, ip }) => {
    const s = machine(user, params.id);
    db.run('UPDATE sources SET removed_at = ?, key_hash = ? WHERE id = ?', Date.now(), hashToken(newToken()), s.id);
    db.audit({ orgId: s.org_id, actor: user.email, action: 'machine.removed', detail: s.name, ip });
    return { ok: true };
  });

  // ---- what the collector on a machine talks to ----
  route('POST', '/api/collector/enroll', 'public', ({ body, ip, limit }) => {
    limit('enroll', 300, HOUR); // a whole office may join from one address
    const code = String(body.code || '');
    const name = text(body.name, 100, 'Machine name').replace(/[^\p{L}\p{N}._-]/gu, '-');
    const system = oneOf(body.system, ['windows', 'linux'], 'Unknown system.');
    return db.tx(() => {
      const row = db.get(
        "SELECT c.*, o.name AS org_name FROM join_codes c JOIN orgs o ON o.id = c.org_id WHERE c.code_hash = ? AND c.expires_at > ? AND c.uses_left > 0 AND o.status = 'active'", hashToken(code), Date.now());
      if (!row) throw new HttpError(403, 'This code has expired or was used up. Make a new one on the Machines page.');
      if (db.get('SELECT COUNT(*) AS n FROM sources WHERE org_id = ? AND removed_at IS NULL', row.org_id).n >= 2000) throw new HttpError(409, 'There are already 2000 machines.');
      db.run('UPDATE join_codes SET uses_left = uses_left - 1 WHERE code_hash = ?', row.code_hash);
      // A second machine of the same name must not push the first one out, so it gets a number.
      let unique = name;
      for (let n = 2; db.get('SELECT 1 FROM sources WHERE org_id = ? AND name = ? AND removed_at IS NULL', row.org_id, unique); n += 1) unique = `${name}-${n}`;
      const id = newId();
      const key = newToken();
      db.run('INSERT INTO sources (id, org_id, name, system, version, key_hash, always_on, created_at) VALUES (?,?,?,?,?,?,?,?)', id, row.org_id, unique, system, optional(body.version, 20), hashToken(key), body.server ? 1 : 0, Date.now());
      db.audit({ orgId: row.org_id, actor: unique, action: 'machine.joined', detail: `(${system})`, ip });
      return { key, name: unique, company: row.org_name };
    });
  });

  const senderOf = (req) => {
    const key = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(req.headers.authorization || '')?.[1];
    const s = key && db.get("SELECT s.* FROM sources s JOIN orgs o ON o.id = s.org_id WHERE s.key_hash = ? AND s.removed_at IS NULL AND o.status = 'active'", hashToken(key));
    if (!s) throw new HttpError(401, 'This machine is not registered.');
    return s;
  };

  /** One entry for each line. The first line may be the collector's own report: {"collector":"1.0","problem":""}. An empty list means "still here". */
  route('POST', '/api/collector/events', 'public', async ({ req, limit }) => {
    limit('collector', 6000, HOUR);
    const s = senderOf(req);
    if (!limiter.allow(`machine:${s.id}`, 600, HOUR)) throw new HttpError(429, 'Too many deliveries. Wait a while.');
    const sent = await readBody(req, MAX_SENT);
    const body = isGzip(sent) ? await unzip(sent, MAX_SENT_INFLATED) : sent;
    const lines = [];
    for (const line of linesOf(body)) {
      if (line.trim()) lines.push(line);
      if (lines.length > MAX_LINES + 1) throw new HttpError(413, `Send at most ${MAX_LINES} entries at a time.`);
    }
    const now = Date.now();
    let own = null;
    if (lines[0]?.startsWith('{"collector"')) { try { own = JSON.parse(lines.shift()); } catch { /* not worth refusing everything else for */ } }
    const seen = () => db.run("UPDATE sources SET seen_at = ?, silent = 0, version = COALESCE(?, version), problem = COALESCE(?, problem) WHERE id = ?",
      now, own ? optional(own.collector, 20) : null, own ? optional(own.problem, 300) : null, s.id);
    seen();
    if (!lines.length) return { ok: true, added: 0 };

    const used = db.get('SELECT events FROM usage WHERE org_id = ? AND day = ?', s.org_id, intake.dayOf(now))?.events || 0;
    if (used + lines.length > config.entriesPerDay) {
      intake.count(s.org_id, 'refused', lines.length, now);
      throw new HttpError(429, 'Your company\u2019s limit for today is reached.');
    }
    await intake.requireSpace();
    const read = lineReader({ now, offset: 0, host: s.name });
    const events = [];
    for (const [i, line] of lines.entries()) {
      const e = read(line);
      // A machine can speak only for itself, so that a stolen key cannot put words in another machine's mouth.
      if (e && Number.isFinite(e.at) && e.at > now - 400 * DAY) events.push({ ...e, host: s.name });
      if (i % 500 === 499) await breathe();
    }
    const added = await intake.store({ orgId: s.org_id, origin: s.id }, events);
    intake.count(s.org_id, 'events', lines.length, now);
    if (added) db.run('UPDATE sources SET last_event_at = ? WHERE id = ?', now, s.id);
    return { ok: true, added };
  }, { raw: true });

  /** Said by the collector when somebody uninstalls it properly. */
  route('POST', '/api/collector/leave', 'public', ({ req, ip }) => {
    const s = senderOf(req);
    db.run('UPDATE sources SET removed_at = ?, key_hash = ? WHERE id = ?', Date.now(), hashToken(newToken()), s.id);
    db.audit({ orgId: s.org_id, actor: s.name, action: 'machine.left', ip });
    return { ok: true };
  });
}
