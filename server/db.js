import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import path from 'node:path';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- managed: the customer lets the operator's analysts see its logs and incidents. Otherwise nobody but the customer can.
CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','active','suspended')),
  managed INTEGER NOT NULL DEFAULT 0,
  keep_days INTEGER NOT NULL DEFAULT 90,
  notify_url TEXT,
  notify_from INTEGER NOT NULL DEFAULT 3,
  next_ref INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

-- owner and analyst work for the operator and belong to no customer.
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  org_id TEXT REFERENCES orgs(id),
  role TEXT NOT NULL CHECK (role IN ('owner','analyst','admin','responder','viewer')),
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password TEXT,
  totp_secret TEXT,
  totp_on INTEGER NOT NULL DEFAULT 0,
  totp_step INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  last_login_at INTEGER,
  CHECK ((role IN ('owner','analyst')) = (org_id IS NULL))
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  stage TEXT NOT NULL DEFAULT 'full',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  seen_at INTEGER NOT NULL
);

-- Wrong tries in a row for each address, whether or not it has an account. locked_at is set until somebody unlocks it.
CREATE TABLE IF NOT EXISTS sign_ins (
  email TEXT PRIMARY KEY COLLATE NOCASE,
  wrong_passwords INTEGER NOT NULL DEFAULT 0,
  wrong_codes INTEGER NOT NULL DEFAULT 0,
  locked_at INTEGER,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS old_passwords (
  id INTEGER PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  password TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS old_passwords_by_user ON old_passwords (user_id, id DESC);

CREATE TABLE IF NOT EXISTS invites (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  expires_at INTEGER NOT NULL
);

-- A code that lets new machines register themselves for a few days.
CREATE TABLE IF NOT EXISTS join_codes (
  code_hash TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  uses_left INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  created_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sources (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  name TEXT NOT NULL COLLATE NOCASE,
  system TEXT NOT NULL CHECK (system IN ('windows','linux')),
  version TEXT NOT NULL DEFAULT '',
  key_hash TEXT NOT NULL UNIQUE,
  always_on INTEGER NOT NULL DEFAULT 0,
  silent INTEGER NOT NULL DEFAULT 0,
  removed_at INTEGER,
  problem TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  seen_at INTEGER,
  last_event_at INTEGER
);
CREATE INDEX IF NOT EXISTS sources_by_org ON sources (org_id);

CREATE TABLE IF NOT EXISTS uploads (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  name TEXT NOT NULL,
  size INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'reading' CHECK (status IN ('reading','done','failed')),
  note TEXT NOT NULL DEFAULT '',
  read INTEGER NOT NULL DEFAULT 0,
  kept INTEGER NOT NULL DEFAULT 0,
  skipped INTEGER NOT NULL DEFAULT 0,
  first_at INTEGER,
  last_at INTEGER,
  by_user TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS uploads_by_org ON uploads (org_id, created_at DESC);

-- origin is the machine or the upload. Together with uid it keeps an entry that is sent twice from being counted twice.
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY,
  org_id TEXT NOT NULL,
  origin TEXT NOT NULL,
  upload_id TEXT,
  uid TEXT NOT NULL,
  at INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  host TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
  kind TEXT NOT NULL,
  user TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
  ip TEXT NOT NULL DEFAULT '',
  tag TEXT NOT NULL DEFAULT '',
  outside INTEGER NOT NULL DEFAULT 0,
  trusted INTEGER NOT NULL DEFAULT 0,
  detail TEXT NOT NULL DEFAULT '{}',
  raw TEXT NOT NULL DEFAULT '',
  UNIQUE (origin, uid)
);
CREATE INDEX IF NOT EXISTS events_by_time ON events (org_id, at);
CREATE INDEX IF NOT EXISTS events_by_host ON events (org_id, kind, host, at);
CREATE INDEX IF NOT EXISTS events_by_ip ON events (org_id, ip, at) WHERE ip <> '';
CREATE INDEX IF NOT EXISTS events_by_user ON events (org_id, user, at) WHERE user <> '';
CREATE INDEX IF NOT EXISTS events_by_arrival ON events (org_id, received_at);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  ref TEXT NOT NULL,
  upload_id TEXT REFERENCES uploads(id),
  noise_key TEXT,
  title TEXT NOT NULL,
  severity INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','working','closed')),
  verdict TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('','attack','expected','false')),
  owner_id TEXT REFERENCES users(id),
  steps TEXT NOT NULL DEFAULT '{}',
  first_at INTEGER NOT NULL,
  last_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  taken_at INTEGER,
  closed_at INTEGER,
  UNIQUE (org_id, ref)
);
CREATE INDEX IF NOT EXISTS incidents_by_org ON incidents (org_id, status, severity DESC, updated_at DESC);

-- The addresses, people and machines in an incident, used to recognise alerts that belong to it.
CREATE TABLE IF NOT EXISTS incident_things (
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  kind TEXT NOT NULL CHECK (kind IN ('ip','user','host')),
  value TEXT NOT NULL COLLATE NOCASE,
  PRIMARY KEY (incident_id, kind, value)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS incident_things_by_value ON incident_things (kind, value);

CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  upload_id TEXT,
  rule TEXT NOT NULL,
  key TEXT NOT NULL,
  title TEXT NOT NULL,
  say TEXT NOT NULL,
  severity INTEGER NOT NULL,
  mitre TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  user TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  count INTEGER NOT NULL DEFAULT 1,
  facts TEXT NOT NULL DEFAULT '{}',
  first_at INTEGER NOT NULL,
  last_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_by_key ON alerts (org_id, rule, key, last_at DESC);
CREATE INDEX IF NOT EXISTS alerts_by_incident ON alerts (incident_id);

CREATE TABLE IF NOT EXISTS alert_events (
  alert_id TEXT NOT NULL REFERENCES alerts(id),
  event_id INTEGER NOT NULL REFERENCES events(id),
  PRIMARY KEY (alert_id, event_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS alert_events_by_event ON alert_events (event_id);

-- internal: only the operator's people see it.
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  author TEXT NOT NULL,
  team TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT 'note',
  internal INTEGER NOT NULL DEFAULT 0,
  body TEXT NOT NULL,
  at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS notes_by_incident ON notes (incident_id, id);

-- Things a customer knows to be harmless. No rule means every rule.
CREATE TABLE IF NOT EXISTS exceptions (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  rule TEXT,
  field TEXT NOT NULL CHECK (field IN ('ip','user','host','command')),
  value TEXT NOT NULL,
  reason TEXT NOT NULL,
  hits INTEGER NOT NULL DEFAULT 0,
  last_hit_at INTEGER,
  by_user TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER
);
CREATE INDEX IF NOT EXISTS exceptions_by_org ON exceptions (org_id);

CREATE TABLE IF NOT EXISTS usage (
  org_id TEXT NOT NULL REFERENCES orgs(id),
  day TEXT NOT NULL,
  events INTEGER NOT NULL DEFAULT 0,
  refused INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, day)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY,
  org_id TEXT,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_by_org ON audit (org_id, id DESC);
`;

export function openDb(dataDir) {
  mkdirSync(dataDir, { recursive: true });
  const raw = new DatabaseSync(path.join(dataDir, 'murawatch.db'));
  raw.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA cache_size = -65536;');
  raw.exec(SCHEMA);

  const cache = new Map();
  const prep = (sql) => {
    if (!cache.has(sql)) cache.set(sql, raw.prepare(sql));
    return cache.get(sql);
  };

  return {
    get: (sql, ...args) => prep(sql).get(...args),
    all: (sql, ...args) => prep(sql).all(...args),
    run: (sql, ...args) => prep(sql).run(...args),
    tx(fn) {
      raw.exec('BEGIN IMMEDIATE');
      try {
        const out = fn();
        raw.exec('COMMIT');
        return out;
      } catch (err) {
        raw.exec('ROLLBACK');
        throw err;
      }
    },
    audit({ orgId = null, actor, action, detail = '', ip = '' }) {
      prep('INSERT INTO audit (org_id, actor, action, detail, ip, at) VALUES (?,?,?,?,?,?)').run(orgId, actor, action, detail, ip, Date.now());
    },
    close: () => raw.close(),
  };
}
