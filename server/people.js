import qrcode from 'qrcode-generator';
import { newId, newToken, hashToken, hashPassword, safeEqual, seal, unseal, newTotpSecret, checkTotp } from './security.js';
import { HttpError, parseCookies } from './http.js';
import { createAccounts } from './accounts.js';
import { text, optional, emailOf, oneOf, whole } from './input.js';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const SESSION_MS = 12 * HOUR;
const IDLE_MS = HOUR; // the page itself signs out after the same time without anybody at it
const ENROLL_MS = 30 * 60_000;
const INVITE_MS = 3 * DAY;
const CUSTOMER_ROLES = ['admin', 'responder', 'viewer'];
const STAFF_ROLES = ['owner', 'analyst'];

/** Signing in, teams, customers and settings. */
export function accountRoutes({ db, config, limiter, route, notifier }) {
  const accounts = createAccounts(db);
  // Browsers accept a __Host- cookie only from this exact site over HTTPS, so no other subdomain can plant one.
  const COOKIE = config.secure ? '__Host-watch_session' : 'watch_session';

  // ---- first run: whoever holds this one-time token creates the operator's owner account ----
  let setupToken = null;
  if (!db.get("SELECT 1 FROM users WHERE role = 'owner'")) {
    setupToken = newToken();
    db.run("INSERT OR REPLACE INTO meta (key, value) VALUES ('setup_hash', ?)", hashToken(setupToken));
  }
  const tidy = () => {
    const now = Date.now();
    db.run('DELETE FROM sessions WHERE expires_at < ? OR seen_at < ?', now, now - IDLE_MS);
    db.run('DELETE FROM join_codes WHERE expires_at < ? OR uses_left < 1', now);
    accounts.forgetUnknown();
  };
  tidy();
  const tidyTimer = setInterval(() => { try { tidy(); } catch (err) { console.error(new Date().toISOString(), 'tidy', err); } }, 6 * HOUR);
  tidyTimer.unref();

  // ---- identity ----
  /** A session stays at stage 'enroll', good for nothing else, until two-step sign-in is set up. A page that only refreshes itself does not keep it alive. */
  function userFor(req, stage = 'full', keepAlive = true) {
    const token = parseCookies(req)[COOKIE];
    if (!token) return null;
    const row = db.get(
      `SELECT u.id, u.org_id AS orgId, u.role, u.name, u.email, o.name AS orgName, o.status AS orgStatus, o.managed, s.token_hash AS hash, s.seen_at AS seenAt
         FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN orgs o ON o.id = u.org_id
        WHERE s.token_hash = ? AND s.expires_at > ? AND s.seen_at > ? AND s.stage = ? AND u.active = 1`,
      hashToken(token), Date.now(), Date.now() - IDLE_MS, stage,
    );
    if (!row || (row.orgId && row.orgStatus !== 'active')) return null;
    const { hash, seenAt, ...user } = row;
    if (keepAlive && seenAt < Date.now() - 60_000) db.run('UPDATE sessions SET seen_at = ? WHERE token_hash = ?', Date.now(), hash);
    return user;
  }

  function startSession(res, userId, stage = 'full') {
    const token = newToken();
    const now = Date.now();
    const lasts = stage === 'full' ? SESSION_MS : ENROLL_MS;
    db.run('INSERT INTO sessions (token_hash, user_id, created_at, expires_at, seen_at, stage) VALUES (?,?,?,?,?,?)', hashToken(token), userId, now, now + lasts, now, stage);
    if (stage === 'full') db.run('UPDATE users SET last_login_at = ? WHERE id = ?', now, userId);
    res.setHeader('Set-Cookie', `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${lasts / 1000}${config.secure ? '; Secure' : ''}`);
  }

  function newInvite(userId, lasts) {
    const token = newToken();
    db.run('DELETE FROM invites WHERE user_id = ?', userId);
    db.run('INSERT INTO invites VALUES (?,?,?)', hashToken(token), userId, Date.now() + lasts);
    return token;
  }
  const inviteLink = (userId) => `${config.baseUrl}/set-password#${newInvite(userId, INVITE_MS)}`;

  function inviteFor(token) {
    const row = db.get(
      `SELECT u.id, u.name, u.email, u.org_id AS orgId, u.totp_on AS totpOn, o.name AS company FROM invites i JOIN users u ON u.id = i.user_id LEFT JOIN orgs o ON o.id = u.org_id
        WHERE i.token_hash = ? AND i.expires_at > ? AND u.active = 1`, hashToken(token || ''), Date.now());
    if (!row) throw new HttpError(410, 'This link has expired or was already used. Ask your administrator for a new one.');
    return row;
  }

  function createOrg({ company, name, email, password, status, managed }) {
    if (db.get('SELECT 1 FROM users WHERE email = ?', email)) throw new HttpError(409, 'That email address already has an account.');
    return db.tx(() => {
      const orgId = newId();
      const userId = newId();
      const now = Date.now();
      db.run('INSERT INTO orgs (id, name, status, managed, created_at) VALUES (?,?,?,?,?)', orgId, company, status, managed ? 1 : 0, now);
      db.run('INSERT INTO users (id, org_id, role, name, email, password, created_at) VALUES (?,?,?,?,?,?,?)', userId, orgId, 'admin', name, email, password, now);
      return { orgId, userId };
    });
  }

  // ---- signing in ----
  route('GET', '/api/setup', 'public', () => ({ needed: Boolean(setupToken) }));

  route('POST', '/api/setup', 'public', async ({ body, res, ip, limit }) => {
    limit('setup', 10, HOUR);
    const stored = db.get("SELECT value FROM meta WHERE key = 'setup_hash'")?.value;
    if (!setupToken || !stored || !safeEqual(hashToken(body.token || ''), stored)) throw new HttpError(403, 'This setup link is not valid any more.');
    const name = text(body.name, 120, 'Name');
    const email = emailOf(body.email);
    accounts.requireRules(body.password, { name, email });
    const password = await hashPassword(body.password);
    const id = newId();
    db.tx(() => {
      if (db.get("SELECT 1 FROM users WHERE role = 'owner'")) throw new HttpError(409, 'The owner account already exists.');
      db.run('INSERT INTO users (id, org_id, role, name, email, password, created_at) VALUES (?,NULL,?,?,?,?,?)', id, 'owner', name, email, password, Date.now());
      db.run("DELETE FROM meta WHERE key = 'setup_hash'");
    });
    setupToken = null;
    db.audit({ actor: email, action: 'platform.setup', ip });
    startSession(res, id, 'enroll');
    return { enroll: true };
  });

  route('POST', '/api/signup', 'public', async ({ body, ip, limit }) => {
    limit('signup', 5, HOUR);
    const company = text(body.company, 120, 'Company name');
    const name = text(body.name, 120, 'Your name');
    const email = emailOf(body.email);
    accounts.requireRules(body.password, { name, email, company });
    const password = await hashPassword(body.password);
    // The answer is the same either way, so that nobody can find out who has an account here.
    if (db.get('SELECT 1 FROM users WHERE email = ?', email)) {
      db.audit({ actor: email, action: 'org.signup', detail: '(address already has an account)', ip });
      return { pending: true };
    }
    const { orgId } = createOrg({ company, name, email, password, status: 'pending', managed: Boolean(body.managed) });
    db.audit({ orgId, actor: email, action: 'org.signup', detail: company, ip });
    return { pending: true };
  });

  route('POST', '/api/login', 'public', async ({ body, res, ip, limit }) => {
    limit('login-ip', 60, 15 * 60_000);
    const email = emailOf(body.email);
    const user = db.get('SELECT u.*, o.name AS company, o.status AS org_status FROM users u LEFT JOIN orgs o ON o.id = u.org_id WHERE u.email = ? AND u.active = 1', email);
    await accounts.requirePassword(email, body.password, user, ip);
    if (user.org_status === 'pending') throw new HttpError(403, 'Your company account is waiting for approval.');
    if (user.org_status === 'suspended') throw new HttpError(403, 'Your company account is suspended. Contact support.');
    const outdated = !accounts.meetsRules(body.password, user);
    // Read again, because checking the password takes a moment, in which the same code may have been used.
    const second = db.get('SELECT totp_on, totp_secret, totp_step FROM users WHERE id = ?', user.id);
    if (!second.totp_on) {
      if (outdated) return { renew: newInvite(user.id, ENROLL_MS) };
      startSession(res, user.id, 'enroll');
      return { enroll: true };
    }
    if (!body.code) return { needCode: true };
    const step = accounts.requireCode(email, user, ip, () => checkTotp(unseal(config.dataKey, user.id, second.totp_secret), body.code, second.totp_step));
    db.run('UPDATE users SET totp_step = ? WHERE id = ?', step, user.id);
    if (outdated) return { renew: newInvite(user.id, ENROLL_MS) };
    startSession(res, user.id);
    db.audit({ orgId: user.org_id, actor: email, action: 'login', ip });
    return { role: user.role };
  });

  route('POST', '/api/logout', 'public', ({ req, res }) => {
    const token = parseCookies(req)[COOKIE];
    if (token) db.run('DELETE FROM sessions WHERE token_hash = ?', hashToken(token));
    res.setHeader('Set-Cookie', `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${config.secure ? '; Secure' : ''}`);
    return { ok: true };
  });

  route('GET', '/api/session', 'public', ({ req }) => ({ role: userFor(req)?.role || null, enroll: Boolean(userFor(req, 'enroll')) }));

  route('POST', '/api/two-step/start', 'enroll', ({ user }) => {
    const secret = newTotpSecret();
    db.run('UPDATE users SET totp_secret = ? WHERE id = ? AND totp_on = 0', seal(config.dataKey, user.id, secret), user.id);
    const issuer = encodeURIComponent(config.name.replaceAll(':', ' '));
    const qr = qrcode(0, 'M');
    qr.addData(`otpauth://totp/${issuer}:${encodeURIComponent(user.email)}?secret=${secret}&issuer=${issuer}`);
    qr.make();
    const n = qr.getModuleCount();
    const range = [...Array(n).keys()];
    return { email: user.email, company: user.orgName || config.operator, secret, qr: range.map((r) => range.map((c) => (qr.isDark(r, c) ? 1 : 0)).join('')) };
  });

  route('POST', '/api/two-step/confirm', 'enroll', ({ req, body, res, user, ip }) => {
    if (!limiter.allow(`two-step:${user.id}`, 10, 15 * 60_000)) throw new HttpError(429, 'Too many attempts. Try again in 15 minutes.');
    const row = db.get('SELECT totp_secret, totp_on FROM users WHERE id = ?', user.id);
    const step = row.totp_secret && !row.totp_on ? checkTotp(unseal(config.dataKey, user.id, row.totp_secret), body.code, 0) : null;
    if (step === null) throw new HttpError(400, 'That code is not right. Check that your phone\u2019s clock is set automatically, then enter the newest code.');
    db.run('UPDATE users SET totp_on = 1, totp_step = ? WHERE id = ?', step, user.id);
    db.run('DELETE FROM sessions WHERE token_hash = ?', hashToken(parseCookies(req)[COOKIE]));
    startSession(res, user.id);
    db.audit({ orgId: user.orgId, actor: user.email, action: 'two_step.on', ip });
    return { role: user.role };
  });

  route('GET', '/api/me', 'user', ({ user }) => ({
    id: user.id, name: user.name, email: user.email, role: user.role, orgId: user.orgId, orgName: user.orgName, managed: Boolean(user.managed), staff: !user.orgId, operator: config.operator,
  }));

  // ---- passwords ----
  route('POST', '/api/password/info', 'public', ({ body, limit }) => {
    limit('password', 30, HOUR);
    const { name, email, company } = inviteFor(body.token);
    return { name, email, company };
  });

  route('POST', '/api/password', 'public', async ({ body, res, ip, limit }) => {
    limit('password', 30, HOUR);
    const password = await accounts.newPasswordFor(inviteFor(body.token), body.password);
    const user = inviteFor(body.token); // asked again, because the link may have been used or replaced meanwhile
    db.tx(() => {
      db.run('UPDATE users SET password = ? WHERE id = ?', password, user.id);
      db.run('DELETE FROM invites WHERE user_id = ?', user.id);
      db.run('DELETE FROM sessions WHERE user_id = ?', user.id);
    });
    accounts.unlock(user.email);
    db.audit({ orgId: user.orgId, actor: user.email, action: 'password.set', ip });
    // A password link alone never gets past an authenticator that is already set up.
    if (user.totpOn) return { signIn: true };
    startSession(res, user.id, 'enroll');
    return { enroll: true };
  });

  route('POST', '/api/account/password', 'user', async ({ req, body, user, ip }) => {
    const mine = hashToken(parseCookies(req)[COOKIE]);
    const before = accounts.lockedAt(user.email);
    await accounts.requirePassword(user.email, body.current, db.get('SELECT * FROM users WHERE id = ?', user.id), ip, 400).catch((err) => {
      // Locked from this very page, so whoever sits there may not be its owner.
      if (err.status === 423 && !before) db.run('DELETE FROM sessions WHERE token_hash = ?', mine);
      throw err;
    });
    const password = await accounts.newPasswordFor({ ...user, company: user.orgName }, body.password);
    db.tx(() => {
      db.run('UPDATE users SET password = ? WHERE id = ?', password, user.id);
      db.run('DELETE FROM invites WHERE user_id = ?', user.id);
      db.run('DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?', user.id, mine);
    });
    db.audit({ orgId: user.orgId, actor: user.email, action: 'password.changed', ip });
    return { ok: true };
  });

  // ---- a team: a customer's administrators for their own, the owner for the operator's ----
  /** Ends the password and every session now. The person chooses the next password through a link that works once, so nobody else knows it. */
  function resetPassword(member, user, ip) {
    if (member.id === user.id) throw new HttpError(409, 'Use \u201cChange password\u201d for your own account.');
    if (!member.active) throw new HttpError(409, 'Reactivate this person first.');
    accounts.remember(member.id);
    db.tx(() => {
      db.run('UPDATE users SET password = NULL WHERE id = ?', member.id);
      db.run('DELETE FROM sessions WHERE user_id = ?', member.id);
    });
    accounts.unlock(member.email);
    db.audit({ orgId: member.org_id, actor: user.email, action: 'team.reset_password', detail: member.email, ip });
    return { link: inviteLink(member.id) };
  }
  function unlockAccount(member, user, ip) {
    if (member.id === user.id) throw new HttpError(409, 'Ask another administrator to unlock your account.');
    if (accounts.lockedAt(member.email)) {
      accounts.unlock(member.email);
      db.audit({ orgId: member.org_id, actor: user.email, action: 'account.unlocked', detail: member.email, ip });
    }
    return { ok: true };
  }
  const PERSON = `u.id, u.name, u.email, u.role, u.active, u.password IS NOT NULL AS joined, u.totp_on AS twoStep, u.last_login_at AS lastLoginAt,
    (SELECT s.locked_at FROM sign_ins s WHERE s.email = u.email) AS lockedAt`;
  const rolesFor = (user) => (user.orgId ? CUSTOMER_ROLES : STAFF_ROLES);

  route('GET', '/api/team', 'leads', ({ user }) => db.all(`SELECT ${PERSON} FROM users u WHERE u.org_id IS ? ORDER BY u.active DESC, u.name`, user.orgId));

  route('POST', '/api/team', 'leads', ({ body, user, ip }) => {
    const name = text(body.name, 120, 'Name');
    const email = emailOf(body.email);
    const role = oneOf(body.role, rolesFor(user), 'Choose a role.');
    if (!limiter.allow(`team:${user.orgId}`, 60, HOUR)) throw new HttpError(429, 'Too many people added in one hour. Try again later.');
    if (db.get('SELECT 1 FROM users WHERE email = ?', email)) throw new HttpError(409, 'That email address already has an account.');
    const id = newId();
    db.run('INSERT INTO users (id, org_id, role, name, email, created_at) VALUES (?,?,?,?,?,?)', id, user.orgId, role, name, email, Date.now());
    db.audit({ orgId: user.orgId, actor: user.email, action: 'team.added', detail: `${email} (${role})`, ip });
    return { link: inviteLink(id) };
  });

  const teamMember = (user, id) => {
    const row = db.get('SELECT * FROM users WHERE id = ? AND org_id IS ?', id, user.orgId);
    if (!row) throw new HttpError(404, 'That person was not found.');
    return row;
  };

  route('POST', '/api/team/:id/role', 'leads', ({ body, params, user, ip }) => {
    const member = teamMember(user, params.id);
    if (member.id === user.id) throw new HttpError(409, 'Ask another administrator to change your role.');
    const role = oneOf(body.role, rolesFor(user), 'Choose a role.');
    if (role === member.role) return { ok: true };
    db.tx(() => {
      db.run('UPDATE users SET role = ? WHERE id = ?', role, member.id);
      db.run('DELETE FROM sessions WHERE user_id = ?', member.id);
    });
    db.audit({ orgId: user.orgId, actor: user.email, action: 'team.role', detail: `${member.email} (${member.role} to ${role})`, ip });
    return { ok: true };
  });

  route('POST', '/api/team/:id/reset', 'leads', ({ params, user, ip }) => resetPassword(teamMember(user, params.id), user, ip));
  route('POST', '/api/team/:id/unlock', 'leads', ({ params, user, ip }) => unlockAccount(teamMember(user, params.id), user, ip));

  route('POST', '/api/team/:id/reset-two-step', 'leads', ({ params, user, ip }) => {
    const member = teamMember(user, params.id);
    if (member.id === user.id) throw new HttpError(409, 'Ask another administrator to reset yours.');
    db.tx(() => {
      db.run('UPDATE users SET totp_on = 0, totp_secret = NULL, totp_step = 0 WHERE id = ?', member.id);
      db.run('DELETE FROM sessions WHERE user_id = ?', member.id);
    });
    accounts.unlock(member.email);
    db.audit({ orgId: user.orgId, actor: user.email, action: 'team.reset_two_step', detail: member.email, ip });
    return { ok: true };
  });

  route('POST', '/api/team/:id/active', 'leads', ({ body, params, user, ip }) => {
    const member = teamMember(user, params.id);
    if (member.id === user.id) throw new HttpError(409, 'You cannot deactivate your own account.');
    const active = body.active ? 1 : 0;
    db.tx(() => {
      db.run('UPDATE users SET active = ? WHERE id = ?', active, member.id);
      if (!active) {
        db.run('DELETE FROM sessions WHERE user_id = ?', member.id);
        db.run('DELETE FROM invites WHERE user_id = ?', member.id);
        db.run("UPDATE incidents SET owner_id = NULL WHERE owner_id = ? AND status <> 'closed'", member.id);
      }
    });
    db.audit({ orgId: user.orgId, actor: user.email, action: active ? 'team.reactivated' : 'team.deactivated', detail: member.email, ip });
    return { ok: true };
  });

  // ---- the operator's customers: totals only, never what is in their logs ----
  route('GET', '/api/customers', 'staff', ({ user }) => {
    const rows = db.all(
      `SELECT o.id, o.name, o.status, o.managed, o.created_at AS createdAt,
              (SELECT COUNT(*) FROM users u WHERE u.org_id = o.id AND u.active = 1) AS people,
              (SELECT COUNT(*) FROM sources s WHERE s.org_id = o.id AND s.removed_at IS NULL) AS machines,
              (SELECT COALESCE(SUM(g.events), 0) FROM usage g WHERE g.org_id = o.id AND g.day >= ?) AS entries,
              (SELECT u.email FROM users u WHERE u.org_id = o.id AND u.role = 'admin' ORDER BY u.created_at LIMIT 1) AS contact,
              (SELECT COUNT(*) FROM users u JOIN sign_ins s ON s.email = u.email WHERE u.org_id = o.id AND u.role = 'admin' AND u.active = 1 AND s.locked_at IS NOT NULL) AS lockedAdmins
         FROM orgs o ORDER BY (o.status = 'pending') DESC, (o.status = 'suspended'), o.managed DESC, o.name COLLATE NOCASE`,
      new Date(Date.now() - 30 * DAY).toISOString().slice(0, 10));
    // Analysts only need the customers they watch.
    return user.role === 'owner' ? rows : rows.filter((r) => r.managed && r.status === 'active').map(({ lockedAdmins, ...r }) => r);
  });

  route('POST', '/api/customers', 'owner', ({ body, user, ip }) => {
    const company = text(body.company, 120, 'Company name');
    const { orgId, userId } = createOrg({ company, name: text(body.name, 120, 'Administrator\u2019s name'), email: emailOf(body.email), password: null, status: 'active', managed: Boolean(body.managed) });
    db.audit({ orgId, actor: user.email, action: 'org.created', detail: `${company} (${body.managed ? 'watched by us' : 'watches by itself'})`, ip });
    return { link: inviteLink(userId) };
  });

  const customer = (id) => {
    const org = db.get('SELECT * FROM orgs WHERE id = ?', id);
    if (!org) throw new HttpError(404, 'That customer was not found.');
    return org;
  };
  /** Incidents must not stay with people who can no longer open them. */
  const stopWatching = (orgId) => {
    db.run('UPDATE orgs SET managed = 0 WHERE id = ?', orgId);
    db.run("UPDATE incidents SET owner_id = NULL WHERE org_id = ? AND status <> 'closed' AND owner_id IN (SELECT id FROM users WHERE org_id IS NULL)", orgId);
  };

  route('POST', '/api/customers/:id/status', 'owner', ({ body, params, user, ip }) => {
    const org = customer(params.id);
    const status = oneOf(body.status, ['active', 'suspended'], 'Unknown status.');
    db.run('UPDATE orgs SET status = ? WHERE id = ?', status, org.id);
    db.audit({ orgId: org.id, actor: user.email, action: `org.${status}`, ip });
    return { ok: true };
  });

  // The operator can end its own watching. Only the customer can start it, because that opens the customer's logs.
  route('POST', '/api/customers/:id/stop-watching', 'owner', ({ params, user, ip }) => {
    const org = customer(params.id);
    if (org.managed) {
      db.tx(() => stopWatching(org.id));
      db.audit({ orgId: org.id, actor: user.email, action: 'org.watching_off', ip });
    }
    return { ok: true };
  });

  route('POST', '/api/customers/:id/erase', 'owner', async ({ body, params, user, ip }) => {
    const org = customer(params.id);
    if (org.status !== 'suspended') throw new HttpError(409, 'Suspend this customer first.');
    if (String(body.name ?? '').trim() !== org.name) throw new HttpError(400, 'Type the customer\u2019s name exactly as it is shown.');
    db.run('DELETE FROM alert_events WHERE alert_id IN (SELECT id FROM alerts WHERE org_id = ?)', org.id);
    // There may be millions of entries, so they go a few at a time. If this is cut short, it can simply be done again.
    while (db.run('DELETE FROM events WHERE id IN (SELECT id FROM events WHERE org_id = ? LIMIT 2000)', org.id).changes) await new Promise(setImmediate);
    db.tx(() => {
      for (const table of ['alerts', 'exceptions', 'usage', 'join_codes', 'sources']) db.run(`DELETE FROM ${table} WHERE org_id = ?`, org.id);
      for (const table of ['notes', 'incident_things']) db.run(`DELETE FROM ${table} WHERE incident_id IN (SELECT id FROM incidents WHERE org_id = ?)`, org.id);
      for (const table of ['incidents', 'uploads', 'audit']) db.run(`DELETE FROM ${table} WHERE org_id = ?`, org.id);
      db.run('DELETE FROM sign_ins WHERE email IN (SELECT email FROM users WHERE org_id = ?)', org.id);
      for (const table of ['sessions', 'invites', 'old_passwords']) db.run(`DELETE FROM ${table} WHERE user_id IN (SELECT id FROM users WHERE org_id = ?)`, org.id);
      db.run('DELETE FROM users WHERE org_id = ?', org.id);
      db.run('DELETE FROM orgs WHERE id = ?', org.id);
    });
    db.audit({ actor: user.email, action: 'org.erased', detail: org.name, ip });
    return { ok: true };
  });

  route('GET', '/api/customers/:id/admins', 'owner', ({ params }) => db.all(`SELECT ${PERSON} FROM users u WHERE u.org_id = ? AND u.role = 'admin' ORDER BY u.active DESC, u.name`, customer(params.id).id));
  const customerAdmin = (id) => {
    const row = db.get("SELECT * FROM users WHERE id = ? AND role = 'admin'", id);
    if (!row) throw new HttpError(404, 'That administrator was not found.');
    return row;
  };
  // Two-step sign-in stays out of the owner's reach: with both, the owner could sign in as a customer who chose not to be watched.
  route('POST', '/api/admins/:id/reset', 'owner', ({ params, user, ip }) => resetPassword(customerAdmin(params.id), user, ip));
  route('POST', '/api/admins/:id/unlock', 'owner', ({ params, user, ip }) => unlockAccount(customerAdmin(params.id), user, ip));

  // ---- settings: a customer's own, and the operator's notifications for the customers it watches ----
  const staffNotice = () => JSON.parse(db.get("SELECT value FROM meta WHERE key = 'staff_notice'")?.value || '{"url":null,"from":3}');

  route('GET', '/api/settings', 'leads', ({ user }) => {
    if (!user.orgId) {
      const notice = staffNotice();
      return { notifyFrom: notice.from, notifyTo: notifier.placeOf(notice.url, 'staff') };
    }
    const o = customer(user.orgId);
    return { name: o.name, managed: Boolean(o.managed), keepDays: o.keep_days, notifyFrom: o.notify_from, notifyTo: notifier.placeOf(o.notify_url, o.id), operator: config.operator };
  });

  route('POST', '/api/settings', 'leads', ({ body, user, ip }) => {
    const from = whole(body.notifyFrom, 1, 4, 'Choose from which severity on to notify.');
    const who = user.orgId || 'staff';
    const typed = optional(body.notifyUrl, 1000);
    // The address is a secret that anybody could post with, so it is never shown again. Empty keeps the present one.
    const change = body.notifyOff ? null : typed ? seal(config.dataKey, `notify:${who}`, notifier.requireAllowed(typed)) : undefined;
    if (!user.orgId) {
      const url = change === undefined ? staffNotice().url : change;
      db.run("INSERT OR REPLACE INTO meta (key, value) VALUES ('staff_notice', ?)", JSON.stringify({ url, from }));
      db.audit({ actor: user.email, action: 'org.settings', detail: `(notifications ${url ? 'on' : 'off'})`, ip });
      return { ok: true };
    }
    const org = customer(user.orgId);
    const name = text(body.name, 120, 'Company name');
    const keepDays = whole(body.keepDays, 7, 365, 'Entries can be kept from 7 to 365 days.');
    const managed = Boolean(body.managed);
    const url = change === undefined ? org.notify_url : change;
    db.tx(() => {
      db.run('UPDATE orgs SET name = ?, keep_days = ?, notify_from = ?, notify_url = ? WHERE id = ?', name, keepDays, from, url, org.id);
      if (managed) db.run('UPDATE orgs SET managed = 1 WHERE id = ?', org.id); else stopWatching(org.id);
      db.audit({ orgId: org.id, actor: user.email, action: 'org.settings', detail: `(kept for ${keepDays} days, notifications ${url ? 'on' : 'off'})`, ip });
      if (managed !== Boolean(org.managed)) db.audit({ orgId: org.id, actor: user.email, action: managed ? 'org.watching_on' : 'org.watching_off', ip });
    });
    return { ok: true };
  });

  route('POST', '/api/settings/test', 'leads', async ({ user }) => {
    if (!limiter.allow(`notify-test:${user.orgId}`, 10, HOUR)) throw new HttpError(429, 'Too many test messages in one hour. Try again later.');
    const url = user.orgId ? customer(user.orgId).notify_url : staffNotice().url;
    if (!url) throw new HttpError(409, 'Save an address first.');
    const problem = await notifier.test(url, user.orgId || 'staff');
    if (problem) throw new HttpError(502, `The message did not arrive: ${problem}`);
    return { ok: true };
  });

  /** Customers see by name which of the operator's people did something with their data. */
  route('GET', '/api/audit', 'leads', ({ user }) => db.all(
    `SELECT CASE WHEN ? IS NOT NULL AND u.id IS NOT NULL AND u.org_id IS NULL THEN u.name || ', ' || ? ELSE a.actor END AS actor,
            a.action, a.detail, CASE WHEN ? IS NOT NULL AND u.id IS NOT NULL AND u.org_id IS NULL THEN '' ELSE a.ip END AS ip, a.at
       FROM audit a LEFT JOIN users u ON u.email = a.actor WHERE a.org_id IS ? ORDER BY a.id DESC LIMIT 300`,
    user.orgId, config.operator, user.orgId, user.orgId));

  return { userFor, setupLink: () => (setupToken ? `${config.baseUrl}/setup#${setupToken}` : null), stop: () => clearInterval(tidyTimer) };
}
