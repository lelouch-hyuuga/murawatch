import { hashPassword, checkPassword } from './security.js';
import { HttpError } from './http.js';
import { passwordRules, LAST_PASSWORDS } from '../public/js/password-rules.js';

const MAX_PASSWORDS = 3;
const MAX_CODES = 5;
const OWNER_WAIT = 30 * 60_000; // nobody stands above the platform owner, so that lock ends by itself
const KEEP_UNKNOWN = 30 * 86_400_000;

/** Password rules, and the lock after wrong tries. Addresses without an account are counted in the same way, so nobody can find out which ones exist. */
export function createAccounts(db) {
  const locked = () => new HttpError(423, 'This account is locked after too many wrong tries. Ask your administrator to unlock it. If you are the administrator, ask the operator of this service.');

  function lock(email, user, why, ip) {
    const { changes } = db.run('UPDATE sign_ins SET locked_at = ? WHERE email = ? AND locked_at IS NULL', Date.now(), email);
    if (changes) db.audit({ orgId: user?.org_id, actor: 'system', action: 'account.locked', detail: `${email} after ${why}`, ip });
    return locked();
  }

  const unlock = (email) => db.run('DELETE FROM sign_ins WHERE email = ?', email).changes > 0;
  const lockedAt = (email) => db.get('SELECT locked_at FROM sign_ins WHERE email = ?', email)?.locked_at ?? null;

  /** Counts a try before its result is known, so guesses sent at the same moment cannot slip past the limit. */
  function count(column, email, user) {
    const since = lockedAt(email);
    if (since) {
      if (user?.role !== 'owner' || since > Date.now() - OWNER_WAIT) throw locked();
      unlock(email);
    }
    return db.get(
      `INSERT INTO sign_ins (email, ${column}, updated_at) VALUES (?, 1, ?)
       ON CONFLICT (email) DO UPDATE SET ${column} = ${column} + 1, updated_at = excluded.updated_at RETURNING ${column} AS n`, email, Date.now()).n;
  }

  /** Returns when the password is right. Otherwise throws, and locks the account at the third wrong one in a row. */
  async function requirePassword(email, password, user, ip, status = 401) {
    const n = count('wrong_passwords', email, user);
    const why = `${MAX_PASSWORDS} wrong passwords`;
    if (n > MAX_PASSWORDS) throw lock(email, user, why, ip);
    if (!(await checkPassword(password ?? '', user?.password))) {
      db.audit({ orgId: user?.org_id, actor: email, action: 'login.failed', detail: user ? '' : '(no such account)', ip });
      if (n === MAX_PASSWORDS) throw lock(email, user, why, ip);
      const left = MAX_PASSWORDS - n;
      throw new HttpError(status, `${status === 401 ? 'That email and password do not match' : 'That is not your current password'}. ${left} ${left === 1 ? 'try' : 'tries'} left before the account is locked.`);
    }
    if (lockedAt(email)) throw locked(); // by other tries, while this one was being checked
    if (db.get('SELECT password FROM users WHERE id = ?', user.id).password !== user.password) throw new HttpError(status, 'Your password was just changed. Try again.');
    db.run('UPDATE sign_ins SET wrong_passwords = 0 WHERE email = ?', email);
  }

  /** `check` returns the code's time step, or null when the code is wrong. */
  function requireCode(email, user, ip, check) {
    const n = count('wrong_codes', email, user);
    const why = `${MAX_CODES} wrong codes`;
    if (n > MAX_CODES) throw lock(email, user, why, ip);
    const step = check();
    if (step === null) {
      db.audit({ orgId: user.org_id, actor: email, action: 'login.failed', detail: '(wrong code)', ip });
      if (n === MAX_CODES) throw lock(email, user, why, ip);
      throw new HttpError(401, 'That code is wrong or was already used. Wait for the next one and try again.');
    }
    unlock(email); // signed in, so both counts start again
    return step;
  }

  const meetsRules = (password, who) => passwordRules(password, who).every((r) => r.ok);

  function requireRules(password, who) {
    const broken = passwordRules(typeof password === 'string' ? password : '', who).find((r) => !r.ok);
    if (broken) throw new HttpError(400, `This password breaks a rule: ${broken.text[0].toLowerCase()}${broken.text.slice(1)}.`);
  }

  /** Files away the password somebody has now, and keeps only the newest few. */
  function remember(userId) {
    const now = db.get('SELECT password FROM users WHERE id = ?', userId).password;
    if (now && !db.get('SELECT 1 FROM old_passwords WHERE user_id = ? AND password = ?', userId, now)) db.run('INSERT INTO old_passwords (user_id, password) VALUES (?,?)', userId, now);
    db.run('DELETE FROM old_passwords WHERE user_id = ? AND id NOT IN (SELECT id FROM old_passwords WHERE user_id = ? ORDER BY id DESC LIMIT ?)', userId, userId, LAST_PASSWORDS);
  }

  /** Checks a new password for an existing account against every rule and returns what to store. */
  async function newPasswordFor(user, password) {
    requireRules(password, user);
    remember(user.id);
    for (const old of db.all('SELECT password FROM old_passwords WHERE user_id = ?', user.id)) {
      if (await checkPassword(password, old.password)) throw new HttpError(400, `This password breaks a rule: not one of your last ${LAST_PASSWORDS} passwords.`);
    }
    return hashPassword(password);
  }

  return {
    requirePassword, requireCode, meetsRules, requireRules, newPasswordFor, remember, unlock, lockedAt,
    forgetUnknown: () => db.run('DELETE FROM sign_ins WHERE updated_at < ? AND email NOT IN (SELECT email FROM users)', Date.now() - KEEP_UNKNOWN),
  };
}
