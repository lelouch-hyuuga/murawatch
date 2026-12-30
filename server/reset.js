// Run on the server when somebody has no administrator left to help them:
//   docker exec murawatch-web-1 node server/reset.js person@example.com          clears two-step sign-in and prints a one-time password link
//   docker exec murawatch-web-1 node server/reset.js person@example.com unlock   only lifts the lock after wrong passwords
import { loadConfig } from './config.js';
import { openDb } from './db.js';
import { createAccounts } from './accounts.js';
import { newToken, hashToken } from './security.js';

const config = loadConfig();
const db = openDb(config.dataDir);
const accounts = createAccounts(db);
const [email = '', only] = process.argv.slice(2);
const user = db.get('SELECT id, org_id, email FROM users WHERE email = ? AND active = 1', email);
if (!user || (only && only !== 'unlock')) {
  console.error(user ? 'The only other word this command knows is: unlock' : 'No active account has that email address.');
  process.exitCode = 1;
} else if (only) {
  accounts.unlock(user.email);
  db.audit({ orgId: user.org_id, actor: 'server administrator', action: 'account.unlocked', detail: user.email });
  console.log(`${user.email} can sign in again.`);
} else {
  const token = newToken();
  accounts.remember(user.id);
  db.tx(() => {
    db.run('UPDATE users SET password = NULL, totp_on = 0, totp_secret = NULL, totp_step = 0 WHERE id = ?', user.id);
    db.run('DELETE FROM sessions WHERE user_id = ?', user.id);
    db.run('DELETE FROM invites WHERE user_id = ?', user.id);
    db.run('INSERT INTO invites VALUES (?,?,?)', hashToken(token), user.id, Date.now() + 3_600_000);
    db.audit({ orgId: user.org_id, actor: 'server administrator', action: 'account.recovered', detail: user.email });
  });
  accounts.unlock(user.email);
  console.log(`Open within one hour: ${config.baseUrl}/set-password#${token}`);
}
db.close();
