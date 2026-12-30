/**
 * The demo: the real service with made-up companies and simulated attacks, on this computer only. Everything is
 * thrown away when it stops. The door on port 4101 signs in as one of the made-up people without a password. It
 * exists only in this file, which is not part of what gets installed on a server.
 */
import { createServer } from 'node:http';
import { newToken, hashToken } from '../server/security.js';
import { startApp } from './helpers.js';
import { fill } from './samples.js';

const PORT = 4100;
const DOOR = 4101;
const t = await startApp({ PORT: String(PORT), BASE_URL: `http://localhost:${PORT}` });
const { people, machines } = await fill(t);

// The made-up machines keep saying that they are still there.
const alive = setInterval(() => {
  for (const [name, m] of Object.entries(machines)) if (name !== 'teaPc') m.send([], name === 'clinicSrv' ? undefined : { collector: '1.0', problem: '' }).catch(() => {});
}, 5 * 60_000);

const page = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Demo</title>
<style>body{font:16px/1.5 "Segoe UI",system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#141a20;background:#edf0f3}ul{padding:0;list-style:none;display:grid;gap:.6rem}
a{display:grid;padding:.9rem 1.1rem;background:#fff;border:1px solid #d9dfe5;border-radius:10px;color:inherit;text-decoration:none}a:hover{border-color:#141a20}span{color:#55606c}</style>
<h1>Look around as</h1><ul>${people.map(([key, name, says]) => `<li><a href="/as/${key}"><b>${name}</b><span>${says}</span></a></li>`).join('')}</ul>
<p>All companies, people and attacks here are made up. Come back to this page to switch.</p></html>`;

const door = createServer((req, res) => {
  if (req.headers.host !== `localhost:${DOOR}`) { res.writeHead(403).end(); return; }
  const who = people.find(([key]) => req.url === `/as/${key}`);
  if (who) {
    const token = newToken();
    const now = Date.now();
    t.app.db.run("INSERT INTO sessions (token_hash, user_id, created_at, expires_at, seen_at, stage) VALUES (?,?,?,?,?,'full')", hashToken(token), who[3], now, now + 8 * 3_600_000, now);
    res.writeHead(302, { 'Set-Cookie': `watch_session=${token}; Path=/; HttpOnly; SameSite=Lax`, Location: `${t.base}/app` }).end();
  } else res.writeHead(req.url === '/' ? 200 : 404, { 'Content-Type': 'text/html; charset=utf-8' }).end(req.url === '/' ? page : 'Not found');
});
door.listen(DOOR, '127.0.0.1', () => console.log(`Demo ready: http://localhost:${DOOR}`));

for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, async () => {
    clearInterval(alive);
    door.closeAllConnections();
    door.close();
    await t.stop();
    process.exit(0);
  });
}
