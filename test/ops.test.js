// Starts the service the way a server does, as its own program, and uses the commands meant for its administrator.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { newPassword } from './helpers.js';

const server = fileURLToPath(new URL('../server/', import.meta.url));
const run = (file, args, env) => spawnSync(process.execPath, [path.join(server, file), ...args], { env: { ...process.env, ...env }, encoding: 'utf8' });

test('without a proper key it does not start, and says why', () => {
  const never = path.join(tmpdir(), `never-made-${process.pid}`);
  const r = run('index.js', [], { DATA_KEY: 'short', DATA_DIR: never });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /DATA_KEY must be 64 hex characters/);
  assert.ok(!existsSync(never));
});

test('starting, the first owner, backups and recovering an account', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'watch-ops-'));
  const port = 20_000 + Math.floor(Math.random() * 20_000);
  const base = `http://localhost:${port}`;
  const env = { DATA_KEY: randomBytes(32).toString('hex'), DATA_DIR: dir, PORT: String(port), HOST: '127.0.0.1', BASE_URL: base, MIN_FREE_GB: '0' };
  const service = spawn(process.execPath, [path.join(server, 'index.js')], { env: { ...process.env, ...env } });
  let said = '';
  for (const out of [service.stdout, service.stderr]) out.on('data', (d) => { said += d; });
  t.after(async () => {
    const gone = new Promise((resolve) => { service.once('exit', resolve); });
    if (service.exitCode === null) { service.kill(); await gone; }
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });
  for (let i = 0; i < 100 && !said.includes('setup link'); i += 1) await new Promise((r) => { setTimeout(r, 50); });
  assert.equal((await fetch(`http://127.0.0.1:${port}/api/health`)).status, 200, said);

  const link = readFileSync(path.join(dir, 'setup-link.txt'), 'utf8').trim();
  assert.ok(link.startsWith(`${base}/`) && !said.includes(link.split('#').pop()), 'the link is in the file and not in the log');

  // An account to work with, made the way a customer asks for one.
  const asked = await fetch(`http://127.0.0.1:${port}/api/signup`, { method: 'POST', headers: { 'content-type': 'application/json', origin: base }, body: JSON.stringify({ company: 'Ops Test Ltd', name: 'Olu Tester', email: 'olu@ops.example', password: newPassword() }) });
  assert.ok(asked.ok, await asked.text());

  const folder = path.join(dir, 'backups');
  const first = run('backup.js', [], env);
  assert.equal(first.status, 0, first.stderr);
  const [copy] = readdirSync(folder);
  const db = new DatabaseSync(path.join(folder, copy), { readOnly: true });
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM orgs WHERE name = 'Ops Test Ltd'").get().n, 1, 'a backup made while the service runs has everything');
  db.close();
  for (const day of ['20200101', '20200102', '20200103']) writeFileSync(path.join(folder, `${day}-000000-000.db`), '');
  writeFileSync(path.join(folder, 'mine.db'), '');
  assert.equal(run('backup.js', [], { ...env, KEEP_BACKUPS: '2' }).status, 0);
  const left = readdirSync(folder).sort();
  assert.ok(left.includes('mine.db') && left.includes(copy) && !left.some((f) => f.startsWith('2020')), `only old backups are removed: ${left}`);

  const full = run('backup.js', [], { ...env, MIN_FREE_GB: '9999999' });
  assert.ok(full.status === 1 && /Not enough room/.test(full.stderr) && !existsSync(path.join(folder, 'partial.db')));

  // Only an open account can be recovered, so this one, still waiting for the owner, is opened first.
  const live = new DatabaseSync(path.join(dir, 'murawatch.db'));
  live.exec("PRAGMA busy_timeout = 5000; UPDATE orgs SET status = 'active' WHERE name = 'Ops Test Ltd'");
  live.close();
  const reset = run('reset.js', ['olu@ops.example'], env);
  assert.equal(reset.status, 0, reset.stderr);
  assert.match(reset.stdout, new RegExp(`${base}/set-password#\\S{20,}`));
  assert.equal(run('reset.js', ['nobody@ops.example'], env).status, 1);
});
