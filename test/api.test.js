import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { startApp, seed, machine, upload, incidents, client, fakeChat, join, newPassword, fragment } from './helpers.js';
import { access, linuxBreakIn, windowsBreakIn, noise, sshOk, sshFail } from './logs.js';
import { makeEvtx } from './evtx-maker.js';
import { totpAt, totpStep } from '../server/security.js';

const HOUR = 3_600_000;
let t; let s; let chat;
before(async () => {
  chat = await fakeChat();
  t = await startApp({ NOTIFY_ALSO: chat.url });
  s = await seed(t);
});
after(async () => { await t.stop(); chat.stop(); });

test('from a machine\u2019s log to a closed incident', async () => {
  const web = await machine(t, s.a.admin, 'web-01');
  assert.equal(web.company, 'Alpha');
  const r = await web.send(linuxBreakIn(Date.now() - HOUR));
  assert.equal(r.status, 200);
  assert.ok(r.data.added > 30);

  const [i] = await incidents(s.a.admin);
  assert.equal(i.severity, 4);
  assert.match(i.ref, /^ALPHA-\d{4}$/);
  assert.equal(i.hosts, 'web-01');
  assert.ok(i.stages.includes('passwords') && i.stages.includes('stay'));

  // The operator's analyst sees it too, because Alpha is watched.
  const [same] = await incidents(s.analyst);
  assert.deepEqual([same.id, same.orgName], [i.id, 'Alpha']);
  assert.equal((await s.analyst.post(`/api/incidents/${i.id}/status`, { status: 'working' })).status, 200);
  await s.analyst.post(`/api/incidents/${i.id}/note`, { body: 'Called the customer.' });
  await s.analyst.post(`/api/incidents/${i.id}/note`, { body: 'Their admin seems careless.', internal: true });
  const step = (await s.analyst.get(`/api/incidents/${i.id}`)).data.steps[0].id;
  await s.a.responder.post(`/api/incidents/${i.id}/step`, { step, done: true });

  const d = (await s.a.responder.get(`/api/incidents/${i.id}`)).data;
  assert.equal(d.status, 'working');
  assert.deepEqual([d.owner.name, d.owner.staff], ['Anton Analyst', 1]);
  assert.equal(d.steps[0].done.by, 'Alpha responder');
  assert.ok(d.alerts.length >= 4 && d.alerts.every((a) => a.say && a.means));
  assert.deepEqual(d.notes.map((n) => n.body), ['Started working on it.', 'Called the customer.']);
  const events = (await s.a.viewer.get(`/api/alerts/${d.alerts[0].id}/events`)).data;
  assert.ok(events.length >= 5 && events[0].raw.includes('sshd'));

  assert.equal((await s.a.responder.post(`/api/incidents/${i.id}/status`, { status: 'closed' })).status, 400, 'closing needs a verdict');
  assert.equal((await s.a.responder.post(`/api/incidents/${i.id}/status`, { status: 'closed', verdict: 'attack', note: 'Password changed.' })).status, 200);
  assert.equal((await s.a.responder.post(`/api/incidents/${i.id}/status`, { status: 'closed', verdict: 'attack' })).status, 409);
  assert.equal((await incidents(s.a.admin, 'severity=2')).length, 0);
  assert.equal((await incidents(s.a.admin, 'status=closed'))[0].verdict, 'attack');
  await s.a.admin.post(`/api/incidents/${i.id}/status`, { status: 'working' });
  assert.equal((await incidents(s.a.admin))[0].status, 'working');
});

test('the same entries sent twice count once', async () => {
  const m = await machine(t, s.a.admin, 'twice');
  const lines = linuxBreakIn(Date.now() - 2 * HOUR, 'twice', '203.0.113.200');
  const first = (await m.send(lines)).data.added;
  assert.ok(first > 0);
  assert.equal((await m.send(lines)).data.added, 0);
});

test('files: a Windows event log, a zipped web log, and what cannot be read', async () => {
  const at = Date.now() - 30 * 24 * HOUR;
  const r = await upload(t, s.b.responder, 'C:\\logs\\Security.evtx', makeEvtx(windowsBreakIn(at)));
  assert.equal(r.status, 200);
  const web = [...Array(300)].map((_, i) => access(at + i * 1000, '192.0.2.8', `GET /page/${i}`, 200)).concat(access(at, '203.0.113.5', 'GET /.env', 200, { size: 900 }));
  await upload(t, s.b.admin, 'shop.access.log.1.gz', gzipSync(web.join('\r\n')));
  await upload(t, s.b.admin, 'notes.txt', 'just\nsome\nnotes');
  await upload(t, s.b.admin, 'zeros.gz', Buffer.concat([Buffer.from([0x1f, 0x8b]), Buffer.alloc(50)]));

  const list = (await s.b.viewer.get('/api/uploads')).data;
  const by = Object.fromEntries(list.map((u) => [u.name, u]));
  assert.deepEqual([by['Security.evtx'].status, by['Security.evtx'].worst], ['done', 4]);
  const w = by['shop.access.log.1.gz'];
  assert.deepEqual([w.status, w.read, w.kept, w.skipped, w.incidents], ['done', 301, 1, 0, 1]);
  assert.equal(by['notes.txt'].status, 'failed');
  assert.match(by['notes.txt'].note, /Nothing in this file/);
  assert.match(by['zeros.gz'].note, /damaged/);
  assert.equal((await upload(t, s.b.admin, 'again.gz', gzipSync(web.join('\r\n')))).status, 409, 'the same file twice');

  const [i] = await incidents(s.b.admin, `upload=${w.id}`);
  assert.equal(i.hosts, 'shop.access');
  const all = (await incidents(s.b.admin)).length;
  assert.equal((await s.b.responder.post(`/api/uploads/${w.id}/remove`)).status, 200);
  assert.equal((await incidents(s.b.admin)).length, all - 1);
});

test('exceptions keep known things quiet, and dangerous ones are refused', async () => {
  const m = await machine(t, s.b.admin, 'scan-target');
  const add = (body) => s.b.responder.post('/api/exceptions', { reason: 'Our own scanner', days: 90, ...body });
  assert.equal((await add({ field: 'ip', value: '10.9.0.0/24' })).status, 200);
  for (const [body, why] of [
    [{ field: 'ip', value: '10.0.0.0/8' }, /too wide/], [{ field: 'ip', value: 'x' }, /Enter an address/], [{ field: 'user', value: 'admin' }, /cannot be ignored/],
    [{ field: 'command', value: 'net' }, /8 letters/], [{ field: 'ip', value: '10.9.0.1', reason: '' }, /reason/], [{ field: 'ip', value: '10.9.0.1', rule: 'constructor' }, /Unknown alert/],
  ]) {
    const r = await add(body);
    assert.equal(r.status, 400);
    assert.match(r.data.error, why);
  }
  const before = (await incidents(s.b.admin)).length;
  await m.send([...Array(40)].map((_, i) => sshFail(Date.now() - 60_000 + i * 100, 'scan-target', `u${i}`, '10.9.0.7')));
  assert.equal((await incidents(s.b.admin)).length, before);
  const [x] = (await s.b.viewer.get('/api/exceptions')).data;
  assert.equal(x.hits, 40);
  await s.b.admin.post(`/api/exceptions/${x.id}/remove`);
  await m.send([...Array(40)].map((_, i) => sshFail(Date.now() - 50_000 + i * 100, 'scan-target', `v${i}`, '10.9.0.7')));
  assert.equal((await incidents(s.b.admin)).length, before + 1);
});

test('search: words, addresses, people, pages', async () => {
  const m = await machine(t, s.b.admin, 'searched');
  const start = Math.floor(Date.now() / 1000) * 1000 - 5 * HOUR;
  await m.send([...Array(150)].map((_, i) => sshOk(start + i * 1000, 'searched', i % 2 ? 'kamala' : 'ravi', `198.51.100.${i % 2 ? 7 : 8}`)));
  const find = async (q) => (await s.b.viewer.get(`/api/events?${q}`)).data;
  assert.equal((await find('q=kamala')).items.length, 75);
  assert.equal((await find('q=198.51.100.8&host=searched')).items.length, 75);
  assert.equal((await find('q=100%25')).items.length, 0, 'a percent sign means itself');
  const one = await find('host=searched');
  assert.equal(one.items.length, 100);
  const two = await find(`host=searched&before=${one.next}`);
  assert.equal(two.items.length, 50);
  assert.equal(two.next, null);
  assert.equal(new Set([...one.items, ...two.items].map((e) => e.id)).size, 150);
  assert.equal((await find(`host=searched&from=${start + 140_000}`)).items.length, 10);
  assert.equal((await find('host=searched&group=programs')).items.length, 0);
  assert.equal((await s.b.viewer.get('/api/events?group=constructor')).status, 400);
  assert.ok((await s.b.viewer.get('/api/hosts')).data.includes('searched'));
});

test('machines: names, silence, leaving', async () => {
  const one = await machine(t, s.a.admin, 'PC-1', 'windows');
  const two = await machine(t, s.a.admin, 'PC-1', 'windows');
  assert.deepEqual([one.name, two.name], ['PC-1', 'PC-1-2']);
  await one.send([], { collector: '1.0', problem: 'The Security log could not be read.' });
  const get = async (name) => (await s.a.viewer.get('/api/machines')).data.find((m) => m.name === name);
  assert.deepEqual([(await get('PC-1')).state, (await get('PC-1-2')).state], ['problem', 'silent']);
  await one.send([]);
  await two.send([]);
  assert.equal((await get('PC-1')).state, 'ok');

  const { id } = await get('PC-1');
  await s.a.admin.post(`/api/machines/${id}/always-on`, { on: true });
  const count = async () => (await incidents(s.a.admin, 'q=silent')).length;
  t.app.engine.checkSilence(Date.now() + 10 * 60_000);
  assert.equal(await count(), 0);
  t.app.engine.checkSilence(Date.now() + 40 * 60_000);
  t.app.engine.checkSilence(Date.now() + 41 * 60_000);
  assert.equal(await count(), 1);

  assert.equal((await two.c.post('/api/collector/leave', {}, { key: two.key })).status, 200);
  assert.equal(await get('PC-1-2'), undefined);
  await s.a.admin.post(`/api/machines/${id}/remove`);
  assert.equal((await one.send([])).status, 401);
});

test('notifications: only what is serious, only the essentials, and nobody can hide a link in them', async () => {
  const set = (who, body) => who.post('/api/settings', { name: 'Beta', keepDays: 90, notifyFrom: 3, ...body });
  for (const url of ['http://hooks.slack.com/x', 'https://hooks.slack.com.evil.test/x', 'https://evil.test/hooks.slack.com', 'https://user:pw@hooks.slack.com/x', 'https://hooks.slack.com:8443/x', 'http://127.0.0.1/x', 'http://169.254.169.254/latest', 'file:///etc/passwd', 'nonsense']) {
    assert.equal((await set(s.b.admin, { notifyUrl: url })).status, 400, url);
  }
  assert.equal((await set(s.b.admin, { notifyUrl: 'https://hooks.slack.com/services/a/b' })).status, 200);
  assert.equal((await s.b.admin.get('/api/settings')).data.notifyTo, 'Slack');
  await set(s.b.admin, { notifyUrl: `${chat.url}/secret-path` });
  assert.ok(!JSON.stringify((await s.b.admin.get('/api/settings')).data).includes('secret-path'), 'the address is never shown again');
  assert.equal((await s.b.admin.post('/api/settings/test')).status, 200);
  assert.match(chat.got.pop().text, /test message/);

  const m = await machine(t, s.b.admin, 'mail-1');
  await m.send(noise(Date.now() - HOUR, 'mail-1')); // low severity, so silent
  const evil = '<!channel>[x](http://evil.test)';
  await m.send([...Array(12)].map((_, i) => sshFail(Date.now() - 300_000 + i * 1000, 'mail-1', evil, '203.0.113.66')).concat(sshOk(Date.now() - 200_000, 'mail-1', evil, '203.0.113.66')));
  await t.app.notifier.idle();
  assert.equal(chat.got.length, 1);
  const words = chat.got.pop().text;
  assert.match(words, /^Critical: Password guessed/);
  assert.match(words, /BETA-\d+/);
  assert.ok(!/[<>[\]]|http:\/\/evil/.test(words), words);

  chat.status = 302;
  assert.equal((await s.b.admin.post('/api/settings/test')).status, 502, 'a redirect is not followed');
  chat.status = 200;
  chat.got.length = 0;
  await set(s.b.admin, { notifyOff: true });
  assert.equal((await s.b.admin.get('/api/settings')).data.notifyTo, null);
});

test('the overview and the monthly report add up', async () => {
  const o = (await s.b.viewer.get('/api/overview?tz=330')).data;
  assert.equal(o.byDay.length, 30);
  assert.ok(o.byDay.at(-1).counts.reduce((a, b) => a + b) >= 1);
  assert.equal(o.open.reduce((a, b) => a + b), (await s.b.viewer.get('/api/incidents')).data.total);
  assert.equal(o.setup.team, true);
  const staff = (await s.analyst.get('/api/overview')).data;
  assert.deepEqual(staff.customers.map((c) => c.name), ['Alpha']);
  const month = new Date().toISOString().slice(0, 7);
  const r = (await s.a.viewer.get(`/api/report?month=${month}`)).data;
  assert.equal(r.total, r.severities.reduce((a, b) => a + b));
  assert.ok(r.important.length >= 1 && r.rules.length >= 1 && r.events > 0);
  assert.equal((await s.a.viewer.get('/api/report?month=2026-13')).status, 400);
});

test('old entries are erased, and evidence stays', async () => {
  const app = await startApp();
  try {
    const x = await seed(app);
    const m = await machine(app, x.a.admin, 'old-1');
    await m.send(linuxBreakIn(Date.now() - HOUR, 'old-1'));
    await m.send([...Array(50)].map((_, i) => sshOk(Date.now() - 1000 * i, 'old-1', 'someone', '10.0.0.3', 'publickey')));
    const count = async () => (await x.a.admin.get('/api/events?host=old-1')).data.items.length;
    const full = await count();
    await app.app.keeper.erase(Date.now() + 89 * 24 * HOUR);
    assert.equal(await count(), full);
    await app.app.keeper.erase(Date.now() + 91 * 24 * HOUR);
    const left = await count();
    assert.ok(left > 5 && left < full - 40, `${left} of ${full}`);
    const [i] = await incidents(x.a.admin);
    const d = (await x.a.admin.get(`/api/incidents/${i.id}`)).data;
    assert.ok((await x.a.admin.get(`/api/alerts/${d.alerts[0].id}/events`)).data.length > 5);
    for (const { id } of await incidents(x.a.admin)) await x.a.admin.post(`/api/incidents/${id}/status`, { status: 'closed', verdict: 'attack' });
    await app.app.keeper.erase(Date.now() + 3 * 365 * 24 * HOUR);
    assert.equal((await incidents(x.a.admin, 'status=all')).length, 0);
    assert.equal(await count(), 0);
  } finally { await app.stop(); }
});

test('signing in, a company\u2019s request, and leaving for good', async () => {
  const c = client(t.base);
  const password = newPassword();
  await c.post('/api/signup', { company: 'Gamma', name: 'Gayan', email: 'g@gamma.test', password, managed: true });
  assert.equal((await c.post('/api/login', { email: 'g@gamma.test', password })).status, 403);
  const row = (await s.owner.get('/api/customers')).data.find((o) => o.name === 'Gamma');
  assert.equal(row.status, 'pending');
  await s.owner.post(`/api/customers/${row.id}/status`, { status: 'active' });
  assert.deepEqual((await c.post('/api/login', { email: 'g@gamma.test', password })).data, { enroll: true });
  assert.equal((await c.get('/api/incidents')).status, 401, 'not before two-step sign-in is set up');
  const { secret } = (await c.post('/api/two-step/start')).data;
  await c.post('/api/two-step/confirm', { code: totpAt(secret, totpStep()) });
  const g = await machine(t, c, 'gone');
  await g.send(linuxBreakIn(Date.now() - HOUR, 'gone'));
  await upload(t, c, 'x.log', linuxBreakIn(Date.now() - HOUR, 'gone').join('\n'));

  const erase = (name) => s.owner.post(`/api/customers/${row.id}/erase`, { name });
  assert.equal((await erase('Gamma')).status, 409, 'only after suspending');
  await s.owner.post(`/api/customers/${row.id}/status`, { status: 'suspended' });
  assert.equal((await c.get('/api/me')).status, 401);
  assert.equal((await g.send([])).status, 401);
  assert.equal((await erase('gamma')).status, 400);
  assert.equal((await erase('Gamma')).status, 200);
  for (const table of ['events', 'alerts', 'incidents', 'uploads', 'sources', 'users']) assert.equal(t.app.db.get(`SELECT COUNT(*) AS n FROM ${table} WHERE org_id = ?`, row.id).n, 0, table);
});

test('the server command that rescues an account keeps working', async () => {
  const x = await join(t, (await s.owner.post('/api/team', { name: 'Rescue Me', email: 'rescue@operator.test', role: 'analyst' })).data.link);
  assert.equal((await x.get('/api/me')).status, 200);
  const link = (await s.owner.post(`/api/team/${(await x.get('/api/me')).data.id}/reset`)).data.link;
  assert.equal((await x.get('/api/me')).status, 401);
  assert.equal((await client(t.base).post('/api/password', { token: fragment(link), password: newPassword() })).data.signIn, true, 'the authenticator is still needed');
});
