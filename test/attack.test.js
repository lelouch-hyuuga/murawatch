import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { gzipSync } from 'node:zlib';
import { startApp, seed, machine, upload, incidents, client, newPassword, fragment, join } from './helpers.js';
import { linuxBreakIn, access, sshFail, sshOk, syslog, win } from './logs.js';
import { totpAt, totpStep } from '../server/security.js';

const HOUR = 3_600_000;
let t; let s; let a; let b;
/** Everything that belongs to one company: a machine, an incident, an alert, an upload and an exception. */
async function fill(who, name) {
  const m = await machine(t, who.admin, `${name}-srv`);
  await m.send(linuxBreakIn(Date.now() - HOUR, `${name}-srv`));
  await upload(t, who.admin, `${name}.log`, linuxBreakIn(Date.now() - 20 * HOUR, `${name}-up`).join('\n'));
  await who.admin.post('/api/exceptions', { field: 'ip', value: '192.168.77.1', reason: `${name} scanner` });
  const incident = (await incidents(who.admin)).find((i) => !i.uploadName && i.severity === 4).id;
  return {
    m, incident, alert: (await who.admin.get(`/api/incidents/${incident}`)).data.alerts[0].id, upload: (await who.admin.get('/api/uploads')).data[0].id,
    machine: (await who.admin.get('/api/machines')).data[0].id, exception: (await who.admin.get('/api/exceptions')).data[0].id,
    person: (await who.admin.get('/api/team')).data.find((p) => p.role === 'viewer').id,
  };
}
before(async () => {
  t = await startApp();
  s = await seed(t);
  a = await fill(s.a, 'alpha');
  b = await fill(s.b, 'beta');
});
after(() => t.stop());

/** Every way to reach something that belongs to one company, by its number. */
const reach = (x) => [
  ['GET', `/api/incidents/${x.incident}`], ['GET', `/api/incidents/${x.incident}/people`], ['GET', `/api/alerts/${x.alert}/events`],
  ['POST', `/api/incidents/${x.incident}/status`, { status: 'closed', verdict: 'false' }], ['POST', `/api/incidents/${x.incident}/assign`, { userId: '' }], ['POST', `/api/incidents/${x.incident}/note`, { body: 'x' }],
  ['POST', `/api/incidents/${x.incident}/step`, { step: 'scan', done: true }], ['POST', `/api/uploads/${x.upload}/remove`], ['POST', `/api/exceptions/${x.exception}/remove`],
  ['POST', `/api/machines/${x.machine}/remove`], ['POST', `/api/machines/${x.machine}/always-on`, { on: true }],
];
const people = (x) => ['role', 'reset', 'unlock', 'reset-two-step', 'active'].map((what) => ['POST', `/api/team/${x.person}/${what}`, { role: 'admin', active: false }]);
const lists = (org) => ['incidents', 'overview', 'machines', 'uploads', 'exceptions', 'hosts', 'events', 'report?month=2026-12'].map((p) => ['GET', `/api/${p}${p.includes('?') ? '&' : '?'}org=${org}`]);
const ask = (who, [method, url, body]) => (method === 'GET' ? who.get(url) : who.post(url, body));

test('one company cannot reach anything of another', async () => {
  for (const [who, other, org] of [[s.a.admin, b, s.b.id], [s.b.admin, a, s.a.id]]) {
    for (const r of [...reach(other), ...people(other), ...lists(org), ['POST', '/api/exceptions', { org, field: 'ip', value: '1.2.3.4', reason: 'x' }], ['POST', '/api/machines/code', { org }]]) {
      assert.equal((await ask(who, r)).status, 404, r.join(' '));
    }
    assert.equal((await upload(t, who, 'x.log', 'x', { org })).status, 404);
  }
  const words = async (who, url) => JSON.stringify((await who.get(url)).data).toLowerCase();
  for (const url of ['/api/incidents?status=all', '/api/events', '/api/machines', '/api/uploads', '/api/exceptions', '/api/team', '/api/audit', '/api/settings', '/api/pulse', '/api/overview', '/api/hosts', '/api/events?q=198.51.100.23']) {
    const seen = await words(s.a.admin, url);
    assert.ok(!seen.includes('beta'), `${url} shows the other company`);
  }
  // Both were attacked from the same address, which a customer must not learn.
  assert.equal((await s.a.admin.get(`/api/incidents/${a.incident}`)).data.related.filter((r) => r.orgName !== 'Alpha').length, 0);
});

test('the operator sees only customers who want to be watched', async () => {
  for (const who of [s.owner, s.analyst]) {
    for (const r of [...reach(b), ...lists(s.b.id)]) assert.equal((await ask(who, r)).status, 404, r.join(' '));
    for (const url of ['/api/incidents?status=all', '/api/machines', '/api/uploads', '/api/exceptions', '/api/pulse', '/api/overview', '/api/events?q=198.51.100.23']) {
      const r = await who.get(url);
      assert.equal(r.status, 200, url);
      assert.ok(!JSON.stringify(r.data).toLowerCase().includes('beta'), url);
    }
    assert.equal((await who.get('/api/events')).status, 400, 'all customers at once only by address');
    assert.equal((await who.get('/api/events?q=root')).status, 400);
  }
  assert.ok(!JSON.stringify((await s.analyst.get('/api/customers')).data).includes('Beta'));
  assert.ok(JSON.stringify((await s.owner.get('/api/customers')).data).includes('Beta'), 'the owner sees that the customer exists');
  for (const url of [`/api/customers/${s.b.id}/watch`, `/api/customers/${s.b.id}/status`]) await s.owner.post(url, { managed: true, status: 'active' });
  assert.equal((await s.owner.get(`/api/incidents?org=${s.b.id}`)).status, 404, 'the owner cannot switch watching on');
});

test('a customer switches watching on and off, and that takes effect at once', async () => {
  const set = (managed) => s.b.admin.post('/api/settings', { name: 'Beta', keepDays: 90, notifyFrom: 3, managed });
  await set(true);
  assert.equal((await s.analyst.get(`/api/incidents/${b.incident}`)).status, 200);
  await s.analyst.post(`/api/incidents/${b.incident}/status`, { status: 'working' });
  assert.equal((await s.b.admin.get(`/api/incidents/${b.incident}`)).data.owner.name, 'Anton Analyst');
  // Now the address both were attacked from connects them, for those who watch both.
  assert.ok((await s.analyst.get(`/api/incidents/${b.incident}`)).data.related.some((r) => r.orgName === 'Alpha'));
  await set(false);
  assert.equal((await s.analyst.get(`/api/incidents/${b.incident}`)).status, 404);
  assert.equal((await s.b.admin.get(`/api/incidents/${b.incident}`)).data.owner, null, 'it does not stay with somebody who cannot open it');
  const audit = (await s.b.admin.get('/api/audit')).data;
  const line = audit.find((x) => x.action === 'incident.taken');
  assert.deepEqual([line.actor, line.ip], ['Anton Analyst, Forensec', '']);
});

test('each role can do its own work and no more', async () => {
  const { viewer, responder, admin } = s.a;
  const work = reach(a);
  for (const r of work.filter(([m, u]) => m === 'POST' || u.endsWith('/people'))) assert.equal((await ask(viewer, r)).status, 403, `viewer ${r.join(' ')}`);
  for (const r of work.slice(-2)) assert.equal((await ask(responder, r)).status, 403, `responder ${r.join(' ')}`);
  for (const who of [viewer, responder, s.analyst]) {
    for (const r of [['GET', '/api/team'], ['POST', '/api/team', { name: 'x', email: 'x@x.test', role: 'admin' }], ['GET', '/api/settings'], ['POST', '/api/settings', {}], ['POST', '/api/settings/test'], ['GET', '/api/audit'], ...people(a)]) {
      assert.equal((await ask(who, r)).status, 403, r.join(' '));
    }
  }
  const platform = [['POST', '/api/customers', { company: 'x', name: 'x', email: 'y@y.test' }], ...['status', 'erase', 'stop-watching'].map((w) => ['POST', `/api/customers/${s.b.id}/${w}`, { status: 'suspended' }]),
    ['GET', `/api/customers/${s.b.id}/admins`], ['POST', `/api/admins/${b.person}/reset`], ['POST', `/api/admins/${b.person}/unlock`]];
  for (const who of [admin, responder, viewer, s.analyst]) for (const r of platform) assert.equal((await ask(who, r)).status, 403, r.join(' '));
  for (const who of [admin, responder, viewer]) assert.equal((await who.get('/api/customers')).status, 403);
  // A company cannot make itself one of the operator's people, nor the other way round.
  for (const role of ['owner', 'analyst', 'x', '']) assert.equal((await admin.post('/api/team', { name: 'x', email: 'x@x.test', role })).status, 400);
  assert.equal((await s.owner.post('/api/team', { name: 'x', email: 'x@x.test', role: 'admin' })).status, 400);
  assert.equal((await s.owner.post(`/api/admins/${a.person}/reset`)).status, 404, 'the owner reaches administrators only');
});

test('nothing works without signing in', async () => {
  const c = client(t.base);
  for (const r of [...reach(a), ...people(a), ...lists(s.a.id), ['GET', '/api/me'], ['GET', '/api/pulse'], ['GET', '/api/words'], ['GET', '/api/customers'], ['GET', '/api/settings'], ['GET', '/api/audit'], ['POST', '/api/two-step/start']]) {
    assert.equal((await ask(c, r)).status, 401, r.join(' '));
  }
  assert.equal((await upload(t, c, 'x', 'x')).status, 401);
  for (const key of ['', 'x', a.m.key.slice(1), `${a.m.key}x`]) assert.equal((await c.post('/api/collector/events', '', { raw: true, key })).status, 401);
});

test('internal notes stay with the operator', async () => {
  await s.analyst.post(`/api/incidents/${a.incident}/note`, { body: 'SECRET-REMARK', internal: true });
  assert.ok(JSON.stringify((await s.owner.get(`/api/incidents/${a.incident}`)).data).includes('SECRET-REMARK'));
  for (const who of [s.a.admin, s.a.responder, s.a.viewer]) {
    for (const url of [`/api/incidents/${a.incident}`, '/api/audit', '/api/incidents?q=SECRET-REMARK']) assert.ok(!JSON.stringify((await who.get(url)).data).includes('SECRET-REMARK'));
  }
  await s.a.admin.post(`/api/incidents/${a.incident}/note`, { body: 'from the customer', internal: true });
  assert.ok((await s.a.viewer.get(`/api/incidents/${a.incident}`)).data.notes.some((n) => n.body === 'from the customer'), 'a customer cannot hide a note from itself');
  // Nor can an incident be handed to somebody who may not see it.
  assert.equal((await s.analyst.post(`/api/incidents/${a.incident}/assign`, { userId: b.person })).status, 404);
  assert.equal((await s.a.admin.post(`/api/incidents/${a.incident}/assign`, { userId: a.person })).status, 404, 'viewers do not take incidents');
});

test('a stolen machine key can only write, and only for that machine', async () => {
  const c = client(t.base);
  for (const url of ['/api/incidents', '/api/machines', '/api/me', '/api/events']) assert.equal((await c.get(url, { key: a.m.key })).status, 401);
  await a.m.send([win(Date.now(), 'DOMAIN-CONTROLLER', 'Security', 1102, { SubjectUserName: 'planted' })]);
  const [e] = (await s.a.admin.get('/api/events?q=planted')).data.items;
  assert.equal(e.host, 'alpha-srv');
  // Entries from another company's machine never touch this one's.
  const count = async () => (await s.b.admin.get('/api/events')).data.items.length;
  const had = await count();
  await a.m.send(linuxBreakIn(Date.now() - 2 * HOUR, 'beta-srv'));
  assert.equal(await count(), had);
});

test('a join code runs out, and guessing one gets nowhere', async () => {
  const { code } = (await s.b.admin.post('/api/machines/code', { uses: 1 })).data;
  const c = client(t.base);
  const go = (x) => c.post('/api/collector/enroll', { code: x, name: 'n', system: 'linux' });
  assert.equal((await go('guess')).status, 403);
  assert.equal((await go(code)).status, 200);
  assert.equal((await go(code)).status, 403);
  const { code: late } = (await s.b.admin.post('/api/machines/code', {})).data;
  t.app.db.run('UPDATE join_codes SET expires_at = 1');
  assert.equal((await go(late)).status, 403);
  assert.equal((await s.b.admin.post('/api/machines/code', { uses: 100000 })).status, 400);
});

test('hostile deliveries: bombs, nonsense and floods', async () => {
  const send = (body) => a.m.c.post('/api/collector/events', body, { raw: true, key: a.m.key });
  assert.equal((await send(gzipSync(Buffer.alloc(80 * 1024 * 1024)))).status, 413, 'a small file that unpacks to 80 MB');
  assert.equal((await send(Buffer.alloc(3 * 1024 * 1024, 97))).status, 413);
  assert.equal((await send(gzipSync('x\n'.repeat(6000)))).status, 413);
  assert.equal((await send(Buffer.concat([Buffer.from([0x1f, 0x8b, 8]), Buffer.alloc(99, 7)]))).status, 400);
  const odd = ['{"collector":', '{"collector":{"a":1},"problem":[1]}', '{"channel":"Security","id":4625,"time":"2026-12-23T00:00:00Z","data":[1,2]}', '{"channel":"Security","id":4625,"time":1e300,"data":null}',
    '{"channel":"__proto__","id":1,"time":1}', '{"channel":"Security","id":4720,"time":"2026-12-23T00:00:00Z","data":{"TargetUserName":{"x":1}}}', '\0\0\0', '\ud800', 'x'.repeat(200_000)];
  for (const line of odd) assert.equal((await send(line)).status, 200, line.slice(0, 60));
  assert.equal((await s.a.admin.get('/api/machines')).status, 200);

  // The upload's own limits. The answer comes back, and the server stays up.
  const bomb = gzipSync(Buffer.alloc(320 * 1024 * 1024));
  await upload(t, s.a.admin, 'bomb.gz', bomb);
  assert.match((await s.a.admin.get('/api/uploads')).data[0].note, /too large/);
  assert.equal((await client(t.base).get('/api/health')).status, 200);
});

test('a daily limit for each company', async () => {
  const small = await startApp({ ENTRIES_PER_DAY: '100' });
  try {
    const x = await seed(small);
    const [one, two] = [await machine(small, x.a.admin, 'one'), await machine(small, x.b.admin, 'two')];
    const lines = [...Array(70)].map((_, i) => sshOk(Date.now() - i * 1000, 'one', 'u', '10.0.0.1'));
    assert.equal((await one.send(lines)).status, 200);
    assert.equal((await one.send(lines)).status, 429);
    assert.equal((await one.send([])).status, 200, 'it can still say that it is there');
    assert.equal((await two.send(lines)).status, 200, 'other companies are not affected');
    assert.ok((await x.a.admin.get('/api/overview')).data.refused > 0);
  } finally { await small.stop(); }
});

test('other websites cannot act for somebody who is signed in', async () => {
  const from = (origin) => ({ headers: { Origin: origin, 'Content-Type': 'application/json' } });
  for (const origin of ['https://evil.test', 'null', `${t.base}.evil.test`]) assert.equal((await s.a.admin.post('/api/exceptions', { field: 'ip', value: '1.1.1.1', reason: 'x' }, from(origin))).status, 403, origin);
  assert.equal((await s.a.admin.post('/api/exceptions', { field: 'ip', value: '1.1.1.1', reason: 'x' }, { headers: { 'Content-Type': 'text/plain' } })).status, 415);
  const { headers } = await s.a.admin.get('/app');
  assert.match(headers.get('content-security-policy'), /default-src 'self'.*frame-ancestors 'none'/);
  assert.equal(headers.get('x-content-type-options'), 'nosniff');
});

test('nothing but the public files can be read', async () => {
  const raw = (path) => new Promise((resolve) => { http.get({ port: t.port, host: '127.0.0.1', path }, (r) => { r.resume(); resolve(r.statusCode); }); });
  for (const path of ['/server/app.js', '/js/../server/config.js', '/js/..%2f..%2fserver/app.js', '/collector/../package.json', '/collector/', '/collector/x.sh', '/data/murawatch.db', '/constructor', '/__proto__', '/css/', '//evil', '/js/%00.js', '/.env', '/api/constructor', 'http://[']) {
    assert.ok([400, 404].includes(await raw(path)), path);
  }
});

test('odd requests get an answer, not a crash', async () => {
  const quiet = console.error;
  const errors = [];
  console.error = (...x) => errors.push(x);
  try {
    const odd = [null, '', 0, true, -1, 1e999, 'x'.repeat(60000), '\u202e\0', "' OR 1=1 --", '%_\\'];
    for (const v of odd) {
      for (const [url, body] of [
        [`/api/incidents/${a.incident}/status`, { status: v, verdict: v, note: v }], [`/api/incidents/${a.incident}/assign`, { userId: v }], [`/api/incidents/${a.incident}/step`, { step: v, done: v }],
        ['/api/exceptions', { field: v, value: v, reason: v, rule: v, days: v }], ['/api/exceptions', { field: 'ip', value: v, reason: 'x' }], ['/api/machines/code', { uses: v }], ['/api/settings', { name: v, keepDays: v, notifyFrom: v, notifyUrl: v }],
        ['/api/login', { email: v, password: v, code: v }], ['/api/team', { name: v, email: v, role: v }], ['/api/password', { token: v, password: v }], ['/api/collector/enroll', { code: v, name: v, system: v }],
      ]) {
        const r = await s.a.admin.post(url, body);
        assert.ok(r.status < 500, `${url} ${JSON.stringify(body).slice(0, 80)} gave ${r.status}`);
      }
      const q = encodeURIComponent(String(v).slice(0, 3000));
      for (const url of [`/api/events?q=${q}`, `/api/events?from=${q}&to=${q}`, `/api/events?before=${q}`, `/api/events?host=${q}&user=${q}&upload=${q}`, `/api/incidents?q=${q}`, `/api/incidents?status=${q}&severity=${q}&page=${q}`, `/api/overview?tz=${q}`, `/api/report?month=${q}`, `/api/incidents/${q}`]) {
        assert.ok((await s.a.admin.get(url)).status < 500, url.slice(0, 80));
      }
    }
    for (const body of ['[]', '"x"', '{"a":{"b":1}}', '{', '{"__proto__":{"role":"owner"}}']) {
      assert.equal((await s.a.admin.post('/api/exceptions', body, { raw: true, headers: { 'Content-Type': 'application/json' } })).status, 400, body);
    }
    assert.deepEqual(errors, []);
  } finally { console.error = quiet; }
});

test('wrong passwords lock an account, used codes do not work twice, and nobody learns who has an account', async () => {
  const x = await join(t, (await s.b.admin.post('/api/team', { name: 'Lock Me', email: 'lock@beta.test', role: 'responder' })).data.link);
  const c = client(t.base);
  const login = (body) => c.post('/api/login', { email: 'lock@beta.test', ...body });
  const code = totpAt(x.secret, totpStep() + 1);
  assert.equal((await login({ password: x.password, code })).status, 200);
  assert.equal((await login({ password: x.password, code })).status, 401, 'the same code again');
  const known = []; const unknown = [];
  for (let i = 0; i < 4; i += 1) {
    known.push((await login({ password: 'wrong' })).data.error);
    unknown.push((await login({ email: 'nobody@beta.test', password: 'wrong' })).data.error);
  }
  assert.deepEqual(known, unknown);
  assert.equal((await login({ password: x.password })).status, 423);
  const link = (await s.b.admin.post('/api/team', { name: 'Link', email: 'link@beta.test', role: 'viewer' })).data.link;
  await client(t.base).post('/api/password', { token: fragment(link), password: newPassword() });
  assert.equal((await client(t.base).post('/api/password', { token: fragment(link), password: newPassword() })).status, 410, 'an invitation works once');
});

test('text from a log stays text', async () => {
  const tag = '<img src=x onerror=alert(1)>';
  await b.m.send([...Array(12)].map((_, i) => sshFail(Date.now() - 100_000 + i, 'beta-srv', tag, '203.0.113.99')).concat(sshOk(Date.now() - 50_000, 'beta-srv', tag, '203.0.113.99'),
    access(Date.now(), '203.0.113.98', `GET /${tag}?q=<script>alert(1)</script>`, 404), syslog(Date.now(), 'beta-srv', 'useradd[1]', `new user: name=${tag}, UID=1009, GID=1, home=/h, shell=/bin/sh`)));
  const r = await s.b.admin.get('/api/incidents?q=onerror');
  assert.match(r.headers.get('content-type'), /application\/json/);
  const { alerts } = (await s.b.admin.get(`/api/incidents/${r.data.items[0].id}`)).data;
  assert.ok(alerts.some((x) => x.title.includes(tag)), 'kept as it was, for the page to show as text');
});
