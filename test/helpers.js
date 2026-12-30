import { mkdtempSync, rmSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:net';
import { createServer as createHttpServer } from 'node:http';
import { gzipSync } from 'node:zlib';
import os from 'node:os';
import path from 'node:path';
import { loadConfig } from '../server/config.js';
import { createApp } from '../server/app.js';
import { totpAt, totpStep } from '../server/security.js';

const freePort = () => new Promise((resolve) => {
  const s = createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

/** Throwaway passwords, made fresh for every run. */
export const newPassword = () => `Kp7#${randomBytes(12).toString('hex')}`;
export const fragment = (link) => link.split('#')[1];

export async function startApp(env = {}) {
  const dataDir = mkdtempSync(path.join(os.tmpdir(), 'watch-test-'));
  const port = env.PORT || await freePort();
  const app = createApp(loadConfig({
    PORT: String(port), HOST: '127.0.0.1', BASE_URL: `http://localhost:${port}`, DATA_DIR: dataDir, DATA_KEY: randomBytes(32).toString('hex'),
    RATE_LIMIT: '0', MIN_FREE_GB: '0', TRUST_PROXY: '0', APP_NAME: '', OPERATOR: '', ENTRIES_PER_DAY: '', NOTIFY_ALSO: '', ...env,
  }));
  await app.listen();
  return {
    app, base: `http://localhost:${port}`, dataDir, port,
    async stop() { await app.close(); rmSync(dataDir, { recursive: true, force: true }); },
  };
}

export function client(base) {
  let cookie = '';
  const call = async (method, url, body, { raw, key, headers = {} } = {}) => {
    const h = { ...headers };
    if (cookie) h.Cookie = cookie;
    if (key) h.Authorization = `Bearer ${key}`;
    if (method === 'POST' && !raw && !h['Content-Type']) h['Content-Type'] = 'application/json';
    const res = await fetch(base + url, { method, headers: h, body: method === 'GET' ? undefined : raw ? body : JSON.stringify(body || {}) });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    const isJson = (res.headers.get('content-type') || '').includes('json');
    return { status: res.status, headers: res.headers, data: isJson ? await res.json() : Buffer.from(await res.arrayBuffer()) };
  };
  return { get: (u, o) => call('GET', u, null, o), post: (u, b, o) => call('POST', u, b, o), cookie: () => cookie };
}

/** Sets up two-step sign-in for a client that has just chosen a password; returns the secret. */
export async function enroll(c) {
  const { data } = await c.post('/api/two-step/start');
  await c.post('/api/two-step/confirm', { code: totpAt(data.secret, totpStep()) });
  return data.secret;
}

export async function join(t, link) {
  const c = client(t.base);
  c.password = newPassword();
  await c.post('/api/password', { token: fragment(link), password: c.password });
  c.secret = await enroll(c);
  return c;
}

/** The operator's owner and an analyst, one customer who is watched (Alpha) and one who watches by itself (Beta). */
export async function seed(t) {
  const owner = client(t.base);
  await owner.post('/api/setup', { token: fragment(t.app.setupLink()), name: 'Olivia Owner', email: 'owner@operator.test', password: newPassword() });
  await enroll(owner);
  const analyst = await join(t, (await owner.post('/api/team', { name: 'Anton Analyst', email: 'analyst@operator.test', role: 'analyst' })).data.link);
  const company = async (name, managed) => {
    const low = name.toLowerCase();
    const admin = await join(t, (await owner.post('/api/customers', { company: name, name: `${name} Admin`, email: `boss@${low}.test`, managed })).data.link);
    const add = async (role) => join(t, (await admin.post('/api/team', { name: `${name} ${role}`, email: `${role}@${low}.test`, role })).data.link);
    return { admin, responder: await add('responder'), viewer: await add('viewer'), id: (await admin.get('/api/me')).data.orgId };
  };
  const [a, b] = [await company('Alpha', true), await company('Beta', false)];
  return { owner, analyst, a, b };
}

/** Registers a machine the way the collector does. `send` takes text lines or Windows events. */
export async function machine(t, admin, name = 'web-01', system = 'linux', org) {
  const { code } = (await admin.post('/api/machines/code', { org })).data;
  const c = client(t.base);
  const { data } = await c.post('/api/collector/enroll', { code, name, system, version: '1.0' });
  const pack = (lines) => gzipSync(lines.map((l) => (typeof l === 'string' ? l : JSON.stringify(l))).join('\n'));
  return { ...data, send: (lines, report = { collector: '1.0', problem: '' }) => c.post('/api/collector/events', pack(report ? [report, ...lines] : lines), { raw: true, key: data.key }), c };
}

export async function upload(t, who, name, content, { org = '', tz = 0 } = {}) {
  const r = await who.post(`/api/uploads?name=${encodeURIComponent(name)}&org=${org}&tz=${tz}`, content, { raw: true });
  await t.app.uploadsIdle();
  return r;
}

export const incidents = async (who, query = '') => (await who.get(`/api/incidents?${query}`)).data.items;

/** Stands in for a chat service and remembers what it was sent. */
export async function fakeChat() {
  const got = [];
  const chat = { got, status: 200 };
  const server = createHttpServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    got.push(JSON.parse(body));
    res.writeHead(chat.status, chat.status === 302 ? { Location: 'http://127.0.0.1:1/' } : {});
    res.end();
  });
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  return Object.assign(chat, { url: `http://127.0.0.1:${server.address().port}`, stop: () => { server.closeAllConnections(); server.close(); } });
}
