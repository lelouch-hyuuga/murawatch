import { createServer } from 'node:http';
import { openDb } from './db.js';
import { createLimiter } from './security.js';
import { HttpError, securityHeaders, readJson, sendJson, clientIp, visitor, addressOf, serveStatic } from './http.js';
import { accountRoutes } from './people.js';
import { incidentRoutes } from './incidents.js';
import { insightRoutes } from './insight.js';
import { createIntake, intakeRoutes } from './intake.js';
import { createNotifier } from './notify.js';
import { createEngine } from './detect/engine.js';
import { createKeeper } from './keeper.js';

/**
 * Who may use what. `owner` and `analyst` work for the operator, the others for one customer.
 * Which customers' data somebody sees is a separate question, answered by `sees` and `orgFor` alone.
 */
const ACCESS = {
  owner: ['owner'],
  staff: ['owner', 'analyst'],
  admin: ['admin'],
  leads: ['owner', 'admin'], // look after their own team
  work: ['owner', 'analyst', 'admin', 'responder'], // handle incidents, uploads and exceptions
  machines: ['owner', 'analyst', 'admin'],
  user: ['owner', 'analyst', 'admin', 'responder', 'viewer'],
};

export function createApp(config) {
  const db = openDb(config.dataDir);
  const limiter = createLimiter(config.rateLimit);
  const headers = securityHeaders(config);
  const notifier = createNotifier({ db, config });
  const engine = createEngine(db, { onIncident: notifier.incident });
  const intake = createIntake({ db, engine, config });
  const keeper = createKeeper({ db, engine });

  // ---- whose data somebody sees ----
  /** The condition every query for customers' data must carry. Staff see a customer only while it lets them watch. */
  const sees = (user, column = 'org_id') => (user.orgId
    ? { sql: `${column} = ?`, args: [user.orgId] }
    : { sql: `${column} IN (SELECT id FROM orgs WHERE managed = 1 AND status = 'active')`, args: [] });

  /** The one customer a request is about: always their own for customers, and the chosen one for staff. */
  function orgFor(user, wanted) {
    if (user.orgId) {
      if (wanted && wanted !== user.orgId) throw new HttpError(404, 'That customer was not found.');
      return db.get('SELECT * FROM orgs WHERE id = ?', user.orgId);
    }
    if (!wanted) throw new HttpError(400, 'Choose a customer first.');
    const org = db.get("SELECT * FROM orgs WHERE id = ? AND managed = 1 AND status = 'active'", String(wanted));
    if (!org) throw new HttpError(404, 'That customer was not found.');
    return org;
  }
  /** The same condition, narrowed to one customer when the request names one. */
  const seesOnly = (user, wanted, column) => (wanted ? { sql: `${column} = ?`, args: [orgFor(user, wanted).id] } : sees(user, column));

  // ---- routes ----
  const routes = [];
  const route = (method, pattern, access, handler, { raw = false, quiet = false } = {}) => {
    const names = [];
    const re = new RegExp(`^${pattern.replace(/:(\w+)/g, (_, n) => (names.push(n), '([A-Za-z0-9_-]+)'))}$`);
    routes.push({ method, re, names, access, handler, raw, quiet });
  };
  const core = { db, config, limiter, route, engine, intake, notifier, sees, seesOnly, orgFor };

  route('GET', '/api/health', 'public', () => {
    db.get('SELECT 1');
    return { ok: true };
  });
  const people = accountRoutes(core);
  incidentRoutes(core);
  insightRoutes(core);
  intakeRoutes(core);

  // ---- dispatch ----
  const sameOrigin = (req) => !req.headers.origin || req.headers.origin === new URL(config.baseUrl).origin;

  async function handle(req, res) {
    for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
    const url = addressOf(req);
    if (!url) throw new HttpError(400, 'That address could not be read.');
    const { pathname } = url;

    if (!pathname.startsWith('/api/')) {
      if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'Not allowed.');
      if (await serveStatic(req, res, pathname, config)) return;
      throw new HttpError(404, 'Page not found.');
    }

    const match = routes.map((r) => ({ r, m: r.method === req.method && r.re.exec(pathname) })).find((x) => x.m);
    if (!match) throw new HttpError(404, 'Not found.');
    const { r, m } = match;
    if (req.method !== 'GET' && !sameOrigin(req)) throw new HttpError(403, 'Blocked: request came from another site.');

    const ip = clientIp(req, config.trustProxy);
    const ctx = {
      req, res, ip, query: url.searchParams,
      params: Object.fromEntries(r.names.map((n, i) => [n, m[i + 1]])),
      limit(name, max, windowMs) {
        if (!limiter.allow(`${name}:${visitor(ip)}`, max, windowMs)) throw new HttpError(429, 'Too many attempts. Try again later.');
      },
    };
    if (r.access !== 'public') {
      ctx.user = people.userFor(req, r.access === 'enroll' ? 'enroll' : 'full', !r.quiet);
      if (!ctx.user) throw new HttpError(401, 'Sign in to continue.');
      if (r.access !== 'enroll' && !ACCESS[r.access].includes(ctx.user.role)) throw new HttpError(403, 'You do not have access to this.');
    }
    if (req.method === 'POST' && !r.raw) ctx.body = await readJson(req);

    const out = await r.handler(ctx);
    if (!res.headersSent) sendJson(res, 200, out);
  }

  const server = createServer((req, res) => {
    handle(req, res).catch((err) => {
      const status = err instanceof HttpError ? err.status : 500;
      if (status === 500) console.error(new Date().toISOString(), req.method, req.url.split('?')[0], err);
      if (res.headersSent) return res.destroy();
      if (status === 413) res.setHeader('Connection', 'close');
      return sendJson(res, status, { error: status === 500 ? 'Something went wrong. Try again.' : err.message });
    });
  });
  server.requestTimeout = 300_000; // large log files over slow lines

  return {
    server, db, engine, notifier, keeper,
    uploadsIdle: intake.idle,
    setupLink: people.setupLink,
    listen: () => new Promise((resolve) => { server.listen(config.port, config.host, () => resolve(server.address().port)); }),
    async close() {
      keeper.stop();
      limiter.stop();
      server.closeAllConnections();
      await new Promise((resolve) => { server.close(resolve); });
      await intake.stop();
      await notifier.stop();
      people.stop();
      db.close();
    },
  };
}
