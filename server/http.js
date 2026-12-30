import { readFile } from 'node:fs/promises';
import path from 'node:path';

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
};

export function securityHeaders(config) {
  return {
    'Content-Security-Policy': ["default-src 'self'", "img-src 'self' data:", "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'"].join('; '),
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    ...(config.secure ? { 'Strict-Transport-Security': 'max-age=31536000' } : {}),
  };
}

/** The address of a request, or null when it makes no sense. */
/** Put together as text, because "//name/path" on its own would count as another server's address. */
export const addressOf = (req) => (req.url.startsWith('/') && URL.canParse(`http://x${req.url}`) ? new URL(`http://x${req.url}`) : null);

export async function readBody(req, limit) {
  const declared = Number(req.headers['content-length'] || 0);
  const tooBig = () => new HttpError(413, `That is larger than the ${Math.round(limit / 1048576) || 1} MB limit.`);
  // Closing early would reset the upload and hide the reason, so read a moderate excess and discard it.
  const most = Math.min(limit * 5, limit + 100 * 1048576);
  if (declared > most) throw tooBig();
  let chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > most) throw tooBig();
    if (size > limit) chunks = [];
    else chunks.push(chunk);
  }
  if (size > limit) throw tooBig();
  return Buffer.concat(chunks);
}

export async function readJson(req) {
  if (!String(req.headers['content-type'] || '').startsWith('application/json')) {
    throw new HttpError(415, 'Send JSON.');
  }
  const body = await readBody(req, 64 * 1024);
  try {
    const value = JSON.parse(body.toString('utf8') || '{}');
    // Every request is a flat list of texts, numbers and yes or no, so nothing downstream has to expect more.
    if (value && typeof value === 'object' && !Array.isArray(value) && Object.values(value).every((v) => v === null || typeof v !== 'object')) return value;
  } catch { /* handled below */ }
  throw new HttpError(400, 'That request could not be read.');
}

export function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

export function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

export function clientIp(req, trustProxy) {
  if (trustProxy) {
    const last = String(req.headers['x-forwarded-for'] || '').split(',').pop().trim();
    if (last) return last;
  }
  return req.socket.remoteAddress || '';
}

/** Whom a limit counts. One home or phone gets a whole block of IPv6 addresses, so the block counts as one visitor. */
export function visitor(ip) {
  if (!ip.includes(':') || ip.includes('.')) return ip;
  const [left, right] = ip.split('::').map((half) => (half ? half.split(':') : []));
  const groups = right ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right] : left;
  return groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':').toLowerCase();
}

const PAGES = {
  '/': 'auth.html', '/signup': 'auth.html', '/setup': 'auth.html', '/set-password': 'auth.html', '/app': 'app.html',
};
const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const escapeHtml = (s) => s.replace(/[&<>"']/g, (c) => ENTITIES[c]);

export async function serveStatic(req, res, pathname, config) {
  const collector = /^\/collector\/(windows\.ps1|linux\.sh)$/.exec(pathname)?.[1];
  const rel = Object.hasOwn(PAGES, pathname) ? PAGES[pathname] : /^\/(css|js|img)\/[a-z0-9._-]+$/i.test(pathname) ? pathname.slice(1) : '';
  const type = collector ? 'text/plain; charset=utf-8' : TYPES[path.extname(rel)];
  if (!type) return false;
  try {
    let body = await readFile(collector ? path.join(config.collectorDir, collector) : path.join(config.publicDir, rel));
    if (collector === 'linux.sh') body = Buffer.from(String(body).replaceAll('\r', '')); // a Linux shell stumbles over Windows line ends
    if (rel.endsWith('.html')) body = Buffer.from(String(body).replaceAll('{{name}}', () => escapeHtml(config.name)).replaceAll('{{operator}}', () => escapeHtml(config.operator)));
    res.writeHead(200, { 'Content-Type': type, 'Content-Length': body.length, 'Cache-Control': 'no-cache' });
    res.end(req.method === 'HEAD' ? undefined : body);
    return true;
  } catch (err) {
    if (err.code === 'ENOENT') return false;
    throw err;
  }
}
