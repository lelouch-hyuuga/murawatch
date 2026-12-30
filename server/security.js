import { randomBytes, createHash, createHmac, scrypt, timingSafeEqual, createCipheriv, createDecipheriv } from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(scrypt);
const SCRYPT = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

export const newId = () => randomBytes(12).toString('hex');
export const newToken = () => randomBytes(32).toString('base64url');
export const hashToken = (token) => createHash('sha256').update(String(token)).digest('hex');

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await scryptAsync(password, salt, 32, SCRYPT);
  return `${salt.toString('hex')}:${key.toString('hex')}`;
}

const DUMMY = `${'00'.repeat(16)}:${'00'.repeat(32)}`;

/** Takes the same time whether or not the account exists. */
export async function checkPassword(password, stored) {
  const [salt, key] = (stored || DUMMY).split(':').map((h) => Buffer.from(h, 'hex'));
  const got = await scryptAsync(String(password), salt, 32, SCRYPT);
  return timingSafeEqual(got, key) && Boolean(stored);
}

export function safeEqual(a, b) {
  const x = createHash('sha256').update(String(a)).digest();
  const y = createHash('sha256').update(String(b)).digest();
  return timingSafeEqual(x, y);
}

function encrypt(key, label, data) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(label));
  const body = Buffer.concat([cipher.update(data), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]);
}

function decrypt(key, label, raw) {
  const decipher = createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
  decipher.setAAD(Buffer.from(label));
  decipher.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]);
}

export const seal = (key, label, value) => encrypt(key, label, Buffer.from(value)).toString('base64');
export const unseal = (key, label, value) => decrypt(key, label, Buffer.from(value, 'base64')).toString();

// ---- two-step sign-in: standard 6-digit, 30-second codes (RFC 6238) ----
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function newTotpSecret() {
  const bits = [...randomBytes(20)].map((b) => b.toString(2).padStart(8, '0')).join('');
  return bits.match(/.{5}/g).map((b) => B32[parseInt(b, 2)]).join('');
}
export const totpStep = (ms = Date.now()) => Math.floor(ms / 30_000);
export function totpAt(secret, step) {
  const bits = [...secret].map((c) => B32.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac('sha1', key).update(counter).digest();
  const n = mac.readUInt32BE(mac[19] & 15) & 0x7fffffff;
  return String(n % 1_000_000).padStart(6, '0');
}
/** Returns the time step the code belongs to, or null. A code at or before `lastStep` was already used. */
export function checkTotp(secret, code, lastStep) {
  const given = String(code ?? '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(given)) return null;
  const now = totpStep();
  return [now, now - 1, now + 1].find((s) => s > lastStep && safeEqual(totpAt(secret, s), given)) ?? null;
}

export function createLimiter(enabled = true) {
  const hits = new Map();
  const timer = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
  }, 60_000);
  timer.unref();
  return {
    /** Returns true while the caller is within `max` attempts per window. */
    allow(key, max, windowMs) {
      if (!enabled) return true;
      const now = Date.now();
      let rec = hits.get(key);
      if (!rec || rec.reset < now) hits.set(key, (rec = { n: 0, reset: now + windowMs }));
      rec.n += 1;
      return rec.n <= max;
    },
    clear: (key) => hits.delete(key),
    stop: () => clearInterval(timer),
  };
}
