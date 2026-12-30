import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export function loadConfig(overrides = {}) {
  const env = { ...process.env, ...overrides };
  const port = Number(env.PORT || 3000);
  const baseUrl = String(env.BASE_URL || `http://localhost:${port}`).replace(/\/+$/, '');

  if (!/^[0-9a-f]{64}$/i.test(env.DATA_KEY || '')) {
    throw new Error('DATA_KEY must be 64 hex characters. It protects sign-in secrets and notification addresses: keep a copy somewhere safe.');
  }

  return {
    port,
    host: env.HOST || '0.0.0.0',
    baseUrl,
    secure: baseUrl.startsWith('https://'),
    dataDir: path.resolve(env.DATA_DIR || path.join(root, 'data')),
    publicDir: path.join(root, 'public'),
    collectorDir: path.join(root, 'collector'),
    dataKey: Buffer.from(env.DATA_KEY, 'hex'),
    trustProxy: env.TRUST_PROXY === '1',
    // The product's name on every page, and the company whose analysts watch over managed customers.
    name: env.APP_NAME || 'Murawatch',
    operator: env.OPERATOR || 'Forensec',
    rateLimit: env.RATE_LIMIT !== '0',
    // The most log entries one customer's machines may send in a day.
    entriesPerDay: Number(env.ENTRIES_PER_DAY || 200_000),
    // Nothing more is taken in when the disk is nearly full.
    minFreeBytes: Number(env.MIN_FREE_GB ?? 3) * 1024 ** 3,
    // Addresses that may receive notifications besides the known chat services, such as https://chat.example.com
    notifyAlso: String(env.NOTIFY_ALSO || '').split(',').map((s) => s.trim()).filter(Boolean),
  };
}
