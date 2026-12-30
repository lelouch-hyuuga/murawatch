// Makes a complete copy of the database while the service keeps running, and keeps the newest few. Run it every night:
//   docker exec murawatch-web-1 node server/backup.js
// The copies are on the same disk, so also copy them to another place.
import { DatabaseSync } from 'node:sqlite';
import { chmodSync, existsSync, mkdirSync, readdirSync, renameSync, rmSync, statSync, statfsSync } from 'node:fs';
import path from 'node:path';
import { loadConfig } from './config.js';

const config = loadConfig();
const keep = Math.max(1, Number(process.env.KEEP_BACKUPS) || 3);
const source = path.join(config.dataDir, 'murawatch.db');
const folder = path.join(config.dataDir, 'backups');
const partial = path.join(folder, 'partial.db');

try {
  if (!existsSync(source)) throw new Error(`There is no database in ${config.dataDir}`);
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  rmSync(partial, { force: true });
  const disk = statfsSync(folder);
  if (disk.bavail * disk.bsize < statSync(source).size + config.minFreeBytes) throw new Error('Not enough room on the disk for a backup.');
  const db = new DatabaseSync(source);
  db.exec('PRAGMA busy_timeout = 30000');
  db.prepare('VACUUM INTO ?').run(partial);
  db.close();
  chmodSync(partial, 0o600);
  const copy = new DatabaseSync(partial, { readOnly: true });
  const health = copy.prepare('PRAGMA quick_check').get().quick_check;
  copy.close();
  if (health !== 'ok') throw new Error(`The copy is damaged: ${health}`);
  const name = `${new Date().toISOString().replace(/[-:Z]/g, '').replace(/[T.]/g, '-')}.db`;
  renameSync(partial, path.join(folder, name)); // only complete copies get a name with a date
  const all = readdirSync(folder).filter((f) => /^\d{8}-\d{6}-\d{3}\.db$/.test(f)).sort();
  for (const old of all.slice(0, -keep)) rmSync(path.join(folder, old));
  console.log(`Backup ${name} is complete. ${Math.min(all.length, keep)} kept in ${folder}`);
} catch (err) {
  rmSync(partial, { force: true });
  console.error(`No backup was made. ${err.message}`);
  process.exitCode = 1;
}
