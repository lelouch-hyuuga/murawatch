import { mkdirSync, writeFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { loadConfig } from './config.js';
import { createApp } from './app.js';

const config = loadConfig();
mkdirSync(config.dataDir, { recursive: true });
const app = createApp(config);
const port = await app.listen();
console.log(`${config.name} listening on ${port}, public address ${config.baseUrl}`);

// The one-time owner link goes to a file only the server's administrator can read, never to the log.
const linkFile = path.join(config.dataDir, 'setup-link.txt');
const link = app.setupLink();
if (link) {
  writeFileSync(linkFile, `${link}\n`, { mode: 0o600 });
  console.log(`No owner account yet. The one-time setup link is in ${linkFile}`);
} else {
  rmSync(linkFile, { force: true });
}

for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, async () => {
    await app.close();
    process.exit(0);
  });
}
