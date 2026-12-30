# Murawatch

Reads the logs of a company's Windows and Linux machines and web servers, notices attacks, groups them into incidents with a timeline, and says what to do. One installation serves many companies, each separate from the others.

`APP_NAME` sets the name on every page. The collectors also use the name for their folder, service and task, in `collector/`, so it should not change once they are installed at customers.

## Who sees what

Every customer is one of two kinds, and can change it in Settings at any time:

- **We watch**: the analysts of the operator (`OPERATOR`) see this customer's logs and incidents and work on them.
- **Watches by itself**: only the customer's own people do. The operator sees totals, never logs.

| Role | May |
| --- | --- |
| Owner, at the operator | everything an analyst may, and open, change and close customers and add analysts |
| Analyst, at the operator | work on the incidents of customers we watch |
| Administrator, at a customer | everything in their own company |
| Responder, at a customer | work on incidents and search |
| Reader, at a customer | only read |

## Run it on a computer

You need Node.js 24 or newer.

    npm install
    npm run dev

This opens a demo with made-up customers and simulated attacks on http://localhost:4100. On http://localhost:4101 you choose whom to look around as. Everything is thrown away when it stops.

## Tests

    npm test                       # reading logs, rules, accounts, separation of customers, attacks on the service, collectors
    npm run test:browser           # all pages in Chrome, for every role, on a large and a small screen

`node test/browser.js work` and `node test/browser.js tour` are the two halves of the second one, to run side by side.

## Put it on a server

It needs a server of its own with Docker, and a name such as `watch.example.com` that points to it. Ports 80 and 443 must be open.

1. Copy this folder there, without `node_modules`, `test` and `data*`.
2. Copy `.env.example` to `.env`, fill it in, and run `chmod 600 .env`.
3. Start it: `docker compose up -d --build`
4. Get the one-time link for the owner's account: `docker exec murawatch-web-1 cat /data/setup-link.txt`

To update, copy the new files over the old ones and repeat step 3. Data and `.env` stay.

### Before the first real customer

- Try `collector/linux.sh` on a test machine: preview, install, a failed sign-in, uninstall. **It has never been run**, only checked for mistakes in its structure.
- Do the same with `collector/windows.ps1` as an administrator. Reading and sending are tested. Installing, the scheduled task and uninstalling are not.
- Send a message to a real chat channel from Settings.
- Have somebody else test the service itself. It holds the logs of many companies.
- Agree in writing with each customer on what is collected, for how long, and who sees it. Logs hold names, addresses and, with "record more", the text of commands.

### Settings in `.env`

| Name | Purpose |
| --- | --- |
| `SITE` | The public name, without `https://` |
| `DATA_KEY` | 64 hex characters that encrypt two-step secrets and chat addresses. **Keep a copy elsewhere.** Log entries are not encrypted with it, so protect the server and its backups. |
| `APP_NAME`, `OPERATOR` | The names on the pages |
| `ENTRIES_PER_DAY` | The most entries one customer's machines may send in a day (200000) |
| `MIN_FREE_GB` | Below this much free disk nothing more is taken in (3) |
| `NOTIFY_ALSO` | Other addresses that may receive messages, such as `https://chat.example.com` |
| `KEEP_BACKUPS` | How many backups stay on the server (3) |

### Disk

One stored entry takes about 600 bytes. A customer who sends the full 200,000 entries every day and keeps them for 90 days needs about 11 GB. Leave room for the backups too: each is as large as the database.

### Backups

Run this every night, for example with cron, and copy the newest file to another place:

    docker exec murawatch-web-1 node server/backup.js

To go back to a backup, stop the service, put the file in place of `murawatch.db`, remove `murawatch.db-wal` and `murawatch.db-shm`, and start it again.

### When nobody can sign in

    docker exec murawatch-web-1 node server/reset.js person@example.com          # new password link, two-step off
    docker exec murawatch-web-1 node server/reset.js person@example.com unlock   # only lift the lock

## What it notices

51 rules, among them: guessed passwords and password guessing, new accounts and administrators, deleted logs, protection turned off, malware found by Defender, programs that start by themselves, stolen password stores, deleted backups, commands typical for attackers, attacks on websites, secret files handed out, and machines that fall silent. Each is matched to MITRE ATT&CK v20.

What it does not do:

- It finds and explains, but blocks nothing and changes nothing on a machine.
- It sees only what is in the logs. Windows does not record started programs by itself, which is what "Let Windows record more" is for.
- The rules look for known behaviour. A careful attacker who uses only ordinary tools can stay unnoticed.
- Mac, firewalls, Microsoft 365 and cloud services are not read yet.
