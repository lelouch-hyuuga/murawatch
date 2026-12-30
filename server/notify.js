import { unseal } from './security.js';
import { HttpError } from './http.js';

const WORDS = ['', 'Low', 'Medium', 'High', 'Critical'];
const WAITS = [2_000, 15_000, 60_000]; // before each further try
/** Messages go only to these services. A free choice of address would let a customer make this server reach into its own network. */
const PLACES = [
  ['Slack', (h) => h === 'hooks.slack.com'],
  ['Discord', (h) => h === 'discord.com' || h === 'discordapp.com'],
  ['Google Chat', (h) => h === 'chat.googleapis.com'],
  ['Microsoft Teams', (h) => /\.(?:webhook\.office\.com|logic\.azure\.com|environment\.api\.powerplatform\.com)$/.test(h)],
];

/** Names in a title come from logs, and so perhaps from an attacker. Nothing in them may become a link, a mention or formatting. */
const plain = (s) => String(s).replace(/[<>[\]*_`~|@\\]/g, ' ').replaceAll('://', ': //').replace(/\s+/g, ' ').trim().slice(0, 200);

export function createNotifier({ db, config }) {
  const pending = new Set();
  let stopped = false;

  function placeFor(url) {
    if (!URL.canParse(url)) return null;
    const u = new URL(url);
    if (config.notifyAlso.includes(u.origin)) return u.host;
    if (u.protocol !== 'https:' || u.port || u.username || u.password) return null;
    return PLACES.find(([, test]) => test(u.hostname))?.[0] || null;
  }
  const open = (sealed, who) => (sealed ? unseal(config.dataKey, `notify:${who}`, sealed) : null);

  function bodyFor(place, words, link) {
    if (place === 'Discord') return { content: `${words}\n<${link}>`, allowed_mentions: { parse: [] } };
    if (place === 'Microsoft Teams') {
      return {
        type: 'message',
        attachments: [{
          contentType: 'application/vnd.microsoft.card.adaptive',
          content: { type: 'AdaptiveCard', version: '1.4', body: [{ type: 'TextBlock', text: words, wrap: true }], actions: [{ type: 'Action.OpenUrl', title: 'Open', url: link }] },
        }],
      };
    }
    return { text: `${words}\n${link}` };
  }

  /** Returns '' when the message arrived, or what went wrong. */
  async function send(url, words, link) {
    const place = placeFor(url);
    if (!place) return 'this address is not allowed';
    try {
      const res = await fetch(url, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(bodyFor(place, words, link)),
        redirect: 'manual', signal: AbortSignal.timeout(10_000),
      });
      await res.body?.cancel();
      return res.ok ? '' : `${place} answered with error ${res.status}.`;
    } catch (err) {
      return err.name === 'TimeoutError' ? `${place} did not answer in time.` : `${place} could not be reached.`;
    }
  }

  function later(url, words, link, tries = 0) {
    const job = {};
    pending.add(job);
    job.done = (async () => {
      let problem = await send(url, words, link);
      for (let i = tries; problem && i < WAITS.length && !stopped; i += 1) {
        await new Promise((resolve) => { job.wake = resolve; job.timer = setTimeout(resolve, WAITS[i]); job.timer.unref(); });
        if (!stopped) problem = await send(url, words, link);
      }
      if (problem) console.error(new Date().toISOString(), 'notification not delivered:', problem);
      pending.delete(job);
    })();
  }

  return {
    /** Called for each incident that is new or has become more serious. Uploads are looked at by somebody who is already there. */
    incident(id, why) {
      const i = db.get(
        `SELECT i.id, i.ref, i.title, i.severity, i.upload_id AS uploadId, o.id AS orgId, o.name AS orgName, o.managed, o.notify_url AS url, o.notify_from AS least
           FROM incidents i JOIN orgs o ON o.id = i.org_id WHERE i.id = ?`, id);
      if (!i || i.uploadId) return;
      const link = `${config.baseUrl}/app#incident/${i.id}`;
      const words = (name) => `${WORDS[i.severity]}${why === 'worse' ? ', now more serious' : ''}: ${name}${plain(i.title)} (${i.ref})`;
      if (i.url && i.severity >= i.least) later(open(i.url, i.orgId), words(''), link);
      const staff = i.managed && JSON.parse(db.get("SELECT value FROM meta WHERE key = 'staff_notice'")?.value || 'null');
      if (staff?.url && i.severity >= staff.from) later(open(staff.url, 'staff'), words(`${plain(i.orgName)}, `), link);
    },
    test: (sealed, who) => send(open(sealed, who), `This is a test message from ${config.name}. Notifications work.`, `${config.baseUrl}/app`),
    /** The name of the service behind a stored address, which is all that is ever shown of it. */
    placeOf: (sealed, who) => (sealed ? placeFor(open(sealed, who)) || 'an address that is no longer allowed' : null),
    requireAllowed(url) {
      if (!placeFor(url)) throw new HttpError(400, 'Use a webhook address from Slack, Discord, Google Chat or Microsoft Teams. It starts with https://');
      return url;
    },
    idle: () => Promise.all([...pending].map((job) => job.done)),
    async stop() {
      stopped = true;
      for (const job of pending) { clearTimeout(job.timer); job.wake?.(); }
      await Promise.all([...pending].map((job) => job.done));
    },
  };
}
