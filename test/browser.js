/**
 * Uses the real pages in Chrome: every page for every role on a large and a small screen, the work on an incident,
 * and log entries written by an attacker to attack whoever reads them. Prints one line for each check.
 */
import { chromium } from 'playwright-core';
import { totpAt, totpStep, newToken, hashToken } from '../server/security.js';
import { startApp, newPassword } from './helpers.js';
import { fill } from './samples.js';
import { access, linuxBreakIn, sshFail, sshOk, win } from './logs.js';

const t = await startApp();
const world = await fill(t);
const browser = await chromium.launch({ channel: process.env.BROWSER || 'chrome' });
let failed = 0;
const check = (ok, name, more = '') => { if (!ok) failed += 1; console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${!ok && more ? `: ${more}` : ''}`); return ok; };
/** Runs one part so that a mistake in it does not hide the others. */
const part = async (name, fn) => { try { await fn(); } catch (err) { check(false, name, err.message.split('\n').slice(0, 4).join(' ')); } };

async function open(who, { width = 1360, height = 900, dark = false, mobile = false } = {}) {
  const context = await browser.newContext({ viewport: { width, height }, colorScheme: dark ? 'dark' : 'light', hasTouch: mobile, isMobile: mobile, reducedMotion: 'reduce' });
  if (who) {
    const token = newToken();
    const now = Date.now();
    t.app.db.run("INSERT INTO sessions (token_hash, user_id, created_at, expires_at, seen_at, stage) VALUES (?,?,?,?,?,'full')", hashToken(token), world.people.find((p) => p[0] === who)[3], now, now + 3_600_000, now);
    await context.addCookies([{ name: 'watch_session', value: token, url: t.base, httpOnly: true }]);
  }
  const page = await context.newPage();
  page.problems = [];
  page.on('console', (m) => { if (m.type() === 'error') page.problems.push(m.text()); });
  page.on('pageerror', (e) => page.problems.push(e.message));
  page.on('response', (r) => { if (r.status() >= 400) page.problems.push(`${r.status()} ${r.url().replace(t.base, '')}`); });
  page.setDefaultTimeout(8000);
  return page;
}
const visit = async (page, hash) => { await page.goto('about:blank'); await page.goto(`${t.base}/app#${hash}`); await page.locator('main > *').first().waitFor(); };

// ---- every page for every role ----
const PAGES = ['overview', 'incidents', 'incidents?status=all', 'search', 'machines', 'files', 'exceptions', 'report', 'more'];
const EXTRA = { owner: ['customers', 'team', 'activity', 'settings'], analyst: ['customers'], admin: ['team', 'activity', 'settings'], self: ['team', 'activity', 'settings'], responder: [], viewer: [] };
const looks = [{ width: 1360 }, { width: 390, height: 844, mobile: true, dark: true }];
const tour = (role, look) => part(`${role} ${look.width}`, async () => {
  const page = await open(role, look);
  const wrong = [];
  await visit(page, 'incidents?status=all');
  const cases = await page.locator('a.case').evaluateAll((all) => all.slice(0, 2).map((a) => a.hash.slice(1)));
  for (const where of [...PAGES, ...EXTRA[role], ...cases]) {
    await visit(page, where);
    const seen = await page.evaluate(() => ({ wide: document.documentElement.scrollWidth - innerWidth, broken: document.querySelector('main')?.innerText.match(/Not shown|undefined|NaN|\[object|Invalid Date|Try again/)?.[0], h1: document.querySelectorAll('main h1').length,
      nameless: [...document.querySelectorAll('button, a, input, select, textarea')].filter((x) => x.offsetParent && !(x.textContent.trim() || x.getAttribute('aria-label') || x.labels?.[0]?.innerText.trim() || x.labels?.[0]?.textContent.trim())).map((x) => x.outerHTML.slice(0, 80)) }));
    if (seen.wide > 0) wrong.push(`${where} is ${seen.wide} px too wide`);
    if (seen.broken) wrong.push(`${where} shows "${seen.broken}"`);
    if (seen.h1 !== 1) wrong.push(`${where} has ${seen.h1} main headings`);
    if (seen.nameless.length) wrong.push(`${where} has controls without a name: ${seen.nameless[0]}`);
  }
  check(!wrong.length && !page.problems.length, `all pages as ${role}, ${look.width} px${look.dark ? ', dark' : ''}`, [...wrong, ...page.problems].slice(0, 5).join('; '));
  await page.context().close();
});

// ---- joining and signing in, through the pages ----
const joining = () => part('joining', async () => {
  const page = await open(null);
  const password = newPassword();
  await page.goto(`${t.base}/signup`);
  await page.getByLabel('Company name').fill('Browser Test Ltd');
  await page.getByLabel('Your name').fill('Bo Tester');
  await page.getByLabel('Work email').fill('bo@browser.example');
  await page.getByLabel('Password', { exact: true }).fill('short');
  await page.getByRole('button', { name: 'Request account' }).click();
  check(await page.getByRole('heading', { name: 'Request a company account' }).isVisible(), 'a weak password is stopped in the form');
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Request account' }).click();
  await page.getByRole('heading', { name: 'Request received' }).waitFor();

  const owner = await open('owner');
  await visit(owner, 'customers');
  await owner.getByRole('button', { name: 'Manage Browser Test Ltd' }).click();
  await owner.getByRole('button', { name: 'Open', exact: true }).click();
  await owner.locator('tr', { hasText: 'Browser Test Ltd' }).getByText('Watches by itself').waitFor();
  check(true, 'the owner opens a requested account');

  await page.goto(t.base);
  await page.getByLabel('Email').fill('bo@browser.example');
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('heading', { name: 'Protect your account' }).waitFor();
  await page.getByText('I cannot scan the code').click();
  const secret = (await page.locator('details code').innerText()).replace(/\s/g, '');
  await page.getByLabel('Code from the app').fill(totpAt(secret, totpStep()));
  await page.getByRole('button', { name: 'Finish' }).click();
  await page.getByRole('heading', { name: 'Nothing serious is open' }).waitFor();
  check(await page.getByText('Getting started').isVisible() && !page.problems.filter((p) => !p.includes('401')).length, 'a new customer signs in with two steps and sees what to do first', page.problems.join('; '));

  await page.getByRole('button', { name: 'Add machines' }).click();
  const line = await page.locator('dialog .command').first().inputValue();
  check(line.includes(`${t.base}/collector/windows.ps1`) && line.includes('-RecordMore'), 'the line for Windows');
  await page.locator('dialog').getByRole('button', { name: 'Linux' }).click();
  check((await page.locator('dialog .command').first().inputValue()).includes('/collector/linux.sh'), 'the line for Linux');
  await page.locator('dialog').getByRole('button', { name: 'Close' }).click();

  await page.goto(`${t.base}/app#files`);
  const now = Date.now();
  await page.locator('input[type=file]').setInputFiles({ name: 'auth.log', mimeType: 'text/plain', buffer: Buffer.from(linuxBreakIn(now - 7_200_000, 'uploaded-host').join('\n')) });
  await page.locator('tr', { hasText: 'auth.log' }).getByText('Read', { exact: true }).waitFor({ timeout: 25_000 });
  await page.locator('tr', { hasText: 'auth.log' }).getByRole('link').click();
  await page.getByRole('link', { name: /Password guessed: deploy on uploaded-host/ }).waitFor();
  check(true, 'an uploaded log is read, and its break-in is found');
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByRole('heading', { name: 'Sign in' }).waitFor();
  check(true, 'signing out');
  await page.context().close();
  await owner.context().close();
});

// ---- the work on an incident ----
const working = () => part('working', async () => {
  const page = await open('admin');
  await visit(page, `incident/${world.biggest.id}`);
  check(!(await page.getByText('Same pattern as at two other customers').count()), 'a customer does not see the analysts\u2019 own notes');
  await page.getByRole('button', { name: 'Start working on it' }).click();
  await page.getByText('With Robin Admin').first().waitFor({ state: 'attached' });
  await page.getByRole('checkbox', { name: /Disconnect this machine/ }).check();
  await page.locator('.steps .done').first().waitFor();
  await page.getByLabel('New note').fill('Checked <b>FILES01</b>\nsecond line');
  await page.getByRole('button', { name: 'Add note' }).click();
  await page.getByText('Checked <b>FILES01</b>').waitFor();
  check(true, 'taking an incident on, ticking a step and writing a note');
  await page.getByRole('button', { name: 'Show log entries (41)' }).click();
  await page.locator('.inner summary').nth(1).click();
  check(/TargetUserName=/.test(await page.locator('.inner .events details[open] .raw').innerText()), 'the log entries behind a finding');
  await page.getByRole('button', { name: 'This is normal here' }).first().click();
  await page.getByLabel('Why is it normal?').fill('Test of the pages');
  await page.locator('dialog').getByRole('button', { name: 'Add exception' }).click();
  await page.getByText('Exception added').waitFor();
  await page.getByRole('button', { name: 'Close', exact: true }).click();
  await page.locator('dialog').getByRole('button', { name: 'Close incident' }).click();
  check(await page.locator('dialog').isVisible(), 'closing needs an answer to what it was');
  await page.getByLabel(/Real attack/).check();
  await page.getByLabel('What did you find and do?').fill('Rebuilt the server.');
  await page.locator('dialog').getByRole('button', { name: 'Close incident' }).click();
  await page.getByText('Closed as a real attack.').waitFor();
  await page.getByRole('button', { name: 'Open again' }).click();
  await page.getByText('Opened again.', { exact: false }).last().waitFor();
  check(!page.problems.length, 'closing it and opening it again', page.problems.join('; '));
  await page.emulateMedia({ media: 'print' });
  check(!(await page.locator('.side').isVisible()) && !(await page.getByRole('button', { name: 'Print' }).isVisible()), 'a printed incident has no menu and no buttons');
  await page.context().close();

  const reader = await open('viewer');
  await visit(reader, `incident/${world.biggest.id}`);
  const buttons = await reader.locator('main button').allInnerTexts();
  check(buttons.every((b) => /^(Show|Hide)/.test(b)) && await reader.locator('.steps input').first().isDisabled(), 'a reader has nothing to change things with', buttons.join(', '));
  await reader.context().close();
});

// ---- log entries that attack the person who reads them ----
const HOSTILE = '<img/src=x/onerror=window.hacked=1><script>window.hacked=1</script>"\'><svg/onload=window.hacked=1>';
const hostile = () => part('hostile', async () => {
  const now = Date.now();
  await world.machines.print.send([
    ...Array.from({ length: 30 }, (_, i) => sshFail(now - 60_000 + i * 500, 'shop', HOSTILE, '203.0.113.99', { known: false })), sshOk(now - 1000, 'shop', HOSTILE, '203.0.113.99'),
    win(now, 'shop', 'Security', 4720, { TargetUserName: HOSTILE, SubjectUserName: 'javascript:window.hacked=1' }), win(now, 'shop', 'System', 7045, { ServiceName: HOSTILE, ImagePath: `C:\\Users\\Public\\${HOSTILE}.exe`, AccountName: 'LocalSystem' }),
    access(now, '203.0.113.99', `GET /.env?${HOSTILE.replaceAll('"', '%22')}`, 200),
  ]);
  const page = await open('self');
  let shown = 0;
  await visit(page, 'incidents?status=all');
  const cases = await page.locator('a.case').evaluateAll((all) => all.map((a) => a.hash.slice(1)));
  for (const where of ['overview', 'incidents?status=all', 'search', 'search?q=onerror', 'exceptions', 'report', 'activity', ...cases]) {
    await visit(page, where);
    const more = page.getByRole('button', { name: /^Show log/ }); // each becomes "Hide" once its entries are there
    for (let left = await more.count(); left; left -= 1) { await more.first().click(); await page.waitForFunction((n) => [...document.querySelectorAll('main button')].filter((x) => /^Show log/.test(x.textContent)).length < n, left); }
    await page.evaluate(() => document.querySelectorAll('main details').forEach((d) => { d.open = true; }));
    shown += await page.evaluate(() => (document.querySelector('main').innerText.match(/<img\/src=x\/onerror/g) || []).length);
    const made = await page.evaluate(() => document.querySelectorAll('main img, main script, main [onerror], main [onload], a[href^="javascript"]').length);
    if (made) check(false, `hostile text became part of the page at ${where}`);
  }
  check(shown > 10 && !(await page.evaluate(() => window.hacked)), 'hostile text in logs is shown as text and does nothing', `shown ${shown} times`);
  await page.context().close();
});

// ---- news arrives by itself ----
const news = () => part('news', async () => {
  const page = await open('analyst');
  await visit(page, 'overview');
  const before = Number(await page.locator('nav .n').innerText());
  await world.machines.tea.send(linuxBreakIn(Date.now() - 20 * 60_000, 'mail', '203.0.113.180'));
  await page.locator('#toast.show').waitFor({ timeout: 25_000 });
  const said = await page.locator('#toast').innerText();
  check(/New, critical: Password guessed: deploy on mail/.test(said) && Number(await page.locator('nav .n').innerText()) > before, 'a new incident is announced while the page is open', said);
  await page.getByRole('link', { name: /Password guessed: deploy on mail/ }).first().waitFor();
  check(!page.problems.length, 'and shows up in the list without reloading', page.problems.join('; '));

  // The same sizes as the numbers, for people who cannot see the chart, and a hint on every column.
  await page.locator('.chart .hit').last().hover();
  check(/Critical: \d/.test(await page.locator('.tip').innerText()), 'the chart names its numbers');
  await page.context().close();
});

// "node test/browser.js work" and "node test/browser.js tour" are the two halves, to run side by side.
const only = process.argv[2];
if (only !== 'tour') { await Promise.all([joining(), hostile()]); await Promise.all([working(), news()]); }
const rest = only === 'work' ? [] : [['owner', 0], ['self', 1], ['analyst', 0], ['admin', 0], ['responder', 0], ['viewer', 0], ['self', 0], ['owner', 1], ['analyst', 1], ['admin', 1], ['responder', 1], ['viewer', 1]];
for (let i = 0; i < rest.length; i += 6) await Promise.all(rest.slice(i, i + 6).map(([role, look]) => tour(role, looks[look])));

await browser.close();
await t.stop();
console.log(failed ? `${failed} checks failed` : 'All checks passed');
process.exit(failed ? 1 : 0);
