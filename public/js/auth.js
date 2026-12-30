import { $, h, svg, api, brand, NAME, OPERATOR, field, form, tick } from './lib.js';
import { newPassword } from './account.js';

const root = $('#root');
const token = location.hash.slice(1);
const home = () => location.replace('/app');
const codeField = (label) => field(label, { name: 'code', class: 'code', required: true, inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '[0-9 ]{6,7}', maxlength: '7' });

/** What this is for, in one picture: an attack goes step by step, and the earlier it is seen, the better. */
const STEPS = ['Scanning', 'Getting in', 'Staying in', 'Taking passwords', 'Looking around', 'Spreading', 'Damage'];
const path = () => h('ol', { class: 'path', 'aria-label': 'An attack goes step by step. Here it is caught while getting in.' },
  STEPS.map((name, i) => h('li', { class: i < 1 ? 'seen' : i === 1 ? 'seen caught' : '' }, name, i === 1 && h('em', {}, 'seen here, stopped here'))));

const page = (...kids) => {
  document.title = `${kids[0].textContent} | ${NAME}`;
  root.replaceChildren(h('div', { class: 'gate' }, h('header', { class: 'gate-art' }, brand('Attacks found in your logs'), path()), h('main', { class: 'gate-form' }, ...kids)));
};

/** Draws the QR code as one SVG path; the secret never leaves this page. */
const qrImage = (rows) => svg('svg', { viewBox: `-4 -4 ${rows.length + 8} ${rows.length + 8}`, class: 'qr', role: 'img', 'aria-label': 'QR code for your authenticator app' },
  svg('path', { d: rows.flatMap((row, y) => [...row].map((on, x) => (on === '1' ? `M${x} ${y}h1v1h-1z` : ''))).join('') }));

async function twoStep() {
  const { secret, qr, email } = await api('POST', '/api/two-step/start');
  page(h('h1', {}, 'Protect your account'),
    h('p', {}, 'Signing in needs your password and a code from an authenticator app, such as Google Authenticator or Microsoft Authenticator.'),
    h('ol', { class: 'plainlist' }, h('li', {}, 'Install an authenticator app on your phone.'), h('li', {}, 'In the app, add an account and scan this code.'), h('li', {}, 'Enter the 6-digit code the app shows.')),
    qrImage(qr),
    h('details', {}, h('summary', {}, 'I cannot scan the code'), h('p', {}, `Add an account by hand for ${email} with this key: `), h('code', {}, secret.match(/.{4}/g).join(' '))),
    form({ class: 'stack', async onsubmit(data) { await api('POST', '/api/two-step/confirm', data); home(); } }, codeField('Code from the app'), h('button', { class: 'wide' }, 'Finish')));
}

/** What comes after a right password, or a right password and code. */
async function next(r, login) {
  if (r.renew) await choosePassword(r.renew, 'The password rules are stricter now, so choose a new password to continue.');
  else if (r.enroll) await twoStep();
  else if (r.needCode) askCode(login);
  else home();
}

function askCode(login) {
  page(h('h1', {}, 'Enter your code'), h('p', {}, 'Open your authenticator app and enter the 6-digit code for this account.'),
    form({ class: 'stack', async onsubmit(data) { await next(await api('POST', '/api/login', { ...login, ...data }), login); } }, codeField('Code from the app'), h('button', { class: 'wide' }, 'Sign in')),
    h('p', { class: 'muted' }, 'Lost your phone? Ask an administrator in your company to reset your two-step sign-in.'));
  $('input[name=code]').focus();
}

async function choosePassword(link, why) {
  const who = await api('POST', '/api/password/info', { token: link });
  page(h('h1', {}, 'Choose your password'), why && h('p', { class: 'note' }, why), h('p', {}, `For ${who.name}, ${who.email}`), form({
    class: 'stack',
    async onsubmit(data) {
      await api('POST', '/api/password', { ...data, token: link });
      if (location.pathname === '/') location.reload(); else location.replace('/');
    },
  }, h('input', { type: 'email', name: 'email', value: who.email, autocomplete: 'username', hidden: true }), newPassword('New password', () => who), h('button', { class: 'wide' }, 'Save password')));
}

/** The name, email and company typed so far in the form on this page. */
const typed = () => Object.fromEntries(new FormData($('form') || undefined));

const views = {
  async '/'() {
    const { role, enroll } = await api('GET', '/api/session');
    if (role) { home(); return; }
    if (enroll) { await twoStep(); return; }
    page(h('h1', {}, 'Sign in'), token === 'idle' && h('p', { class: 'note' }, 'You were signed out because nobody used the page for an hour.'), form({
      class: 'stack',
      async onsubmit(data) { await next(await api('POST', '/api/login', data), data); },
    }, field('Email', { name: 'email', type: 'email', required: true, autocomplete: 'username' }),
    field('Password', { name: 'password', type: 'password', required: true, autocomplete: 'current-password' }),
    h('button', { class: 'wide' }, 'Sign in')),
    h('p', { class: 'aside-links' }, 'New company? ', h('a', { href: '/signup' }, 'Request an account')));
  },
  '/signup'() {
    page(h('h1', {}, 'Request a company account'), h('p', {}, 'We look at each request before the account opens.'), form({
      class: 'stack',
      async onsubmit(data) {
        await api('POST', '/api/signup', data);
        page(h('h1', {}, 'Request received'), h('p', {}, 'If this address is new to us, you can sign in as soon as your company is approved. If you already have an account, sign in with your present password.'), h('p', {}, h('a', { href: '/' }, 'Go to sign in')));
      },
    }, field('Company name', { name: 'company', required: true, autocomplete: 'organization' }), field('Your name', { name: 'name', required: true, autocomplete: 'name' }),
    field('Work email', { name: 'email', type: 'email', required: true, autocomplete: 'username' }), newPassword('Password', typed),
    tick('managed', `${OPERATOR} should watch for us`, false, `Their analysts then see your logs and incidents. Without this, only your own people do. You can change it at any time.`),
    h('button', { class: 'wide' }, 'Request account')),
    h('p', { class: 'aside-links' }, h('a', { href: '/' }, 'I already have an account')));
  },
  async '/setup'() {
    const { needed } = await api('GET', '/api/setup');
    if (!needed) { page(h('h1', {}, 'Setup is finished'), h('p', {}, h('a', { href: '/' }, 'Go to sign in'))); return; }
    page(h('h1', {}, 'Create the owner account'), h('p', {}, `This account runs ${NAME}: it adds customers and analysts. It sees the logs of a customer only if that customer wants to be watched.`), form({
      class: 'stack',
      async onsubmit(data) { await api('POST', '/api/setup', { ...data, token }); location.replace('/'); },
    }, field('Your name', { name: 'name', required: true, autocomplete: 'name' }), field('Email', { name: 'email', type: 'email', required: true, autocomplete: 'username' }),
    newPassword('Password', typed), h('button', { class: 'wide' }, 'Create owner account')));
  },
  '/set-password': () => choosePassword(token),
};

Promise.resolve().then(views[location.pathname]).catch((err) => page(h('h1', {}, 'This page cannot be opened'), h('p', {}, err.message), h('p', {}, h('a', { href: '/' }, 'Go to sign in'))));
