import { $, h, api, avatar, dialog, field, form, icon, toast } from './lib.js';
import { passwordRules, LAST_PASSWORDS } from './password-rules.js';

/** A field for choosing a password, with the rules ticked off while somebody types. `who` returns their name, email and company. */
export function newPassword(label, who) {
  const list = h('ul', { class: 'rules' });
  const box = field(label, { name: 'password', type: 'password', required: true, maxlength: '200', autocomplete: 'new-password' });
  const input = $('input', box);
  const draw = () => {
    const rules = passwordRules(input.value, who());
    list.replaceChildren(...rules.map((r) => h('li', { class: r.ok ? 'on' : '' }, icon(r.ok ? 'check' : 'dot'), h('span', {}, r.text, h('span', { class: 'sr' }, r.ok ? ' (done)' : ' (not yet)')))),
      h('li', {}, icon('dot'), h('span', {}, `Not one of your last ${LAST_PASSWORDS} passwords`)));
    input.setCustomValidity(rules.find((r) => !r.ok)?.text ?? '');
  };
  draw();
  setTimeout(() => (input.form || box).addEventListener('input', draw)); // the name and email may be in the same form
  return h('div', { class: 'stack tight' }, box,
    h('label', { class: 'check' }, h('input', { type: 'checkbox', onchange: (e) => { input.type = e.target.checked ? 'text' : 'password'; } }), h('span', {}, 'Show it')), list);
}

export function accountDialog(me, role) {
  const el = dialog('Your account',
    h('div', { class: 'person' }, avatar(me.name), h('div', { class: 'who' }, h('b', {}, me.name), h('span', {}, me.email), h('span', {}, role))),
    h('h3', {}, 'Change password'),
    form({
      class: 'stack',
      async onsubmit(data) {
        try {
          await api('POST', '/api/account/password', data);
        } catch (err) {
          if (err.status === 423) setTimeout(() => location.replace('/'), 5000);
          throw err;
        }
        el.close();
        toast('Password changed. You are signed out everywhere else.');
      },
    }, field('Current password', { name: 'current', type: 'password', required: true, autocomplete: 'current-password' }),
    newPassword('New password', () => ({ name: me.name, email: me.email, company: me.orgName })),
    h('button', { class: 'wide' }, 'Change password')));
  return el;
}

const IDLE = 60 * 60_000; // the server ends a session after the same time
const NOTICE = 2 * 60_000;
/**
 * Signs out when nobody has been at any of this person's pages for an hour, with a warning first.
 * `inUse` says that the page is busy by itself, such as during a call. `alarm` gets attention from another window.
 * `leaving` runs before signing out.
 */
export function signOutWhenIdle({ inUse = () => false, alarm = () => {}, leaving = () => {} } = {}) {
  let last = Date.now();
  let told = last;
  let notice = null;
  const here = () => { if (!notice) last = Date.now(); }; // the notice itself has to be answered
  for (const type of ['pointerdown', 'pointermove', 'keydown', 'wheel']) addEventListener(type, here, { passive: true, capture: true });
  setInterval(async () => {
    const now = Date.now();
    if (inUse()) last = now;
    const elsewhere = Number(localStorage.getItem('here')) || 0; // another tab of the same person
    if (last > elsewhere) localStorage.setItem('here', String(last)); else last = elsewhere;
    const idle = now - last;
    if (idle >= IDLE) {
      leaving();
      await api('POST', '/api/logout').catch(() => {});
      location.replace('/#idle');
    } else if (idle >= IDLE - NOTICE) {
      alarm();
      if (notice) return;
      notice = dialog('Are you still there?', h('p', {}, 'Nobody has used this page for almost an hour, so you will be signed out in a moment.'), h('button', { class: 'wide', onclick: () => notice.close() }, 'Stay signed in'));
      notice.addEventListener('close', () => { notice = null; last = Date.now(); });
    } else {
      notice?.close();
      if (last > told && now - told > 5 * 60_000) { told = now; api('GET', '/api/session').catch(() => {}); } // reading a page counts too
    }
  }, 15_000);
}

/**
 * Everything one can do for somebody else's account, each with what it does. `actions` holds
 * [icon, title, what it does, button text, what to run, danger], and empty entries are left out.
 */
export function manageDialog(person, role, actions) {
  const el = dialog(person.name,
    h('div', { class: 'person' }, avatar(person.name), h('div', { class: 'who' }, h('b', {}, role), h('span', {}, person.email)), person.lockedAt && lockedChip()),
    h('ul', { class: 'manage' }, actions.filter(Boolean).map(([name, title, says, label, run, danger]) => h('li', {}, icon(name),
      h('div', {}, h('b', {}, title), h('span', {}, says)),
      h('button', { class: danger ? 'danger small' : 'ghost small', onclick: (e) => run(e.currentTarget, el) }, label)))));
  return el;
}

export const lockedChip = () => h('span', { class: 'chip bad' }, icon('lock'), 'Locked');
export const UNLOCK = 'Somebody entered 3 wrong passwords in a row. First make sure that it was them. The password stays the same.';
export const RESET = 'Ends their password now and signs them out. You get a link to send them, and only they see the password they choose.';
export const LINK = 'Send this private link to them so they can choose their password. It works once and lasts 3 days.';
