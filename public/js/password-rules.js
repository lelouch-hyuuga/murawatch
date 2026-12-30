/**
 * The password rules, in one place. The server enforces them, and the password pages show them while
 * somebody types. The server also refuses the last 5 passwords, which a browser cannot know.
 */
export const LAST_PASSWORDS = 5;

const COMMON = [
  'password', 'passwort', 'passcode', 'passphrase', 'pass', 'welcome', 'administrator', 'admin', 'letmein', 'iloveyou', 'changeme', 'default',
  'login', 'secret', 'master', 'super', 'hello', 'user', 'guest', 'test', 'temp', 'root', 'agent', 'approver', 'access', 'secure', 'security', 'company',
  'monkey', 'dragon', 'football', 'cricket', 'baseball', 'sunshine', 'princess', 'shadow', 'summer', 'winter', 'spring', 'autumn', 'monday', 'friday',
  'january', 'february', 'march', 'april', 'june', 'july', 'august', 'september', 'october', 'november', 'december',
  'srilanka', 'lanka', 'colombo', 'kandy', 'ceylon', 'sinhala', 'verify', 'identity', 'murawatch', 'blueteam', 'analyst', 'responder',
  'qwertyuiop', 'qwerty', 'qwert', 'asdfghjkl', 'asdfgh', 'asdf', 'zxcvbnm', 'zxcvb', 'zxcv', '1qaz', '2wsx', '3edc', 'qazwsx',
].sort((a, b) => b.length - a.length);

const LOOKALIKE = { '@': 'a', 4: 'a', 0: 'o', 1: 'i', '!': 'i', 3: 'e', $: 's', 5: 's', 7: 't' };
const plain = (s) => String(s || '').toLowerCase();
const decoded = (s) => plain(s).replace(/[@401!3$57]/g, (c) => LOOKALIKE[c]); // P@ssw0rd reads as password

/** What is left to guess once years, common words and runs such as 1234, 4321 or aaaa are taken out. */
function unusual(s) {
  let rest = s.replace(/(?:19|20)\d\d/g, '');
  for (const word of COMMON) rest = rest.replaceAll(word, '');
  return [...rest].filter((c, i, all) => i === 0 || Math.abs(c.codePointAt(0) - all[i - 1].codePointAt(0)) > 1).length;
}

function personal({ name, email, company }) {
  const [box = '', domain = ''] = plain(email).split('@');
  const words = (s, least) => plain(s).split(/[^\p{L}\p{N}]+/u).filter((w) => w.length >= least);
  return [...new Set([...words(name, 3), ...words(box, 3), ...words(company, 4), ...words(domain.split('.')[0], 4)])];
}

/** Every rule as { text, ok }, for a password and the person it is for. */
export function passwordRules(password, who = {}) {
  const s = String(password ?? '');
  const both = [plain(s), decoded(s)];
  return [
    { text: 'At least 12 characters', ok: s.length >= 12 && s.length <= 200 },
    { text: 'Capital and small letters', ok: /\p{Lu}/u.test(s) && /\p{Ll}/u.test(s) },
    { text: 'A number', ok: /\p{N}/u.test(s) },
    { text: 'A symbol, such as # or !', ok: /[^\p{L}\p{N}]/u.test(s) },
    { text: 'Without your name, email or company name', ok: s !== '' && !personal(who).some((w) => both.some((b) => b.includes(w))) },
    { text: 'Not a common password or a simple pattern', ok: Math.min(...both.map(unusual)) >= 6 },
  ];
}
