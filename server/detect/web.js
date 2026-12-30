/** Signs of an attack in a single web request. Patterns are kept simple, so that no request takes long to check. */
const ATTACKS = [
  ['shell', 'a hidden control page', /\/(?:uploads?|files?|images?|img|media|tmp|temp|cache|avatars?)\/[^?\s]{0,160}\.(?:php\d?|phtml|phar|jspx?|aspx?|ashx|cgi)(?:[?/]|$)|[?&](?:cmd|exec|command|shell)=(?:whoami|id\b|uname|cat |ls\b|dir\b|net user|powershell|wget |curl )/i],
  ['log4j', 'a Log4Shell attempt', /\$\{(?:jndi|lower:|upper:|env:|::-)/i],
  ['database', 'a database attack', /\bunion\b[\s\S]{1,40}\bselect\b|\bselect\b[\s\S]{1,120}\bfrom\b[\s\S]{1,40}\binformation_schema\b|['")]\s*(?:or|and)\s+['"(]?\w{1,20}['"]?\s*=\s*['"(]?\w|\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|\bwaitfor\s+delay\b|;\s*drop\s+table\b|\bextractvalue\s*\(|\bxp_cmdshell\b/i],
  ['files', 'an attempt to read system files', /(?:\.\.[\\/]){2,}|\/etc\/(?:passwd|shadow)\b|(?:boot|win)\.ini\b|php:\/\/(?:filter|input)|\bfile:\/\/\//i],
  ['command', 'an attempt to run a command', /[;|&`]\s*(?:wget|curl|bash|sh|nc|python\d?|perl|powershell|cat|id|whoami|uname)\b(?:\s|$|;)|\$\((?:id|whoami|curl|wget|cat)\b|\/bin\/(?:ba)?sh\b/i],
  ['script', 'a script planted in a link', /<script\b|\bon(?:error|load|mouseover|focus)\s*=|javascript:/i],
];
/** Files that hold passwords or a whole site's data, and should never be handed out. */
const SECRET = /\/\.(?:env(?:\.[\w-]{1,20})?|git\/(?:config|head|index)|aws\/credentials|ssh\/|htpasswd|npmrc|docker\/config\.json|svn\/entries)(?:[?]|$)|\/(?:wp-config\.php[.~_-]\w{0,10}|id_rsa|id_ed25519|credentials\.json|database\.yml|web\.config(?:\.bak)?|(?:backup|dump|db|database|site|www)[\w.-]{0,30}\.(?:sql|sql\.gz|zip|tar\.gz|tgz|bak|rar))(?:[?]|$)/i;
const SCANNER = /\b(?:sqlmap|nikto|nuclei|wpscan|dirbuster|gobuster|feroxbuster|ffuf|masscan|zgrab|acunetix|nessus|openvas|w3af|arachni|hydra|havij|netsparker|jaeles|dirsearch)\b/i;

function decode(path) {
  let s = path.slice(0, 4000);
  for (let i = 0; i < 2 && s.includes('%'); i += 1) { // attackers encode twice to slip past filters
    s = s.replace(/%u00([0-9a-f]{2})|%([0-9a-f]{2})/gi, (_, a, b) => String.fromCharCode(parseInt(a || b, 16)));
  }
  return s.replaceAll('+', ' ').replace(/\/\*[^*]{0,80}\*\//g, ' ');
}

/** Names the attack in a request, or returns ''. */
export function webAttack({ path, agent }) {
  const text = decode(path);
  if (SECRET.test(text)) return 'secret';
  const hit = ATTACKS.find(([, , re]) => re.test(text)) || (ATTACKS[1][2].test(agent) && ATTACKS[1]);
  if (hit) return hit[0];
  return SCANNER.test(agent) ? 'scanner' : '';
}

export const ATTACK_NAMES = { ...Object.fromEntries(ATTACKS.map(([id, name]) => [id, name])), secret: 'a request for a secret file', scanner: 'an attack scanner' };

const LOGIN = /\/(?:wp-login\.php|xmlrpc\.php|log-?in|sign-?in|admin(?:istrator)?(?:\/index\.php)?|user\/login|account\/login|auth(?:enticate)?|session|owa\/auth\.owa|remote\/logincheck)(?:[/?]|\.\w{2,5}(?:\?|$)|$)/i;
export const isLoginPage = (path) => LOGIN.test(path.slice(0, 500));
