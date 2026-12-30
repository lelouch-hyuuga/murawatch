import { isInside, isOutside } from '../parse/net.js';
import { COMMANDS, matchCommand, decodePowerShell } from './commands.js';
import { ATTACK_NAMES } from './web.js';

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
export const LOW = 1;
export const MEDIUM = 2;
export const HIGH = 3;
export const CRITICAL = 4;

/** What to do first. Written for somebody who runs the computers of a small company, most urgent first. */
export const ACTS = {
  isolate_now: 'Disconnect this machine from the network now, but leave it switched on so that the evidence stays.',
  isolate: 'Disconnect this machine from the network, but leave it switched on so that the evidence stays.',
  call_experts: 'Call your incident response contact. This is serious enough that mistakes are costly.',
  protect_backups: 'Take your backups offline, and check that the newest one can be restored.',
  end_session: 'Sign this account out everywhere and change its password from another, clean machine.',
  reset_users: 'Change the passwords of everybody who has used this machine, starting with administrators.',
  reset_domain: 'Plan a reset of all domain passwords, including the krbtgt account twice, with expert help.',
  check_before: 'Look at what happened on this machine in the hours before, using Search.',
  check_after: 'Look at what this account did after it signed in, using Search.',
  check_logins: 'Check who signed in to this machine recently, and from where.',
  check_spread: 'Look for the same account or address on your other machines, using Search.',
  check_address: 'Check where the download came from. Block the address if you do not know it.',
  block_address: 'Block this address in your firewall.',
  ask_user: 'Ask the person whose account it is, by phone or in person, whether they did this.',
  disable_account: 'If nobody asked for this account, disable it. Do not delete it yet, because it is evidence.',
  undo_admin: 'If this was not planned, take the administrator rights away again.',
  two_step: 'Turn on two-step sign-in for remote access, or allow it only through a VPN.',
  close_access: 'If this machine does not need to be reachable from the internet, close the port in your firewall.',
  keys_only: 'Allow SSH sign-in with keys only, and not for root.',
  find_machine: 'Find the machine with this internal address. It may already be under somebody else\u2019s control.',
  scan: 'Run a full antivirus scan on this machine.',
  protection_on: 'Turn the protection back on, and check that it stays on.',
  remove_exception: 'Remove the exception from the antivirus settings if nobody can explain it.',
  firewall_on: 'Turn the firewall back on.',
  remove_autorun: 'Write down what starts by itself, then remove it.',
  check_keys: 'Look through the authorized_keys file and remove keys that nobody recognises.',
  read_decoded: 'Read the unscrambled command shown with the evidence.',
  rebuild: 'Plan to reinstall this machine. Cleaning is rarely certain after an attack like this.',
  change_secrets: 'Change every password and key that was in the file. Treat them as known to strangers.',
  remove_file: 'Remove the file from the web server and block access to files like it.',
  check_web: 'Open the address yourself and see what the server gives back. Some sites answer every address with the same page.',
  update_site: 'Update the website software and its plugins.',
  service_passwords: 'Give the listed service accounts long random passwords, or use managed service accounts.',
  audit_back: 'Set the audit policy back, and check who can change it.',
  check_machine: 'Check that the machine is on and connected, and that the collector on it is still running.',
  no_action: 'No urgent action. This is normal background noise for a machine on the internet.',
};

const GUESSES = ['login.failed', 'login.probe'];
const COMMON_NAMES = /^(?:root|administrator|admin|guest|user|test|ubuntu|postgres|oracle)?$/i;
/** Names that occur on many machines say nothing about whether two alerts belong together. */
export const tellsApart = (user) => Boolean(user) && !COMMON_NAMES.test(user);

const n = (count, word, many = `${word}s`) => `${count} ${count === 1 ? word : many}`;
const by = (e) => (e.user ? ` by ${e.user}` : '');

/**
 * Each rule looks at events of the kinds in `on` and returns nothing, or { key, ... } for an alert.
 * While an alert with the same key is recent, further events are added to it instead of making a new one.
 *
 *   burst     { key, need, within, where, distinct }: alert only once that many events came together
 *   noise     true for attacks that every machine on the internet sees. They get an incident of their own,
 *             so that they never bury something serious
 *   title     the alert's name, from the newest event and the count
 *   say       one sentence for the story of the incident
 */
export const RULES = [
  {
    id: 'guess_worked', on: ['login.ok'], severity: CRITICAL, mitre: ['T1110.001', 'T1078'],
    check(e, ctx) {
      if (!e.ip) return null;
      const where = { kinds: GUESSES, ip: e.ip, host: e.host, since: e.at - HOUR, until: e.at };
      const tries = ctx.count(where, 500);
      if (tries < 5) return null;
      const names = ctx.count({ ...where, distinct: 'user' }, 500);
      // Somebody inside who mistypes their own password looks almost the same, so this is ranked lower.
      const ownMistake = names === 1 && ctx.count({ ...where, user: e.user }, 500) === tries && (isInside(e.ip) || tries < 10);
      return { key: `${e.ip}|${e.host}`, severity: ownMistake ? MEDIUM : CRITICAL, evidence: where, facts: { tries, names } };
    },
    title: (e, f) => (f.severity === MEDIUM ? `${e.user} signed in after ${f.tries} wrong tries` : `Password guessed: ${e.user} on ${e.host}`),
    say: (e, f) => `${e.ip} signed in to ${e.host} as ${e.user} after ${n(f.tries, 'failed try', 'failed tries')}${f.names > 1 ? ` with ${f.names} different names` : ''}.`,
    means: 'The same address failed to sign in several times and then succeeded. Either somebody guessed a password, or a person mistyped their own.',
    act: ['end_session', 'block_address', 'check_after', 'two_step'],
  },
  {
    id: 'guess_inside', on: GUESSES, severity: HIGH, mitre: ['T1110.001'],
    when: (e) => isInside(e.ip),
    burst: { key: (e) => `${e.ip}|${e.host}`, need: 12, within: 10 * MIN, where: (e) => ({ kinds: GUESSES, ip: e.ip, host: e.host }) },
    title: (e) => `Password guessing inside your network, from ${e.ip}`,
    say: (e, f) => `${e.ip}, an address inside the network, failed to sign in to ${e.host} ${f.count} times.`,
    means: 'A machine inside your network is trying passwords on another one. It may be infected, or a program on it has an outdated password.',
    act: ['find_machine', 'check_spread', 'ask_user'],
  },
  {
    id: 'spray_inside', on: GUESSES, severity: HIGH, mitre: ['T1110.003'],
    when: (e) => isInside(e.ip) && e.user,
    burst: { key: (e) => e.ip, need: 6, within: 15 * MIN, distinct: 'user', where: (e) => ({ kinds: GUESSES, ip: e.ip }) },
    title: (e) => `Many accounts tried from ${e.ip}`,
    say: (e, f) => `${e.ip} tried to sign in with ${f.found} or more different names.`,
    means: 'One machine tried the names of many people. Attackers try a few common passwords on everybody, so that no single account is locked.',
    act: ['find_machine', 'check_spread', 'two_step'],
  },
  {
    id: 'guess_internet', on: GUESSES, severity: LOW, mitre: ['T1110.001'], noise: true, quiet: 12 * HOUR,
    when: (e) => isOutside(e.ip),
    burst: { key: (e) => e.host, need: 20, within: 10 * MIN, where: (e) => ({ kinds: GUESSES, host: e.host, outside: true }) },
    title: (e) => `Password guessing from the internet on ${e.host}`,
    say: (e, f) => `Strangers on the internet tried passwords on ${e.host} ${f.count} times. None of these tries worked.`,
    means: 'Automatic programs try common passwords on every machine they can reach. This alert only covers tries that failed. A successful one gets its own alert.',
    act: ['no_action', 'close_access', 'keys_only', 'two_step'],
  },
  {
    id: 'lockouts', on: ['login.lockout'], severity: HIGH, mitre: ['T1110.003'],
    burst: { key: () => 'all', need: 3, within: 15 * MIN, distinct: 'user', where: () => ({ kinds: ['login.lockout'] }) },
    title: (e, f) => `${f.found} accounts locked within minutes`,
    say: (e, f) => `${f.found} or more accounts were locked after wrong passwords, the latest being ${e.user}.`,
    means: 'Several people were locked out at about the same time, which happens when somebody tries passwords on everybody.',
    act: ['find_machine', 'check_logins', 'two_step'],
  },
  {
    id: 'root_password', on: ['login.ok'], severity: MEDIUM, mitre: ['T1078'],
    check: (e) => (isOutside(e.ip) && e.user === 'root' && e.detail.method === 'password' ? { key: `${e.host}|${e.ip}` } : null),
    title: (e) => `root signed in to ${e.host} from the internet with a password`,
    say: (e) => `root signed in to ${e.host} from ${e.ip} with a password.`,
    means: 'The account that can do everything was used from the internet with only a password. Even if it was you, it is one guess away from a break-in.',
    act: ['ask_user', 'keys_only', 'check_after'],
  },
  {
    id: 'new_address', on: ['login.ok'], severity: LOW, mitre: ['T1078'],
    check(e, ctx) {
      if (!ctx.live || !isOutside(e.ip) || !e.user) return null;
      const before = { kinds: ['login.ok'], user: e.user, until: e.at - 1 };
      // Without a week of history every address would be new.
      if (!ctx.count({ ...before, until: e.at - 7 * DAY }, 1) || ctx.count({ ...before, ip: e.ip }, 1)) return null;
      return { key: `${e.user}|${e.ip}` };
    },
    title: (e) => `${e.user} signed in from a new address`,
    say: (e) => `${e.user} signed in to ${e.host} from ${e.ip}, an address this account had not used before.`,
    means: 'This account signed in from somewhere new. That is normal when people travel or change their connection, and it is also how a stolen password shows up.',
    act: ['ask_user', 'check_after'],
  },
  {
    id: 'account_created', on: ['user.created'], severity: MEDIUM, mitre: ['T1136.001'],
    check: (e) => (e.detail.service ? null : { key: `${e.host}|${e.user}`, severity: e.detail.uid === 0 ? CRITICAL : MEDIUM }),
    title: (e) => (e.detail.uid === 0 ? `Second root account created on ${e.host}` : `New account ${e.user} on ${e.host}`),
    say: (e) => `The account ${e.user} was created on ${e.host}${e.detail.by ? ` by ${e.detail.by}` : ''}${e.detail.uid === 0 ? ', with the same rights as root' : ''}.`,
    means: 'A new account was created. Attackers create accounts so that they can come back after you change the stolen password.',
    act: ['ask_user', 'disable_account', 'check_before'],
  },
  {
    id: 'admin_added', on: ['admin.added'], severity: HIGH, mitre: ['T1098.007'],
    check(e, ctx) {
      const fresh = ctx.count({ kinds: ['user.created'], user: e.user, since: e.at - DAY, until: e.at }, 1) > 0;
      return { key: `${e.host}|${e.user}|${e.detail.group}`, severity: e.detail.full ? HIGH : MEDIUM, facts: { fresh } };
    },
    title: (e, f) => (e.detail.full ? `${f.fresh ? 'New account' : 'Account'} ${e.user} was made an administrator` : `${e.user} was given more rights on ${e.host}`),
    say: (e, f) => `${e.user}${f.fresh ? ', an account created less than a day earlier,' : ''} was added to the group \u201c${e.detail.group}\u201d on ${e.host}${e.detail.by ? ` by ${e.detail.by}` : ''}.`,
    means: 'Somebody joined a group that can control the machine or the whole company network.',
    act: ['ask_user', 'undo_admin', 'check_before'],
  },
  {
    id: 'log_cleared', on: ['log.cleared'], severity: HIGH, mitre: ['T1685.005'],
    check: (e) => (e.detail.log && !/^(?:Security|System|Application|.*PowerShell.*|.*Sysmon.*|.*Defender.*|.*TaskScheduler.*|.*TerminalServices.*)$/i.test(e.detail.log) ? null : { key: e.host }),
    title: (e) => `Windows logs deleted on ${e.host}`,
    say: (e) => `The ${e.detail.log || 'Windows'} log on ${e.host} was deleted${by(e)}.`,
    means: 'Somebody deleted the record of what happened on this machine. That is rarely needed and often hides a break-in.',
    act: ['ask_user', 'check_before', 'check_logins'],
  },
  {
    id: 'audit_changed', on: ['audit.changed'], severity: MEDIUM, mitre: ['T1685.001'],
    check: (e) => ({ key: e.host }),
    title: (e) => `What ${e.host} records was changed`,
    say: (e) => `The audit settings of ${e.host} were changed${by(e)}.`,
    means: 'Windows was told to record different things about its own security. Attackers switch recording off before they act.',
    act: ['ask_user', 'audit_back'],
  },
  {
    id: 'malware_found', on: ['malware.found', 'malware.stays'], severity: MEDIUM, mitre: ['T1204.002'],
    check: (e) => ({ key: `${e.host}|${e.tag}`, severity: e.kind === 'malware.stays' || /severe/i.test(e.detail.rank) ? HIGH : MEDIUM }),
    title: (e) => `${e.kind === 'malware.stays' ? 'Malware could not be removed' : 'Malware found'} on ${e.host}`,
    say: (e) => `Microsoft Defender found \u201c${e.detail.threat}\u201d on ${e.host}${e.detail.path ? ` in ${e.detail.path.slice(0, 200)}` : ''}${e.kind === 'malware.stays' ? ' and could not remove it' : ''}.`,
    means: 'The antivirus on this machine recognised a harmful file. Check how it got there, because removing the file does not close the way it came in.',
    act: ['scan', 'ask_user', 'check_before'],
  },
  {
    id: 'protection_off', on: ['protection.off'], severity: HIGH, mitre: ['T1685'],
    check: (e) => ({ key: e.host }),
    title: (e) => `Antivirus switched off on ${e.host}`,
    say: (e) => `${e.detail.what} was switched off on ${e.host}.`,
    means: 'Microsoft Defender stopped protecting this machine. That is expected when another antivirus was just installed, and otherwise a warning sign.',
    act: ['protection_on', 'ask_user', 'check_before'],
  },
  {
    id: 'protection_exception', on: ['protection.exception'], severity: MEDIUM, mitre: ['T1685'],
    check: (e) => ({ key: `${e.host}|${e.detail.what}` }),
    title: (e) => `Antivirus told to ignore something on ${e.host}`,
    say: (e) => `Microsoft Defender on ${e.host} was told to ignore \u201c${e.detail.what.slice(0, 200)}\u201d.`,
    means: 'Files in this place are no longer checked. Some business software asks for that, and attackers do it to hide their tools.',
    act: ['ask_user', 'remove_exception', 'scan'],
  },
  {
    id: 'service_bad', on: ['service.installed'], severity: HIGH, mitre: ['T1543.003'],
    check(e) {
      const text = `${e.detail.service} ${e.detail.command}`;
      const remote = /psexes[v]c/i.test(text);
      const odd = /%comspec%|\bcmd(?:\.exe)?"?\s+\/[cq]\b|powershell|pwsh|mshta|rundll32[^\n]{0,80}\\(?:temp|users)\\|\\(?:windows\\temp|appdata|users\\public|perflogs|\$recycle\.bin)\\|\\\\(?:127\.0\.0\.1|localhost)\\/i.test(e.detail.command) || matchCommand(e.detail.command).length > 0;
      return odd || remote ? { key: `${e.host}|${e.detail.service}`, severity: odd ? HIGH : MEDIUM, mitre: remote ? ['T1569.002'] : undefined, facts: { remote } } : null;
    },
    title: (e, f) => (f.remote ? `${e.host} was controlled from another machine` : `Suspicious service installed on ${e.host}`),
    say: (e, f) => (f.remote ? `The remote control tool PsExec was used on ${e.host}.` : `A service named \u201c${e.detail.service}\u201d that runs \u201c${e.detail.command.slice(0, 200)}\u201d was installed on ${e.host}.`),
    means: 'Services start by themselves and have full rights. Attackers install one to stay on a machine or to control it from another.',
    act: ['ask_user', 'isolate', 'remove_autorun', 'check_spread'],
  },
  {
    id: 'task_bad', on: ['task.created'], severity: HIGH, mitre: ['T1053.005'],
    check(e) {
      const text = e.detail.command;
      const odd = /(?:powershell|pwsh)[^\n]{0,200}\s-(?:e(?:c|nc|ncodedcommand)?|w(?:indowstyle)?\s+h)|mshta|\bregsvr32\b|\\(?:windows\\temp|appdata\\local\\temp|users\\public|perflogs)\\/i.test(text) || matchCommand(text).length > 0;
      return odd ? { key: `${e.host}|${e.detail.task}` } : null;
    },
    title: (e) => `Suspicious scheduled task on ${e.host}`,
    say: (e) => `The task \u201c${e.detail.task}\u201d was set up on ${e.host}${by(e)}. It runs \u201c${e.detail.command.slice(0, 200)}\u201d.`,
    means: 'A program in an unusual place, or a hidden one, was set to run by itself. That keeps an attacker in after a restart.',
    act: ['remove_autorun', 'scan', 'check_before'],
  },
  {
    id: 'autorun_bad', on: ['autorun.added'], severity: MEDIUM, mitre: ['T1547.001'],
    check: (e) => (/powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|\\temp\\|\\users\\public\\|\\perflogs\\/i.test(e.detail.command) ? { key: `${e.host}|${e.detail.place}`, severity: HIGH } : null),
    title: (e) => `Suspicious program starts with ${e.host}`,
    say: (e) => `\u201c${e.detail.command.slice(0, 200)}\u201d was set to start whenever somebody signs in to ${e.host}.`,
    means: 'A script or a program in a temporary folder was set to start with Windows. That keeps an attacker in after a restart.',
    act: ['remove_autorun', 'scan', 'check_before'],
  },
  {
    id: 'memory_read', on: ['memory.read'], severity: HIGH, mitre: ['T1003.001'],
    check: (e) => ({ key: `${e.host}|${e.detail.image}` }),
    title: (e) => `A program read passwords from memory on ${e.host}`,
    say: (e) => `${e.detail.image} opened the part of memory on ${e.host} where Windows keeps passwords.`,
    means: 'An unusual program opened the memory of the process that keeps passwords. Security software does this too, so check which program it is.',
    act: ['isolate', 'scan', 'reset_users', 'check_spread'],
  },
  {
    id: 'service_tickets', on: ['ticket.weak'], severity: HIGH, mitre: ['T1558.003'],
    burst: { key: (e) => e.user, need: 4, within: 15 * MIN, distinct: 'tag', where: (e) => ({ kinds: ['ticket.weak'], user: e.user }) },
    title: (e) => `${e.user} collected tickets for service accounts`,
    say: (e, f) => `${e.user} asked for weakly protected tickets for ${f.found} or more service accounts${e.ip ? ` from ${e.ip}` : ''}.`,
    means: 'Somebody asked the domain for tickets that can be used to crack the passwords of service accounts elsewhere. Those accounts often have wide rights.',
    act: ['ask_user', 'end_session', 'service_passwords', 'check_spread'],
  },
  {
    id: 'directory_copied', on: ['directory.copied'], severity: CRITICAL, mitre: ['T1003.006'],
    check: (e) => ({ key: e.user }),
    title: (e) => `${e.user} copied passwords from the domain`,
    say: (e) => `The account ${e.user} asked ${e.host} for a copy of the domain\u2019s data, including passwords.`,
    means: 'Only domain controllers copy this data from each other. A person\u2019s account doing it means that every password in the domain may be known. Software that synchronises accounts to the cloud also does this from one fixed account.',
    act: ['call_experts', 'end_session', 'reset_domain', 'check_spread'],
  },
  {
    id: 'sudo_denied', on: ['sudo.denied'], severity: MEDIUM, mitre: ['T1548.003'],
    when: (e) => !/password is required/i.test(e.detail.why),
    burst: { key: (e) => `${e.host}|${e.user}`, need: 3, within: 15 * MIN, where: (e) => ({ kinds: ['sudo.denied'], host: e.host, user: e.user }) },
    title: (e) => `${e.user} tried to become root on ${e.host}`,
    say: (e, f) => `${e.user} was refused administrator rights on ${e.host} ${f.count} times.`,
    means: 'An account without the right to do so tried several times to act as root. It may be a colleague who forgot a password, or somebody using their account.',
    act: ['ask_user', 'check_after'],
  },
  {
    id: 'office_ran_code', on: ['process'], severity: HIGH, mitre: ['T1204.002'],
    check: (e) => (/\\(?:winword|excel|powerpnt|outlook|onenote|mspub)\.exe$/i.test(e.detail.parent || '')
      && /\\(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\.exe$/i.test(e.detail.image || '') ? { key: `${e.host}|${e.user}` } : null),
    title: (e) => `A document started a program on ${e.host}`,
    say: (e) => `${e.detail.parent.split('\\').pop()} on ${e.host} started ${e.detail.image.split('\\').pop()}${e.user ? ` for ${e.user}` : ''}.`,
    means: 'An Office document started a command. This is a common way for harmful email attachments to take over a computer.',
    act: ['isolate', 'ask_user', 'scan', 'check_spread'],
  },
  {
    id: 'exploring', on: ['process'], severity: MEDIUM, mitre: ['T1087'],
    when: (e) => e.tag,
    burst: { key: (e) => `${e.host}|${e.user}`, need: 4, within: 15 * MIN, distinct: 'tag', where: (e) => ({ kinds: ['process'], host: e.host, user: e.user, tagged: true }) },
    title: (e) => `Somebody is exploring ${e.host}`,
    say: (e, f) => `${e.user || 'An account'} ran ${f.found} or more different commands on ${e.host} that list accounts, groups and connections.`,
    means: 'These commands show what a machine is connected to and who has rights. Administrators use one or two of them. Attackers run them all right after getting in.',
    act: ['ask_user', 'check_before', 'check_after'],
  },
  ...COMMANDS.map((c) => ({
    id: `cmd_${c.id}`, on: ['process', 'script'], severity: c.severity, mitre: c.mitre.split(' '), command: c,
    check(e) {
      if (!e.matches) e.matches = matchCommand(`${e.detail.command}\n${e.detail.decoded || ''}`).map((m) => m.id);
      return e.matches.includes(c.id) ? { key: `${e.host}|${e.user}` } : null;
    },
    title: (e) => `${c.title} on ${e.host}`,
    say: (e) => `${e.user || 'Somebody'} ran a command on ${e.host}: \u201c${(e.detail.decoded || e.detail.command).replace(/\s+/g, ' ').slice(0, 220)}\u201d.`,
    means: c.means, act: c.act,
  })),
  {
    id: 'web_shell', on: ['web.request'], severity: HIGH, mitre: ['T1505.003'],
    check: (e) => (e.detail.attack === 'shell' && e.detail.status === 200 ? { key: `${e.host}|${e.tag}` } : null),
    title: (e) => `Possible hidden control page on ${e.host || 'the web server'}`,
    say: (e) => `${e.ip} used ${e.tag} on ${e.host || 'the web server'}, a program in a place meant for uploaded files, and the server answered.`,
    means: 'A program answered from a folder meant for pictures or uploads. Attackers hide a page there that lets them run commands on the server.',
    act: ['check_web', 'remove_file', 'block_address', 'update_site'],
  },
  {
    id: 'web_secret', on: ['web.request'], severity: HIGH, mitre: ['T1552.001'],
    check: (e) => (e.detail.attack === 'secret' && e.detail.status === 200 && e.detail.size > 0 ? { key: `${e.host}|${e.tag}` } : null),
    title: (e) => `Secret file handed out by ${e.host || 'the web server'}`,
    say: (e) => `${e.ip} asked ${e.host || 'the web server'} for ${e.tag}, and the server sent ${e.detail.size} bytes.`,
    means: 'The web server gave a stranger a file that usually holds passwords or a copy of the site\u2019s data.',
    act: ['check_web', 'remove_file', 'change_secrets'],
  },
  {
    id: 'web_files', on: ['web.request'], severity: HIGH, mitre: ['T1190'],
    check: (e) => (['files', 'command', 'log4j'].includes(e.detail.attack) && e.detail.status === 200 && e.detail.attack !== 'log4j' ? { key: `${e.host}|${e.ip}` } : null),
    title: (e) => `Web server may have run an attack on ${e.host || 'your site'}`,
    say: (e) => `${e.ip} sent ${ATTACK_NAMES[e.detail.attack]} to ${e.host || 'the web server'}, and the server answered normally.`,
    means: 'An attack on the website got a normal answer instead of an error. The attack may have worked.',
    act: ['check_web', 'block_address', 'update_site', 'check_before'],
  },
  {
    id: 'web_database', on: ['web.request'], severity: MEDIUM, mitre: ['T1190'],
    when: (e) => e.detail.attack === 'database' && [200, 500].includes(e.detail.status),
    burst: { key: (e) => `${e.host}|${e.ip}`, need: 5, within: 15 * MIN, where: (e) => ({ kinds: ['web.request'], ip: e.ip, host: e.host, attack: 'database', answered: true }) },
    title: (e) => `Database attack on ${e.host || 'the website'} from ${e.ip}`,
    say: (e, f) => `${e.ip} sent ${f.count} database attacks to ${e.host || 'the website'} that were not refused.`,
    means: 'Somebody is trying to reach your website\u2019s database through its pages, and the pages answered. Whether it worked cannot be seen in this log.',
    act: ['block_address', 'check_web', 'update_site'],
  },
  {
    id: 'web_guess', on: ['web.request'], severity: MEDIUM, mitre: ['T1110.001'],
    when: (e) => e.detail.login && e.ip,
    burst: { key: (e) => `${e.host}|${e.ip}`, need: 25, within: 5 * MIN, where: (e) => ({ kinds: ['web.request'], ip: e.ip, host: e.host, login: true }) },
    title: (e) => `Password guessing on the website, from ${e.ip}`,
    say: (e, f) => `${e.ip} sent the sign-in form of ${e.host || 'the website'} ${f.count} times.`,
    means: 'One address keeps sending your website\u2019s sign-in form. The log does not show whether a try worked, so check the site\u2019s own list of sign-ins.',
    act: ['block_address', 'check_logins', 'two_step'],
  },
  {
    id: 'web_probe', on: ['web.request'], severity: LOW, mitre: ['T1595.002'], noise: true, quiet: 12 * HOUR,
    when: (e) => e.detail.attack && e.ip,
    burst: { key: (e) => e.host || 'web', need: 10, within: 15 * MIN, where: (e) => ({ kinds: ['web.request'], host: e.host, attacked: true }) },
    title: (e) => `Automatic attacks on ${e.host || 'the website'}`,
    say: (e, f) => `Strangers sent ${f.count} attack attempts to ${e.host || 'the website'}. Attempts that the server answered get an alert of their own.`,
    means: 'Automatic programs try known weaknesses on every website. This is normal noise as long as your software is up to date.',
    act: ['no_action', 'update_site'],
  },
  {
    id: 'web_scan', on: ['web.request'], severity: LOW, mitre: ['T1595.003'], noise: true, quiet: 12 * HOUR,
    when: (e) => [401, 403, 404].includes(e.detail.status) && e.ip,
    burst: { key: (e) => e.host || 'web', need: 40, within: 5 * MIN, distinct: 'tag', where: (e) => ({ kinds: ['web.request'], ip: e.ip, host: e.host, refused: true }) },
    title: (e) => `Search for hidden pages on ${e.host || 'the website'}`,
    say: (e, f) => `${e.ip} asked ${e.host || 'the website'} for ${f.found} or more pages that do not exist or are not public.`,
    means: 'Somebody is trying long lists of addresses to find pages you did not mean to show.',
    act: ['no_action', 'block_address'],
  },
  {
    id: 'machine_silent', on: [], severity: MEDIUM, mitre: [],
    title: (e) => `${e.host} went silent`,
    say: (e) => `${e.host} stopped sending logs.`,
    means: 'This machine is meant to be always on, but its logs stopped. It may be switched off, or somebody stopped the collector.',
    act: ['check_machine', 'check_before'],
  },
];

export const RULE = Object.fromEntries(RULES.map((r) => [r.id, r]));

/** Adds the readable form of a scrambled command before the rules look at it. */
export function prepare(e) {
  if ((e.kind === 'process' || e.kind === 'script') && e.detail.command) {
    const decoded = decodePowerShell(e.detail.command);
    if (decoded) e.detail.decoded = decoded;
  }
  return e;
}
