import { cleanIp } from './net.js';
import { reconName } from '../detect/commands.js';

const MAX_TEXT = 8192;
const clean = (v) => { const s = String(v ?? '').trim(); return s === '-' || s === 'N/A' ? '' : s.slice(0, MAX_TEXT); };
const SERVICE_ACCOUNT = /^(?:system|local service|network service|anonymous logon|iusr|dwm-\d+|umfd-\d+)$|\$$/i;
const isPerson = (name) => Boolean(name) && !SERVICE_ACCOUNT.test(name);
/** "DOMAIN\\name" becomes the name alone. */
const bare = (v) => clean(v).split('\\').pop();

// Groups whose members can control a machine or the whole domain, by the last part of their SID, which is the same in every language.
const POWER = {
  544: 'Administrators', 512: 'Domain Admins', 519: 'Enterprise Admins', 518: 'Schema Admins', 520: 'Group Policy Creator Owners',
  548: 'Account Operators', 549: 'Server Operators', 551: 'Backup Operators', 555: 'Remote Desktop Users', 580: 'Remote Management Users',
};
const LOGON = { 2: 'at the machine', 3: 'over the network', 7: 'unlocking the screen', 8: 'over the network, unencrypted', 9: 'with other credentials', 10: 'by Remote Desktop', 11: 'at the machine, offline' };
const WHY = {
  '0xc0000064': 'no such account', '0xc000006a': 'wrong password', '0xc0000234': 'account is locked', '0xc0000072': 'account is disabled',
  '0xc0000193': 'account has expired', '0xc0000071': 'password has expired', '0xc000015b': 'not allowed to sign in this way', '0xc000006d': 'wrong name or password',
};
const REPLICATION = /1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c/i;

const SECURITY = {
  4624(d) {
    const type = Number(d.LogonType);
    const user = bare(d.TargetUserName);
    if (!LOGON[type] || !isPerson(user)) return null;
    const ip = cleanIp(d.IpAddress);
    if (type === 3 && !ip) return null;
    return { kind: 'login.ok', user, ip, detail: { how: LOGON[type], domain: clean(d.TargetDomainName), from: clean(d.WorkstationName) } };
  },
  4625(d) {
    const user = bare(d.TargetUserName);
    if (SERVICE_ACCOUNT.test(user)) return null;
    const code = (clean(d.SubStatus) === '0x0' ? clean(d.Status) : clean(d.SubStatus)).toLowerCase();
    return { kind: 'login.failed', user, ip: cleanIp(d.IpAddress), detail: { how: LOGON[Number(d.LogonType)] || '', why: WHY[code] || code, domain: clean(d.TargetDomainName), from: clean(d.WorkstationName) } };
  },
  4771(d) {
    const user = bare(d.TargetUserName);
    return isPerson(user) && clean(d.Status).toLowerCase() === '0x18' ? { kind: 'login.failed', user, ip: cleanIp(d.IpAddress), detail: { how: 'to the domain', why: 'wrong password' } } : null;
  },
  4740: (d) => ({ kind: 'login.lockout', user: bare(d.TargetUserName), detail: { from: clean(d.TargetDomainName) } }),
  4720: (d) => ({ kind: 'user.created', user: bare(d.TargetUserName), detail: { by: bare(d.SubjectUserName) } }),
  4722: (d) => (isPerson(bare(d.TargetUserName)) ? { kind: 'user.enabled', user: bare(d.TargetUserName), detail: { by: bare(d.SubjectUserName) } } : null),
  4726: (d) => ({ kind: 'user.deleted', user: bare(d.TargetUserName), detail: { by: bare(d.SubjectUserName) } }),
  4724: (d) => (isPerson(bare(d.TargetUserName)) ? { kind: 'user.password', user: bare(d.TargetUserName), detail: { by: bare(d.SubjectUserName) } } : null),
  4728: (d) => groupAdd(d),
  4732: (d) => groupAdd(d),
  4756: (d) => groupAdd(d),
  4688: (d) => process({ image: clean(d.NewProcessName), command: clean(d.CommandLine), parent: clean(d.ParentProcessName), user: bare(isPerson(bare(d.TargetUserName)) ? d.TargetUserName : d.SubjectUserName) }),
  4697: (d) => service(clean(d.ServiceName), clean(d.ServiceFileName), clean(d.ServiceAccount), bare(d.SubjectUserName)),
  4698: (d) => task(d),
  4702: (d) => task(d),
  4719: (d) => (isPerson(bare(d.SubjectUserName)) ? { kind: 'audit.changed', user: bare(d.SubjectUserName), detail: {} } : null),
  4769(d) {
    const name = bare(d.ServiceName);
    const weak = ['0x17', '0x18'].includes(clean(d.TicketEncryptionType).toLowerCase());
    if (!weak || !isPerson(name) || /^krbtgt$/i.test(name) || !['', '0x0'].includes(clean(d.Status))) return null;
    return { kind: 'ticket.weak', user: clean(d.TargetUserName).split('@')[0], ip: cleanIp(d.IpAddress), tag: name.toLowerCase(), detail: { service: name } };
  },
  4662(d) {
    const user = bare(d.SubjectUserName);
    return isPerson(user) && REPLICATION.test(clean(d.Properties)) ? { kind: 'directory.copied', user, detail: { domain: clean(d.SubjectDomainName) } } : null;
  },
  1102: (d) => ({ kind: 'log.cleared', user: bare(d.SubjectUserName), detail: { log: 'Security' } }),
};

const SYSTEM = {
  7045: (d) => service(clean(d.ServiceName), clean(d.ImagePath), clean(d.AccountName), ''),
  104: (d) => ({ kind: 'log.cleared', user: bare(d.SubjectUserName), detail: { log: clean(d.Channel) } }),
};

const POWERSHELL = {
  // Windows itself records suspicious scripts, at warning level, even where nobody switched script logging on.
  4104(d, e) {
    const text = clean(d.ScriptBlockText);
    return text ? { kind: 'script', detail: { command: text, file: clean(d.Path), flagged: e.level === 3, block: clean(d.ScriptBlockId) } } : null;
  },
};

const malware = (kind) => (d) => ({
  kind, user: bare(d['Detection User'] || d.User), tag: clean(d['Threat Name']),
  detail: { threat: clean(d['Threat Name']), rank: clean(d['Severity Name']), type: clean(d['Category Name']), path: clean(d.Path).replace(/^(?:file|containerfile):_/, ''), action: clean(d['Action Name']), process: clean(d['Process Name']) },
});
const DEFENDER = {
  1116: malware('malware.found'), 1006: malware('malware.found'),
  1117(d) { return Number(d['Error Code']) > 0 ? malware('malware.stays')(d) : malware('malware.removed')(d); },
  1008: malware('malware.stays'), 1118: malware('malware.stays'), 1119: malware('malware.stays'),
  5001: () => ({ kind: 'protection.off', detail: { what: 'Real-time protection' } }),
  5010: () => ({ kind: 'protection.off', detail: { what: 'Scanning for malware' } }),
  5012: () => ({ kind: 'protection.off', detail: { what: 'Scanning for viruses' } }),
  5007(d) {
    const added = clean(d['New Value']);
    return /\\Exclusions\\(?:Paths|Extensions|Processes)\\/i.test(added) ? { kind: 'protection.exception', detail: { what: added.replace(/^.*\\Exclusions\\/i, '').replace(/\s*=\s*0x0$/i, '') } } : null;
  },
};

const SYSMON = {
  1: (d) => process({ image: clean(d.Image), command: clean(d.CommandLine), parent: clean(d.ParentImage), user: bare(d.User) }),
  10(d) {
    const from = clean(d.SourceImage);
    if (!/\\lsass\.exe$/i.test(clean(d.TargetImage)) || !/^0x(?:1fffff|1f[0-9a-f]{4}|1[04][13][0-9a-f]|1010|1410|1438|143a)$/i.test(clean(d.GrantedAccess))) return null;
    if (/^c:\\(?:windows\\(?:system32|syswow64)\\(?!cmd|rundll32|taskmgr)|program files(?: \(x86\))?\\|programdata\\microsoft\\windows defender\\)/i.test(from)) return null;
    return { kind: 'memory.read', user: bare(d.SourceUser), detail: { image: from, access: clean(d.GrantedAccess) } };
  },
  13(d) {
    return /\\CurrentVersion\\(?:Run|RunOnce|RunServices|Policies\\Explorer\\Run)\\|\\Winlogon\\(?:Shell|Userinit)$/i.test(clean(d.TargetObject))
      ? { kind: 'autorun.added', user: bare(d.User), detail: { place: clean(d.TargetObject), command: clean(d.Details), image: clean(d.Image) } } : null;
  },
};

function groupAdd(d) {
  const rid = clean(d.TargetSid).split('-').pop();
  const member = bare(clean(d.MemberName).replace(/^CN=((?:\\.|[^,\\])+).*$/i, '$1')) || clean(d.MemberSid);
  return { kind: POWER[rid] ? 'admin.added' : 'group.added', user: member, detail: { group: clean(d.TargetUserName) || POWER[rid] || '', by: bare(d.SubjectUserName), full: ['512', '519', '518', '544'].includes(rid) } };
}
function service(name, command, account, by) {
  return name || command ? { kind: 'service.installed', user: by, detail: { service: name, command, account } } : null;
}
function task(d) {
  const xml = clean(d.TaskContent || d.TaskContentNew);
  const part = (tag) => (new RegExp(`<${tag}>([^<]{0,4000})</${tag}>`, 'i').exec(xml)?.[1] || '').replaceAll('&quot;', '"').replaceAll('&gt;', '>').replaceAll('&lt;', '<').replaceAll('&amp;', '&');
  return { kind: 'task.created', user: bare(d.SubjectUserName), detail: { task: clean(d.TaskName), command: `${part('Command')} ${part('Arguments')}`.trim() } };
}
function process({ image, command, parent, user }) {
  const text = command || image;
  return text ? { kind: 'process', user, tag: reconName(text), detail: { command: text, image, parent } } : null;
}

const CHANNELS = {
  Security: SECURITY, System: SYSTEM,
  'Microsoft-Windows-PowerShell/Operational': POWERSHELL,
  'Microsoft-Windows-Windows Defender/Operational': DEFENDER,
  'Microsoft-Windows-Sysmon/Operational': SYSMON,
};

/** Turns a Windows event into the common shape, or null when it says nothing about security. */
export function fromWindows(e) {
  const read = Object.hasOwn(CHANNELS, e.channel) && Object.hasOwn(CHANNELS[e.channel], e.id) && CHANNELS[e.channel][e.id];
  const out = read && read(e.data || {}, e);
  if (!out) return null;
  const lines = Object.entries(e.data || {}).filter(([, v]) => clean(v)).map(([k, v]) => `${k}=${clean(v).slice(0, 2000)}`);
  return {
    user: '', ip: '', tag: '', ...out, at: e.time, host: String(e.host || '').split('.')[0], uid: `${e.time.toString(36)}.${e.channel}:${e.record}`, // the number alone is not enough: Windows starts again at 1 when a log is deleted
    raw: `${e.channel} event ${e.id}\n${lines.join('\n')}`.slice(0, 6000),
  };
}
