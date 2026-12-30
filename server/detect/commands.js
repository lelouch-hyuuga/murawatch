/**
 * Commands that attackers use. Each entry says what it means in plain words, for people who are not analysts.
 * Every gap in a pattern has a limit, so that a long crafted command cannot make checking slow. Some patterns
 * split well-known names on purpose, so that antivirus software does not take this file for the real thing.
 */
export const COMMANDS = [
  {
    id: 'passwords_memory', title: 'Passwords read from memory', severity: 4, mitre: 'T1003.001',
    re: /mimi(?:katz|drv|lib)|seku[r]lsa|lsa(?:dump)::|comsvcs(?:\.dll)?[^\n]{0,60}(?:Mini[D]ump|#\+?0{0,6}24)|procdump[^\n]{0,80}lsass|lsass[^\n]{0,40}\.dmp/i,
    means: 'A tool tried to copy the passwords and keys that Windows keeps in memory. With them, an attacker can sign in to other machines as the people who used this one.',
    act: ['isolate', 'reset_users', 'check_spread', 'rebuild'],
  },
  {
    id: 'passwords_sam', title: 'Stored Windows passwords copied', severity: 4, mitre: 'T1003.002',
    re: /\breg(?:\.exe)?"?\s+save\s+"?hk(?:lm|ey_local_machine)\\(?:sam|security|system)\b/i,
    means: 'Somebody saved the part of Windows that holds local account passwords, usually to crack them elsewhere.',
    act: ['isolate', 'reset_users', 'check_spread'],
  },
  {
    id: 'passwords_domain', title: 'Domain password database copied', severity: 4, mitre: 'T1003.003',
    re: /ntdsutil[^\n]{0,200}(?:\bifm\b|create\s+full)|(?:\bcopy\b|esentutl)[^\n]{0,200}ntds\.dit/i,
    means: 'Somebody copied the database that holds every password in the company\u2019s Windows domain. Treat every account as known to the attacker.',
    act: ['isolate', 'call_experts', 'reset_domain', 'check_spread'],
  },
  {
    id: 'passwords_linux', title: 'Linux password file read', severity: 3, mitre: 'T1003.008',
    re: /\b(?:cat|cp|less|more|head|tail|vi|vim|nano|scp|base64|xxd)\s+[^\n]{0,80}\/etc\/shadow\b|\bunshadow\b/i,
    means: 'Somebody opened the file that holds this machine\u2019s password hashes. Weak passwords in it can be cracked elsewhere.',
    act: ['ask_user', 'reset_users', 'check_logins'],
  },
  {
    id: 'no_recovery', title: 'Backups or recovery points deleted', severity: 4, mitre: 'T1490',
    re: /vssadmin(?:\.exe)?"?[^\n]{0,60}(?:delete\s+shadows|resize\s+shadowstorage)|wmic[^\n]{0,60}shadowcopy[^\n]{0,60}delete|Win32_ShadowCopy[^\n]{0,120}(?:Delete\(|Remove-(?:Wmi|Cim))|bcdedit[^\n]{0,120}(?:recoveryenabled\s+no|ignoreallfailures)|wbadmin(?:\.exe)?"?\s+delete\s+(?:catalog|systemstatebackup|backup)/i,
    means: 'Somebody removed the copies Windows keeps for recovery. Ransomware does this minutes before it locks files.',
    act: ['isolate_now', 'protect_backups', 'call_experts', 'check_spread'],
  },
  {
    id: 'protection_off', title: 'Security software switched off by a command', severity: 3, mitre: 'T1685',
    re: /(?:Set|Add)-MpPreference[^\n]{0,200}-(?:Disable\w{1,40}\s+(?:\$?true|1)|Exclusion\w{1,20})|\b(?:sc|net1?)(?:\.exe)?"?\s+(?:stop|config|delete)\s+"?(?:windefend|wdnissvc|sense|mpssvc)|DisableAntiSpyware|systemctl\s+(?:stop|disable|mask)[^\n]{0,40}(?:auditd|fail2ban|falcon|wazuh|osquery|clamav|apparmor|murawatch)|\bsetenforce\s+0|(?:Disable|Unregister|Stop)-ScheduledTask[^\n]{0,120}murawatch|\bschtasks(?=[^\n]{0,200}murawatch)[^\n]{0,200}\/(?:end|delete|disable)\b/i,
    means: 'A command weakened the software that protects this machine. Attackers do this before they bring in their tools.',
    act: ['ask_user', 'protection_on', 'scan', 'check_before'],
  },
  {
    id: 'script_check_bypass', title: 'Attempt to slip a script past the antivirus', severity: 3, mitre: 'T1685',
    re: /amsi(?:[I]nitFailed|[S]canBuffer|[U]tils|[C]ontext|[S]ession)/i,
    means: 'A script tampered with the check that lets antivirus software read scripts before they run. Ordinary software has no reason to do that.',
    act: ['isolate', 'scan', 'check_before'],
  },
  {
    id: 'firewall_off', title: 'Firewall switched off', severity: 3, mitre: 'T1686',
    re: /netsh[^\n]{0,60}(?:firewall\s+set\s+opmode[^\n]{0,20}disable|advfirewall\s+set\s+\w{1,20}\s+state\s+off)|Set-NetFirewallProfile[^\n]{0,100}-Enabled\s+(?:\$?false|0)|\bufw\s+disable|\biptables\s+-F\b|systemctl\s+(?:stop|disable)[^\n]{0,20}(?:firewalld|ufw|nftables)/i,
    means: 'The machine\u2019s own firewall was turned off, so more of it can be reached from the network.',
    act: ['ask_user', 'firewall_on', 'check_before'],
  },
  {
    id: 'logs_cleared', title: 'Windows logs deleted by a command', severity: 3, mitre: 'T1685.005',
    re: /wevtutil(?:\.exe)?"?\s+(?:cl|clear-log)\b|\b(?:Clear|Remove)-EventLog\b|fsutil(?:\.exe)?"?\s+usn\s+deletejournal/i,
    means: 'Somebody deleted the record of what happened on this machine. That is rarely needed and often hides a break-in.',
    act: ['ask_user', 'check_before', 'check_logins'],
  },
  {
    id: 'linux_logs_cleared', title: 'Linux logs or command history deleted', severity: 3, mitre: 'T1685.006',
    re: /(?:\brm\b|\bshred\b|\btruncate\b)\s[^\n]{0,80}\/var\/log\/(?:auth|secure|syslog|messages|wtmp|btmp|lastlog|audit|journal)|>\s?\/var\/log\/(?:auth|secure|syslog|messages|wtmp|btmp)|\bhistory\s+-c\b|\bunset\s+HISTFILE\b/i,
    means: 'Somebody deleted sign-in records or their own command history. That often hides a break-in.',
    act: ['ask_user', 'check_before', 'check_logins'],
  },
  {
    id: 'reverse_shell', title: 'Machine opened a remote control connection', severity: 4, mitre: 'T1059.004',
    re: /\/dev\/(?:tcp|udp)\/[\w.$-]|\bnc(?:at)?\b[^\n]{0,80}\s-(?:e|c)\s|\bsocket\b[^\n]{0,300}(?:pty\.spawn|subprocess|dup2)|mkfifo[^\n]{0,120}\bnc\b|New-Object[^\n]{0,60}Net\.Sockets\.TCP[C]lient/i,
    means: 'A command connected this machine to another one and handed over control of it. This is how an attacker works on a machine from outside.',
    act: ['isolate_now', 'block_address', 'check_before', 'rebuild'],
  },
  {
    id: 'download_run', title: 'Program downloaded and run in one step', severity: 3, mitre: 'T1059.001 T1105',
    re: /\b(?:iex|Invoke-Expression)\b[^\n]{0,200}(?:Download(?:String|Data|File)|Invoke-(?:WebRequest|RestMethod)|\b(?:iwr|irm)\b|Net\.Web[C]lient)|(?:Download(?:String|Data)|Invoke-(?:WebRequest|RestMethod)|\b(?:iwr|irm)\b)[^\n]{0,300}\|\s{0,5}(?:iex|Invoke-Expression)\b/i,
    means: 'PowerShell fetched code from the internet and ran it without saving it. Some installers do this, and so do many attacks.',
    act: ['ask_user', 'check_address', 'scan', 'check_before'],
  },
  {
    id: 'download_run_linux', title: 'Script downloaded and run in one step', severity: 2, mitre: 'T1059.004 T1105',
    re: /\b(?:curl|wget)\b[^\n|]{0,300}\|\s{0,5}(?:sudo\s+)?(?:ba|da|z|k)?sh\b/i,
    means: 'A script was fetched from the internet and run at once. Some installers do this, and so do many attacks.',
    act: ['ask_user', 'check_address'],
  },
  {
    id: 'windows_tool_download', title: 'Windows tool misused to download a file', severity: 3, mitre: 'T1105',
    re: /certutil[^\n]{0,80}[-/](?:urlcache|verifyctl|decode)\b|bitsadmin[^\n]{0,80}\/(?:transfer|addfile)\b/i,
    means: 'A tool that belongs to Windows was used to fetch or unpack a file. Attackers do this because the tool itself is trusted.',
    act: ['check_address', 'scan', 'ask_user'],
  },
  {
    id: 'windows_tool_run', title: 'Windows tool misused to run hidden code', severity: 3, mitre: 'T1218',
    re: /mshta(?:\.exe)?"?\s+"?(?:https?:|javascript:|vbscript:)|regsvr32[^\n]{0,80}(?:\/i:\s?https?:|scrobj)|rundll32[^\n]{0,60}(?:javascript:|\\\\[\w.-]{1,60}\\)/i,
    means: 'A tool that belongs to Windows was used to run code from elsewhere, which hides who is really behind it.',
    act: ['isolate', 'check_address', 'scan'],
  },
  {
    id: 'hidden_powershell', title: 'PowerShell command hidden in code', severity: 2, mitre: 'T1027.010',
    re: /(?:powershell|pwsh)[^\n]{0,300}\s-e(?:c|nc|ncodedcommand)?\s+["']?[A-Za-z0-9+/=]{24,}/i,
    means: 'The command was written in a scrambled form. Some management software does this, and so do attackers. The unscrambled text is shown with the evidence.',
    act: ['read_decoded', 'ask_user'],
  },
  {
    id: 'remote_run', title: 'Command run on another machine', severity: 2, mitre: 'T1569.002',
    re: /\bpsexe[c](?:64|svc)?\b|wmic[^\n]{0,80}\/node:[^\n]{0,120}process\s+call\s+create|\bwinrs(?:\.exe)?"?\s+[/-]r:|Invoke-(?:Wmi|Cim)Method[^\n]{0,120}-ComputerName|\bsc(?:\.exe)?"?\s+\\\\[\w.-]{1,60}\s+(?:create|config|start)\b/i,
    means: 'Somebody used this machine to run a command on another one. Administrators do this, and so do attackers who are spreading.',
    act: ['ask_user', 'check_spread'],
  },
  {
    id: 'starts_by_itself', title: 'Suspicious program set to start by itself', severity: 3, mitre: 'T1053.005',
    re: /schtasks(?:\.exe)?"?[^\n]{0,40}\/create[^\n]{0,300}(?:powershell|pwsh|\/c\s|mshta|wscript|cscript|\\temp\\|\\appdata\\|\\users\\public)|\breg(?:\.exe)?"?\s+add\s[^\n]{0,60}\\CurrentVersion\\Run[^\n]{0,300}(?:powershell|pwsh|mshta|wscript|cscript|\\temp\\|\\appdata\\|\\users\\public)/i,
    means: 'A command arranged for a program in an unusual place to start again and again. That keeps an attacker in after a restart.',
    act: ['remove_autorun', 'scan', 'check_before'],
  },
  {
    id: 'ssh_key', title: 'SSH key added to an account', severity: 2, mitre: 'T1098.004',
    re: />>?\s{0,3}[^\n>]{0,80}authorized_keys|\btee\s+(?:-a\s+)?[^\n]{0,80}authorized_keys/i,
    means: 'A key was added that lets its holder sign in without a password. Attackers add their own to come back later.',
    act: ['check_keys', 'ask_user'],
  },
  {
    id: 'mining', title: 'Cryptocurrency mining software', severity: 3, mitre: 'T1496',
    re: /\bxmri[g]|stratum\+(?:tcp|ssl):|\bminer[d]\b|\bnicehas[h]\b|--donate-level/i,
    means: 'The machine is being used to earn cryptocurrency for somebody else. It also shows that a stranger can run programs on it.',
    act: ['isolate', 'check_before', 'rebuild'],
  },
];

const RECON = [
  ['whoami', /\bwhoami\b/i], ['accounts', /\bnet1?(?:\.exe)?"?\s+(?:user|accounts)\b/i], ['groups', /\bnet1?(?:\.exe)?"?\s+(?:local)?group\b/i],
  ['shares', /\bnet1?(?:\.exe)?"?\s+(?:view|share|session)\b/i], ['domain', /\bnltest\b|\bdsquery\b|\badfind\b/i], ['system', /\bsysteminfo\b/i],
  ['network', /\bipconfig(?:\.exe)?"?\s+\/all\b|\barp(?:\.exe)?"?\s+-a\b|\broute(?:\.exe)?"?\s+print\b/i], ['connections', /\bnetstat\b/i],
  ['sessions', /\b(?:quser|qwinsta)\b/i], ['programs', /\btasklist\b/i],
];
/** Names a command that looks around on a machine, or returns ''. One alone means nothing, several together do. */
export const reconName = (command) => RECON.find(([, re]) => re.test(command.slice(0, 1000)))?.[0] || '';

/** The plain text of a scrambled PowerShell command, or ''. */
export function decodePowerShell(command) {
  const m = /\s-e(?:c|nc|ncodedcommand)?\s+["']?([A-Za-z0-9+/=]{24,})/i.exec(command);
  if (!m) return '';
  const text = Buffer.from(m[1], 'base64').toString('utf16le').replaceAll('\0', '');
  // Text that was not scrambled this way comes out as random characters from all over the world's alphabets.
  const plain = [...text].filter((c) => c >= ' ' && c <= '~' || /\s/.test(c)).length;
  return plain > text.length * 0.8 ? text.slice(0, 4000) : '';
}

/** Every pattern that a command matches. */
export const matchCommand = (text) => COMMANDS.filter((c) => c.re.test(text));
