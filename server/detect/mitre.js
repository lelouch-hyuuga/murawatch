/** MITRE ATT&CK v20 (October 2026), checked on attack.mitre.org on 23 December 2026. Version 19 and later have no "Defense Evasion" any more. */
export const ATTACK_VERSION = 'v20';

export const TECHNIQUES = {
  'T1003.001': ['OS Credential Dumping: LSASS Memory', 'Credential Access'],
  'T1003.002': ['OS Credential Dumping: Security Account Manager', 'Credential Access'],
  'T1003.003': ['OS Credential Dumping: NTDS', 'Credential Access'],
  'T1003.006': ['OS Credential Dumping: DCSync', 'Credential Access'],
  'T1003.008': ['OS Credential Dumping: /etc/passwd and /etc/shadow', 'Credential Access'],
  'T1021': ['Remote Services', 'Lateral Movement'],
  'T1027.010': ['Obfuscated Files or Information: Command Obfuscation', 'Stealth'],
  'T1053.005': ['Scheduled Task/Job: Scheduled Task', 'Persistence'],
  'T1059.001': ['Command and Scripting Interpreter: PowerShell', 'Execution'],
  'T1059.004': ['Command and Scripting Interpreter: Unix Shell', 'Execution'],
  'T1078': ['Valid Accounts', 'Initial Access'],
  'T1087': ['Account Discovery', 'Discovery'],
  'T1098.004': ['Account Manipulation: SSH Authorized Keys', 'Persistence'],
  'T1098.007': ['Account Manipulation: Additional Local or Domain Groups', 'Persistence'],
  'T1105': ['Ingress Tool Transfer', 'Command and Control'],
  'T1110.001': ['Brute Force: Password Guessing', 'Credential Access'],
  'T1110.003': ['Brute Force: Password Spraying', 'Credential Access'],
  'T1136.001': ['Create Account: Local Account', 'Persistence'],
  'T1190': ['Exploit Public-Facing Application', 'Initial Access'],
  'T1204.002': ['User Execution: Malicious File', 'Execution'],
  'T1218': ['System Binary Proxy Execution', 'Stealth'],
  'T1490': ['Inhibit System Recovery', 'Impact'],
  'T1496': ['Resource Hijacking', 'Impact'],
  'T1505.003': ['Server Software Component: Web Shell', 'Persistence'],
  'T1543.003': ['Create or Modify System Process: Windows Service', 'Persistence'],
  'T1547.001': ['Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder', 'Persistence'],
  'T1548.003': ['Abuse Elevation Control Mechanism: Sudo and Sudo Caching', 'Privilege Escalation'],
  'T1552.001': ['Unsecured Credentials: Credentials In Files', 'Credential Access'],
  'T1558.003': ['Steal or Forge Kerberos Tickets: Kerberoasting', 'Credential Access'],
  'T1569.002': ['System Services: Service Execution', 'Execution'],
  'T1595.002': ['Active Scanning: Vulnerability Scanning', 'Reconnaissance'],
  'T1595.003': ['Active Scanning: Wordlist Scanning', 'Reconnaissance'],
  'T1685': ['Disable or Modify Tools', 'Defense Impairment'],
  'T1685.001': ['Disable or Modify Windows Event Log', 'Defense Impairment'],
  'T1685.005': ['Clear Windows Event Logs', 'Defense Impairment'],
  'T1685.006': ['Clear Linux or Mac System Logs', 'Defense Impairment'],
  'T1686': ['Disable or Modify System Firewall', 'Defense Impairment'],
};

/** The steps of an attack in the order they usually happen, in plain words, with ATT&CK's own names. */
export const STAGES = [
  ['scan', 'Scanning', ['Reconnaissance']],
  ['entry', 'Getting in', ['Initial Access']],
  ['run', 'Running code', ['Execution']],
  ['stay', 'Staying in', ['Persistence', 'Privilege Escalation']],
  ['hide', 'Hiding', ['Stealth', 'Defense Impairment']],
  ['passwords', 'Taking passwords', ['Credential Access']],
  ['explore', 'Looking around', ['Discovery']],
  ['spread', 'Spreading', ['Lateral Movement']],
  ['control', 'Remote control', ['Command and Control']],
  ['damage', 'Damage', ['Impact']],
].map(([id, name, tactics]) => ({ id, name, tactics }));

export const stageOf = (technique) => {
  const tactic = TECHNIQUES[technique]?.[1];
  return STAGES.find((s) => s.tactics.includes(tactic))?.id || '';
};
export const techniqueInfo = (id) => (TECHNIQUES[id] ? { id, name: TECHNIQUES[id][0], tactic: TECHNIQUES[id][1], stage: stageOf(id), url: `https://attack.mitre.org/techniques/${id.replace('.', '/')}/` } : null);
