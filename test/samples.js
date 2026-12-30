// Fills an empty service with made-up companies and simulated attacks, for the demo and the browser test.
import { client, join, enroll, fragment, newPassword, machine, upload } from './helpers.js';
import { access, linuxBreakIn, noise, sshFail, sshOk, win, winFail, winOk, winRun, windowsBreakIn } from './logs.js';

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const DEFENDER = 'Microsoft-Windows-Windows Defender/Operational';
const malware = (at, host, id, threat, path, user) => win(at, host, DEFENDER, id, { 'Threat Name': threat, 'Severity Name': 'Severe', 'Category Name': 'Trojan', Path: `file:_${path}`, 'Detection User': `CORP\\${user}`, 'Action Name': id === 1117 ? 'Quarantine' : 'Not Applicable', 'Error Code': '0x00000000' });

export async function fill(t) {
  const { db } = t.app;
  const now = Date.now();
  const owner = client(t.base);
  await owner.post('/api/setup', { token: fragment(t.app.setupLink()), name: 'Dana Owner', email: 'owner@operator.example', password: newPassword() });
  await enroll(owner);
  const analyst = await join(t, (await owner.post('/api/team', { name: 'Ari Analyst', email: 'analyst@operator.example', role: 'analyst' })).data.link);
  const company = async (name, low, person, managed) => {
    const { data } = await owner.post('/api/customers', { company: name, name: person, email: `it@${low}.example`, managed });
    const admin = await join(t, data.link);
    return { admin, low, id: (await admin.get('/api/me')).data.orgId };
  };
  const [hotel, clinic, tea, print] = [
    await company('Harbour Hotels (sample)', 'hotel', 'Robin Admin', true), await company('Lakeside Clinic (sample)', 'clinic', 'Sam Admin', true),
    await company('Hilltop Tea (sample)', 'tea', 'Noor Admin', true), await company('Corner Print (sample)', 'print', 'Kim Admin', false),
  ];
  const person = async (org, name, role) => join(t, (await org.admin.post('/api/team', { name, email: `${name.split(' ')[0].toLowerCase()}@${org.low}.example`, role })).data.link);
  hotel.responder = await person(hotel, 'Lee Responder', 'responder');
  hotel.viewer = await person(hotel, 'Mika Reader', 'viewer');
  await client(t.base).post('/api/signup', { company: 'Northern Travel (sample)', name: 'Jo Newcomer', email: 'jo@travel.example', password: newPassword(), managed: true });

  const m = {
    files: await machine(t, hotel.admin, 'FILES01', 'windows'), front: await machine(t, hotel.admin, 'FRONTDESK-3', 'windows'), web: await machine(t, hotel.admin, 'web-01', 'linux'),
    clinicPc: await machine(t, clinic.admin, 'RECEPTION-2', 'windows'), clinicSrv: await machine(t, clinic.admin, 'CLINIC-SRV', 'windows'),
    tea: await machine(t, tea.admin, 'mail', 'linux'), teaPc: await machine(t, tea.admin, 'OFFICE-7', 'windows'),
    print: await machine(t, print.admin, 'shop', 'linux'),
  };
  const everyday = (host, user, days) => Array.from({ length: days }, (_, i) => winOk(now - (days - i) * DAY - 2 * HOUR, host, user, '192.168.10.24'));

  // Older things, most of them handled.
  await m.front.send(everyday('FRONTDESK-3', 'reception', 24));
  await m.clinicSrv.send(everyday('CLINIC-SRV', 'itadmin', 24));
  await m.front.send([malware(now - 21 * DAY, 'FRONTDESK-3', 1116, 'Trojan:Win32/Sample.A', 'C:\\Users\\reception\\Downloads\\booking.exe', 'reception'), malware(now - 21 * DAY + MIN, 'FRONTDESK-3', 1117, 'Trojan:Win32/Sample.A', 'C:\\Users\\reception\\Downloads\\booking.exe', 'reception')]);
  await m.clinicSrv.send([win(now - 17 * DAY, 'CLINIC-SRV', 'Security', 4720, { TargetUserName: 'dr.new', SubjectUserName: 'itadmin' }), win(now - 17 * DAY + MIN, 'CLINIC-SRV', 'Security', 4732, { TargetUserName: 'Administrators', TargetSid: 'S-1-5-32-544', MemberName: 'CLINIC-SRV\\dr.new', MemberSid: 'S-1-5-21-9-9-9-1201', SubjectUserName: 'itadmin' })]);
  await m.web.send(linuxBreakIn(now - 13 * DAY, 'web-01', '198.51.100.23'));
  await m.teaPc.send([win(now - 9 * DAY, 'OFFICE-7', DEFENDER, 5001, {}), malware(now - 9 * DAY + 5 * MIN, 'OFFICE-7', 1116, 'HackTool:Win32/Sample.K', 'C:\\Users\\accounts\\Desktop\\keygen.exe', 'accounts')]);
  await m.tea.send(noise(now - 6 * DAY, 'mail', 80));
  await m.clinicSrv.send([win(now - 4 * DAY, 'CLINIC-SRV', 'Security', 1102, { SubjectUserName: 'itadmin' })]);
  await m.print.send([...noise(now - 3 * DAY, 'shop', 70), ...linuxBreakIn(now - 2 * DAY, 'shop', '203.0.113.200').slice(0, 31)]);
  for (const [m1, host, day] of [[m.web, 'web-01', 19], [m.tea, 'mail', 15], [m.web, 'web-01', 8], [m.tea, 'mail', 2]]) await m1.send(Array.from({ length: 45 }, (_, i) => sshFail(now - day * DAY + i * 4000, host, 'root', `192.0.2.${100 + day}`)));

  // What is going on today.
  await m.web.send(noise(now - 7 * HOUR, 'web-01', 60));
  await m.files.send(windowsBreakIn(now - 95 * MIN, 'FILES01', '203.0.113.77'));
  await m.clinicPc.send([winRun(now - 40 * MIN, 'RECEPTION-2', 'reception', 'C:\\Windows\\System32\\cmd.exe', 'cmd.exe /c start invoice', 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE')]);
  await m.clinicSrv.send(Array.from({ length: 30 }, (_, i) => winFail(now - 3 * HOUR + i * 5000, 'CLINIC-SRV', 'itadmin', '192.168.20.15')));
  await m.tea.send([sshOk(now - 5 * HOUR, 'mail', 'root', '203.0.113.45')]);
  await m.print.send([sshOk(now - 30 * MIN, 'shop', 'backup', '203.0.113.200', 'publickey')]);
  const pages = ['/wp-login.php', '/.git/config', '/phpmyadmin/', '/backup.zip', '/admin/', '/old/', '/test.php', '/config.php.bak', '/server-status', '/api/v1/users'];
  await upload(t, hotel.admin, 'booking-site-access.log', [...Array.from({ length: 90 }, (_, i) => access(now - 30 * HOUR + i * 1500, '198.51.100.140', `GET ${pages[i % 10]}${i > 9 ? `?${i}` : ''}`, 404, { agent: 'scanner/1.0' })), access(now - 30 * HOUR + 3 * MIN, '198.51.100.140', 'GET /.env', 200, { size: 812 })].join('\n'), {});

  // Times as if the service had been running all along.
  db.run('UPDATE incidents SET created_at = MIN(last_at + 45000, ?), updated_at = MIN(last_at + 45000, ?) WHERE upload_id IS NULL', now, now);
  db.run('UPDATE alerts SET created_at = MIN(last_at + 45000, ?) WHERE upload_id IS NULL', now);
  db.run('UPDATE orgs SET created_at = ?', now - 26 * DAY);
  db.run('UPDATE sources SET created_at = ?', now - 25 * DAY);

  const close = async (who, incident, verdict, note, take, done) => {
    const opened = db.get('SELECT created_at AS at FROM incidents WHERE id = ?', incident.id).at;
    await who.post(`/api/incidents/${incident.id}/status`, { status: 'working' });
    await who.post(`/api/incidents/${incident.id}/status`, { status: 'closed', verdict, note });
    db.run('UPDATE incidents SET taken_at = ?, closed_at = ?, updated_at = ? WHERE id = ?', opened + take * MIN, opened + done * MIN, opened + done * MIN, incident.id);
    db.run("UPDATE notes SET at = CASE WHEN kind = 'status' AND body LIKE 'Started%' THEN ? ELSE ? END WHERE incident_id = ?", opened + take * MIN, opened + done * MIN, incident.id);
  };
  const all = (await analyst.get('/api/incidents?status=all')).data.items.filter((i) => !i.uploadName);
  const old = all.filter((i) => i.lastAt < now - 3 * DAY);
  const said = {
    [hotel.id]: ['attack', 'The key and password of the account were changed, the extra account was removed, and SSH now takes keys only.'],
    [clinic.id]: ['expected', 'Checked by phone with the clinic. Their IT person did this.'], [tea.id]: ['false', 'Ordinary background noise from the internet. Nobody got in.'],
  };
  for (const [n, i] of old.entries()) await close(analyst, i, i.severity === 1 ? 'false' : said[i.orgId][0], i.severity === 1 ? '' : said[i.orgId][1], 6 + n * 5, 70 + n * 45);

  const biggest = all.find((i) => i.orgId === hotel.id && i.severity === 4 && i.lastAt > now - DAY);
  const phished = all.find((i) => i.orgId === clinic.id && i.lastAt > now - HOUR);
  await analyst.post(`/api/incidents/${phished.id}/status`, { status: 'working' });
  await analyst.post(`/api/incidents/${phished.id}/note`, { body: 'Called reception. They opened an invoice from an email this morning. The computer is off the network now.' });
  await analyst.post(`/api/incidents/${biggest.id}/note`, { body: 'Same pattern as at two other customers last month. Checking whether the address is known.', internal: true });
  await hotel.responder.post(`/api/incidents/${biggest.id}/note`, { body: 'FILES01 is our file server. Nobody was working at that time.' });
  await analyst.post('/api/exceptions', { org: clinic.id, field: 'ip', value: '192.168.20.40', rule: 'guess_inside', reason: 'Vulnerability scanner of the clinic, agreed with their IT', days: 90 });
  await owner.post(`/api/machines/${(await owner.get(`/api/machines?org=${hotel.id}`)).data.find((x) => x.name === 'FILES01').id}/always-on`, { on: true });
  db.run("UPDATE sources SET seen_at = ? WHERE name = 'OFFICE-7'", now - 9 * HOUR);
  await m.clinicSrv.send([], { collector: '1.0', problem: 'The Security log could not be read.' });

  const id = (email) => db.get('SELECT id FROM users WHERE email = ?', email).id;
  return {
    owner, analyst, hotel, clinic, tea, print, machines: m, biggest,
    people: [
      ['owner', 'Owner', 'Runs the service: customers, analysts and everything analysts see', id('owner@operator.example')], ['analyst', 'Analyst', 'Watches over the customers who want that', id('analyst@operator.example')],
      ['admin', 'Customer\u2019s administrator', 'Harbour Hotels, watched by analysts', id('it@hotel.example')], ['responder', 'Customer\u2019s responder', 'Works on incidents, but changes no settings', id('lee@hotel.example')],
      ['viewer', 'Customer\u2019s reader', 'Sees everything of the company and changes nothing', id('mika@hotel.example')], ['self', 'Self-service customer', 'Corner Print, watches by itself', id('it@print.example')],
    ],
  };
}
