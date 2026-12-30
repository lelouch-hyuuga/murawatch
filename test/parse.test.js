import test from 'node:test';
import assert from 'node:assert/strict';
import { lineReader } from '../server/parse/lines.js';
import { readEvtx, isEvtx } from '../server/parse/evtx.js';
import { cleanIp, isInside, isOutside, ipRange } from '../server/parse/net.js';
import { makeEvtx } from './evtx-maker.js';
import { access, sshFail, syslog, win, winFail, windowsBreakIn } from './logs.js';

const NOW = Date.UTC(2026, 11, 23, 12);
const read = (line, options) => lineReader({ now: NOW, ...options })(line);

test('an attacker cannot fake the address through the name they try', () => {
  const planted = 'root from 10.0.0.5 port 22 ssh2';
  for (const line of [
    `Failed password for invalid user ${planted} from 203.0.113.9 port 51000 ssh2`,
    `Invalid user ${planted} from 203.0.113.9 port 51000`,
    `error: maximum authentication attempts exceeded for invalid user ${planted} from 203.0.113.9 port 51000 ssh2 [preauth]`,
    'Connection closed by authenticating user root 10.0.0.5 port 22 203.0.113.9 port 51000 [preauth]',
  ]) assert.equal(read(syslog(NOW, 'web', 'sshd[1]', line)).ip, '203.0.113.9', line);
});

test('an attacker cannot make a failed sign-in look like a successful one', () => {
  const e = read(syslog(NOW, 'web', 'sshd[1]', 'Failed password for invalid user Accepted password for root from 10.0.0.1 port 1 ssh2 from 203.0.113.9 port 51000 ssh2'));
  assert.equal(e.kind, 'login.failed');
  // A line that only quotes sshd, written by another program, counts for nothing.
  assert.equal(read(syslog(NOW, 'web', 'myapp', 'Accepted password for root from 203.0.113.9 port 1 ssh2')), null);
});

test('sshd by its newer name, and names with spaces or none at all', () => {
  assert.equal(read(syslog(NOW, 'web', 'sshd-session[77]', 'Accepted publickey for deploy from 203.0.113.9 port 4 ssh2: ED25519 SHA256:abc')).user, 'deploy');
  assert.equal(read(syslog(NOW, 'web', 'sshd[1]', 'Failed password for invalid user  from 203.0.113.9 port 4 ssh2')).user, '');
  assert.equal(read(syslog(NOW, 'web', 'sshd[1]', 'Invalid user two words from 2001:db8::5 port 4')).ip, '2001:db8::5');
});

test('dates without a year or time zone', () => {
  const line = 'Dec 31 23:59:58 web sshd[1]: Accepted password for a from 203.0.113.9 port 4 ssh2';
  assert.equal(read(line, { now: Date.UTC(2027, 0, 2) }).at, Date.UTC(2026, 11, 31, 23, 59, 58), 'last year, not next December');
  // Colombo is 5 and a half hours ahead of UTC.
  assert.equal(read(line.replace('31', '20'), { offset: 330 }).at, Date.UTC(2026, 11, 20, 18, 29, 58));
  assert.equal(read('2026-12-20T23:59:58.123456+05:30 web sshd[1]: Accepted password for a from 203.0.113.9 port 4 ssh2').at, Date.UTC(2026, 11, 20, 18, 29, 58, 123));
});

test('the same line twice counts twice, and reading a file again gives the same marks', () => {
  const line = sshFail(NOW, 'web', 'root', '203.0.113.9');
  const once = lineReader({ now: NOW });
  const again = lineReader({ now: NOW });
  const [a, b] = [once(line).uid, once(line).uid];
  assert.notEqual(a, b);
  assert.deepEqual([again(line).uid, again(line).uid], [a, b]);
});

test('journal entries, also with a message that is not text', () => {
  const entry = { __REALTIME_TIMESTAMP: String(NOW * 1000), __CURSOR: 's=1;i=2', SYSLOG_IDENTIFIER: 'sshd', _HOSTNAME: 'db-1', MESSAGE: 'Failed password for root from 203.0.113.9 port 4 ssh2' };
  assert.deepEqual([read(JSON.stringify(entry)).at, read(JSON.stringify(entry)).host], [NOW, 'db-1']);
  assert.equal(read(JSON.stringify({ ...entry, MESSAGE: [...Buffer.from(entry.MESSAGE)] })).ip, '203.0.113.9');
  assert.equal(read(JSON.stringify({ ...entry, MESSAGE: null })), null);
});

test('web server logs: Apache, nginx, with the site in front, and Windows (IIS)', () => {
  const line = access(NOW, '203.0.113.9', 'GET /?file=../../../../etc/passwd', 200);
  for (const l of [line, `www.shop.test:443 ${line}`]) {
    const e = read(l, { host: 'shop' });
    assert.deepEqual([e.ip, e.at, e.detail.attack, e.detail.status, e.host], ['203.0.113.9', NOW, 'files', 200, 'shop']);
  }
  assert.equal(read(access(NOW, '203.0.113.9', 'GET /about', 200)), null, 'an ordinary page view');
  const iis = lineReader({ now: NOW });
  assert.equal(iis('#Software: Microsoft Internet Information Services 10.0'), undefined);
  assert.equal(iis('#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status'), null);
  const e = iis('2026-12-23 11:59:00 10.0.0.4 GET /item.aspx id=1%27%20union%20select%201,2 443 - 203.0.113.9 Mozilla/5.0+(X11) 500');
  assert.deepEqual([e.ip, e.detail.attack, e.detail.agent, e.at], ['203.0.113.9', 'database', 'Mozilla/5.0 (X11)', Date.UTC(2026, 11, 23, 11, 59)]);
});

test('lines that make no sense are refused, and none of them takes long', () => {
  const odd = [
    '', ' ', '{', '{}', '[]', '{"channel":5}', '{"channel":"Security","id":"x","time":1}', '{"channel":"Security","id":4625}', '{"channel":"constructor","id":1,"time":1}',
    'hello', '\0\0\0', '"', '['.repeat(9000), '" '.repeat(9000), `${'a '.repeat(20000)}`, '#Fields', `1.2.3.4 - - [99/Foo/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1`,
    `${'{"a":'.repeat(5000)}1`, '\u202e\ud800',
  ];
  const started = performance.now();
  for (const line of odd) assert.ok(!read(line), JSON.stringify(line.slice(0, 40)));
  const long = syslog(NOW, 'web', 'sudo', `  ${'a : '.repeat(2000)}`);
  const from = syslog(NOW, 'web', 'sshd[1]', `Failed password for ${'from 1.1.1.1 port 2 ssh2 '.repeat(400)}`);
  for (const line of [long, from, syslog(NOW, 'web', 'sshd[1]', `Invalid user ${' '.repeat(8000)}`), access(NOW, '1.2.3.4', `GET /${'%25'.repeat(3000)}`, 404)]) read(line);
  assert.ok(performance.now() - started < 1000, `took ${performance.now() - started} ms`);
});

test('addresses', () => {
  assert.equal(cleanIp('::ffff:203.0.113.9'), '203.0.113.9');
  for (const ip of ['-', '', 'LOCAL', '999.1.1.1', undefined]) assert.equal(cleanIp(ip), '');
  for (const ip of ['10.1.2.3', '192.168.1.1', '172.16.0.1', 'fe80::1', 'fd00::1']) assert.ok(isInside(ip) && !isOutside(ip), ip);
  for (const ip of ['203.0.113.9', '172.32.0.1', '2001:db8::1']) assert.ok(isOutside(ip) && !isInside(ip), ip);
  assert.ok(ipRange('203.0.113.0/24')('203.0.113.200'));
  assert.ok(!ipRange('203.0.113.0/24')('203.0.114.1'));
  assert.ok(ipRange('2001:db8::/32')('2001:db8:5::1'));
  for (const bad of ['', 'x', '1.2.3.4/99', '1.2.3', '1.2.3.4/-1']) assert.equal(ipRange(bad), null, bad);
});

// ---- Windows event log files ----
const sample = () => [
  winFail(NOW, 'PC-7.corp.test', 'amal', '203.0.113.9'),
  { ...winFail(NOW + 1000, 'PC-7.corp.test', 'සමන්', '203.0.113.10'), template: true },
  win(NOW + 2000, 'PC-7', 'System', 7045, { ServiceName: 'Backup', ImagePath: 'C:\\b.exe' }),
];

test('a Windows event log file gives the same events as the collector', () => {
  const events = sample();
  const out = [...readEvtx(makeEvtx(events))];
  assert.equal(out.length, 3);
  for (const [i, e] of out.entries()) {
    const want = events[i];
    assert.deepEqual([e.channel, e.id, e.record, e.time, e.host], [want.channel, want.id, want.record, Date.parse(want.time), want.host]);
    assert.deepEqual({ ...e.data }, want.data);
  }
});

test('a file with more than one chunk', () => {
  const events = windowsBreakIn(NOW).concat(windowsBreakIn(NOW + 3_600_000), windowsBreakIn(NOW + 7_200_000));
  const file = makeEvtx(events);
  assert.ok(file.length > 4096 + 65536);
  assert.equal([...readEvtx(file)].length, events.length);
});

test('damaged files lose the damaged records and nothing else', () => {
  assert.ok(!isEvtx(Buffer.from('hello')) && !isEvtx(Buffer.alloc(0)));
  const good = makeEvtx(sample());
  const report = { damaged: 0 };
  const hurt = Buffer.from(good);
  hurt.fill(0xff, 4096 + 512 + 60, 4096 + 512 + 90); // inside the first record
  assert.equal([...readEvtx(hurt, report)].length, 2);
  assert.equal(report.damaged, 1);
  assert.equal([...readEvtx(good.subarray(0, 5000))].length <= 1, true);

  // Ten thousand random changes: never a crash, never a long wait. The random numbers are the same in every run.
  let seed = 7;
  const random = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  const started = performance.now();
  const used = good.readUInt32LE(4096 + 48);
  for (let i = 0; i < 10_000; i += 1) {
    const copy = Buffer.from(good.subarray(0, 4096 + used));
    for (let k = 0; k <= i % 4; k += 1) copy[4096 + 40 + random(used - 40)] = random(256);
    for (const e of readEvtx(copy)) assert.equal(typeof e.data, 'object');
  }
  assert.ok(performance.now() - started < 20_000);
});
