// Runs the real Windows collector on this computer against a server that exists only for the test. Nothing is installed.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startApp, seed, machine } from './helpers.js';

const skip = process.platform !== 'win32' && 'needs Windows';
const script = fileURLToPath(new URL('../collector/windows.ps1', import.meta.url));
const run = (command, env = {}) => new Promise((resolve) => {
  execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-Command', command], { env: { ...process.env, ...env }, maxBuffer: 1e8 },
    (err, out, errors) => resolve({ code: err?.code ?? 0, out, errors }));
});

let t; let s; let folder; let m;
before(async () => {
  if (skip) return;
  t = await startApp();
  s = await seed(t);
  folder = mkdtempSync(path.join(os.tmpdir(), 'watch-collector-'));
  m = await machine(t, s.a.admin, 'THIS-PC', 'windows');
  // What the installer writes, without the parts that need an administrator.
  const r = await run(`Add-Type -AssemblyName System.Security
    [IO.File]::WriteAllBytes("$env:F\\key.dat", [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($env:K), $null, 'LocalMachine'))
    [IO.File]::WriteAllText("$env:F\\settings.json", (ConvertTo-Json @{ server = $env:S; name = 'THIS-PC' }))`, { F: folder, K: m.key, S: t.base });
  assert.equal(r.code, 0, r.errors);
});
after(async () => {
  if (skip) return;
  await t.stop();
  rmSync(folder, { recursive: true, force: true });
});
const once = () => run(`& $env:P -Once -Folder $env:F; exit $LASTEXITCODE`, { P: script, F: folder });
const count = () => t.app.db.get("SELECT COUNT(*) AS n FROM events WHERE origin = (SELECT id FROM sources WHERE name = 'THIS-PC')").n;

test('sends what is there, remembers its place, and does not send it again', { skip }, async () => {
  const first = await once();
  assert.equal(first.code, 0, first.out + first.errors);
  const state = JSON.parse(readFileSync(path.join(folder, 'state.json'), 'utf8'));
  assert.ok(state.System > 0);
  const pc = (await s.a.admin.get('/api/machines')).data.find((x) => x.name === 'THIS-PC');
  assert.ok(pc.seenAt > 0 && pc.version === '1.0');
  assert.ok(pc.state === 'ok' || /Security log could not be read/.test(pc.problem), pc.problem);

  // The same logs again after losing its place: the server knows every entry already.
  const had = count();
  writeFileSync(path.join(folder, 'state.json'), '{ damaged');
  assert.equal((await once()).code, 0);
  assert.ok(count() - had < 25, `${count() - had} entries counted twice`); // a few may truly be new
});

test('a server that is away or refuses is not an error that loses entries', { skip }, async () => {
  const before = readFileSync(path.join(folder, 'state.json'), 'utf8');
  const real = readFileSync(path.join(folder, 'settings.json'), 'utf8');
  writeFileSync(path.join(folder, 'settings.json'), JSON.stringify({ server: 'http://127.0.0.1:9', name: 'x' }));
  const away = await once();
  assert.equal(away.code, 1);
  assert.match(away.out, /Not sent. Answer 0/);
  writeFileSync(path.join(folder, 'settings.json'), JSON.stringify({ server: 'http://example.test', name: 'x' }));
  assert.match((await once()).out, /must start with https/);
  writeFileSync(path.join(folder, 'settings.json'), real);
  assert.equal(readFileSync(path.join(folder, 'state.json'), 'utf8'), before, 'its place is kept');
});

test('reads on from its bookmark, also when that entry was none it looks for', { skip }, async () => {
  const r = await run(`
    . $env:P *> $null
    $log = @{ Name = 'Microsoft-Windows-PowerShell/Operational'; Must = $true; Filters = @('*[System[EventID=4104 and Level=3{0}]]') }
    $mark = @{ Record = [long]-1; Bookmark = $null }
    do { $a = Read-Log $log $mark; $mark = $a.Mark } while ($a.Full)
    $none = Read-Log $log $mark
    # Windows records scripts that look unusual by itself. This one only names a function and does nothing.
    powershell.exe -NoProfile -Command ("'" + 'GetProc' + 'Address' + "' | Out-Null") | Out-Null
    Start-Sleep -Seconds 2
    $byBookmark = Read-Log $log $none.Mark
    $byNumber = Read-Log $log @{ Record = $none.Mark.Record; Bookmark = $null }
    $restarted = Read-Log $log @{ Record = [long]::MaxValue; Bookmark = $null }
    ConvertTo-Json @{ byBookmark = $byBookmark.Entries.Count; byNumber = $byNumber.Entries.Count; same = (($byBookmark.Entries -join '|') -eq ($byNumber.Entries -join '|')); restarted = $restarted.Entries.Count; moved = $byBookmark.Mark.Record -ge $none.Mark.Record; problems = "$($a.Problem)$($none.Problem)$($byBookmark.Problem)" }`, { P: script });
  assert.equal(r.code, 0, r.errors);
  const out = JSON.parse(r.out);
  assert.equal(out.problems, '');
  assert.ok(out.byBookmark >= 1 && out.byBookmark === out.byNumber, r.out);
  assert.ok(out.same && out.moved && out.restarted > 0, r.out);
});

test('unusual signs in an entry do not hide it', { skip }, async () => {
  const r = await run(`
    . $env:P *> $null
    $fake = New-Object psobject -Property @{ LogName = 'Security'; Id = 4625; RecordId = 7; TimeCreated = (Get-Date); MachineName = 'X'; Level = 0 }
    $fake | Add-Member ScriptMethod ToXml { '<Event><EventData><Data Name="TargetUserName">a' + [char]1 + 'b&#x1;c&#x1F;&lt;d&gt;</Data><Data>plain</Data></EventData></Event>' }
    ConvertTo-Json (ConvertTo-Entry $fake) -Compress`, { P: script });
  assert.deepEqual(JSON.parse(r.out).data, { TargetUserName: 'a?b?c?<d>', param1: 'plain' });
});
