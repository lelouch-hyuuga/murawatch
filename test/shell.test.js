// Checks the structure of the Linux collector where there is no Linux to run it on: quotes, brackets, and that every
// if, loop, case and block ends where it should. It says nothing about whether the commands do the right thing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const ENDS = { fi: 'if', done: 'do', esac: 'case', '}': '{' };
const STARTS_COMMAND = new Set(['if', 'then', 'elif', 'else', 'while', 'until', 'do', '{', '!']);

/** Reads shell commands from `i` to the closing bracket, or to the end. Returns where it stopped. */
function read(s, i = 0, inner = false, seen = { calls: new Set(), made: [] }) {
  const open = [];
  const line = () => s.slice(0, i).split('\n').length;
  const fail = (why) => { throw new Error(`line ${line()}: ${why}`); };
  const find = (what, from) => { const at = s.indexOf(what, from); return at < 0 ? fail(`no ${what} to end this`) : at; };
  let first = true; // the next word is a command
  let docs = [];

  function dollar() { // at a "$"
    if (s.startsWith('$((', i)) {
      let deep = 0;
      for (i += 1; ;) {
        if (i >= s.length) fail('$(( is never closed');
        if (s[i] === '$') { dollar(); continue; }
        if (s[i] === '(') deep += 1; else if (s[i] === ')') deep -= 1;
        i += 1;
        if (!deep) return;
      }
    }
    if (s[i + 1] === '(') { i = read(s, i + 2, true, seen) + 1; return; }
    if (s[i + 1] === '{') { i = find('}', i) + 1; return; }
    i += 1;
  }
  function quoted() { // at a double quote
    i += 1;
    while (s[i] !== '"') {
      if (i >= s.length) fail('a double quote is not closed');
      if (s[i] === '\\') i += 2; else if (s[i] === '$') dollar(); else i += 1;
    }
    i += 1;
  }
  function word() {
    const from = i;
    while (i < s.length && !/[\s;&|()<>]/.test(s[i])) {
      if (s[i] === "'") i = find("'", i + 1) + 1;
      else if (s[i] === '"') quoted();
      else if (s[i] === '$') dollar();
      else if (s[i] === '\\') i += 2;
      else i += 1;
    }
    return s.slice(from, i);
  }
  function pattern() { // of a case, up to its ")"
    for (;;) {
      while (/\s/.test(s[i])) i += 1;
      if (s.startsWith('esac', i)) return;
      if (s[i] === '#') { i = find('\n', i); continue; }
      while (s[i] !== ')') { if (s[i] === '\n' || i >= s.length) fail('a case pattern without its bracket'); if (s[i] === '|' || s[i] === ' ') i += 1; else word(); }
      i += 1;
      return;
    }
  }

  while (i < s.length) {
    const c = s[i];
    if (c === '\n') {
      i += 1;
      for (const end of docs) i = find(`\n${end}\n`, i - 1) + end.length + 2;
      docs = [];
      first = true;
    } else if (c === '\\' && s[i + 1] === '\n') i += 2;
    else if (/\s/.test(c)) i += 1;
    else if (c === '#') { while (i < s.length && s[i] !== '\n') i += 1; } else if (s.startsWith(';;', i)) {
      if (open.at(-1) !== 'case') fail(';; outside a case');
      i += 2;
      pattern();
      first = true;
    } else if (s.startsWith('<<', i)) { i += 2; while (s[i] === ' ') i += 1; docs.push(word()); } else if (c === '<' || c === '>') { i += 1; if (s[i] === '&' || s[i] === '>') i += 1; } else if (/[;&|]/.test(c)) { i += 1; first = true; } else if (c === ')') {
      if (!inner) fail('a bracket that nothing opened');
      break;
    } else if (c === '(') fail('a bracket out of place');
    else {
      const w = word();
      if (s.startsWith('()', i)) { i += 2; first = true; seen.made.push(w); continue; }
      if (!first) continue;
      if (!/^\w+=/.test(w)) seen.calls.add(w);
      first = STARTS_COMMAND.has(w) || /^\w+=/.test(w);
      if (w === 'if' || w === 'do' || w === '{') open.push(w);
      else if (w === 'case') {
        while (s[i] === ' ') i += 1;
        word();
        while (s[i] === ' ') i += 1;
        if (word() !== 'in') fail('case without in');
        open.push('case');
        pattern();
        first = true;
      } else if (Object.hasOwn(ENDS, w)) { const was = open.pop(); if (was !== ENDS[w]) fail(`${w} ends ${was || 'nothing'}`); } else if (w === 'then' && open.at(-1) !== 'if') fail('then without if');
    }
  }
  if (open.length) fail(`${open.at(-1)} is never ended`);
  if (inner && s[i] !== ')') fail('$( is never closed');
  return i;
}

const script = readFileSync(new URL('../collector/linux.sh', import.meta.url), 'utf8').replaceAll('\r', '');

test('this check notices mistakes', () => {
  read('if a; then b "$(c "d")"; fi\ncase $x in a | b) c ;; *) d ;; esac\n');
  for (const bad of ['if a; then b', 'echo "a', "echo 'a", 'case x in a) b ;; ', 'a; done', '{ a; ', 'x=$(a', 'if a; then b; done', 'a )']) assert.throws(() => read(`${bad}\n`), bad);
});

test('the Linux collector is put together correctly', () => {
  const seen = { calls: new Set(), made: [] };
  read(script, 0, false, seen);
  assert.equal(new Set(seen.made).size, seen.made.length, 'no function is made twice');
  const words = 'if then else elif fi while until do done for case esac { } ! : [ .'.split(' ');
  const programs = `cat chmod chown cksum command continue break cp curl cut echo exit export fail getent grep gzip head id install journalctl mktemp mv printf read return rm runuser sed set shift sleep stat
    systemctl tail tr trap umask uname userdel useradd usermod wait wc`.split(/\s+/);
  assert.deepEqual([...seen.calls].filter((c) => !words.includes(c) && !programs.includes(c) && !seen.made.includes(c)), [], 'every command is a known program or a function of the script');
  assert.deepEqual(seen.made.filter((f) => !seen.calls.has(f)), [], 'every function is used');
  assert.ok(!/[^\x00-\x7f]/.test(script), 'plain letters only');
  assert.ok(!/\[\[|<<<|\bfunction |\blocal |\$'|&>|\bsource /.test(script), 'nothing that only bash understands');
});
