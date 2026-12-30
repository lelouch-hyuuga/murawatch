/** Writes small Windows event log files, so that tests need no logs from a real machine. */
const CHUNK = 65536;
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const wide = (s) => Buffer.from(s, 'utf16le');
const fileTime = (ms) => u64((BigInt(ms) + 11644473600000n) * 10000n);

/** Collects bytes and knows where in the chunk they will be, because names point to their own place. */
class Writer {
  constructor(at) { this.start = at; this.parts = []; this.size = 0; }
  get at() { return this.start + this.size; }
  add(...bufs) { for (const b of bufs) { this.parts.push(b); this.size += b.length; } return this; }
  bytes() { return Buffer.concat(this.parts); }
  name(s) { return this.add(u32(this.at + 4), u32(0), u16(0), u16(s.length), wide(s), u16(0)); }
  /** `kids` writes what is inside. An attribute or text is a string, or a number for the placeholder of that value. */
  element(name, attrs, kids) {
    const list = Object.entries(attrs);
    this.add(Buffer.from([list.length ? 0x41 : 0x01]), u16(0xffff), u32(0)).name(name);
    if (list.length) {
      const inner = new Writer(this.at + 4);
      for (const [key, value] of list) inner.add(Buffer.from([0x06])).name(key).text(value);
      this.add(u32(inner.size), inner.bytes());
    }
    this.add(Buffer.from([0x02]));
    kids?.(this);
    return this.add(Buffer.from([0x04]));
  }
  text(value) {
    return typeof value === 'number' ? this.add(Buffer.from([0x0d]), u16(value), Buffer.from([0x01])) : this.add(Buffer.from([0x05, 0x01]), u16(value.length), wide(value));
  }
}
const HEAD = Buffer.from([0x0f, 0x01, 0x01, 0x00]);

function eventXml(w, e, put) {
  w.element('Event', {}, () => {
    w.element('System', {}, () => {
      w.element('Provider', { Name: e.provider || 'Test' });
      w.element('EventID', {}, () => w.text(put(String(e.id), u16(e.id), 0x06)));
      w.element('Level', {}, () => w.text(String(e.level || 0)));
      w.element('TimeCreated', { SystemTime: put(new Date(e.time).toISOString(), fileTime(e.time), 0x11) });
      w.element('EventRecordID', {}, () => w.text(String(e.record)));
      w.element('Channel', {}, () => w.text(e.channel));
      w.element('Computer', {}, () => w.text(put(e.host, wide(e.host), 0x01)));
    });
    w.element('EventData', {}, () => {
      for (const [name, value] of Object.entries(e.data)) w.element('Data', name.startsWith('param') ? {} : { Name: name }, () => w.text(put(value, wide(value), 0x01)));
    });
  });
}

function recordBytes(e, at) {
  const w = new Writer(at + 24).add(HEAD);
  if (e.template) {
    const values = [];
    w.add(Buffer.from([0x0c, 0x01]), u32(1), u32(w.at + 10));
    const body = new Writer(w.at + 24).add(HEAD);
    eventXml(body, e, (_, bytes, type) => values.push([bytes, type]) - 1);
    body.add(Buffer.from([0x00]));
    w.add(u32(0), Buffer.alloc(16), u32(body.size), body.bytes(), u32(values.length));
    for (const [bytes, type] of values) w.add(u16(bytes.length), Buffer.from([type, 0]));
    for (const [bytes] of values) w.add(bytes);
  } else {
    eventXml(w, e, (plain) => plain);
    w.add(Buffer.from([0x00]));
  }
  const size = 24 + w.size + 4;
  return Buffer.concat([u32(0x2a2a), u32(size), u64(e.record), fileTime(e.time), w.bytes(), u32(size)]);
}

/** Takes events in the shape the collector sends. `template: true` on an event stores it the way Windows usually does. */
export function makeEvtx(events) {
  const chunks = [];
  let body = [];
  let used = 512;
  const finish = () => {
    const chunk = Buffer.alloc(CHUNK);
    chunk.write('ElfChnk\0', 'latin1');
    chunk.writeUInt32LE(used, 48);
    Buffer.concat(body).copy(chunk, 512);
    chunks.push(chunk);
    body = [];
    used = 512;
  };
  for (const event of events) {
    const e = { ...event, time: typeof event.time === 'number' ? event.time : Date.parse(event.time) };
    let bytes = recordBytes(e, used);
    if (used + bytes.length > CHUNK) { finish(); bytes = recordBytes(e, used); }
    body.push(bytes);
    used += bytes.length;
  }
  if (body.length) finish();
  const head = Buffer.alloc(4096);
  head.write('ElfFile\0', 'latin1');
  return Buffer.concat([head, ...chunks]);
}
