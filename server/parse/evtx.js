/**
 * Reads Windows event log files (.evtx) without Windows. The files come from strangers, so nothing in them is
 * trusted: every read is bounds-checked by Buffer, nesting is limited, and a damaged piece is skipped, not fatal.
 * Layout: a 4 KB file header, then 64 KB chunks. Each chunk holds records in Microsoft's "binary XML".
 */
const CHUNK = 65536;
const MAX_DEPTH = 24;
const EPOCH_GAP = 11644473600000n; // milliseconds between 1601 (Windows) and 1970 (Unix)

export const isEvtx = (buf) => buf.length >= 8 && buf.toString('latin1', 0, 7) === 'ElfFile';

const fileTime = (buf, at) => {
  const ms = Number(buf.readBigUInt64LE(at) / 10000n - EPOCH_GAP);
  return Number.isFinite(ms) && ms > 0 && ms < 8.64e15 ? ms : null;
};
const hex = (n, width) => `0x${n.toString(16).padStart(width, '0')}`;
const utf16 = (buf, from, chars) => {
  if (from + chars * 2 > buf.length) throw new RangeError('text runs past the end');
  return buf.toString('utf16le', from, from + chars * 2);
};

function guid(b, at) {
  const h = (from, n) => b.toString('hex', from, from + n);
  return `{${b.readUInt32LE(at).toString(16).padStart(8, '0')}-${b.readUInt16LE(at + 4).toString(16).padStart(4, '0')}-${b.readUInt16LE(at + 6).toString(16).padStart(4, '0')}-${h(at + 8, 2)}-${h(at + 10, 6)}}`;
}

function sid(b) {
  if (b.length < 8) return '';
  const parts = [];
  for (let i = 0; i < b[1] && 8 + i * 4 + 4 <= b.length; i += 1) parts.push(b.readUInt32LE(8 + i * 4));
  return ['S', b[0], b.readUIntBE(2, 6), ...parts].join('-');
}

/** Reads one chunk. Names and templates are shared by the records of a chunk and found by their position in it. */
function chunkReader(chunk) {
  const names = new Map();
  const templates = new Map();

  function nameAt(offset) {
    if (!names.has(offset)) names.set(offset, utf16(chunk, offset + 8, chunk.readUInt16LE(offset + 6)));
    return names.get(offset);
  }
  /** A name is stored in full where it first appears. Returns the name and where reading goes on. */
  function readName(at) {
    const offset = chunk.readUInt32LE(at);
    const next = at + 4;
    return [nameAt(offset), offset === next ? next + 10 + chunk.readUInt16LE(offset + 6) * 2 : next];
  }

  /** Reads tokens into `parent.kids` until the element or fragment ends. A placeholder becomes { slot }. */
  function readContent(at, parent, depth, nested, end) {
    if (depth > MAX_DEPTH) throw new RangeError('nested too deeply');
    let p = at;
    while (p < end) {
      const token = chunk[p];
      const kind = token & 0x3f;
      if (kind === 0x00) return p + 1; // end of fragment
      if (kind === 0x04) return p + 1; // end of element
      if (kind === 0x0f) { p += 4; continue; } // fragment header
      if (kind === 0x01) { // element
        p += nested ? 5 : 7; // token, a dependency number that nested fragments leave out, size
        const node = { attrs: {}, kids: [] };
        [node.name, p] = readName(p);
        if (token & 0x40) {
          const stop = p + 4 + chunk.readUInt32LE(p);
          p += 4;
          while (p < stop && (chunk[p] & 0x3f) === 0x06) {
            let name;
            [name, p] = readName(p + 1);
            const holder = { kids: [] };
            p = readValue(p, holder);
            node.attrs[name] = holder.kids;
          }
          p = stop;
        }
        const closing = chunk[p] & 0x3f;
        if (closing === 0x03) p += 1; // empty element
        else if (closing === 0x02) p = readContent(p + 1, node, depth + 1, nested, end);
        else throw new RangeError('an element that does not close');
        parent.kids.push(node);
        continue;
      }
      if (kind === 0x0c) { p = readTemplate(p, parent, depth, end); continue; }
      const next = readValue(p, parent);
      if (next === p) throw new RangeError(`unknown token ${token}`);
      p = next;
    }
    return p;
  }

  /** Text, a placeholder or a character reference. Returns the same position when the token is none of them. */
  function readValue(p, parent) {
    switch (chunk[p] & 0x3f) {
      case 0x05: { // text: token, type, length
        const n = chunk.readUInt16LE(p + 2);
        parent.kids.push(utf16(chunk, p + 4, n));
        return p + 4 + n * 2;
      }
      case 0x07: { // CDATA
        const n = chunk.readUInt16LE(p + 1);
        parent.kids.push(utf16(chunk, p + 3, n));
        return p + 3 + n * 2;
      }
      case 0x08: // character reference
        parent.kids.push(String.fromCharCode(chunk.readUInt16LE(p + 1)));
        return p + 3;
      case 0x09: { // entity reference
        const [name, next] = readName(p + 1);
        parent.kids.push({ amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }[name] ?? '');
        return next;
      }
      case 0x0d: case 0x0e: // placeholder: number, type
        parent.kids.push({ slot: chunk.readUInt16LE(p + 1) });
        return p + 4;
      default:
        return p;
    }
  }

  function templateAt(offset) {
    if (!templates.has(offset)) {
      templates.set(offset, null); // a template that contains itself finds nothing instead of looping
      const size = chunk.readUInt32LE(offset + 20);
      const root = { kids: [] };
      readContent(offset + 24, root, 0, false, Math.min(chunk.length, offset + 24 + size));
      templates.set(offset, { root, end: offset + 24 + size });
    }
    return templates.get(offset);
  }

  function readTemplate(at, parent, depth, end) {
    const offset = chunk.readUInt32LE(at + 6);
    let p = at + 10;
    const template = templateAt(offset);
    if (!template) throw new RangeError('a template inside itself');
    if (offset === p) p = template.end;
    const count = chunk.readUInt32LE(p);
    p += 4;
    if (count > 4096 || p + count * 4 > end) throw new RangeError('too many values');
    const sizes = Array.from({ length: count }, (_, i) => [chunk.readUInt16LE(p + i * 4), chunk[p + i * 4 + 2]]);
    p += count * 4;
    const values = sizes.map(([size, type]) => {
      const from = p;
      p += size;
      if (p > chunk.length) throw new RangeError('a value runs past the end');
      if (type === 0x21) { // more binary XML
        const inner = { kids: [] };
        readContent(from, inner, depth + 1, true, p);
        return inner.kids;
      }
      if (type === 0x81) { // a list of texts, which Windows shows as one element for each text
        const list = chunk.toString('utf16le', from, from + size).replace(/\0$/, '').split('\0');
        return list.length > 1 ? [{ kids: list, list: true }] : list;
      }
      return [valueText(from, size, type)];
    });
    parent.kids.push(...template.root.kids.map((kid) => fill(kid, values)));
    return p;
  }

  function valueText(at, size, type) {
    if (size === 0) return '';
    const b = chunk.subarray(at, at + size);
    switch (type) {
      case 0x00: return '';
      case 0x01: return b.toString('utf16le').replace(/\0+$/, '');
      case 0x02: return b.toString('latin1').replace(/\0+$/, '');
      case 0x03: return String(b.readInt8());
      case 0x04: return String(b.readUInt8());
      case 0x05: return String(b.readInt16LE());
      case 0x06: return String(b.readUInt16LE());
      case 0x07: return String(b.readInt32LE());
      case 0x08: return String(b.readUInt32LE());
      case 0x09: return String(b.readBigInt64LE());
      case 0x0a: return String(b.readBigUInt64LE());
      case 0x0b: return String(b.readFloatLE());
      case 0x0c: return String(b.readDoubleLE());
      case 0x0d: return b.readInt32LE() ? 'true' : 'false';
      case 0x0f: return guid(b, 0);
      case 0x10: return size === 8 ? hex(b.readBigUInt64LE(), 1) : hex(b.readUInt32LE(), 1);
      case 0x11: { const ms = fileTime(b, 0); return ms === null ? '' : new Date(ms).toISOString(); }
      case 0x12: {
        const n = (i) => String(b.readUInt16LE(i * 2)).padStart(2, '0');
        return `${n(0)}-${n(1)}-${n(3)}T${n(4)}:${n(5)}:${n(6)}Z`;
      }
      case 0x13: return sid(b);
      case 0x14: return hex(b.readUInt32LE(), 1);
      case 0x15: return hex(b.readBigUInt64LE(), 1);
      default: return b.toString('hex', 0, 8192).toUpperCase();
    }
  }

  /** A copy of a template with the values of one record in its placeholders. */
  function fill(node, values) {
    if (typeof node === 'string') return node;
    if ('slot' in node) return { kids: values[node.slot] ?? [] };
    if (node.list) return node;
    return {
      name: node.name,
      attrs: Object.fromEntries(Object.entries(node.attrs).map(([k, kids]) => [k, kids.map((kid) => fill(kid, values))])),
      kids: node.kids.map((kid) => fill(kid, values)),
    };
  }

  return (at, end) => {
    const root = { kids: [] };
    readContent(at, root, 0, false, end);
    return root;
  };
}

const textOf = (kids = []) => kids.map((k) => (typeof k === 'string' ? k : textOf(k.kids))).join('');
/** Elements directly inside a node, looking through filled placeholders, which have no name. */
const elements = (node) => (node?.kids || []).flatMap((k) => (typeof k === 'string' ? [] : k.name ? [k] : elements(k)));
/** The texts of an element filled with a list, or null. */
const listIn = (node) => (node.list ? node.kids : (node.kids || []).map((k) => (typeof k === 'string' ? null : listIn(k))).find(Boolean) || null);
const child = (node, name) => elements(node).find((k) => k.name === name);

/** Turns the XML tree into the same shape the Windows collector sends. */
function toEvent(root, record, written) {
  const event = child(root, 'Event');
  const system = child(event, 'System');
  if (!system) return null;
  const data = {};
  let unnamed = 0;
  const flatten = (node, depth = 0) => {
    for (const el of elements(node)) {
      if (elements(el).length && depth < 4) { flatten(el, depth + 1); continue; }
      const name = el.name === 'Data' ? textOf(el.attrs.Name) : el.name;
      for (const value of name ? [textOf(el.kids)] : listIn(el) || [textOf(el.kids)]) data[name || `param${(unnamed += 1)}`] = value.slice(0, 16384);
    }
  };
  flatten(child(event, 'EventData'));
  flatten(child(event, 'UserData'));
  const created = textOf(child(system, 'TimeCreated')?.attrs.SystemTime);
  return {
    channel: textOf(child(system, 'Channel')?.kids),
    provider: textOf(child(system, 'Provider')?.attrs.Name),
    id: Number(textOf(child(system, 'EventID')?.kids)),
    level: Number(textOf(child(system, 'Level')?.kids) || 0),
    record: Number(textOf(child(system, 'EventRecordID')?.kids)) || record,
    time: Date.parse(created) || written,
    host: textOf(child(system, 'Computer')?.kids),
    data,
  };
}

/** Yields every readable event. `report.damaged` counts the records that could not be read. */
export function* readEvtx(buf, report = { damaged: 0 }) {
  if (!isEvtx(buf)) throw new Error('This is not a Windows event log file.');
  for (let start = 4096; start + 512 <= buf.length; start += CHUNK) {
    const chunk = buf.subarray(start, start + CHUNK);
    if (chunk.toString('latin1', 0, 7) !== 'ElfChnk') continue;
    const read = chunkReader(chunk);
    const free = Math.min(chunk.readUInt32LE(48), chunk.length);
    for (let at = 512; at + 28 <= free;) {
      const size = chunk.readUInt32LE(at + 4);
      if (chunk.readUInt32LE(at) !== 0x2a2a || size < 28 || at + size > chunk.length) { report.damaged += 1; break; }
      try {
        const event = toEvent(read(at + 24, at + size - 4), Number(chunk.readBigUInt64LE(at + 8)), fileTime(chunk, at + 16));
        if (event) yield event; else report.damaged += 1;
      } catch (err) {
        if (!(err instanceof RangeError) && !(err instanceof TypeError)) throw err;
        report.damaged += 1;
      }
      at += size;
    }
  }
}
