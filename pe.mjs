// Minimal read-only parser for Windows x64 PE images.
export function readPE(buffer) {
  function need(offset, length) {
    if (!Number.isSafeInteger(offset) || offset < 0 || length < 0 || offset + length > buffer.length)
      throw new Error('Truncated PE image');
  }
  need(0, 64);
  if (buffer.toString('ascii', 0, 2) !== 'MZ') throw new Error('Not a PE image');
  const header = buffer.readUInt32LE(60);
  need(header, 24);
  if (buffer.readUInt32LE(header) !== 0x4550 || buffer.readUInt16LE(header + 4) !== 0x8664)
    throw new Error('Expected Windows x64 PE');
  const count = buffer.readUInt16LE(header + 6);
  const optSize = buffer.readUInt16LE(header + 20);
  const opt = header + 24;
  need(opt, optSize);
  if (optSize < 144 || buffer.readUInt16LE(opt) !== 0x20b) throw new Error('Invalid PE32+ header');
  const base = buffer.readBigUInt64LE(opt + 24);
  if (base > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Unsupported image base');
  const imageBase = Number(base);
  const table = opt + optSize;
  need(table, count * 40);
  const sections = [];
  for (let i = 0; i < count; i++) {
    const p = table + i * 40;
    const name = buffer.toString('ascii', p, p + 8).replace(/\0.*$/, '');
    const rva = buffer.readUInt32LE(p + 12);
    const size = Math.min(buffer.readUInt32LE(p + 8), buffer.readUInt32LE(p + 16));
    const offset = buffer.readUInt32LE(p + 20);
    need(offset, size);
    sections.push({name, rva, offset, size, executable: !!(buffer.readUInt32LE(p + 36) & 0x20000000)});
  }
  const section = name => {
    const s = sections.find(s => s.name === name && s.size);
    if (!s) throw new Error('Missing section ' + name);
    return s;
  };
  function at(rva, n = 1) {
    const s = sections.find(s => rva >= s.rva && rva + n <= s.rva + s.size);
    if (!s) throw new Error('Unmapped RVA ' + rva.toString(16));
    return s.offset + rva - s.rva;
  }
  const exceptionRva = buffer.readUInt32LE(opt + 136);
  const exceptionSize = buffer.readUInt32LE(opt + 140);
  function functionRange(rva) {
    if (!exceptionSize || exceptionSize % 12) return null;
    const offset = at(exceptionRva, exceptionSize);
    let lo = 0, hi = exceptionSize / 12;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (buffer.readUInt32LE(offset + mid * 12) <= rva) lo = mid + 1;
      else hi = mid;
    }
    if (!lo) return null;
    let p = offset + (lo - 1) * 12;
    let start = buffer.readUInt32LE(p), end = buffer.readUInt32LE(p + 4);
    if (rva < start || rva >= end) return null;
    const seen = new Set();
    while (true) {
      const unwind = buffer.readUInt32LE(p + 8);
      if (seen.has(unwind)) throw new Error('Cyclic unwind data');
      seen.add(unwind);
      const u = at(unwind, 4);
      if ((buffer[u] >>> 3) !== 4) break;
      p = at(unwind + 4 + ((buffer[u + 2] + 1) & ~1) * 2, 12);
      start = buffer.readUInt32LE(p);
      end = buffer.readUInt32LE(p + 4);
    }
    return {start, end};
  }
  return {buffer, imageBase, sections, section, at, functionRange};
}

export function findText(pe, label) {
  const s = pe.section('.rdata');
  const bytes = pe.buffer.subarray(s.offset, s.offset + s.size);
  const needle = Buffer.from(label);
  const found = [];
  for (let p = bytes.indexOf(needle); p !== -1; p = bytes.indexOf(needle, p + 1))
    found.push(s.rva + p);
  return found;
}

export function references(pe, targets) {
  const s = pe.section('.text');
  const code = pe.buffer.subarray(s.offset, s.offset + s.size);
  const matches = [];
  for (let i = 0; i + 7 <= code.length; i++) {
    if ((code[i] !== 0x48 && code[i] !== 0x4c) ||
        (code[i + 1] !== 0x8d && code[i + 1] !== 0x8b) ||
        (code[i + 2] & 0xc7) !== 5) continue;
    const rva = s.rva + i;
    const target = rva + 7 + code.readInt32LE(i + 3);
    if (targets.has(target)) matches.push({rva, target});
  }
  return matches;
}
