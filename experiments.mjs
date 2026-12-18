// Locate the desktop Settings jump table and change only its Experiments entry.
// Does not change account, subscription, or Phoenix access checks.
import { readPE, findText, references } from './pe.mjs';
const names = ['DESKTOP_EXPERIMENTS', 'Build Overrides', 'Developer Options'];
const maxPanels = 256;

function matches(buf, pos, ...bytes) {
  return pos >= 0 && bytes.every((value, j) => buf[pos + j] === value);
}

function decodeSwitch(code, pos, rva) {
  if (pos < 0 || pos + 17 > code.length || (code[pos] & 0xfb) !== 0x48 ||
      code[pos + 1] !== 0x8d || (code[pos + 2] & 0xc7) !== 5) return null;
  const reg = (((code[pos] >> 2) & 1) << 3) | ((code[pos + 2] >> 3) & 7);
  const rex = code[pos + 7], modrm = code[pos + 9], sib = code[pos + 10];
  const dest = (((rex >> 2) & 1) << 3) | ((modrm >> 3) & 7);
  const index = (((rex >> 1) & 1) << 3) | ((sib >> 3) & 7);
  if (reg === index || reg === dest || [reg, dest, index].includes(4) || (reg & 7) === 5) return null;
  if (!matches(code, pos + 7, 0x48 | ((dest >> 3) << 2) | ((index >> 3) << 1) | (reg >> 3),
      0x63, 4 | ((dest & 7) << 3), 0x80 | ((index & 7) << 3) | (reg & 7))) return null;
  const op = code[pos + 12];
  if (op !== 1 && op !== 3) return null;
  const [source, target] = op === 1 ? [reg, dest] : [dest, reg];
  const jump = dest < 8 ? [0xff, 0xe0 | dest] : [0x41, 0xff, 0xe0 | (dest & 7)];
  if (!matches(code, pos + 11, 0x48 | ((source >> 3) << 2) | (target >> 3),
      op, 0xc0 | ((source & 7) << 3) | (target & 7), ...jump)) return null;
  return {table: rva + pos + 7 + code.readInt32LE(pos + 3), end: rva + pos + 14 + jump.length, index, reg, dest};
}
function tableTargets(pe, table, min, max, count) {
  const s = pe.sections.find(s => !s.executable && table >= s.rva && table < s.rva + s.size);
  if (!s) return [];
  const targets = [];
  for (let i = 0; i < count && table + (i + 1) * 4 <= s.rva + s.size; i++) {
    const target = table + pe.buffer.readInt32LE(pe.at(table + i * 4, 4));
    if (target < min || target >= max) break;
    targets.push(target);
  }
  return targets;
}
function visibility(code, pos, rva) {
  const sw = decodeSwitch(code, pos, rva);
  if (!sw || [sw.index, sw.reg, sw.dest].includes(0)) return null;
  const extended = sw.index >= 8 ? 1 : 0, idx = sw.index & 7;
  const cmp = pos - 5, lea = cmp - 3 - 2 * extended;
  if (lea >= 4 && cmp >= 0) {
    const op = code[lea + extended + 1];
    const first = -code.readInt8(lea + extended + 2);
    const count = code[cmp + 2] + 1;
    const known = matches(code, lea - 2, 0xb0, 1) ||
      matches(code, lea - 4, 0x40, 0x0f, 0xb6) || matches(code, lea - 4, 0x0f, 0xb6);
    if (known && (!extended || (code[lea] === 0x44 && code[cmp - 1] === 0x41)) &&
        code[lea + extended] === 0x8d && (op & 0xf8) === (0x40 | (idx << 3)) &&
        (op & 7) !== 4 && first >= 0 && count <= 128 &&
        matches(code, cmp, 0x83, 0xf8 | idx, count - 1, 0x77))
      return {...sw, first, count, start: rva + lea - 2, split: false};
  }
  if (pos >= 49 && sw.index === 1) {
    const other = decodeSwitch(code, pos - 31, rva);
    const count = code[pos - 3] + 1, first = -code.readInt8(pos - 6);
    if (first > 0 && count <= 128 && other?.table === sw.table + count * 4 &&
        matches(code, pos - 49, 0xf6, 0xc2, 1, 0x74, 0x1f) &&
        matches(code, pos - 13, 0x44, 0x0f, 0xb6, 0xc9, 0x41, 0x8d, 0x49) &&
        matches(code, pos - 5, 0x83, 0xf9, count - 1, 0x77))
      return {...sw, first, count, start: rva + pos - 13, split: true};
  }
  return null;
}

export function planExperiments(buffer) {
  const pe = readPE(buffer), text = pe.section('.text');
  const code = buffer.subarray(text.offset, text.offset + text.size), rva = text.rva;
  const labels = names.map(name => new Set(findText(pe, name)));
  if (labels.some(s => !s.size)) throw new Error('Unsupported Settings layout: required labels missing');
  const refs = references(pe, new Set(labels.flatMap(s => [...s])));
  const titleTables = [], seen = new Set();
  for (const ref of refs.filter(ref => labels[0].has(ref.target))) {
    const fn = pe.functionRange(ref.rva);
    if (!fn || seen.has(fn.start)) continue;
    seen.add(fn.start);
    const inside = refs.filter(ref => ref.rva >= fn.start && ref.rva + 7 <= fn.end);
    const groups = labels.map(label => inside.filter(ref => label.has(ref.target)));
    if (groups.some(g => !g.length)) continue;
    const firstRef = Math.min(...inside.map(ref => ref.rva));
    for (let pc = Math.max(fn.start, rva); pc < firstRef; pc++) {
      const sw = decodeSwitch(code, pc - rva, rva);
      if (!sw || sw.end > firstRef) continue;
      const targets = tableTargets(pe, sw.table, sw.end, fn.end, maxPanels);
      const indices = groups.map(group => {
        const values = new Set(group.map(ref => {
          const target = Math.max(...targets.filter(t => t <= ref.rva));
          const i = targets.indexOf(target);
          return i === targets.lastIndexOf(target) ? i : -1;
        }));
        return values.size === 1 ? [...values][0] : -1;
      });
      if (indices.every(i => i >= 0) && new Set(indices).size === names.length)
        titleTables.push({table: sw.table, indices});
    }
  }
  if (titleTables.length !== 1) throw new Error('Could not identify a unique Settings title table');
  const title = titleTables[0];
  const adjacent = new Set();
  for (let i = Math.max(...title.indices) + 1; i <= maxPanels; i++) adjacent.add(title.table + i * 4);
  const patches = new Map();
  for (const ref of references(pe, adjacent)) {
    const sw = visibility(code, ref.rva - rva, rva);
    if (!sw || sw.table !== ref.target) continue;
    const indices = title.indices.map(i => i - sw.first);
    if (indices.some(i => i < 0 || i >= sw.count)) continue;
    const fn = pe.functionRange(sw.start) ?? {
      start: Math.max(rva, sw.start - 128), end: Math.min(rva + code.length, sw.end + 128)
    };
    const targets = tableTargets(pe, sw.table, fn.start, fn.end, sw.count);
    if (targets.length !== sw.count) continue;
    const isVisible = target => {
      const pos = target - rva;
      return matches(code, pos, 0xb0, 1, 0xc3) || (!sw.split && (
        code[pos] === 0xc3 || (matches(code, fn.start - rva, 0x55, 0x48, 0x89, 0xe5) &&
        matches(code, pos, 0x5d, 0xc3))));
    };
    const [experiment, overrides, developer] = indices;
    const restricted = [targets[overrides], targets[developer]].filter(t => !isVisible(t));
    const open = targets.findIndex((t, i) => i !== experiment && isVisible(t));
    if (!restricted.length || open < 0 ||
        (!restricted.includes(targets[experiment]) && !isVisible(targets[experiment]))) continue;
    const offset = pe.at(sw.table + experiment * 4, 4);
    const replacement = Buffer.from(buffer.subarray(pe.at(sw.table + open * 4, 4), pe.at(sw.table + open * 4, 4) + 4));
    patches.set(offset, {offset, before: Buffer.from(buffer.subarray(offset, offset + 4)), replacement});
  }
  if (patches.size !== 1) throw new Error('Could not identify a unique Experiments visibility entry; no changes made');
  return [...patches.values()][0];
}
