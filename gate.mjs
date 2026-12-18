import { readPE, findText, references } from './pe.mjs';

export const accessExperiments = [
  '2026-11-phoenix-app-access',
  '2026-12-phoenix-app-access',
  '2026-12-phoenix-app-access-desktop',
  '2027-01-phoenix-app-access',
  '2027-01-phoenix-app-access-desktop',
  '2027-02-phoenix-app-access',
  '2027-02-phoenix-app-access-desktop',
  '2027-03-phoenix-app-access',
  '2027-03-phoenix-app-access-desktop'
];

const returnTrue = Buffer.from([0xb0, 0x01, 0xc3]);

function experimentSlots(pe, experiment) {
  const strings = new Set(findText(pe, experiment));
  if (!strings.size) return null;
  const slots = new Set();
  const dataSections = pe.sections.filter(section => !section.executable && section.size);
  const imageEnd = Math.max(...pe.sections.map(section => section.rva + section.size));
  const pointerRva = (section, offset) => {
    const value = pe.buffer.readBigUInt64LE(section.offset + offset);
    const rva = value - BigInt(pe.imageBase);
    return rva >= 0n && rva <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(rva) : -1;
  };
  const hasLength = (section, offset, length) =>
    pe.buffer.readBigUInt64LE(section.offset + offset + 8) === BigInt(length);
  const hasSmallLength = (section, offset) => {
    const length = pe.buffer.readBigUInt64LE(section.offset + offset + 8);
    return length > 0n && length <= 256n;
  };
  for (const section of dataSections) {
    const alignment = (8 - (section.rva % 8)) % 8;
    for (let offset = alignment; offset <= section.size - 16; offset += 8) {
      if (hasLength(section, offset, experiment.length) && strings.has(pointerRva(section, offset)))
        slots.add(section.rva + offset);
    }
  }
  if (!slots.size) return null;

  for (const slot of [...slots]) {
    const section = dataSections.find(s => slot >= s.rva && slot < s.rva + s.size);
    const offset = slot - section.rva;
    for (let step = 1; step <= 2; step++) {
      const previous = offset - step * 16;
      if (previous < 0 || !hasSmallLength(section, previous)) break;
      const pointer = pointerRva(section, previous);
      if (pointer < 0 || pointer >= imageEnd) break;
      slots.add(section.rva + previous);
    }
  }

  const definitions = new Set(slots);
  for (const section of dataSections) {
    const alignment = (8 - (section.rva % 8)) % 8;
    for (let offset = alignment; offset <= section.size - 8; offset += 8)
      if (definitions.has(pointerRva(section, offset))) slots.add(section.rva + offset);
  }
  return slots;
}

function leafStart(pe, reference) {
  const text = pe.section('.text');
  const code = pe.buffer.subarray(text.offset, text.offset + text.size);
  const position = reference.rva - text.rva;
  let begin = position;
  while (begin > 0 && position - begin < 64 && code[begin - 1] !== 0xcc) begin--;
  let end = position + 7;
  while (end < code.length && end - position < 64 && code[end] !== 0xcc) end++;
  if ((begin > 0 && code[begin - 1] !== 0xcc) || end >= code.length || code[end] !== 0xcc ||
      end - begin < returnTrue.length) return null;
  return text.rva + begin;
}

export function planAccessGate(buffer) {
  const pe = readPE(buffer);
  const evaluators = new Set();
  let present = false;
  for (const experiment of accessExperiments) {
    const slots = experimentSlots(pe, experiment);
    if (slots === null) continue;
    present = true;
    for (const reference of references(pe, slots)) {
      const range = pe.functionRange(reference.rva);
      const start = range?.start ?? leafStart(pe, reference);
      if (start === null) throw new Error('Phoenix access reference has no safe function boundary');
      evaluators.add(start);
    }
  }
  if (!present) throw new Error('Phoenix access experiments were not found');
  if (!evaluators.size) throw new Error('No Phoenix access evaluator references were found');
  return [...evaluators].sort((a, b) => a - b).map(rva => {
    const offset = pe.at(rva, returnTrue.length);
    return {
      offset,
      before: Buffer.from(buffer.subarray(offset, offset + returnTrue.length)),
      replacement: Buffer.from(returnTrue)
    };
  });
}
