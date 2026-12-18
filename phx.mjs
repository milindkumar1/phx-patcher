#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { mkdir, mkdtemp, open, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createBrotliDecompress } from 'node:zlib';
import { pathToFileURL } from 'node:url';
import { planExperiments } from './experiments.mjs';
import { planAccessGate } from './gate.mjs';

const manifestUrl = 'https://updates.discord.com/distributions/phoenix/manifests/latest?platform=win&arch=x64&channel=development';
const sha = data => createHash('sha256').update(data).digest('hex');

export function parseManifest(json) {
  const p = json.full;
  if (!p || !Array.isArray(p.host_version) || !p.host_version.length ||
      !p.host_version.every(n => Number.isSafeInteger(n) && n >= 0) ||
      !Number.isSafeInteger(p.package_size) || p.package_size <= 0 ||
      !/^[a-f0-9]{64}$/.test(p.package_sha256)) throw new Error('Invalid Discord manifest');
  const version = p.host_version.join('.');
  const url = new URL(p.url);
  if (url.origin !== 'https://development.dl2.discordapp.net' ||
      url.pathname !== '/distro/phoenix/development/win/x64/' + version + '/full.distro' ||
      url.username || url.password || url.search || url.hash)
    throw new Error('Unexpected package URL');
  return {version, url, size: p.package_size, hash: p.package_sha256};
}

async function getPackage() {
  const response = await fetch(manifestUrl, {redirect: 'error'});
  if (!response.ok) throw new Error('Manifest HTTP ' + response.status);
  return parseManifest(await response.json());
}

async function downloadPackage(pkg, path) {
  const response = await fetch(pkg.url, {redirect: 'error'});
  if (response.status !== 200 || !response.body) throw new Error('Package HTTP ' + response.status);
  const hash = createHash('sha256');
  let size = 0;
  await pipeline(Readable.fromWeb(response.body), new Transform({
    transform(chunk, _, cb) {
      size += chunk.length;
      if (size > pkg.size) return cb(new Error('Download exceeds manifest size'));
      hash.update(chunk);
      cb(null, chunk);
    }
  }), createWriteStream(path, {flags: 'wx'}));
  if (size !== pkg.size || hash.digest('hex') !== pkg.hash)
    throw new Error('Download does not match Discord manifest');
}

function field(bytes) {
  const end = bytes.indexOf(0);
  return bytes.subarray(0, end < 0 ? bytes.length : end).toString('utf8');
}
function octal(bytes) {
  const value = field(bytes).trim();
  if (!/^[0-7]+$/.test(value)) throw new Error('Invalid tar numeric field');
  const n = parseInt(value, 8);
  if (!Number.isSafeInteger(n)) throw new Error('Oversized tar field');
  return n;
}
export function safeRelative(name) {
  if (!name.startsWith('files/')) throw new Error('Unexpected archive path');
  const parts = name.slice(6).split('/');
  if (parts.some(part => !part || part === '.' || part === '..' ||
      /[<>:"\\|?*\x00-\x1f]/.test(part) || /[ .]$/.test(part) ||
      /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part))) throw new Error('Unsafe archive path: ' + name);
  return parts.join('/');
}

export async function extractTar(tar, dest) {
  const file = await open(tar, 'r');
  try {
    const {size: length} = await file.stat();
    const seen = new Set();
    let cursor = 0, nextName = null, ended = false;
    async function readExact(n, offset) {
      if (offset + n > length) throw new Error('Truncated archive');
      const b = Buffer.alloc(n);
      const {bytesRead} = await file.read(b, 0, n, offset);
      if (bytesRead !== n) throw new Error('Truncated archive');
      return b;
    }
    while (cursor + 512 <= length) {
      const h = await readExact(512, cursor);
      if (h.every(n => n === 0)) { ended = true; break; }
      const expected = octal(h.subarray(148, 156));
      h.fill(32, 148, 156);
      if (h.reduce((a, b) => a + b, 0) !== expected) throw new Error('Invalid tar checksum');
      const size = octal(h.subarray(124, 136)), type = h[156], start = cursor + 512;
      cursor = start + Math.ceil(size / 512) * 512;
      if (cursor > length) throw new Error('Truncated tar record');
      if (type === 76) {
        if (size > 32768 || nextName !== null) throw new Error('Invalid long-name record');
        nextName = field(await readExact(size, start)); continue;
      }
      const name = nextName ?? field(h.subarray(0, 100));
      nextName = null;
      if (name === 'delta_manifest.json' && (type === 0 || type === 48)) continue;
      if (type !== 0 && type !== 48) throw new Error('Non-regular tar member: ' + name);
      const relative = safeRelative(name);
      const key = relative.toLowerCase();
      if (seen.has(key)) throw new Error('Duplicate archive path');
      seen.add(key);
      const path = join(dest, ...relative.split('/'));
      await mkdir(dirname(path), {recursive:true});
      if (size) await pipeline(createReadStream(tar, {start, end: start + size - 1}), createWriteStream(path, {flags:'wx'}));
      else await writeFile(path, Buffer.alloc(0), {flag:'wx'});
    }
    if (!ended || nextName !== null) throw new Error('Archive lacks a complete end marker');
    if (![...seen].some(n => n === 'discorddevelopment.exe' || n === 'discord.exe'))
      throw new Error('Discord executable missing');
  } finally { await file.close(); }
}

async function mustNotExist(path) {
  try { await stat(path); } catch (e) { if (e.code === 'ENOENT') return; throw e; }
  throw new Error('Refusing to overwrite: ' + path);
}
async function install(output) {
  const pkg = await getPackage();
  const dest = resolve(output || 'phoenix-' + pkg.version);
  await mustNotExist(dest);
  await mkdir(dirname(dest), {recursive:true});
  const temp = await mkdtemp(join(dirname(dest), '.phx-stage-'));
  try {
    console.log('Downloading official Phoenix ' + pkg.version + '...');
    const archive = join(temp, 'full.distro');
    const tar = join(temp, 'full.tar');
    await downloadPackage(pkg, archive);
    console.log('SHA-256 verified: ' + pkg.hash);
    await pipeline(createReadStream(archive), createBrotliDecompress(), createWriteStream(tar, {flags:'wx'}));
    const app = join(temp, 'app');
    await mkdir(app);
    await extractTar(tar, app);
    const executable = await findExecutable(app);
    const original = await readFile(executable);
    const patches = planPatches(original);
    const patched = Buffer.from(original);
    for (const patch of patches) patch.replacement.copy(patched, patch.offset);
    await writeFile(executable, patched);
    await rename(app, dest);
    const installedExecutable = join(dest, basename(executable));
    console.log('Patched client created at ' + dest);
    console.log('\nRun it with:\n& "' + installedExecutable + '"');
  } finally { await rm(temp, {recursive:true, force:true}); }
}

async function findExecutable(dest) {
  for (const name of ['DiscordDevelopment.exe', 'Discord.exe']) {
    const path = join(dest, name);
    try { await stat(path); return path; } catch (e) { if (e.code !== 'ENOENT') throw e; }
  }
  throw new Error('Discord executable missing after extraction');
}

function planPatches(file) {
  return [...planAccessGate(file), planExperiments(file)];
}

export async function patchFile(input, output, apply = false) {
  const file = await readFile(input);
  const patches = planPatches(file);
  console.log('Input SHA-256: ' + sha(file));
  for (const patch of patches)
    console.log('Offset 0x' + patch.offset.toString(16) + ': ' + patch.before.toString('hex') + ' -> ' + patch.replacement.toString('hex'));
  if (!apply) { console.log('Dry run: no file written.'); return patches; }
  if (!output || resolve(input) === resolve(output)) throw new Error('Specify a separate new output executable.');
  const after = Buffer.from(file);
  for (const patch of patches) patch.replacement.copy(after, patch.offset);
  await writeFile(output, after, {flag:'wx'});
  console.log('Output SHA-256: ' + sha(after));
  console.log('Original executable preserved. The output signature is invalid.');
  return patches;
}

function help() {
  console.log(`phx-patcher | Windows x64 | Node.js 22+
  node phx.mjs download [new-output-directory]
  node phx.mjs patch <exe>                              # dry run
  node phx.mjs patch <exe> --apply <new-exe>

Download creates a ready-to-run patched client. Patch always preserves the input file.`);
}
async function main(args) {
  const [command, input, flag, output] = args;
  if (!command || command === '--help') { help(); return; }
  if (command === 'download' && args.length <= 2) return install(input);
  if (command === 'patch' && (args.length === 2 || (args.length === 4 && flag === '--apply')))
    return patchFile(input, output, flag === '--apply');
  throw new Error('Invalid arguments; use --help');
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  main(process.argv.slice(2)).catch(e => { console.error('Error: ' + e.message); process.exitCode = 1; });
