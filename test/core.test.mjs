import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { parseManifest, safeRelative, extractTar, patchFile } from '../phx.mjs';
import { readPE, findText } from '../pe.mjs';
import { planExperiments } from '../experiments.mjs';
import { planAccessGate } from '../gate.mjs';

const full = {host_version:[2,0,123], package_size:123, package_sha256:'a'.repeat(64),
  url:'https://development.dl2.discordapp.net/distro/phoenix/development/win/x64/2.0.123/full.distro'};
test('manifest accepts only a valid official package', () => {
  assert.equal(parseManifest({full}).version, '2.0.123');
  for (const change of [{url:'https://evil.test/payload'}, {package_sha256:'x'}, {host_version:[-1]}, {package_size:0}])
    assert.throws(() => parseManifest({full:{...full,...change}}));
});
test('archive paths reject dangerous Windows names', () => {
  assert.equal(safeRelative('files/resources/app.bin'), 'resources/app.bin');
  for (const path of ['files/../bad','files/a\\b','files/C:/bad','files/CON.txt','files/a.','files/a//b','other/a'])
    assert.throws(() => safeRelative(path));
});

function fixture() {
  const b = Buffer.alloc(0x1500);
  b.write('MZ'); b.writeUInt32LE(0x80,60); b.writeUInt32LE(0x4550,0x80);
  b.writeUInt16LE(0x8664,0x84); b.writeUInt16LE(3,0x86); b.writeUInt16LE(0xf0,0x94);
  const opt = 0x98;
  b.writeUInt16LE(0x20b,opt); b.writeBigUInt64LE(0x140000000n,opt+24);
  b.writeUInt32LE(0x3000,opt+136); b.writeUInt32LE(24,opt+140);
  for (const [i,name,rva,offset,size,exec] of [
    [0,'.text',0x1000,0x400,0x800,true],[1,'.rdata',0x2000,0xc00,0x600,false],[2,'.pdata',0x3000,0x1200,0x100,false]]) {
    const p=opt+0xf0+i*40; b.write(name,p); b.writeUInt32LE(size,p+8);
    b.writeUInt32LE(rva,p+12); b.writeUInt32LE(size,p+16); b.writeUInt32LE(offset,p+20);
    b.writeUInt32LE(exec?0x60000020:0x40000040,p+36);
  }
  const code = rva => 0x400 + rva - 0x1000;
  const data = rva => 0xc00 + rva - 0x2000;
  function reference(rva,target) {
    Buffer.from([0x48,0x8d,0x15]).copy(b,code(rva));
    b.writeInt32LE(target-rva-7,code(rva)+3);
  }
  function dispatch(rva,target) {
    reference(rva,target);
    Buffer.from([0x48,0x63,0x1c,0x8a,0x48,0x01,0xd3,0xff,0xe3]).copy(b,code(rva)+7);
  }
  dispatch(0x1000,0x2100);
  for (const [i,label] of ['DESKTOP_EXPERIMENTS','Build Overrides','Developer Options'].entries()) {
    const addr=0x2000+i*0x30;
    b.write(label,data(addr)); reference(0x1044+i*0x20,addr);
  }
  for (let i=0;i<4;i++) b.writeInt32LE(0x1040+i*0x20-0x2100,data(0x2100)+4*i);
  Buffer.from([0xb0,1,0x8d,0x49,0,0x83,0xf9,3,0x77,0x10]).copy(b,code(0x1200));
  dispatch(0x120a,0x2110);
  for (const [i,target] of [0x1240,0x1240,0x1240,0x1260].entries())
    b.writeInt32LE(target-0x2110,data(0x2110)+4*i);
  Buffer.from([0x31,0xc0,0xc3]).copy(b,code(0x1240));
  Buffer.from([0xb0,1,0xc3]).copy(b,code(0x1260));
  for (const [i,start,end] of [[0,0x1000,0x1100],[1,0x1200,0x1280]]) {
    const off=0x1200+i*12; b.writeUInt32LE(start,off); b.writeUInt32LE(end,off+4); b.writeUInt32LE(0x2500,off+8);
  }
  b[data(0x2500)]=1;
  return b;
}

function gateFixture() {
  const b = fixture();
  const code = rva => 0x400 + rva - 0x1000;
  const data = rva => 0xc00 + rva - 0x2000;
  const experiment = '2026-12-phoenix-app-access-desktop';
  b.writeUInt32LE(36, 0x98 + 140);
  const entry = 0x1200 + 24;
  b.writeUInt32LE(0x1300, entry);
  b.writeUInt32LE(0x1340, entry + 4);
  b.writeUInt32LE(0x2500, entry + 8);
  b.write(experiment, data(0x2200));
  b.writeBigUInt64LE(0x140000000n + 0x2200n, data(0x2300));
  b.writeBigUInt64LE(BigInt(experiment.length), data(0x2300) + 8);
  Buffer.from([0x55, 0x48, 0x89, 0xe5]).copy(b, code(0x1300));
  Buffer.from([0x48, 0x8d, 0x0d]).copy(b, code(0x1310));
  b.writeInt32LE(0x2300 - 0x1310 - 7, code(0x1310) + 3);
  return b;
}
test('parse synthetic PE and find label', () => {
  const pe=readPE(fixture());
  assert.deepEqual(findText(pe,'DESKTOP_EXPERIMENTS'),[0x2000]);
  assert.deepEqual(pe.functionRange(0x1044),{start:0x1000,end:0x1100});
  assert.throws(()=>readPE(Buffer.alloc(64)));
});
test('plan changes exactly one four-byte jump-table entry', () => {
  const b=fixture(), original=Buffer.from(b);
  const p=planExperiments(b);
  assert.equal(p.offset, 0xd10);
  assert.equal(p.replacement.readInt32LE(),0x1260-0x2110);
  assert.deepEqual(b,original);
  p.replacement.copy(b,p.offset);
  assert.deepEqual(b.subarray(0,p.offset),original.subarray(0,p.offset));
  assert.deepEqual(b.subarray(p.offset+4),original.subarray(p.offset+4));
});
test('unsupported layouts fail closed', () => {
  const b=fixture(); b.fill(0,0xc00,0xc20);
  assert.throws(()=>planExperiments(b),/labels missing/);
});
test('plan changes the Phoenix access evaluator to return true', () => {
  const b = gateFixture(), original = Buffer.from(b);
  const patches = planAccessGate(b);
  assert.equal(patches.length, 1);
  assert.equal(patches[0].offset, 0x700);
  assert.deepEqual(patches[0].replacement, Buffer.from([0xb0, 1, 0xc3]));
  assert.deepEqual(b, original);
});
test('gate planner fails closed without an access experiment', () => {
  assert.throws(() => planAccessGate(fixture()), /experiments were not found/);
});
test('combined patch applies gate and Experiments changes', async () => {
  const root=await mkdtemp(join(tmpdir(),'phx-combined-test-'));
  try {
    const input=join(root,'in.exe'), output=join(root,'out.exe'), original=gateFixture();
    await writeFile(input,original);
    const patches=await patchFile(input,output,false);
    await assert.rejects(readFile(output),{code:'ENOENT'});
    await patchFile(input,output,true);
    assert.equal(patches.length,2);
    assert.deepEqual(await readFile(input),original);
    const result=await readFile(output);
    for (const patch of patches)
      assert.deepEqual(result.subarray(patch.offset,patch.offset+patch.replacement.length),patch.replacement);
    await assert.rejects(patchFile(input,output,true),{code:'EEXIST'});
  } finally { await rm(root,{recursive:true,force:true}); }
});
function tarEntry(name,data,type=48) {
  const header=Buffer.alloc(512); header.write(name); header.write(data.length.toString(8).padStart(11,'0'),124);
  header.fill(32,148,156); header[156]=type;
  header.write(header.reduce((a,b)=>a+b,0).toString(8).padStart(6,'0')+'\0 ',148);
  return Buffer.concat([header,data,Buffer.alloc((512-data.length%512)%512)]);
}
test('tar extraction rejects traversal and accepts normal files', async () => {
  const root=await mkdtemp(join(tmpdir(),'phx-tar-'));
  try {
    const tar=join(root,'a.tar'), dest=join(root,'app');
    await mkdir(dest);
    await writeFile(tar,Buffer.concat([tarEntry('files/DiscordDevelopment.exe',Buffer.from('test')),Buffer.alloc(1024)]));
    await extractTar(tar,dest);
    assert.equal(await readFile(join(dest,'DiscordDevelopment.exe'),'utf8'),'test');
    await writeFile(tar,Buffer.concat([tarEntry('files/../escape',Buffer.from('bad')),Buffer.alloc(1024)]));
    await assert.rejects(extractTar(tar,dest),/Unsafe/);
  } finally { await rm(root,{recursive:true,force:true}); }
});
