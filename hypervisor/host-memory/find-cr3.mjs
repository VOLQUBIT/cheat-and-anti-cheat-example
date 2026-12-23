// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import fs from 'node:fs';

const args = process.argv.slice(2);
const all = args.includes('--all');
const [corePath, vaText, paText] = args.filter((arg) => arg !== '--all');
if (!corePath || !vaText) {
  console.error('usage: node find-cr3.mjs <core> <player-va> [player-pa]');
  process.exit(2);
}

const va = BigInt(vaText);
const pa = paText ? BigInt(paText) : null;
const pml4Index = Number((va >> 39n) & 0x1ffn);
const pdptIndex = Number((va >> 30n) & 0x1ffn);
const pdIndex = Number((va >> 21n) & 0x1ffn);
const ptIndex = Number((va >> 12n) & 0x1ffn);
const pageBase = pa === null ? null : pa & ~0xfffn;
const physMask = 0x000ffffffffff000n;
const large2mMask = 0x000fffffffe00000n;
const large1gMask = 0x000fffffc0000000n;

const fd = fs.openSync(corePath, 'r');
const header = Buffer.alloc(64);
fs.readSync(fd, header, 0, header.length, 0);
if (header.toString('latin1', 0, 4) !== '\x7fELF' ||
    header[4] !== 2 || header[5] !== 1) {
  throw new Error('not a little-endian ELF64 core');
}
const phoff = Number(header.readBigUInt64LE(0x20));
const phentsize = header.readUInt16LE(0x36);
const phnum = header.readUInt16LE(0x38);
const segments = [];
for (let index = 0; index < phnum; index++) {
  const ph = Buffer.alloc(phentsize);
  fs.readSync(fd, ph, 0, phentsize, phoff + index * phentsize);
  if (ph.readUInt32LE(0) !== 1) continue;
  const offset = Number(ph.readBigUInt64LE(8));
  const paddr = ph.readBigUInt64LE(24);
  const filesz = Number(ph.readBigUInt64LE(32));
  if (filesz > 0) segments.push({ index, offset, paddr, filesz });
}

function segmentFor(address, length) {
  return segments.find((segment) =>
    address >= segment.paddr &&
    address + BigInt(length) <= segment.paddr + BigInt(segment.filesz));
}

function readPhys(address, length) {
  const segment = segmentFor(address, length);
  if (!segment) return null;
  const buffer = Buffer.alloc(length);
  const position = segment.offset + Number(address - segment.paddr);
  if (fs.readSync(fd, buffer, 0, length, position) !== length) return null;
  return buffer;
}

function validateMappedPlayer(mappedPhysical) {
  const player = readPhys(mappedPhysical, 0x1c);
  if (!player) return null;
  if (player.subarray(0, 8).toString('latin1') !== 'player1\0') return null;
  const hp = player.readInt32LE(0x10);
  const ammo = player.readInt32LE(0x14);
  const score = player.readInt32LE(0x18);
  if (hp < 1 || hp > 1000000 ||
      ammo < 0 || ammo > 30 ||
      score < 0 || score > 100000000) {
    return null;
  }
  return { hp, ammo, score };
}

function recordCandidate(pml4Physical, level, entries, mappedPhysical) {
  if (pageBase !== null &&
      (mappedPhysical & ~0xfffn) !== pageBase) {
    return;
  }
  const player = validateMappedPlayer(mappedPhysical);
  if (!player && !all) return;
  const raw = readPhys(mappedPhysical, 0x1c);
  candidates.push({
    cr3: '0x' + pml4Physical.toString(16),
    level,
    mappedPhysical: '0x' + mappedPhysical.toString(16),
    hp: player ? player.hp : null,
    ammo: player ? player.ammo : null,
    score: player ? player.score : null,
    data: raw ? raw.toString('hex') : null,
    ...entries,
  });
}

const candidates = [];
const chunkSize = 64 * 1024 * 1024;
for (const segment of segments) {
  let cursor = 0;
  while (cursor < segment.filesz) {
    const readSize = Math.min(chunkSize, segment.filesz - cursor);
    const chunk = Buffer.alloc(readSize);
    const got = fs.readSync(
      fd, chunk, 0, readSize, segment.offset + cursor);
    if (got <= 0) break;
    for (let offset = 0; offset + 0x1000 <= got; offset += 0x1000) {
      const pml4Physical = segment.paddr + BigInt(cursor + offset);
      if ((pml4Physical & 0xfffn) !== 0n) continue;
      const entryOffset = offset + pml4Index * 8;
      if (entryOffset + 8 > got) continue;
      const pml4e = chunk.readBigUInt64LE(entryOffset);
      if ((pml4e & 1n) === 0n || (pml4e & 0x80n) !== 0n) continue;

      const pdptPhysical = pml4e & physMask;
      const pdpt = readPhys(pdptPhysical, 0x1000);
      if (!pdpt) continue;
      const pdpte = pdpt.readBigUInt64LE(pdptIndex * 8);
      if ((pdpte & 1n) === 0n) continue;
      if ((pdpte & 0x80n) !== 0n) {
        const largeBase = pdpte & large1gMask;
        const mapped = largeBase + (va & 0x3fffffffn);
        recordCandidate(pml4Physical, '1g', {
          pml4e: '0x' + pml4e.toString(16),
          pdpte: '0x' + pdpte.toString(16),
        }, mapped);
        continue;
      }

      const pdPhysical = pdpte & physMask;
      const pd = readPhys(pdPhysical, 0x1000);
      if (!pd) continue;
      const pde = pd.readBigUInt64LE(pdIndex * 8);
      if ((pde & 1n) === 0n) continue;
      if ((pde & 0x80n) !== 0n) {
        const largeBase = pde & large2mMask;
        const mapped = largeBase + (va & 0x1fffffn);
        recordCandidate(pml4Physical, '2m', {
          pml4e: '0x' + pml4e.toString(16),
          pdpte: '0x' + pdpte.toString(16),
          pde: '0x' + pde.toString(16),
        }, mapped);
        continue;
      }

      const ptPhysical = pde & physMask;
      const pt = readPhys(ptPhysical, 0x1000);
      if (!pt) continue;
      const pte = pt.readBigUInt64LE(ptIndex * 8);
      if ((pte & 1n) === 0n) continue;
      if ((pte & 1n) !== 0n) {
        const mapped = (pte & physMask) + (va & 0xfffn);
        recordCandidate(pml4Physical, '4k', {
          pml4e: '0x' + pml4e.toString(16),
          pdpte: '0x' + pdpte.toString(16),
          pde: '0x' + pde.toString(16),
          pte: '0x' + pte.toString(16),
        }, mapped);
      }
    }
    if (got < readSize) break;
    cursor += got;
  }
}
fs.closeSync(fd);

for (const candidate of candidates) {
  console.log(JSON.stringify(candidate));
}
if (candidates.length === 0) {
  console.log('CR3 candidate not found');
  process.exit(1);
}
