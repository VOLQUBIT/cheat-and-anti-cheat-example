// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

import fs from 'node:fs';

const [corePath] = process.argv.slice(2);
if (!corePath) {
  console.error('usage: node scan-vbox-core.mjs <core-file>');
  process.exit(2);
}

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
const pattern = Buffer.from('player1\0', 'latin1');
const chunkSize = 64 * 1024 * 1024;
const buffer = Buffer.alloc(chunkSize + pattern.length + 0x40);
const candidates = [];

for (let index = 0; index < phnum; index++) {
  const ph = Buffer.alloc(phentsize);
  fs.readSync(fd, ph, 0, phentsize, phoff + index * phentsize);
  const type = ph.readUInt32LE(0);
  if (type !== 1) continue;
  const flags = ph.readUInt32LE(4);
  const offset = Number(ph.readBigUInt64LE(8));
  const vaddr = ph.readBigUInt64LE(16);
  const paddr = ph.readBigUInt64LE(24);
  const filesz = Number(ph.readBigUInt64LE(32));
  const memsz = Number(ph.readBigUInt64LE(40));
  console.log(
    'segment=' + index +
    ' offset=0x' + offset.toString(16) +
    ' vaddr=0x' + vaddr.toString(16) +
    ' paddr=0x' + paddr.toString(16) +
    ' filesz=0x' + filesz.toString(16) +
    ' memsz=0x' + memsz.toString(16) +
    ' flags=0x' + flags.toString(16));
  if (filesz === 0) continue;

  let cursor = 0;
  while (cursor < filesz) {
    const readSize = Math.min(buffer.length, filesz - cursor);
    const read = fs.readSync(fd, buffer, 0, readSize, offset + cursor);
    if (read <= 0) break;
    const searchLimit = read - pattern.length + 1;
    let position = 0;
    while (position < searchLimit) {
      const found = buffer.indexOf(pattern, position);
      if (found < 0 || found >= searchLimit) break;
      if (found + 0x1c <= read) {
        const hp = buffer.readInt32LE(found + 0x10);
        const ammo = buffer.readInt32LE(found + 0x14);
        const score = buffer.readInt32LE(found + 0x18);
        if (hp >= 1 && hp <= 1000000 &&
            ammo >= 0 && ammo <= 30 &&
            score >= 0 && score <= 100000000) {
          const fileOffset = offset + cursor + found;
          const guestPhysical = paddr + BigInt(cursor + found);
          candidates.push({
            segment: index,
            fileOffset,
            guestPhysical: '0x' + guestPhysical.toString(16),
            vaddr: '0x' + (vaddr + BigInt(cursor + found)).toString(16),
            hp,
            ammo,
            score,
          });
        }
      }
      position = found + 1;
    }
    if (read < buffer.length) break;
    cursor += read - (pattern.length + 0x40);
  }
}
fs.closeSync(fd);

for (const candidate of candidates) {
  console.log(JSON.stringify(candidate));
}
if (candidates.length === 0) {
  console.log('player1 not found');
  process.exit(1);
}
