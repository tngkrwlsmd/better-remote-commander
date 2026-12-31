// Verify that the bundled Windows GUI helper (brc-gui-helper.exe) does not import the MSVC / UCRT
// runtime DLLs. The helper is built with `-C target-feature=+crt-static`, so it must run on a
// Windows machine without vcruntime140.dll / msvcp140.dll / ucrtbase.dll installed.
//
// Usage:
//   node scripts/check-helper-imports.mjs <path-to-exe>
//   node scripts/check-helper-imports.mjs --self-test
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const FORBIDDEN = /^(?:vcruntime\d*|msvcp\d*|msvcr\d*|ucrtbase\d*|concrt\d*|api-ms-win-crt[-a-z0-9_]*?)(?:\.dll)?$/i;

function rvaToOffset(rva, sections) {
  for (const section of sections) {
    const start = section.virtualAddress;
    const size = Math.max(section.virtualSize, section.sizeOfRawData);
    if (rva >= start && rva < start + size) return section.pointerToRawData + (rva - start);
  }
  return undefined;
}

function readCString(buffer, offset) {
  if (offset < 0 || offset >= buffer.length) return '';
  let end = offset;
  while (end < buffer.length && buffer[end] !== 0) end++;
  return buffer.subarray(offset, end).toString('ascii');
}

/** Parse the PE import directory and return the imported DLL names. */
export function parsePeImports(buffer) {
  if (buffer.length < 0x40 || buffer[0] !== 0x4d || buffer[1] !== 0x5a) throw new Error('not a PE file (missing MZ header)');
  const peOffset = buffer.readUInt32LE(0x3c);
  if (buffer.toString('latin1', peOffset, peOffset + 4) !== 'PE\0\0') throw new Error('not a PE file (missing PE signature)');
  const coff = peOffset + 4;
  const numberOfSections = buffer.readUInt16LE(coff + 2);
  const sizeOfOptionalHeader = buffer.readUInt16LE(coff + 16);
  const optional = peOffset + 24;
  const magic = buffer.readUInt16LE(optional);
  if (magic !== 0x20b && magic !== 0x10b) throw new Error(`unsupported PE optional header magic 0x${magic.toString(16)}`);
  const dataDirectories = optional + (magic === 0x20b ? 112 : 96);
  const importRva = buffer.readUInt32LE(dataDirectories + 8);
  const importSize = buffer.readUInt32LE(dataDirectories + 12);
  if (!importRva || !importSize) return [];
  const sectionTable = optional + sizeOfOptionalHeader;
  const sections = [];
  for (let i = 0; i < numberOfSections; i++) {
    const entry = sectionTable + i * 40;
    sections.push({
      virtualSize: buffer.readUInt32LE(entry + 8),
      virtualAddress: buffer.readUInt32LE(entry + 12),
      sizeOfRawData: buffer.readUInt32LE(entry + 16),
      pointerToRawData: buffer.readUInt32LE(entry + 20),
    });
  }
  const imports = [];
  let descriptorOffset = rvaToOffset(importRva, sections);
  if (descriptorOffset === undefined) throw new Error('import directory is outside every section');
  for (let guard = 0; guard < 1024; guard++) {
    if (descriptorOffset + 20 > buffer.length) break;
    const nameRva = buffer.readUInt32LE(descriptorOffset + 12);
    const firstThunk = buffer.readUInt32LE(descriptorOffset + 16);
    if (nameRva === 0 && firstThunk === 0 && buffer.readUInt32LE(descriptorOffset) === 0) break;
    if (nameRva !== 0) {
      const nameOffset = rvaToOffset(nameRva, sections);
      const name = nameOffset === undefined ? '' : readCString(buffer, nameOffset);
      if (name) imports.push(name);
    }
    descriptorOffset += 20;
  }
  return imports;
}

export function findForbiddenImports(imports) {
  return imports.filter((name) => FORBIDDEN.test(name));
}

function makeSyntheticPe(importNames) {
  const peOffset = 0x80;
  const optional = peOffset + 24;
  const optionalSize = 0xf0;
  const sectionTable = optional + optionalSize;
  const fileOffsetBase = 0x200;
  const rvaBase = 0x1000;
  const descriptors = Buffer.alloc((importNames.length + 1) * 20);
  const namesStart = descriptors.length;
  const names = [];
  let cursor = namesStart;
  for (let i = 0; i < importNames.length; i++) {
    descriptors.writeUInt32LE(rvaBase + cursor, i * 20 + 12); // Name RVA
    descriptors.writeUInt32LE(1, i * 20 + 16); // FirstThunk (non-zero so the descriptor is not the terminator)
    names.push(Buffer.from(importNames[i] + '\0', 'ascii'));
    cursor += names[i].length;
  }
  const sectionData = Buffer.concat([descriptors, ...names]);
  const buffer = Buffer.alloc(fileOffsetBase + Math.max(sectionData.length, 0x10));
  buffer.write('MZ', 0, 'latin1');
  buffer.writeUInt32LE(peOffset, 0x3c);
  buffer.write('PE\0\0', peOffset, 'latin1');
  buffer.writeUInt16LE(0x8664, peOffset + 4); // AMD64
  buffer.writeUInt16LE(1, peOffset + 6); // one section
  buffer.writeUInt16LE(optionalSize, peOffset + 4 + 16);
  buffer.writeUInt16LE(0x20b, optional); // PE32+
  buffer.writeUInt32LE(rvaBase, optional + 112 + 8); // import directory RVA
  buffer.writeUInt32LE(sectionData.length, optional + 112 + 12); // import directory size
  buffer.write('test\0\0\0\0', sectionTable, 'latin1');
  buffer.writeUInt32LE(sectionData.length, sectionTable + 8);
  buffer.writeUInt32LE(rvaBase, sectionTable + 12);
  buffer.writeUInt32LE(sectionData.length, sectionTable + 16);
  buffer.writeUInt32LE(fileOffsetBase, sectionTable + 20);
  sectionData.copy(buffer, fileOffsetBase);
  return buffer;
}

function selfTest() {
  const clean = parsePeImports(makeSyntheticPe(['KERNEL32.dll', 'USER32.dll', 'd3d11.dll']));
  if (clean.join(',') !== 'KERNEL32.dll,USER32.dll,d3d11.dll') throw new Error(`clean PE parse mismatch: ${clean.join(',')}`);
  if (findForbiddenImports(clean).length) throw new Error('clean PE flagged forbidden imports');
  for (const bad of ['VCRUNTIME140.dll', 'MSVCP140.dll', 'ucrtbase.dll', 'api-ms-win-crt-runtime-l1-1-0.dll']) {
    const imports = parsePeImports(makeSyntheticPe(['KERNEL32.dll', bad]));
    if (!findForbiddenImports(imports).includes(bad)) throw new Error(`forbidden import not detected: ${bad}`);
  }
  console.log('check-helper-imports self-test passed');
}

function main() {
  const arg = process.argv[2];
  if (!arg) throw new Error('usage: check-helper-imports.mjs <exe> | --self-test');
  if (arg === '--self-test') return selfTest();
  const buffer = readFileSync(arg);
  const imports = parsePeImports(buffer);
  const forbidden = findForbiddenImports(imports);
  console.log(`PE file: ${arg} (${buffer.length} bytes)`);
  console.log(`PE imports (${imports.length}): ${imports.join(', ') || '(none)'}`);
  if (forbidden.length) {
    console.error(`FORBIDDEN dynamic CRT imports found: ${forbidden.join(', ')}`);
    process.exitCode = 1;
    return;
  }
  console.log('OK: no dynamic MSVC/UCRT runtime DLL imports (static CRT verified)');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
