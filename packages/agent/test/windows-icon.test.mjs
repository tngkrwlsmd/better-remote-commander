// Windows 제어판(앱 및 기능) 제거 항목의 아이콘(.ico)과 크기(EstimatedSize) 검사.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const icoPath = path.join(repoRoot, 'packages', 'agent', 'assets', 'brc-agent.ico');
const { windowsIntegrationScript } = await import('../dist/lifecycle.js');

function parseIco(buffer) {
  assert.equal(buffer.readUInt16LE(0), 0, 'ICONDIR reserved must be 0');
  assert.equal(buffer.readUInt16LE(2), 1, 'ICONDIR type must be 1 (icon)');
  const count = buffer.readUInt16LE(4);
  const entries = [];
  for (let i = 0; i < count; i++) {
    const base = 6 + i * 16;
    entries.push({
      width: buffer[base] || 256,
      height: buffer[base + 1] || 256,
      colorCount: buffer[base + 2],
      reserved: buffer[base + 3],
      planes: buffer.readUInt16LE(base + 4),
      bitCount: buffer.readUInt16LE(base + 6),
      bytes: buffer.readUInt32LE(base + 8),
      offset: buffer.readUInt32LE(base + 12),
    });
  }
  return entries;
}

function decodePng(buffer) {
  assert.deepEqual([...buffer.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10], 'embedded image must be PNG');
  let pos = 8;
  let ihdr;
  const idat = [];
  while (pos < buffer.length) {
    const length = buffer.readUInt32BE(pos);
    const type = buffer.toString('ascii', pos + 4, pos + 8);
    const data = buffer.subarray(pos + 8, pos + 8 + length);
    if (type === 'IHDR') {
      ihdr = {
        width: data.readUInt32BE(0),
        height: data.readUInt32BE(4),
        bitDepth: data[8],
        colorType: data[9],
        interlace: data[12],
      };
    } else if (type === 'IDAT') {
      idat.push(data);
    }
    pos += 12 + length;
    if (type === 'IEND') break;
  }
  assert.ok(ihdr, 'PNG must have IHDR');
  assert.equal(ihdr.bitDepth, 8);
  assert.equal(ihdr.colorType, 6, 'PNG must be RGBA (color type 6)');
  assert.equal(ihdr.interlace, 0);
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const { width, height } = ihdr;
  const stride = width * 4;
  const pixels = Buffer.alloc(stride * height);
  let prev = Buffer.alloc(stride);
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    const row = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    const out = pixels.subarray(y * stride, (y + 1) * stride);
    for (let x = 0; x < stride; x++) {
      const a = x >= 4 ? out[x - 4] : 0;
      const b = prev[x];
      const c = x >= 4 ? prev[x - 4] : 0;
      let value = row[x];
      if (filter === 1) value = (value + a) & 255;
      else if (filter === 2) value = (value + b) & 255;
      else if (filter === 3) value = (value + ((a + b) >> 1)) & 255;
      else if (filter === 4) {
        const p = a + b - c;
        const pa = Math.abs(p - a);
        const pb = Math.abs(p - b);
        const pc = Math.abs(p - c);
        value = (value + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c)) & 255;
      } else {
        assert.equal(filter, 0, `unsupported PNG filter ${filter}`);
      }
      out[x] = value;
    }
    prev = out;
  }
  return { ...ihdr, pixels };
}

const pixelAt = (image, x, y) => [...image.pixels.subarray((y * image.width + x) * 4, (y * image.width + x) * 4 + 4)];

test('brc-agent.ico는 16~256px 7개 크기의 RGBA PNG-in-ICO이다', () => {
  assert.ok(existsSync(icoPath), 'packages/agent/assets/brc-agent.ico must exist');
  const buffer = readFileSync(icoPath);
  const entries = parseIco(buffer);
  assert.deepEqual(entries.map((entry) => entry.width).sort((a, b) => a - b), [16, 24, 32, 48, 64, 128, 256]);
  let cursor = 6 + entries.length * 16;
  for (const entry of entries) {
    assert.equal(entry.width, entry.height);
    assert.equal(entry.colorCount, 0);
    assert.equal(entry.reserved, 0);
    assert.equal(entry.planes, 1);
    assert.equal(entry.bitCount, 32);
    assert.equal(entry.offset, cursor, 'PNG payloads must follow the directory contiguously');
    cursor += entry.bytes;
  }
  assert.equal(cursor, buffer.length);
  for (const entry of entries) {
    const image = decodePng(buffer.subarray(entry.offset, entry.offset + entry.bytes));
    assert.equal(image.width, entry.width);
    assert.equal(image.height, entry.height);
    let opaque = 0;
    let teal = 0;
    let white = 0;
    let translucent = 0;
    for (let i = 0; i < image.width * image.height; i++) {
      const alpha = image.pixels[i * 4 + 3];
      if (alpha === 255) opaque++;
      else if (alpha > 0) translucent++;
      if (alpha > 200 && image.pixels[i * 4] < 80 && image.pixels[i * 4 + 1] > 100) teal++;
      if (alpha > 200 && image.pixels[i * 4] > 200 && image.pixels[i * 4 + 1] > 200 && image.pixels[i * 4 + 2] > 200) white++;
    }
    assert.equal(pixelAt(image, 0, 0)[3], 0, `${entry.width}px corner must be transparent`);
    assert.equal(pixelAt(image, entry.width - 1, entry.height - 1)[3], 0, `${entry.width}px corner must be transparent`);
    assert.ok(opaque > image.width, `${entry.width}px image must have an opaque rounded square`);
    assert.ok(teal > 0 && white > 0, `${entry.width}px image must contain the teal background and white logo`);
    assert.ok(translucent > 0, `${entry.width}px image must be anti-aliased`);
  }
  const large = decodePng(buffer.subarray(entries[6].offset, entries[6].offset + entries[6].bytes));
  assert.deepEqual(pixelAt(large, 128, 20), [0x1c, 0x8a, 0x82, 255], 'top band must use the #1c8a82 brand color');
  assert.deepEqual(pixelAt(large, 99, 77), [255, 255, 255, 255], 'logo stroke must be white');
});

test('Windows 제어판 등록 스크립트가 brc-agent.ico와 EstimatedSize(DWORD)를 설정한다', async () => {
  const script = windowsIntegrationScript();
  assert.match(script, /Join-Path \$dir 'brc-agent\.ico'/);
  assert.match(script, /Test-Path -LiteralPath \$icon/);
  assert.match(script, /Join-Path \$dir 'brc-agent\.cmd'/, 'older packages without the icon keep the launcher fallback');
  assert.match(script, /Set-ItemProperty -Path \$key -Name DisplayIcon -Value \$icon/);
  assert.ok(!/DisplayIcon -Value \(Join-Path \$dir 'brc-agent\.cmd'\)/.test(script), 'DisplayIcon must not be hard-coded to the launcher');
  assert.match(script, /Get-ChildItem -LiteralPath \$dir -Recurse -Force -File/);
  assert.match(script, /\[int\]\[Math\]::Ceiling\(\[double\]\$measured \/ 1KB\)/);
  assert.match(script, /New-ItemProperty -Path \$key -Name EstimatedSize -Value \$sizeKb -PropertyType DWord/);
  assert.match(script, /try \{[\s\S]*EstimatedSize[\s\S]*\} catch \{ \}/, 'size calculation must be wrapped in try/catch');
  assert.match(script, /NoModify -Value 1 -PropertyType DWord/);
  assert.match(script, /NoRepair -Value 1 -PropertyType DWord/);

  const source = readFileSync(path.join(repoRoot, 'packages', 'agent', 'src', 'lifecycle.ts'), 'utf8');
  assert.match(source, /const script = windowsIntegrationScript\(\);/);
  assert.ok(source.includes("Join-Path $dir 'brc-agent.ico'"));
  assert.ok(source.includes('EstimatedSize'));
});

test('bundle-agent는 brc-agent.ico를 포터블 패키지 루트로 복사하고 존재를 확인한다', () => {
  const bundle = readFileSync(path.join(repoRoot, 'scripts', 'bundle-agent.mjs'), 'utf8');
  assert.match(bundle, /copyFile\(resolve\('packages\/agent\/assets\/brc-agent\.ico'\), join\(root,'brc-agent\.ico'\)\)/);
  assert.match(bundle, /await access\(join\(root,'brc-agent\.ico'\)\)/);
});
