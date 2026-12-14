import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { createRequire } from 'node:module';
import { createServer } from 'node:net';
import { z } from 'zod';
import ExcelJS from 'exceljs';
import { zodToJsonSchema } from '../dist/core/utils/tool-json-schema.js';
import { getSupportedParams, detectUnsupportedParams } from '../dist/core/utils/unsupportedParams.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

test('Zod 4 preserves input defaults and exact strict-object validation', () => {
  const schema = z.object({path:z.string().min(1), retries:z.number().int().min(0).default(0), options:z.record(z.string(),z.unknown()).optional()}).strict().refine(x=>x.path!=='invalid');
  const input = zodToJsonSchema(schema);
  assert.deepEqual(input.required,['path']); assert.equal(input.additionalProperties,false);
  assert.deepEqual(schema.parse({path:'example'}),{path:'example',retries:0});
  assert.equal(schema.safeParse({path:'example',extra:true}).success,false);
  assert.deepEqual(getSupportedParams(schema.optional()),['path','retries','options']);
  assert.deepEqual(detectUnsupportedParams({path:'example',extra:true},schema),['extra']);
  assert.equal(z.array(z.string()).max(2).safeParse([1,2,3]).success,false);
});

test('ExcelJS streaming ZIP workbook round-trip remains compatible', async()=>{
  const dir=await mkdtemp(join(tmpdir(),'brc-xlsx-regression-'));
  try { const filename=join(dir,'sample.xlsx'); const writer=new ExcelJS.stream.xlsx.WorkbookWriter({filename}); const sheet=writer.addWorksheet('test'); sheet.addRow(['가나다',42]).commit(); sheet.commit(); await writer.commit(); const reader=new ExcelJS.Workbook(); await reader.xlsx.readFile(filename); assert.equal(reader.getWorksheet('test').getCell('A1').value,'가나다'); assert.equal(reader.getWorksheet('test').getCell('B1').value,42); } finally { await rm(dir,{recursive:true,force:true}); }
});

test('Markdown PDF generation uses actual installed browser',{timeout:150000},async()=>{
  const dir=await mkdtemp(join(tmpdir(),'brc-pdf-regression-'));
  const modulePath=new URL('../dist/core/tools/pdf/markdown.js',import.meta.url).href;
  try {
    const script=`const {parseMarkdownToPdf}=await import(${JSON.stringify(modulePath)}); const bytes=await parseMarkdownToPdf('# BRC dependency smoke test\\n\\nSynthetic text only.',{launch_options:{timeout:60000,protocolTimeout:60000}}); if(bytes.length<1000||Buffer.from(bytes).subarray(0,5).toString()!=='%PDF-')throw Error('invalid PDF'); console.log('PDF verified');process.exit(0);`;
    const result=await promisify(execFile)(process.execPath,['--input-type=module','-e',script],{env:{...process.env,BRC_HOME:join(dir,'brc'),PUPPETEER_CACHE_DIR:join(dir,'cache')},timeout:130000});
    assert.match(result.stdout,/PDF verified/);
  } finally {await rm(dir,{recursive:true,force:true});}
});


test('PDF file server listens only on loopback and releases its port even when browser launch fails', {timeout:20000}, async()=>{
  const req=createRequire(import.meta.url);
  const {serveDirectory,closeServer}=req(join(dirname(req.resolve('md-to-pdf')),'lib/serve-dir.js'));
  const {mdToPdf}=req('md-to-pdf');
  const dir=await mkdtemp(join(tmpdir(),'brc-pdf-loopback-'));
  try {
    const server=await serveDirectory({basedir:dir,port:0});
    const address=server.address(); assert.equal(address.address,'127.0.0.1'); const port=address.port;
    await closeServer(server);
    await assert.rejects(mdToPdf({content:'# Synthetic'},{basedir:dir,port,launch_options:{executablePath:join(dir,'nonexistent-browser'),timeout:2000}}));
    const probe=createServer();
    await new Promise((resolve,reject)=>{probe.once('error',reject);probe.listen(port,'127.0.0.1',resolve);});
    await new Promise((resolve,reject)=>probe.close(error=>error?reject(error):resolve()));
  } finally {await rm(dir,{recursive:true,force:true});}
});
