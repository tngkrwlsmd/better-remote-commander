// Actual BRC dispatcher under the scoped CI minifilter.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const root=await fs.realpath(process.argv[2]),cwd=path.join(root,'public');
process.env.BRC_HOME=path.join(cwd,'worker-home');process.env.BRC_PLUGINS='none';
const load=p=>import(pathToFileURL(path.join(process.env.GITHUB_WORKSPACE,p)).href);
const {configManager}=await load('packages/agent/dist/core/config-manager.js');
const {callTool}=await load('packages/agent/dist/dispatcher.js');
let passed=0;
const ok=(name,value)=>{assert.ok(value,name);console.log('PASS BRC '+name);passed++;};
const output=r=>r.content.filter(c=>c.type==='text').map(c=>c.text).join('\n');
try{
 await configManager.setValue('allowedDirectories',[root]);
 const script="const fs=require('node:fs');console.log(fs.readFileSync(process.argv[1],'utf8'))";
 let r=await callTool('run_command',{cwd,program:process.execPath,argv:['-e',script,path.join(cwd,'a.txt')]});
 ok('original direct command',!r.isError&&r.structuredContent.exitCode===0&&output(r).includes('synthetic fixture'));
 r=await callTool('run_command',{cwd,program:process.execPath,argv:['-e',script,path.join(root,'private','a.txt')]});
 ok('child interpreter denied',r.structuredContent?.commandExecuted===true&&r.structuredContent.exitCode!==0&&/EACCES|EPERM|access is denied/i.test(output(r)));
 r=await callTool('read_files',{path:root,files:[{path:'public/a.txt'}]});ok('ordinary file read',!r.isError);
 r=await callTool('read_files',{path:root,files:[{path:'private/a.txt'}]});ok('protected file read denied',r.isError===true);
 r=await callTool('edit_files',{path:cwd,changes:[{path:'brc-created.txt',expected_sha256:null,content:'fixture created'}],dryRun:false});
 ok('ordinary file creation',!r.isError&&(await fs.readFile(path.join(cwd,'brc-created.txt'),'utf8'))==='fixture created');
 r=await callTool('edit_files',{path:path.join(root,'private'),changes:[{path:'brc-created.txt',expected_sha256:null,content:'must fail'}],dryRun:false});
 ok('protected creation denied',r.isError===true);
 console.log('BRC_WINDOWS_NATIVE_AGENT_PASS '+passed);await configManager.close();process.exit(0);
}catch(e){console.error('BRC_WINDOWS_NATIVE_AGENT_FAIL',e);await configManager.close().catch(()=>{});process.exit(1);}
