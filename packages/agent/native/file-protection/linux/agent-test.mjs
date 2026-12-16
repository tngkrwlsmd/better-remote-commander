// Runs only in the diskless test guest, in the cgroup selected by the native
// fixture loader. Calls the real BRC dispatcher without command substitution.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import fs from 'node:fs/promises';
process.env.BRC_HOME='/fixture/public/brc-home';
const {configManager}=await import('/brc/packages/agent/dist/core/config-manager.js');
const {callTool}=await import('/brc/packages/agent/dist/dispatcher.js');
let passed=0;
function ok(name,value){assert.ok(value,name);console.log('PASS BRC '+name);passed++;}
const output=r=>r.content.filter(c=>c.type==='text').map(c=>c.text).join('\n');
const hash=s=>createHash('sha256').update(s).digest('hex');
const cwd='/fixture/public';
try {
 await configManager.setValue('allowedDirectories',['/fixture']);
 await configManager.setValue('defaultShell','/bin/sh');
 let r=await callTool('run_command',{cwd,command:"cat /fixture/public/a | cat",raw:true});
 ok('original shell command',!r.isError&&r.structuredContent.exitCode===0&&output(r).includes('--- stdout ---\n'));
 r=await callTool('run_command',{cwd,command:"cat /fixture/private/a",raw:true});
 ok('kernel denies shell file access',r.structuredContent?.commandExecuted===true&&r.structuredContent.exitCode!==0&&/Permission denied/.test(output(r)));
 r=await callTool('run_command',{cwd,program:'/usr/bin/python3',argv:['-c',"assert open('/fixture/public/a').read();\ntry:\n open('/fixture/private/a').read()\nexcept PermissionError:\n pass\nelse:\n raise RuntimeError('not protected')"]});
 ok('original direct interpreter launch',!r.isError&&r.structuredContent.exitCode===0);
 r=await callTool('read_files',{path:'/fixture',files:[{path:'public/a'}]});
 ok('normal explicit read',!r.isError);
 r=await callTool('read_files',{path:'/fixture',files:[{path:'private/a'}]});
 ok('kernel denies agent internal file read',r.isError===true&&/EACCES|Permission denied/i.test(output(r)));
 r=await callTool('edit_files',{path:'/fixture/public',changes:[{path:'brc-created',expected_sha256:null,content:'fixture created'}],dryRun:false});
 ok('normal explicit creation',!r.isError&&(await fs.readFile(cwd+'/brc-created','utf8'))==='fixture created');
 r=await callTool('edit_files',{path:'/fixture/backup',changes:[{path:'old',expected_sha256:hash('backup'),content:'replacement'}],dryRun:false});
 ok('kernel denies agent internal file mutation',r.isError===true&&(await fs.readFile('/fixture/backup/old','utf8'))==='backup');
 r=await callTool('git',{path:'/fixture/public/repo',action:'status'});
 ok('original Git tool',!r.isError);
 const start=await callTool('jobs',{action:'start',cwd,command:"cat /fixture/public/a"});
 ok('background job accepted',!start.isError&&typeof start.structuredContent.id==='string');
 const id=start.structuredContent.id;
 r=await callTool('jobs',{action:'wait',ids:[id],timeout_ms:20000});
 ok('background job completes',!r.isError);
 r=await callTool('jobs',{action:'get',id});
 ok('background result from original runner',JSON.stringify(r).includes('SUCCEEDED')||JSON.stringify(r).includes('succeeded'));
 const startDenied=await callTool('jobs',{action:'start',cwd,command:"cat /fixture/private/a"});
 ok('protected command is launched as ordinary job',!startDenied.isError);
 const id2=startDenied.structuredContent.id;
 await callTool('jobs',{action:'wait',ids:[id2],timeout_ms:20000});
 r=await callTool('jobs',{action:'get',id:id2});
 ok('kernel denies background file access',JSON.stringify(r).match(/FAILED|failed|Permission denied|EACCES/)!==null);
 console.log('BRC_NATIVE_AGENT_PASS '+passed);
 await configManager.close();
 process.exit(0);
} catch(e) {
 console.error('BRC_NATIVE_AGENT_FAIL',e);
 await configManager.close().catch(()=>{});
 process.exit(1);
}
