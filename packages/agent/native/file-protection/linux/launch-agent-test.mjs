// The real dispatcher runs only in the dedicated non-root native worker.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
process.env.BRC_HOME='/fixture/public/brc-launch-home';
const {configManager}=await import('/brc/packages/agent/dist/core/config-manager.js');
const {callTool}=await import('/brc/packages/agent/dist/dispatcher.js');
try{
 assert.equal(process.getuid(),10001);
 assert.equal(process.env.BRC_SUPERVISOR_FIXTURE_SECRET,undefined);
 await configManager.setValue('allowedDirectories',['/fixture']);
 await configManager.setValue('defaultShell','/bin/sh');
 let r=await callTool('read_files',{path:'/fixture/swap',files:[{path:'one'}]});
 assert.ok(!r.isError);
 r=await callTool('read_files',{path:'/fixture/swap',files:[{path:'two'}]});
 assert.equal(r.isError,true);
 r=await callTool('run_command',{cwd:'/fixture/swap',command:'cat one | cat',raw:true});
 assert.equal(r.structuredContent.exitCode,0);
 r=await callTool('run_command',{cwd:'/fixture/swap',command:'cat two',raw:true});
 assert.notEqual(r.structuredContent.exitCode,0);
 await assert.rejects(fs.readFile('/control/policy'),{code:'EACCES'});
 const job=await callTool('jobs',{action:'start',cwd:'/fixture/swap',command:'cat two'});
 assert.ok(!job.isError);
 const id=job.structuredContent.id;
 await callTool('jobs',{action:'wait',ids:[id],timeout_ms:20000});
 const result=await callTool('jobs',{action:'get',id});
 assert.match(JSON.stringify(result),/FAILED|failed|Permission denied|EACCES/);
 console.log('BRC_NATIVE_LAUNCH_DISPATCHER_PASS');
}finally{await configManager.close();}
