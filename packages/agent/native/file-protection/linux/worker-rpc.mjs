// Fixed non-root worker entry point for the isolated controller integration.
// No relay credentials, privileged APIs, or policy-manager methods.
import readline from 'node:readline';
import assert from 'node:assert/strict';
process.env.BRC_HOME='/fixture/live-worker/home';
process.env.BRC_PLUGINS='none';
assert.equal(process.getuid(),10001);
const {configManager}=await import('/brc/packages/agent/dist/core/config-manager.js');
const {callTool}=await import('/brc/packages/agent/dist/dispatcher.js');
await configManager.setValue('allowedDirectories',['/fixture/live-worker']);
await configManager.setValue('defaultShell','/bin/sh');
const send=x=>process.stdout.write('BRC_RPC '+JSON.stringify(x)+'\n');
send({ready:true});
try{
 for await(const line of readline.createInterface({input:process.stdin,crlfDelay:Infinity})){
  if(Buffer.byteLength(line)>262144)throw Error('request too large');
  const q=JSON.parse(line);
  if(!Number.isSafeInteger(q.id)||typeof q.name!=='string'||!q.args||typeof q.args!=='object')throw Error('invalid request');
  const result=await callTool(q.name,q.args);
  const reply=JSON.stringify({id:q.id,result});
  if(Buffer.byteLength(reply)>1048576)throw Error('result too large');
  process.stdout.write('BRC_RPC '+reply+'\n');
 }
}finally{await configManager.close();}
