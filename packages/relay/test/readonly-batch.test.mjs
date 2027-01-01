import {test,after} from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import {mkdtempSync,rmSync} from 'node:fs';
import WebSocket from 'ws';
import {buildRelay} from '../dist/app.js';
import {BRC_PROTOCOL_VERSION} from 'brc-shared';

const dir=mkdtempSync(path.join(os.tmpdir(),'brc-rob-'));
const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:path.join(dir,'r.sqlite'),sessionSecret:'s',adminUser:'admin',adminPassword:'pw',relayVersion:'t'},()=>{});
await new Promise(r=>relay.http.listen(0,'127.0.0.1',r));
const base='http://127.0.0.1:'+relay.http.address().port;
const form=(o)=>new URLSearchParams(o).toString();
const post=(p,body,cookie)=>fetch(base+p,{method:'POST',redirect:'manual',headers:{...(cookie?{cookie}:{}),'content-type':'application/x-www-form-urlencoded'},body:form(body)});
let cookie,csrf,agent;
after(async()=>{agent?.terminate();relay.http.closeAllConnections();await relay.close();rmSync(dir,{recursive:true,force:true});});

const login=await post('/auth/login',{username:'admin',password:'pw',returnTo:'/brc'});
cookie=(login.headers.get('set-cookie')??'').split(';')[0];
const page=await (await fetch(base+'/auth/links',{headers:{cookie}})).text();
csrf=page.match(/name="csrf" value="([^"]+)"/)[1];
const user=relay.store.getUserByName('admin');
const token=relay.store.issueDeviceToken('pc1',user.id,'PC','linux');
const tools=['project_context','search','read_files','edit_files','git','run_command','jobs','checks','worktrees','gui_observe','gui_act','gui_run','batch_tools'].map(name=>({name,description:name,inputSchema:{type:'object',properties:{}}}));
agent=new WebSocket(base.replace('http','ws')+'/ws',{headers:{Authorization:'Bearer '+token}});
await new Promise(r=>agent.on('open',r));
agent.send(JSON.stringify({type:'hello',protocol:BRC_PROTOCOL_VERSION,device:{deviceId:'pc1',name:'PC',platform:'linux',arch:'x64',hostname:'h',agentVersion:'1',coreVersion:'1'},tools}));
const calls=[];
agent.on('message',d=>{const m=JSON.parse(d);if(m.type==='call'){calls.push(m.tool);agent.send(JSON.stringify({type:'result',id:m.id,result:{content:[{type:'text',text:'ok:'+m.tool}]}}));}});
await new Promise(r=>setTimeout(r,200));

async function mint(mode,days='7'){
  const r=await post('/auth/links',{csrf,name:'t-'+mode,mode,days},cookie);
  assert.equal(r.status,200);
  const html=await r.text();
  const m=html.match(/value="http[^"]+\/c\/(brc_link_[A-Za-z0-9_-]{43})\/mcp"/);return [m[0],base+'/c/'+m[1]+'/mcp',m[1]];
}
const rpc=(url,method,params)=>fetch(url,{method:'POST',headers:{'content-type':'application/json',accept:'application/json, text/event-stream'},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})}).then(async r=>{const t=await r.text();const j=t.startsWith('event')?JSON.parse(t.split('data: ')[1]):JSON.parse(t);return {status:r.status,body:j};});

import {readOnlyToolAllowed,readOnlyToolListed} from '../dist/mcp/server.js';
const readCalls=[
  ['project_context',{}],
  ['search',{action:'text'}],
  ['search',{action:'files'}],
  ['search',{action:'symbols'}],
  ['read_files',{path:'.',files:[{path:'a'}]}],
  ['git',{action:'status'}],
  ['git',{action:'diff'}],
  ['git',{action:'log'}],
  ['checks',{action:'discover'}],
  ['checks',{action:'preview'}],
  ['worktrees',{action:'list'}],
  ['gui_observe',{mode:'image'}],
];
const blockedCalls=[
  ['checks',{action:'run'}],
  ['worktrees',{action:'create'}],
  ['git',{action:'commit'}],
  ['git',{}],
  ['edit_files',{}],
  ['run_command',{}],
  ['jobs',{action:'list'}],
  ['search',{action:'command'}],
  ['read_files',{path:'.',files:[{path:'a'}],isUrl:true}],
  ['gui_act',{actions:[]}],
  ['gui_run',{goal:'x',maxSteps:2,timeoutMs:5000}],
];

test('read-only action guard fails closed on malformed input',()=>{
  assert.equal(readOnlyToolAllowed('list_devices'),true);
  assert.equal(readOnlyToolListed('batch_tools'),false);
  for(const args of [undefined,null,'status',[],{}, {action:['status']}]){
    assert.equal(readOnlyToolAllowed('git',args),false);
  }
});

test('read-only MCP lists inspection tools and guards actions before routing to the device',async()=>{
  const url=(await mint('read'))[1];
  const list=(await rpc(url,'tools/list',{})).body.result.tools;
  const allowedNames=new Set(['list_devices',...readCalls.map(([name])=>name)]);
  assert.deepEqual(list.map(tool=>tool.name).sort(),[...allowedNames].sort());
  assert.ok(list.every(tool=>tool.annotations.readOnlyHint));
  assert.match(list.find(tool=>tool.name==='checks').description,/discover, preview/);

  const before=calls.length;
  for(const [name,args] of blockedCalls){
    const response=await rpc(url,'tools/call',{name,arguments:args});
    assert.equal(response.body.result.isError,true,name);
    assert.match(response.body.result.content[0].text,/READ_ONLY_CONNECTION/,name);
  }
  const legacy=await rpc(url,'tools/call',{name:'batch_tools',arguments:{calls:[]}});
  assert.match(legacy.body.result.content[0].text,/UNKNOWN_TOOL/);
  assert.equal(calls.length,before);

  for(const [name,args] of readCalls){
    const response=await rpc(url,'tools/call',{name,arguments:args});
    assert.equal(response.body.result.content[0].text,'ok:'+name);
  }
  assert.deepEqual(calls.slice(before),readCalls.map(([name])=>name));
});

test('full MCP routes run checks and worktree creation',async()=>{
  const url=(await mint('full'))[1];
  for(const [name,action] of [['checks','run'],['worktrees','create']]){
    const response=await rpc(url,'tools/call',{name,arguments:{action}});
    assert.equal(response.body.result.content[0].text,'ok:'+name);
  }
});

test('full MCP routes GUI input control and bounded autonomous runs only',async()=>{
  const url=(await mint('full'))[1];
  const act=await rpc(url,'tools/call',{name:'gui_act',arguments:{actions:[{type:'click',x:1,y:2}]}});
  assert.equal(act.body.result.content[0].text,'ok:gui_act');
  const noLimits=await rpc(url,'tools/call',{name:'gui_run',arguments:{goal:'x'}});
  assert.equal(noLimits.body.result.isError,true);
  assert.match(noLimits.body.result.content[0].text,/GUI_LIMIT_REQUIRED/);
  const run=await rpc(url,'tools/call',{name:'gui_run',arguments:{goal:'x',maxSteps:3,timeoutMs:5000}});
  assert.equal(run.body.result.content[0].text,'ok:gui_run');
});
