import {test,after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
const root=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),'brc-file-policy-')));
process.env.BRC_HOME=path.join(root,'config');
const {FilePermissions,setFilePermissions}=await import('../dist/runtime/file-permissions.js');
const {configManager}=await import('../dist/core/config-manager.js');
const {callTool}=await import('../dist/dispatcher.js');
await configManager.setValue('allowedDirectories',[root]);
const rights=(over={})=>({read:true,write:true,create:true,delete:true,...over});
const code=r=>r.structuredContent?.error?.code;
const good=r=>assert.ok(!r.isError,JSON.stringify(r));
const denied=promise=>assert.rejects(promise,e=>e.code==='FILE_PERMISSION_DENIED');
async function fixture(t){
 const dir=await fs.mkdtemp(path.join(root,'case-')),store=path.join(dir,'policy'),work=path.join(dir,'work');
 await fs.mkdir(store);await fs.mkdir(work);
 const m=new FilePermissions(store);setFilePermissions(m);
 t.after(()=>setFilePermissions(undefined));return {m,work,store};
}
after(async()=>{setFilePermissions(undefined);await configManager.close();await fs.rm(root,{recursive:true,force:true,maxRetries:6,retryDelay:100});});
test('draft rules are explicitly inactive; all existing command forms remain unchanged',async t=>{
 const {m,work}=await fixture(t);
 const script=path.join(work,'script.js');
 await fs.writeFile(script,'console.log("fixture")');
 const command=()=>callTool('run_command',{program:process.execPath,argv:[script],cwd:work});
 good(await command());
 const r=await m.admin({action:'add',kind:'folder',path:work,rights:rights({read:false,delete:false})});
 assert.equal(r.enforcement,'unavailable');assert.equal(r.rules[0].status,'draft');
 assert.equal((await command()).structuredContent.stdout.trim(),'fixture');
 const read=await callTool('read_files',{path:work,files:[{path:'script.js'}]});
 good(read);assert.match(JSON.stringify(read),/fixture/);
 // This build must never claim that the draft has actually blocked a file.
});
test('file model: independently evaluates selected path, rights, inheritance and unrelated objects',async t=>{
 const {m,work}=await fixture(t),folder=path.join(work,'protected'),safe=path.join(work,'safe.txt');
 await fs.mkdir(folder);await fs.writeFile(safe,'safe');await fs.writeFile(path.join(folder,'a'),'fixture');
 const r=await m.admin({action:'add',kind:'folder',path:folder,rights:rights({read:false,write:false,delete:false})});
 assert.equal(r.rules[0].status,'draft');
 for(const op of ['read','write','delete'])await denied(m.check(path.join(folder,'a'),[op]));
 await m.check(path.join(folder,'new'),['create']);
 await m.check(safe,['read','write','delete']);
 await m.check(work,['read']);
 await denied(m.check(work,['delete'],true));
 const rule=r.rules[0];
 await m.admin({action:'update',kind:'folder',id:rule.id,rights:rights({create:false})});
 await denied(m.check(path.join(folder,'new'),['create']));
 await m.check(path.join(folder,'a'),['read','write','delete']);
});
test('file model: exact identity, hard links, rename, persistent draft and retargeting',async t=>{
 const {m,work,store}=await fixture(t);
 const original=path.join(work,'original.txt'),alias=path.join(work,'alias.txt'),moved=path.join(work,'moved.txt');
 await fs.writeFile(original,'fixture');
 const r=await m.admin({action:'add',kind:'file',path:original,rights:rights({read:false,write:false,delete:false})});
 const id=r.rules[0].id;await fs.link(original,alias);await denied(m.check(alias,['read']));
 await fs.unlink(alias);await fs.rename(original,moved);
 const s=await m.admin({action:'list',kind:'file'});assert.equal(s.rules[0].status,'moved');assert.equal(s.rules[0].candidatePath,moved);
 await denied(m.check(moved,['read']));await denied(m.check(original,['create']));
 const m2=new FilePermissions(store);assert.equal(m2.enforcement,'unavailable');await denied(m2.check(moved,['read']));
 assert.equal((await m2.admin({action:'retarget',kind:'file',id,path:moved})).rules[0].status,'draft');
 await fs.unlink(moved);assert.equal((await m2.admin({action:'list',kind:'file'})).rules[0].status,'missing');
 await fs.writeFile(moved,'replacement');assert.equal((await m2.admin({action:'list',kind:'file'})).rules[0].status,'changed');
 await denied(m2.check(moved,['read']));
 await m2.admin({action:'remove',kind:'file',id});assert.equal(m2.hasRestrictions,false);
});
test('file model: symlink/junction resolves to actual protected folder',async t=>{
 const {m,work}=await fixture(t),folder=path.join(work,'private'),alias=path.join(work,'alias');
 await fs.mkdir(folder);await fs.writeFile(path.join(folder,'x'),'fixture');
 await m.admin({action:'add',kind:'folder',path:folder,rights:rights({read:false})});
 try{await fs.symlink(folder,alias,process.platform==='win32'?'junction':'dir');}
 catch(e){if(process.platform==='win32'&&['EPERM','EACCES'].includes(e.code)){t.skip('Windows junction creation unavailable');return;}throw e;}
 await denied(m.check(path.join(alias,'x'),['read']));
});
test('file model: unrelated hard-linked file is allowed; alias of a selected subtree is denied',async t=>{
 const {m,work}=await fixture(t),folder=path.join(work,'private');
 await fs.mkdir(folder);await fs.writeFile(path.join(folder,'x'),'fixture');await fs.writeFile(path.join(work,'public'),'public');
 await fs.link(path.join(folder,'x'),path.join(work,'private-alias'));await fs.link(path.join(work,'public'),path.join(work,'public-alias'));
 await m.admin({action:'add',kind:'folder',path:folder,rights:rights({read:false})});
 await denied(m.check(path.join(work,'private-alias'),['read']));await m.check(path.join(work,'public-alias'),['read']);
});
test('legacy restrictive policy is not silently downgraded; owner can resolve it without command inspection',async t=>{
 const {m,work,store}=await fixture(t);
 const r=await m.admin({action:'add',kind:'folder',path:work,rights:rights({read:false})});
 const p=path.join(store,'file-permissions.json'),old=JSON.parse(await fs.readFile(p,'utf8'));
 await fs.writeFile(p,JSON.stringify({version:1,rules:old.rules}));
 const legacy=new FilePermissions(store);setFilePermissions(legacy);
 assert.equal(legacy.enforcement,'legacy-blocked');
 const run=()=>callTool('run_command',{program:process.execPath,argv:['-e','console.log("normal")'],cwd:work});
 assert.equal(code(await run()),'FILE_PROTECTION_UNAVAILABLE');
 assert.equal((await legacy.admin({action:'list',kind:'folder'})).rules[0].status,'unverified');
 await legacy.admin({action:'remove',kind:'folder',id:r.rules[0].id});
 assert.equal(legacy.enforcement,'unavailable');good(await run());
});
test('corrupt policy fails closed without inspecting commands',async t=>{
 const {work,store}=await fixture(t);
 await fs.writeFile(path.join(store,'file-permissions.json'),'{bad');
 const m=new FilePermissions(store);setFilePermissions(m);
 assert.equal(m.supported,false);
 assert.equal(code(await callTool('run_command',{program:process.execPath,argv:['-v'],cwd:work})),'FILE_PERMISSION_UNVERIFIED');
});

test('draft recovery persists revisions and refuses stale or changed targets',async t=>{
 const {m,work,store}=await fixture(t),file=path.join(work,'revision.txt');
 await fs.writeFile(file,'fixture');
 const add=await m.admin({action:'add',kind:'file',path:file,rights:rights({read:false}),expectedRevision:0});
 assert.equal(add.revision,1);assert.equal(add.previousRevision,0);
 const id=add.rules[0].id;
 const updated=await m.admin({action:'update',kind:'file',id,rights:rights({read:true}),expectedRevision:1});
 assert.equal(updated.revision,2);
 assert.ok((await m.admin({action:'restore',kind:'file',expectedRevision:1,restoreRevision:0})).error);
 const fresh=new FilePermissions(store);
 const before=await fresh.admin({action:'list',kind:'file'});
 assert.equal(before.revision,2);assert.equal(before.previousRevision,1);
 const restored=await fresh.admin({action:'restore',kind:'file',expectedRevision:2,restoreRevision:1});
 assert.equal(restored.revision,3);assert.equal(restored.rules[0].rights.read,false);assert.equal(restored.enforcement,'unavailable');
 const again=new FilePermissions(store);
 assert.equal((await again.admin({action:'list',kind:'file'})).revision,3);
 await fs.rename(file,file+'.old');await fs.writeFile(file,'replacement');
 assert.ok((await again.admin({action:'restore',kind:'file',expectedRevision:3,restoreRevision:2})).error);
 assert.equal((await again.admin({action:'list',kind:'file'})).revision,3);
});

test('managed policy serializes activation with real-work admission and refuses failed generations',async t=>{
 const {ManagedFilePermissions}=await import('../dist/runtime/managed-file-permissions.js');
 const {work,store}=await fixture(t),file=path.join(work,'managed.txt');
 await fs.writeFile(file,'fixture');
 let fail=false,healthy=true,release,entered;
 const policy=new ManagedFilePermissions(store,{
  async quiesce(){},
  async activate(snapshot){if(fail)throw Error('activation failed');return snapshot.revision;},
  async verify(){if(!healthy)throw Error('worker unavailable');},
  async call(){entered?.();await new Promise(r=>{release=r;});return 'result';}
 });
 assert.throws(()=>policy.assertWorkAvailable());
 await policy.initialize();policy.assertWorkAvailable();
 const started=new Promise(r=>{entered=r;});
 const workCall=policy.dispatch('read_files',{path:file});await started;
 assert.ok((await policy.admin({action:'add',kind:'file',path:file,rights:rights({read:false})})).error);
 release();assert.equal(await workCall,'result');
 fail=true;
 const saved=await policy.admin({action:'add',kind:'file',path:file,rights:rights({read:false})});
 assert.ok(saved.error);assert.throws(()=>policy.assertWorkAvailable());
 const r=await policy.admin({action:'list',kind:'file'});assert.equal(r.rules.length,1);
 fail=false;await policy.initialize();assert.equal(policy.lastActivation,r.revision);policy.assertWorkAvailable();
 healthy=false;await assert.rejects(policy.dispatch('read_files',{path:file}));assert.throws(()=>policy.assertWorkAvailable());
});

test('managed policy drains the old scope before persisting and suspends on drain failure',async t=>{
 const {ManagedFilePermissions}=await import('../dist/runtime/managed-file-permissions.js');
 const {work,store}=await fixture(t),file=path.join(work,'quiesce.txt');
 await fs.writeFile(file,'fixture');
 let failDrain=false,holdDrain=false,unblock,entered,alive=false,verified=true,drains=0;
 const policy=new ManagedFilePermissions(store,{
  async quiesce(){
   drains++;
   if(failDrain)throw Error('drain failed');
   if(holdDrain){entered();await new Promise(r=>{unblock=r;});}
   alive=false;
  },
  async activate(snapshot){assert.equal(alive,false);alive=true;return snapshot.revision;},
  async verify(){if(!alive||!verified)throw Error('unverified');},
  async call(){return 'ok';}
 });
 await policy.initialize();assert.equal(alive,true);
 holdDrain=true;
 const draining=new Promise(r=>{entered=r;});
 const mutation=policy.admin({action:'add',kind:'file',path:file,rights:rights({read:false})});
 await draining;
 assert.equal(new FilePermissions(store).draftSnapshot().revision,0);
 assert.ok((await policy.admin({action:'add',kind:'file',path:file,rights:rights({read:true})})).error);
 await assert.rejects(policy.dispatch('read_files',{path:file}));
 holdDrain=false;unblock();
 const saved=await mutation;assert.equal(saved.error,undefined);assert.equal(saved.revision,1);
 assert.equal(alive,true);assert.equal(await policy.dispatch('read_files',{path:file}),'ok');
 failDrain=true;
 assert.ok((await policy.admin({action:'remove',kind:'file',id:saved.rules[0].id})).error);
 assert.equal(new FilePermissions(store).draftSnapshot().revision,1);
 assert.throws(()=>policy.assertWorkAvailable());
 failDrain=false;await policy.initialize();
 verified=false;const count=drains;
 await assert.rejects(policy.dispatch('read_files',{path:file}));
 assert.equal(drains,count+1);assert.equal(alive,false);assert.throws(()=>policy.assertWorkAvailable());
});
