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
test('policy model persists independent rights and updates without claiming enforcement',async t=>{
 const {m,work,store}=await fixture(t),folder=path.join(work,'protected');
 await fs.mkdir(folder);await fs.writeFile(path.join(folder,'a'),'fixture');
 const first=rights({read:false,write:false,delete:false});
 const r=await m.admin({action:'add',kind:'folder',path:folder,rights:first});
 assert.equal(r.rules[0].status,'draft');assert.deepEqual(r.rules[0].rights,first);
 const updated=rights({create:false});
 const changed=await m.admin({action:'update',kind:'folder',id:r.rules[0].id,rights:updated});
 assert.deepEqual(changed.rules[0].rights,updated);
 const persisted=new FilePermissions(store).draftSnapshot();
 assert.equal(persisted.rules.length,1);
 assert.deepEqual(persisted.rules[0].rights,updated);
 assert.equal(persisted.rules[0].path,folder);
});
test('policy model: exact identity, duplicate alias, rename, retargeting and replacement status',async t=>{
 const {m,work,store}=await fixture(t);
 const original=path.join(work,'original.txt'),alias=path.join(work,'alias.txt'),moved=path.join(work,'moved.txt');
 await fs.writeFile(original,'fixture');
 const r=await m.admin({action:'add',kind:'file',path:original,rights:rights({read:false,write:false,delete:false})});
 const id=r.rules[0].id;
 await fs.link(original,alias);
 assert.ok((await m.admin({action:'add',kind:'file',path:alias,rights:rights({read:false})})).error);
 await fs.unlink(alias);await fs.rename(original,moved);
 const s=await m.admin({action:'list',kind:'file'});
 assert.equal(s.rules[0].status,'moved');assert.equal(s.rules[0].candidatePath,moved);
 const m2=new FilePermissions(store);assert.equal(m2.enforcement,'unavailable');
 assert.equal((await m2.admin({action:'retarget',kind:'file',id,path:moved})).rules[0].status,'draft');
 await fs.unlink(moved);assert.equal((await m2.admin({action:'list',kind:'file'})).rules[0].status,'missing');
 await fs.writeFile(moved,'replacement');assert.equal((await m2.admin({action:'list',kind:'file'})).rules[0].status,'changed');
 await m2.admin({action:'remove',kind:'file',id});assert.equal(m2.hasRestrictions,false);
});
test('policy model: symlink or junction registration resolves to canonical folder',async t=>{
 const {m,work}=await fixture(t),folder=path.join(work,'private'),alias=path.join(work,'alias');
 await fs.mkdir(folder);await fs.writeFile(path.join(folder,'x'),'fixture');
 try{await fs.symlink(folder,alias,process.platform==='win32'?'junction':'dir');}
 catch(e){if(process.platform==='win32'&&['EPERM','EACCES'].includes(e.code)){t.skip('Windows junction creation unavailable');return;}throw e;}
 const r=await m.admin({action:'add',kind:'folder',path:alias,rights:rights({read:false})});
 assert.equal(r.rules[0].path,await fs.realpath(folder));
 assert.ok((await m.admin({action:'add',kind:'folder',path:folder,rights:rights({read:false})})).error);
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

test('native-required policy never becomes an inactive draft on ordinary restart',async t=>{
 const {m,work,store}=await fixture(t);
 const r=await m.admin({action:'add',kind:'folder',path:work,rights:rights({read:false})});
 const p=path.join(store,'file-permissions.json'),old=JSON.parse(await fs.readFile(p,'utf8'));
 await fs.writeFile(p,JSON.stringify({version:3,enforcement:'native-required',rules:old.rules}));
 const ordinary=new FilePermissions(store);setFilePermissions(ordinary);
 assert.equal(ordinary.requiresNative,true);
 assert.equal(ordinary.enforcement,'legacy-blocked');
 assert.equal(code(await callTool('run_command',{program:process.execPath,argv:['-v'],cwd:work})),'FILE_PROTECTION_UNAVAILABLE');
 assert.ok((await ordinary.admin({action:'remove',kind:'folder',id:r.rules[0].id})).error);
 assert.equal(JSON.parse(await fs.readFile(p,'utf8')).version,3);
 await fs.writeFile(p,JSON.stringify({version:3,enforcement:'native-required',rules:[]}));
 const empty=new FilePermissions(store);assert.equal(empty.enforcement,'legacy-blocked');
 assert.throws(()=>empty.assertWorkAvailable(),/cannot be enforced/);
});
