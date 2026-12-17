// Runs inside the disposable Linux guest before the worker is released.
// Exercise actual owner policy storage, reload and compilation, not hand-coded map masks.
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
process.env.BRC_HOME='/fixture-policy';
const {FilePermissions}=await import('/brc/packages/agent/dist/runtime/file-permissions.js');
const {compileDraft}=await import('/brc-policy-compiler.mjs');
const rights=over=>({read:true,write:true,create:true,delete:true,...over});
await fs.mkdir('/fixture-policy',{mode:0o700});
await fs.writeFile('/fixture/relocated/absent','temporary',{flag:'wx'});
const owner=new FilePermissions('/fixture-policy');
const rules=[
 ['folder','/fixture/private',{read:false,write:false,create:false,delete:false}],
 ['file','/fixture/individual/keep',{read:false,write:false,delete:false}],
 ['folder','/fixture/backup',{write:false,delete:false}],
 ['folder','/fixture/no-create',{create:false}],
 ['folder','/fixture/readonly',{write:false}],
 ['folder','/fixture/read-blocked',{read:false}],
 ['file','/fixture/relocated/selected',{read:false,write:false,delete:false}],
 ['file','/fixture/relocated/absent',{read:false,write:false,delete:false}],
];
for(const [kind,path,over] of rules){
 const r=await owner.admin({action:'add',kind,path,rights:rights(over)});
 assert.equal(r.error,undefined);
 assert.equal(r.enforcement,'unavailable');
 assert.ok(r.rules.some(x=>x.path===path&&x.status==='draft'));
}
const loaded=new FilePermissions('/fixture-policy');
const snapshot=loaded.draftSnapshot();
assert.equal(snapshot.rules.length,rules.length);
const compiled=await compileDraft(snapshot);
assert.equal(compiled.names,8);
assert.ok(compiled.inodes>=10);
assert.equal((await compileDraft(snapshot)).text,compiled.text);
const invalid=structuredClone(snapshot);invalid.rules[0].identity='invalid';
await assert.rejects(compileDraft(invalid),/identity changed/);
assert.equal(loaded.enforcement,'unavailable');
await fs.writeFile('/brc-policy.plan',compiled.text,{flag:'wx',mode:0o600});
await fs.unlink('/fixture/relocated/absent');
console.log('BRC_DRAFT_POLICY_COMPILED '+compiled.inodes+' inode rules '+compiled.names+' name reservations');
