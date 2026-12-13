import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {createDatabaseResolver,loadKey} from './resolver.mjs';
const dbPath='/data/relay.sqlite';
const key=loadKey('/arc-key/key');
const resolve=createDatabaseResolver(dbPath,key);
const db=new DatabaseSync(dbPath,{readOnly:true});
let count=0;
try {
 assert.equal(db.prepare('PRAGMA quick_check').get().quick_check,'ok');
 assert.equal(db.prepare('PRAGMA foreign_key_check').all().length,0);
 for(const [resource,dir,other] of [['/arc/mcp','/routes-phone','/arc-emulator/mcp'],['/arc-emulator/mcp','/routes-emulator','/arc/mcp']]){
  for(const r of JSON.parse(readFileSync(dir+'/routes.json','utf8'))){
   const result=resolve(r.userId,resource);
   assert.ok(result);
   assert.ok(result.host===r.host&&result.port===r.port&&result.token===readFileSync(dir+'/'+r.tokenFile,'utf8').trim(),'legacy mapping mismatch');
   assert.ok(resolve(r.userId,resource,result.deviceId)?.deviceId===result.deviceId);
   assert.equal(resolve('nonexistent-user',resource,result.deviceId),null);
   assert.equal(resolve(r.userId,other,result.deviceId),null);
   count++;
  }
 }
 assert.equal(db.prepare('SELECT count(*) n FROM arc_devices').get().n,count);
 assert.equal(db.prepare('SELECT count(*) n FROM arc_device_grants').get().n,count);
 console.log('Verified original endpoint and credential for all '+count+' devices; ownership and audience isolation passed');
}finally{db.close();}
