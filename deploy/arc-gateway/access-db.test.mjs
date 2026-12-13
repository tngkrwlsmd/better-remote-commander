import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openArcAccess} from './access-db.mjs';
test('ARC authorization connections permit required fields but reject unrelated credential data and mutations',()=>{
 const dir=mkdtempSync(join(tmpdir(),'arc-db-')),path=join(dir,'db.sqlite');
 const seed=new DatabaseSync(path);
 seed.exec("CREATE TABLE users(id TEXT,password_hash TEXT); INSERT INTO users VALUES('u','fixture'); CREATE TABLE oauth_clients(client_id TEXT,client_secret TEXT); CREATE TABLE arc_reverse_devices(device_id TEXT,user_id TEXT,token_hash TEXT,enabled INTEGER,name TEXT); INSERT INTO arc_reverse_devices VALUES('d','u','h',1,'fixture'); CREATE TABLE tokens(token_hash TEXT,kind TEXT,user_id TEXT,client_id TEXT,scopes TEXT,resource TEXT,expires_at INTEGER,revoked INTEGER,created_at INTEGER); INSERT INTO tokens VALUES('t','access','u','c','mcp:tools','https://fixture/arc/mcp',123,0,1); CREATE TABLE security_client_access(client_id TEXT,mode TEXT,device_ids TEXT);");
 seed.close();
 const db=openArcAccess(path);
 try{
  assert.equal(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='arc_reverse_devices'").get()['1'],1);
  assert.equal(db.prepare("SELECT d.device_id,d.user_id,d.token_hash FROM arc_reverse_devices d JOIN users u ON u.id=d.user_id WHERE d.token_hash=? AND d.enabled=1").get('h').device_id,'d');
  assert.equal(db.prepare("SELECT t.user_id,t.client_id,t.scopes,t.resource,t.expires_at,t.revoked FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.kind='access'").get('t').user_id,'u');
  for(const sql of ['SELECT password_hash FROM users','SELECT * FROM users','SELECT client_secret FROM oauth_clients','SELECT created_at FROM tokens','SELECT sql FROM sqlite_master','UPDATE users SET id=1','PRAGMA user_version','ATTACH DATABASE ":memory:" AS x'])assert.throws(()=>db.prepare(sql).run(),/not authorized|prohibited/i);
 }finally{db.close();rmSync(dir,{recursive:true,force:true});}
});
