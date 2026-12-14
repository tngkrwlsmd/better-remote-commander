import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SqliteStore, sha256 } from '../dist/store/sqlite.js';

test('legacy API keys and OAuth grants migrate without fabricated first connection or raw credentials',()=>{
 const dir=mkdtempSync(join(tmpdir(),'credential-migration-')),file=join(dir,'relay.sqlite');
 const s=new SqliteStore(file);
 const user=s.createUser('legacy','fixture-password'),now=Date.now(),raw='brc_ak_'+'a'.repeat(43),resource='https://relay.example/mcp';
 try{
  s.db.exec('DROP TABLE api_keys; DROP TABLE oauth_grants; DROP TABLE oauth_disabled_clients; CREATE TABLE api_keys (key_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL,name TEXT NOT NULL,prefix TEXT NOT NULL,created_at INTEGER NOT NULL,last_used INTEGER,revoked INTEGER NOT NULL DEFAULT 0)');
  s.db.prepare('INSERT INTO api_keys VALUES(?,?,?,?,?,?,0)').run(sha256(raw),user.id,'legacy',raw.slice(0,18),now-10000,now-1000);
  s.insertClient({client_id:'legacy-client',client_secret:null,metadata:'{}',created_at:now-20000});
  s.insertToken({token_hash:sha256('fixture-refresh'),kind:'refresh',client_id:'legacy-client',user_id:user.id,scopes:'mcp:tools',resource,expires_at:now+60000,created_at:now-1000,revoked:0});
 }finally{s.close();}
 const migrated=new SqliteStore(file);
 try{
  assert.equal(migrated.getApiKey(raw).user_id,user.id);
  const [key]=migrated.managedApiKeys(user.id);assert.equal(key.service,'brc');assert.equal(key.expires_at,null);assert.ok(!JSON.stringify(key).includes(raw));
  const [grant]=migrated.oauthGrants(user.id);assert.equal(grant.active,1);assert.equal(grant.first_connected,null);assert.equal(grant.last_authenticated,now-1000);
  migrated.revokeOAuthGrant(user.id,'legacy-client',resource);
  assert.equal(migrated.oauthGrants(user.id)[0].revoked,1);
  assert.equal(migrated.getToken('fixture-refresh','refresh'),undefined);
  assert.equal(migrated.db.prepare('PRAGMA quick_check').get().quick_check,'ok');
 }finally{migrated.close();rmSync(dir,{recursive:true,force:true});}
});
