import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { loadKey,sealToken,openToken,validHost,validToken } from './resolver.mjs';

export function migrate(dbPath,key,registries){
 const db=new DatabaseSync(dbPath,{timeout:5000});
 try{
  db.exec('PRAGMA foreign_keys=ON; BEGIN IMMEDIATE');
  if(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name IN ('arc_devices','arc_device_grants')").get())throw Error('ARC schema already exists; refusing duplicate migration');
  db.exec(readFileSync(new URL('./schema.sql',import.meta.url),'utf8'));
  const insert=db.prepare('INSERT INTO arc_devices VALUES(?,?,?,?,?,?,1,?,?)');
  const grant=db.prepare('INSERT INTO arc_device_grants VALUES(?,?,?,1)');
  let count=0;const endpoints=new Set(),tokens=new Set();
  for(const [resource,dir,name] of registries){
   const routes=JSON.parse(readFileSync(join(dir,'routes.json'),'utf8'));
   if(!Array.isArray(routes)||routes.length>4096)throw Error('invalid registry');
   for(const r of routes){
    if(!r||typeof r.userId!=='string'||!db.prepare('SELECT 1 FROM users WHERE id=?').get(r.userId)||!validHost(r.host)||!Number.isInteger(r.port)||r.port<1||r.port>65535||typeof r.tokenFile!=='string'||!/^[A-Za-z0-9_-]{1,80}\.token$/.test(r.tokenFile))throw Error('invalid legacy route');
    const token=readFileSync(join(dir,r.tokenFile),'utf8').trim(),endpoint=r.host+':'+r.port;
    if(!validToken(token)||endpoints.has(endpoint)||tokens.has(token))throw Error('duplicate or invalid legacy endpoint or credential');
    endpoints.add(endpoint);tokens.add(token);
    const row={device_id:randomUUID(),user_id:r.userId,host:r.host,port:r.port};
    const encrypted=sealToken(key,row,token),now=Date.now();
    if(openToken(key,{...row,encrypted_token:encrypted})!==token)throw Error('credential verification failed');
    insert.run(row.device_id,row.user_id,name,row.host,row.port,encrypted,now,now);
    grant.run(row.user_id,row.device_id,resource);count++;
   }
  }
  if(!count)throw Error('empty migration');
  if(db.prepare('PRAGMA foreign_key_check').all().length)throw Error('foreign key check failed');
  db.exec('COMMIT');return count;
 }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}finally{db.close();}
}
if(import.meta.url===pathToFileURL(process.argv[1]??'').href){
 try{
  const n=migrate('/data/relay.sqlite',loadKey('/arc-key/key'),[
   ['/arc/mcp','/routes-phone','휴대폰'],['/arc-emulator/mcp','/routes-emulator','MuMu 에뮬레이터']]);
  console.log('Migrated ARC devices:',n);
 }catch{console.error('ARC migration failed; transaction rolled back');process.exitCode=1;}
}
