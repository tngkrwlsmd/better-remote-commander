import {DatabaseSync} from 'node:sqlite';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {loadKey,sealToken,openToken,validDeviceId,validHost,validToken} from './resolver.mjs';

const resources=new Set(['/arc/mcp','/arc-emulator/mcp']);
function resource(path){if(!resources.has(path))throw Error('invalid resource');return path;}
function device(db,id){
 if(!validDeviceId(id))throw Error('invalid device id');
 const row=db.prepare('SELECT * FROM arc_devices WHERE device_id=?').get(id);
 if(!row)throw Error('device not found');return row;
}
function uniqueCredential(db,key,token,except){
 if(!validToken(token))throw Error('invalid credential');
 for(const row of db.prepare('SELECT * FROM arc_devices').all())
  if(row.device_id!==except&&openToken(key,row)===token)throw Error('duplicate credential');
}
function grant(db,row,path,makeDefault){
 resource(path);
 if(makeDefault)db.prepare('UPDATE arc_device_grants SET is_default=0 WHERE user_id=? AND resource_path=?').run(row.user_id,path);
 db.prepare('INSERT INTO arc_device_grants VALUES(?,?,?,?) ON CONFLICT(user_id,resource_path,device_id) DO UPDATE SET is_default=MAX(arc_device_grants.is_default,excluded.is_default)').run(row.user_id,row.device_id,path,makeDefault?1:0);
}
export function manage(dbPath,key,args,readToken){
 const [action,...a]=args;
 const db=new DatabaseSync(dbPath,{readOnly:action==='list',timeout:5000});
 try{
  if(action==='list'&&a.length===0)return db.prepare('SELECT d.device_id,d.user_id,d.name,d.host,d.port,d.enabled,g.resource_path,g.is_default FROM arc_devices d LEFT JOIN arc_device_grants g ON d.device_id=g.device_id AND d.user_id=g.user_id ORDER BY d.name,g.resource_path').all();
  db.exec('PRAGMA foreign_keys=ON; BEGIN IMMEDIATE');
  let result;
  if(action==='register'&&(a.length===5||a.length===6)){
   const [userId,name,host,portText,path,flag]=a;
   const port=Number(portText);
   if(!userId||!name||name.length>128||/[\x00-\x1f\x7f]/.test(name)||!validHost(host)||!Number.isInteger(port)||port<1||port>65535||!resources.has(path)||(flag!==undefined&&flag!=='--default')||!db.prepare('SELECT 1 FROM users WHERE id=?').get(userId))throw Error('invalid registration');
   const token=readToken();uniqueCredential(db,key,token);
   const row={device_id:randomUUID(),user_id:userId,host,port};
   const sealed=sealToken(key,row,token),now=Date.now();
   db.prepare('INSERT INTO arc_devices VALUES(?,?,?,?,?,?,1,?,?)').run(row.device_id,userId,name,host,port,sealed,now,now);
   grant(db,row,path,flag==='--default');result={device_id:row.device_id,registered:true};
  }else if(action==='update'&&a.length===4){
   const [id,name,host,portText]=a,port=Number(portText),row=device(db,id);
   if(!name||name.length>128||/[\x00-\x1f\x7f]/.test(name)||!validHost(host)||!Number.isInteger(port)||port<1||port>65535)throw Error('invalid device information');
   const sealed=sealToken(key,{...row,host,port},openToken(key,row));
   db.prepare('UPDATE arc_devices SET name=?,host=?,port=?,encrypted_token=?,updated_at=? WHERE device_id=?').run(name,host,port,sealed,Date.now(),id);
   result={device_id:id,updated:true};
  }else if(action==='delete'&&a.length===1){
   const row=device(db,a[0]);
   db.prepare('DELETE FROM arc_devices WHERE device_id=?').run(row.device_id);
   result={device_id:row.device_id,deleted:true};
  }else if(action==='grant'&&(a.length===2||a.length===3)){
   const [id,path,flag]=a;if(flag!==undefined&&flag!=='--default')throw Error('invalid flag');
   const row=device(db,id);grant(db,row,path,flag==='--default');result={device_id:id,granted:true};
  }else if(action==='revoke'&&a.length===2){
   const row=device(db,a[0]);db.prepare('DELETE FROM arc_device_grants WHERE device_id=? AND resource_path=?').run(row.device_id,resource(a[1]));result={device_id:row.device_id,revoked:true};
  }else if((action==='enable'||action==='disable')&&a.length===1){
   const row=device(db,a[0]);db.prepare('UPDATE arc_devices SET enabled=?,updated_at=? WHERE device_id=?').run(action==='enable'?1:0,Date.now(),row.device_id);result={device_id:row.device_id,enabled:action==='enable'};
  }else if(action==='rotate-token'&&a.length===1){
   const row=device(db,a[0]),token=readToken();uniqueCredential(db,key,token,row.device_id);
   db.prepare('UPDATE arc_devices SET encrypted_token=?,updated_at=? WHERE device_id=?').run(sealToken(key,row,token),Date.now(),row.device_id);result={device_id:row.device_id,rotated:true};
  }else throw Error('invalid command');
  db.exec('COMMIT');return result;
 }catch(e){try{db.exec('ROLLBACK')}catch{}throw e;}finally{db.close();}
}
if(import.meta.url===pathToFileURL(process.argv[1]??'').href){
 try{
  const args=process.argv.slice(2);
  const key=args[0]==='list'?null:loadKey('/arc-key/key');
  const result=manage('/data/relay.sqlite',key,args,()=>readFileSync(0,'utf8').trim());
  console.log(JSON.stringify(result,null,2));
 }catch{console.error('ARC management failed; check command, permissions, user/device ownership and credential');process.exitCode=1;}
}
