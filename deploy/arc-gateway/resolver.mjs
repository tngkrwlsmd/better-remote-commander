import { DatabaseSync } from 'node:sqlite';
import { createCipheriv,createDecipheriv,randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIPv4 } from 'node:net';

export const validDeviceId = id => typeof id==='string' && /^[A-Za-z0-9_-]{1,80}$/.test(id);
export const validHost = host => typeof host==='string' && isIPv4(host) && host.split('.')[0]==='100' && Number(host.split('.')[1])>=64 && Number(host.split('.')[1])<=127;
export const validToken = token => typeof token==='string' && /^[\x21-\x7e]{1,1024}$/.test(token);
const validPort = port => Number.isInteger(port)&&port>=1&&port<=65535;
const validResource = path => ['/arc/mcp','/arc-emulator/mcp'].includes(path);
export function loadKey(path) {
 const key=readFileSync(path);
 if(key.length!==32)throw Error('invalid ARC encryption key');
 return key;
}
function aad(row){return Buffer.from(JSON.stringify(['brc:arc:v1',row.user_id,row.device_id,row.host,row.port]));}
export function sealToken(key,row,token){
 if(!validToken(token)||!validDeviceId(row.device_id)||!validHost(row.host)||!validPort(row.port)||!row.user_id)throw Error('invalid ARC device');
 const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key,iv);
 c.setAAD(aad(row));
 const data=Buffer.concat([c.update(token,'utf8'),c.final()]);
 return Buffer.concat([iv,c.getAuthTag(),data]).toString('base64url');
}
export function openToken(key,row){
 const data=Buffer.from(row.encrypted_token,'base64url');
 if(data.length<29||data.length>1052||data.toString('base64url')!==row.encrypted_token)throw Error('invalid ARC ciphertext');
 const d=createDecipheriv('aes-256-gcm',key,data.subarray(0,12));
 d.setAAD(aad(row));d.setAuthTag(data.subarray(12,28));
 const token=Buffer.concat([d.update(data.subarray(28)),d.final()]).toString('utf8');
 if(!validToken(token))throw Error('invalid ARC credential');
 return token;
}
export function createDatabaseResolver(dbPath,key){
 if(!Buffer.isBuffer(key)||key.length!==32)throw Error('invalid ARC encryption key');
 return (userId,resourcePath,deviceId)=>{
  if(typeof userId!=='string'||!userId||!validResource(resourcePath)||(deviceId!==undefined&&!validDeviceId(deviceId)))return null;
  const db=new DatabaseSync(dbPath,{readOnly:true,timeout:1000});
  try{
   const row=db.prepare(`SELECT d.device_id,d.user_id,d.host,d.port,d.encrypted_token
    FROM arc_devices d JOIN arc_device_grants g ON g.user_id=d.user_id AND g.device_id=d.device_id
    JOIN users u ON u.id=d.user_id
    WHERE d.user_id=? AND g.resource_path=? AND d.enabled=1 AND
    ${deviceId===undefined?'g.is_default=1':'d.device_id=?'}`).get(...(deviceId===undefined?[userId,resourcePath]:[userId,resourcePath,deviceId]));
   if(!row)return null;
   if(!validDeviceId(row.device_id)||!validHost(row.host)||!validPort(row.port))throw Error('invalid ARC route');
   return {deviceId:row.device_id,host:row.host,port:row.port,token:openToken(key,row)};
  }finally{db.close();}
 };
}
