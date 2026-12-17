// Opt-in bounded snapshot ingestion. Device bearer identity determines the
// storage key; the caller cannot choose another device or owner.
import type { DatabaseSync } from 'node:sqlite';
const MAX=2*1024*1024,EVENT=48;
export function validNativeAudit(data:unknown):data is Buffer{
 if(!Buffer.isBuffer(data)||!data.length||data.length>MAX||data.length%EVENT)return false;
 for(let i=0;i<data.length;i+=EVENT){
  const time=data.readBigUInt64LE(i),generation=data.readBigUInt64LE(i+8),scope=data.readBigUInt64LE(i+16);
  const op=data.readUInt32LE(i+36),bits=data.readUInt32LE(i+40),decision=data.readInt32LE(i+44);
  if(!time||op>17)return false;
  if(op===0){
   if(generation||scope||data.readUInt32LE(i+32)||bits||decision)return false;
  }else if(!generation||!scope||!bits||bits>15||(decision!==0&&decision!==-13))return false;
 }
 return true;
}
export function createNativeAuditStore(db:DatabaseSync){
 db.exec('CREATE TABLE IF NOT EXISTS native_protection_audit(device_id TEXT PRIMARY KEY REFERENCES devices(device_id) ON DELETE CASCADE, received_at INTEGER NOT NULL, payload BLOB NOT NULL CHECK(length(payload)<=2097152))');
 return {
  put(id:string,data:Buffer){
   if(!validNativeAudit(data))throw Error('Invalid native audit snapshot');
   db.prepare('INSERT INTO native_protection_audit(device_id,received_at,payload) VALUES(?,?,?) ON CONFLICT(device_id) DO UPDATE SET received_at=excluded.received_at,payload=excluded.payload').run(id,Date.now(),data);
  },
  get(id:string){
   return db.prepare('SELECT received_at,payload FROM native_protection_audit WHERE device_id=?').get(id) as {received_at:number,payload:Uint8Array}|undefined;
  }
 };
}
