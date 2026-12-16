import { parseClientAccess } from 'brc-shared/client-access';
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { labelEvent } from './security-event-labels.js';
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32(bytes: Buffer): string {
  let acc = 0, bits = 0, out = '';
  for (const byte of bytes) { acc = (acc << 8) | byte; bits += 8; while (bits >= 5) { bits -= 5; out += alphabet[(acc >>> bits) & 31]; } }
  if (bits) out += alphabet[(acc << (5 - bits)) & 31];
  return out;
}
export function totp(secret: Buffer, counter: number, digits = 6): string {
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac('sha1', secret).update(msg).digest();
  return ((h.readUInt32BE(h[h.length - 1] & 15) & 0x7fffffff) % (10 ** digits)).toString().padStart(digits, '0');
}
function equal(a: string,b: string): boolean { const aa=Buffer.from(a),bb=Buffer.from(b);return aa.length===bb.length&&timingSafeEqual(aa,bb); }
export function matchingCounter(secret: Buffer, code: string, now = Date.now()): number | null {
  if (!/^[0-9]{6}$/.test(code)) return null;
  const c=Math.floor(now/30_000);
  for(const n of [c,c-1,c+1]) if(n>=0&&equal(totp(secret,n),code)) return n;
  return null;
}
const digest=(value:string)=>createHash('sha256').update(value).digest('hex');
export interface ClientAccess { mode: 'read' | 'full'; deviceIds: string[] | null }
export type EventReview = 'unreviewed' | 'check' | 'suspicious';
export interface SecurityEvent { id:number; ts:number; event:string; ip:string; ok:number; review:EventReview }
export interface EventFilter { q:string; status:'all'|'failed'|'success'; review:'all'|EventReview; period:'24h'|'7d'|'all'; page:number }
export function eventFilter(raw:Record<string,unknown>):EventFilter {
 const q=typeof raw.q==='string'?raw.q.trim().slice(0,100):'';
 const status=raw.status==='failed'||raw.status==='success'?raw.status:'all';
 const review=raw.review==='unreviewed'||raw.review==='check'||raw.review==='suspicious'?raw.review:'all';
 const period=raw.period==='24h'||raw.period==='7d'||raw.period==='all'?raw.period:'all';
 const page=Number(raw.page);return {q,status,review,period,page:Number.isSafeInteger(page)&&page>0?Math.min(page,40):1};
}
interface MfaRow { sealed: string; last_counter: number; epoch: string; recovery_hashes: string }
export class SecurityState {
  private readonly key: Buffer;
  constructor(private readonly db: DatabaseSync, sessionSecret: string) {
    this.key=createHash('sha256').update('brc:mfa:v1\0').update(sessionSecret).digest();
    db.function('security_event_label',{deterministic:true},name=>labelEvent(String(name)));
    db.exec('CREATE TABLE IF NOT EXISTS security_mfa (user_id TEXT PRIMARY KEY, sealed TEXT NOT NULL, last_counter INTEGER NOT NULL, epoch TEXT NOT NULL, recovery_hashes TEXT NOT NULL); CREATE TABLE IF NOT EXISTS security_events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, event TEXT NOT NULL, ip TEXT NOT NULL, ok INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS security_client_access (client_id TEXT PRIMARY KEY REFERENCES oauth_clients(client_id) ON DELETE CASCADE, mode TEXT NOT NULL CHECK(mode IN (\'read\',\'full\')), device_ids TEXT);');
    db.exec('CREATE TABLE IF NOT EXISTS security_session_epochs (user_id TEXT PRIMARY KEY, epoch TEXT NOT NULL)');
    const columns=db.prepare('PRAGMA table_info(security_events)').all();
    if(!columns.some(c=>c.name==='user_id'))db.exec('ALTER TABLE security_events ADD COLUMN user_id TEXT');
    db.exec('CREATE INDEX IF NOT EXISTS security_events_owner ON security_events(user_id,id)');
    if(!columns.some(c=>c.name==='review'))db.exec("ALTER TABLE security_events ADD COLUMN review TEXT NOT NULL DEFAULT 'unreviewed' CHECK(review IN ('unreviewed','check','suspicious'))");
  }
  private row(userId:string): MfaRow | undefined { return this.db.prepare('SELECT sealed,last_counter,epoch,recovery_hashes FROM security_mfa WHERE user_id=?').get(userId) as MfaRow|undefined; }
  enabled(userId:string):boolean { return !!this.row(userId); }
  anyEnabled():boolean { return !!this.db.prepare('SELECT 1 FROM security_mfa LIMIT 1').get(); }
  epoch(userId:string):string { return this.row(userId)?.epoch ?? String(this.db.prepare('SELECT epoch FROM security_session_epochs WHERE user_id=?').get(userId)?.epoch??''); }
  private rotateDisabledEpoch(userId:string):void {
    this.db.prepare('INSERT INTO security_session_epochs(user_id,epoch) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET epoch=excluded.epoch').run(userId,randomBytes(16).toString('hex'));
  }
  changeMfa(userId:string,factor:string,action:'disable'|'regenerate'):string[]|true|null {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      if(!this.verify(userId,factor)){this.db.exec('ROLLBACK');return null;}
      if(action==='disable'){
        this.rotateDisabledEpoch(userId);
        this.db.prepare('DELETE FROM security_mfa WHERE user_id=?').run(userId);
        this.db.exec('COMMIT');return true;
      }
      const codes=Array.from({length:8},()=>randomBytes(16).toString('hex'));
      this.db.prepare('UPDATE security_mfa SET recovery_hashes=?,epoch=? WHERE user_id=?').run(JSON.stringify(codes.map(digest)),randomBytes(16).toString('hex'),userId);
      this.db.exec('COMMIT');return codes;
    }catch(e){this.db.exec('ROLLBACK');throw e;}
  }
  private seal(userId:string, secret:Buffer):string {
    const iv=randomBytes(12), cipher=createCipheriv('aes-256-gcm',this.key,iv);
    cipher.setAAD(Buffer.from(userId)); const body=Buffer.concat([cipher.update(secret),cipher.final()]);
    return Buffer.concat([iv,cipher.getAuthTag(),body]).toString('base64url');
  }
  private unseal(userId:string, sealed:string):Buffer {
    const data=Buffer.from(sealed,'base64url');
    if(data.length!==48) throw Error('Invalid MFA record');
    const d=createDecipheriv('aes-256-gcm',this.key,data.subarray(0,12));d.setAAD(Buffer.from(userId));d.setAuthTag(data.subarray(12,28));
    return Buffer.concat([d.update(data.subarray(28)),d.final()]);
  }
  enable(userId:string, secret:Buffer, code:string):string[]|null {
    const counter=matchingCounter(secret,code); if(counter===null||secret.length!==20)return null;
    const codes=Array.from({length:8},()=>randomBytes(16).toString('hex'));
    const r=this.db.prepare('INSERT OR IGNORE INTO security_mfa(user_id,sealed,last_counter,epoch,recovery_hashes) VALUES(?,?,?,?,?)').run(userId,this.seal(userId,secret),counter,randomBytes(16).toString('hex'),JSON.stringify(codes.map(digest)));
    return Number(r.changes)===1?codes:null;
  }
  verify(userId:string, factor:string):boolean {
    const row=this.row(userId); if(!row)return false;
    if(/^[0-9]{6}$/.test(factor)) {
      const counter=matchingCounter(this.unseal(userId,row.sealed),factor);
      if(counter===null||counter<=row.last_counter)return false;
      return Number(this.db.prepare('UPDATE security_mfa SET last_counter=? WHERE user_id=? AND last_counter<?').run(counter,userId,counter).changes)===1;
    }
    if(!/^[a-fA-F0-9]{32}$/.test(factor))return false;
    const hashes=JSON.parse(row.recovery_hashes) as string[], h=digest(factor.toLowerCase());
    const remaining=hashes.filter(v=>!equal(v,h));
    if(remaining.length===hashes.length)return false;
    return Number(this.db.prepare('UPDATE security_mfa SET recovery_hashes=? WHERE user_id=? AND recovery_hashes=?').run(JSON.stringify(remaining),userId,row.recovery_hashes).changes)===1;
  }
  recoveryRemaining(userId:string):number { const row=this.row(userId);return row?JSON.parse(row.recovery_hashes).length:0; }
  clientAccess(clientId:string): ClientAccess {
    const row=this.db.prepare('SELECT mode,device_ids FROM security_client_access WHERE client_id=?').get(clientId) as {mode:string;device_ids:string|null}|undefined;
    return parseClientAccess(row);
  }
  setClientAccess(clientId:string,mode:ClientAccess['mode'],deviceIds:string[]|null):void {
    if(!['read','full'].includes(mode) || (deviceIds!==null&&(!Array.isArray(deviceIds)||deviceIds.length>100||deviceIds.some(id=>typeof id!=='string'||!id))))throw Error('Invalid access policy');
    this.db.prepare('INSERT INTO security_client_access(client_id,mode,device_ids) VALUES(?,?,?) ON CONFLICT(client_id) DO UPDATE SET mode=excluded.mode, device_ids=excluded.device_ids').run(clientId,mode,deviceIds===null?null:JSON.stringify([...new Set(deviceIds)]));
  }
  record(event:string,ip:string,ok:boolean,userId:string|null=null):void {
    this.db.prepare('INSERT INTO security_events(ts,event,ip,ok,user_id) VALUES(?,?,?,?,?)').run(Date.now(),event,ip.slice(0,64),ok?1:0,userId);
    this.db.exec('DELETE FROM security_events WHERE id <= (SELECT MAX(id)-2000 FROM security_events)');
  }
  recent(filter:EventFilter=eventFilter({}),userId?:string):SecurityEvent[]{
    const clauses:string[]=[],params:(string|number)[]=[];
    if(userId!==undefined){clauses.push('user_id=?');params.push(userId);}
    if(filter.q){clauses.push('(instr(lower(event),lower(?))>0 OR instr(lower(ip),lower(?))>0 OR instr(lower(security_event_label(event)),lower(?))>0)');params.push(filter.q,filter.q,filter.q);}
    if(filter.status!=='all'){clauses.push('ok=?');params.push(filter.status==='success'?1:0);}
    if(filter.review!=='all'){clauses.push('ok=0 AND review=?');params.push(filter.review);}
    if(filter.period!=='all'){clauses.push('ts>=?');params.push(Date.now()-(filter.period==='24h'?1:7)*86400000);}
    const where=clauses.length?' WHERE '+clauses.join(' AND '):'';
    return this.db.prepare('SELECT id,ts,event,ip,ok,review FROM security_events'+where+' ORDER BY id DESC LIMIT 51 OFFSET ?').all(...params,(filter.page-1)*50) as unknown as SecurityEvent[];
  }
  reviewEvent(id:number,review:EventReview):boolean{
    if(!Number.isSafeInteger(id)||id<1||!['unreviewed','check','suspicious'].includes(review))return false;
    return Number(this.db.prepare('UPDATE security_events SET review=? WHERE id=? AND ok=0').run(review,id).changes)===1;
  }
  failures(userId?:string):number{return Number(this.db.prepare("SELECT count(*) AS n FROM security_events WHERE ok=0 AND review<>'check' AND ts>?"+(userId===undefined?'':' AND user_id=?')).get(Date.now()-86400000,...(userId===undefined?[]:[userId]))?.n ?? 0);}
}
export class RequestBudget {
  private readonly windows=new Map<string,{start:number;n:number}>();
  constructor(private readonly perIp:number,private readonly total:number,private readonly windowMs=60_000,private readonly maxKeys=2048){}
  allow(ip:string,now=Date.now()):boolean {
    const active=(key:string)=>{const x=this.windows.get(key);return x&&now-x.start<this.windowMs?x:undefined;};
    const global=active('*')??{start:now,n:0};
    if(global.n>=this.total)return false;
    const key='ip:'+ip;
    let row=active(key);
    if(!row){if(this.windows.size>=this.maxKeys){for(const [k,x] of this.windows)if(k!=='*'&&now-x.start>=this.windowMs)this.windows.delete(k);}
      if(!this.windows.has(key)&&this.windows.size>=this.maxKeys)return false;
      row={start:now,n:0};}
    if(row.n>=this.perIp)return false;row.n++;this.windows.set(key,row);global.n++;this.windows.set('*',global);return true;
  }
}
