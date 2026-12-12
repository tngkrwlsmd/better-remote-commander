/** Browser sessions only. MCP OAuth and device credentials are independent. */
import { createHmac, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import type { Request, Response } from 'express';

const COOKIE = 'brc_session';
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const MAX_SESSIONS = 10;
export const IDLE_OPTIONS = [15,30,60] as const;
export const MAX_OPTIONS = [4,8,12,24] as const;
type Row = { id:string; user_id:string; token_hash:string; epoch:string; created_at:number; last_at:number; ip:string; browser:string };
const hash = (s:string) => createHash('sha256').update(s).digest('hex');

export class Sessions {
  constructor(private readonly secret:string, private readonly secure:boolean, private readonly epoch:(userId:string)=>string=()=>'', private readonly db:DatabaseSync=new DatabaseSync(':memory:')) {
    db.exec(`CREATE TABLE IF NOT EXISTS browser_sessions (
      id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL, epoch TEXT NOT NULL,
      created_at INTEGER NOT NULL, last_at INTEGER NOT NULL, ip TEXT NOT NULL, browser TEXT NOT NULL
    ); CREATE INDEX IF NOT EXISTS browser_sessions_owner ON browser_sessions(user_id,last_at);
    CREATE TABLE IF NOT EXISTS browser_session_policy (
      user_id TEXT PRIMARY KEY, idle_minutes INTEGER NOT NULL, max_hours INTEGER NOT NULL
    );`);
  }
  private sign(payload:string):string { return createHmac('sha256',this.secret).update(payload).digest('base64url'); }
  private raw(req:Request):string { const v=req.cookies?.[COOKIE];return typeof v==='string'?v:''; }
  policy(userId:string):{idle:number;max:number}{
    const r=this.db.prepare('SELECT idle_minutes,max_hours FROM browser_session_policy WHERE user_id=?').get(userId) as {idle_minutes:number;max_hours:number}|undefined;
    return {idle:r?.idle_minutes??30,max:r?.max_hours??12};
  }
  setPolicy(userId:string,idle:number,max:number):boolean {
    if(!IDLE_OPTIONS.some(v=>v===idle)||!MAX_OPTIONS.some(v=>v===max))return false;
    this.db.prepare('INSERT INTO browser_session_policy VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET idle_minutes=excluded.idle_minutes,max_hours=excluded.max_hours').run(userId,idle,max);
    this.prune(); return true;
  }
  deadline(row:Row):number { const p=this.policy(row.user_id);return Math.min(row.created_at+p.max*HOUR,row.last_at+p.idle*MINUTE); }
  private valid(row:Row,now=Date.now()):boolean {return row.epoch===this.epoch(row.user_id)&&this.deadline(row)>now;}
  private row(req:Request):Row|null {
    const raw=this.raw(req);
    if(!/^v2\.[A-Za-z0-9_-]{43}$/.test(raw))return null;
    const r=this.db.prepare('SELECT * FROM browser_sessions WHERE token_hash=?').get(hash(raw)) as Row|undefined;
    return r&&this.valid(r)?r:null;
  }
  userId(req:Request):string|null{return this.row(req)?.user_id??null;}
  issue(res:Response,userId:string):void {
    this.prune();
    const now=Date.now(), token='v2.'+randomBytes(32).toString('base64url');
    const req=res.req;
    const previous=req?this.row(req):null;
    if(previous&&previous.user_id===userId)this.db.prepare('DELETE FROM browser_sessions WHERE id=? AND user_id=?').run(previous.id,userId);
    const clean=(v:unknown,max:number)=>String(v??'').replace(/[\x00-\x1f\x7f]/g,' ').slice(0,max);
    this.db.prepare('INSERT INTO browser_sessions VALUES(?,?,?,?,?,?,?,?)').run(randomBytes(16).toString('hex'),userId,hash(token),this.epoch(userId),now,now,clean(req?.ip,64),clean(req?.get?.('user-agent'),256));
    this.db.prepare('DELETE FROM browser_sessions WHERE user_id=? AND id NOT IN (SELECT id FROM browser_sessions WHERE user_id=? ORDER BY created_at DESC,rowid DESC LIMIT ?)').run(userId,userId,MAX_SESSIONS);
    res.cookie(COOKIE,token,{httpOnly:true,sameSite:'lax',secure:this.secure,maxAge:24*HOUR,path:'/'});
  }
  clear(res:Response):void {res.clearCookie(COOKIE,{path:'/',httpOnly:true,sameSite:'lax',secure:this.secure});}
  logout(req:Request,res:Response):void {const r=this.row(req);if(r)this.db.prepare('DELETE FROM browser_sessions WHERE id=? AND user_id=?').run(r.id,r.user_id);this.clear(res);}
  touch(req:Request):boolean {
    const r=this.row(req);if(!r)return false;
    const now=Date.now();if(now-r.last_at>=15_000)this.db.prepare('UPDATE browser_sessions SET last_at=? WHERE id=?').run(now,r.id);
    return true;
  }
  status(req:Request){const r=this.row(req);return r?{id:r.id,expiresAt:this.deadline(r),absoluteAt:r.created_at+this.policy(r.user_id).max*HOUR,csrf:this.csrfToken(req)}:null;}
  list(req:Request){
    const current=this.row(req);if(!current)return [];
    return (this.db.prepare('SELECT * FROM browser_sessions WHERE user_id=? ORDER BY last_at DESC').all(current.user_id) as unknown as Row[])
      .filter(r=>this.valid(r)).map(r=>({id:r.id,current:r.id===current.id,createdAt:r.created_at,lastAt:r.last_at,expiresAt:this.deadline(r),ip:r.ip,browser:r.browser}));
  }
  revoke(req:Request,id:string):boolean {const r=this.row(req);if(!r)return false;return Number(this.db.prepare('DELETE FROM browser_sessions WHERE user_id=? AND id=?').run(r.user_id,id).changes)>0;}
  revokeOthers(req:Request):number {const r=this.row(req);return r?Number(this.db.prepare('DELETE FROM browser_sessions WHERE user_id=? AND id<>?').run(r.user_id,r.id).changes):0;}
  revokeAll(req:Request):number {const r=this.row(req);return r?Number(this.db.prepare('DELETE FROM browser_sessions WHERE user_id=?').run(r.user_id).changes):0;}
  prune():void {const rows=this.db.prepare('SELECT * FROM browser_sessions').all() as unknown as Row[];const del=this.db.prepare('DELETE FROM browser_sessions WHERE id=?');for(const r of rows)if(!this.valid(r))del.run(r.id);}
  csrfToken(req:Request):string {const raw=this.raw(req);return raw?this.sign('csrf:'+raw):'';}
  verifyCsrf(req:Request,token:unknown):boolean {
    const expected=this.csrfToken(req);if(!expected||typeof token!=='string'||!token)return false;
    const a=Buffer.from(token),b=Buffer.from(expected);return a.length===b.length&&timingSafeEqual(a,b);
  }
}
