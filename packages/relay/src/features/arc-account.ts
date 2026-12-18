import type { Request, Response } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { accountState } from 'brc-shared/service-auth-state';
import { esc,layout } from '../pages/html.js';

const TTL=5*60_000;
const ID=/^[A-Za-z0-9_-]{32}$/;
const PROOF=/^[A-Za-z0-9_-]{43}$/;
const hash=(v:string)=>createHash('sha256').update(v).digest('hex');
const challenge=(v:string)=>createHash('sha256').update(v).digest('base64url');
const PATH='/arc/manage';
const RETURN='com.danielealbano.androidremotecontrolmcp.ko://account/return';
type Pending={request_id:string;challenge:string;name:string;expires_at:number;user_id:string|null;consumed:number};
const header=(res:Response)=>{res.setHeader('Cache-Control','no-store');res.setHeader('Referrer-Policy','no-referrer');};
const read=(db:DatabaseSync,id:string)=>ID.test(id)?db.prepare('SELECT * FROM arc_account_pending WHERE request_id=?').get(id) as Pending|undefined:undefined;
const available=(r:Pending|undefined):r is Pending=>!!r&&r.expires_at>Date.now()&&r.consumed===0;
const limitDevices=(db:DatabaseSync,user:string)=>(db.prepare('SELECT COUNT(*) AS n FROM arc_reverse_devices WHERE user_id=?').get(user) as {n:number}).n>=20;

export function createAccountSchema(db:DatabaseSync){
 db.exec('CREATE TABLE IF NOT EXISTS arc_account_pending(request_id TEXT PRIMARY KEY,challenge TEXT NOT NULL UNIQUE,name TEXT NOT NULL,expires_at INTEGER NOT NULL,user_id TEXT REFERENCES users(id) ON DELETE CASCADE,consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0,1))) STRICT; CREATE INDEX IF NOT EXISTS arc_account_expiry ON arc_account_pending(expires_at)');
}
export function accountBrowser(db:DatabaseSync,req:Request,res:Response,user:string,approve=false,renderLayout:typeof layout=layout){
 const page=(res:Response,title:string,body:string,status=200)=>res.status(status).type('html').send(renderLayout(title,'<h1>'+esc(title)+'</h1>'+body,'auth'));
 const invalid=(res:Response)=>page(res,'연결 요청 만료','<p>ARC 앱에서 계정 연결을 다시 시작하세요.</p>',400);
 header(res);
 const id=String(approve?req.body?.request_id??'':req.query.connect??'');
 const row=read(db,id);
 if(!available(row))return invalid(res);
 if(row.user_id&&row.user_id!==user)return res.sendStatus(403);
 if(approve){
  if(row.user_id)return page(res,'기기 연결 승인 완료','<p>ARC 앱으로 돌아가세요.</p><a class="btn primary" href="'+RETURN+'">ARC 앱으로 돌아가기</a>');
  const name=typeof req.body?.name==='string'?req.body.name.trim():'';
  if(!name||name.length>128)return page(res,'기기 이름 확인','<p>기기 이름을 1~128자로 입력하세요.</p><a class="btn secondary" href="'+PATH+'?connect='+esc(id)+'">돌아가기</a>',400);
  if(limitDevices(db,user))return page(res,'등록 한도 초과','<p>사용하지 않는 기기를 삭제하고 다시 시도하세요.</p>',409);
  const n=db.prepare('UPDATE arc_account_pending SET user_id=?,name=? WHERE request_id=? AND user_id IS NULL AND consumed=0 AND expires_at>?').run(user,name,id,Date.now()).changes;
  if(n!==1)return invalid(res);
  // The callback carries no authorization secret. Only the originating app can redeem with its verifier.
  return page(res,'기기 연결 승인 완료','<p>ARC 앱으로 돌아가면 등록이 자동으로 완료됩니다.</p><div class="row"><a class="btn primary" href="'+RETURN+'">ARC 앱으로 돌아가기</a></div>');
 }
 if(row.user_id)return page(res,'기기 연결 승인 완료','<p>ARC 앱에서 등록을 완료하세요.</p><a class="btn primary" href="'+RETURN+'">ARC 앱으로 돌아가기</a>');
 const account=db.prepare('SELECT username FROM users WHERE id=?').get(user) as {username:string}|undefined;
 if(!account)return res.sendStatus(401);
 return page(res,'ARC 계정 연결','<p>현재 계정: <strong>'+esc(account.username)+'</strong></p><p>직접 ARC 앱에서 시작한 요청만 승인하세요. 이 기기에 원격 제어 연결 권한을 등록합니다.</p><form method="post" action="'+PATH+'"><input type="hidden" name="action" value="account_approve"><input type="hidden" name="request_id" value="'+esc(id)+'"><label>기기 이름<input name="name" value="'+esc(row.name)+'" maxlength="128" required></label><div class="row"><button class="primary">연결 승인</button><a class="btn secondary" href="'+PATH+'">취소</a></div></form>');
}
export function accountApi(db:DatabaseSync,req:Request,res:Response){
 header(res);
 const b=req.body??{},now=Date.now();
 if(b.action==='account_start'){
  const name=typeof b.name==='string'?b.name.trim():'';
  const ch=typeof b.challenge==='string'?b.challenge:'';
  if(!name||name.length>128||!PROOF.test(ch))return res.status(400).json({error:'invalid_request'});
  db.exec('BEGIN IMMEDIATE');
  try{
   db.prepare('DELETE FROM arc_account_pending WHERE expires_at<=?').run(now);
   const count=(db.prepare('SELECT COUNT(*) AS n FROM arc_account_pending').get() as {n:number}).n;
   if(count>=128){db.exec('ROLLBACK');return res.status(429).json({error:'capacity'});}
   const existing=db.prepare('SELECT request_id,expires_at FROM arc_account_pending WHERE challenge=? AND consumed=0').get(ch) as {request_id:string;expires_at:number}|undefined;
   if(existing){db.exec('COMMIT');return res.status(200).json(existing);}
   const id=randomBytes(24).toString('base64url');
   db.prepare('INSERT INTO arc_account_pending(request_id,challenge,name,expires_at) VALUES(?,?,?,?)').run(id,ch,name,now+TTL);
   db.exec('COMMIT');return res.status(201).json({request_id:id,expires_at:now+TTL});
  }catch{db.exec('ROLLBACK');return res.status(503).json({error:'registration_unavailable'});}
 }
 if(b.action==='account_finish'){
  const id=typeof b.request_id==='string'?b.request_id:'',v=typeof b.verifier==='string'?b.verifier:'';
  if(!ID.test(id)||!PROOF.test(v))return res.status(400).json({error:'invalid_request'});
  db.exec('BEGIN IMMEDIATE');
  try{
   const row=read(db,id);
   if(!available(row)||row.challenge!==challenge(v)){db.exec('ROLLBACK');return res.status(400).json({error:'invalid_or_expired_request'});}
   if(!row.user_id){db.exec('ROLLBACK');return res.status(202).json({status:'pending'});}
   if(accountState(db,row.user_id)!=='active'){db.exec('ROLLBACK');return res.status(403).json({error:'account_unavailable'});}
   if(limitDevices(db,row.user_id)){db.exec('ROLLBACK');return res.status(409).json({error:'device_capacity'});}
   const deviceId=randomUUID(),token='arc_dev_'+randomBytes(32).toString('base64url');
   db.prepare('INSERT INTO arc_reverse_devices(device_id,user_id,name,device_type,token_hash,created_at) VALUES(?,?,?,?,?,?)').run(deviceId,row.user_id,row.name,'phone',hash(token),now);
   db.prepare('UPDATE arc_account_pending SET consumed=1 WHERE request_id=?').run(id);
   db.exec('COMMIT');return res.status(201).json({device_id:deviceId,token});
  }catch{db.exec('ROLLBACK');return res.status(503).json({error:'registration_unavailable'});}
 }
 return res.status(400).json({error:'invalid_request'});
}
