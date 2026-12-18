import type { Express,Request,Response,RequestHandler } from 'express';
import type { DatabaseSync } from 'node:sqlite';
import { randomBytes,randomUUID,createHash } from 'node:crypto';
import { layout,esc } from '../pages/html.js';
import { createUnregisterSchema,pendingRemoval,requestRemoval,forceRemoval } from './device-unregister.js';
import { accountState } from 'brc-shared/service-auth-state';
import { createAccountSchema,accountBrowser,accountApi } from './arc-account.js';

const PATH='/arc/manage';
const sha=(s:string)=>createHash('sha256').update(s).digest('hex');
const TTL=5*60_000;
const MAX_DEVICES=20;
const CODE=/^[A-Za-z0-9_-]{32}$/;
type Row={device_id:string;name:string;enabled:number};
type CodeRow={user_id:string;name:string;device_type:string;expires_at:number};
type Options={app:Express;db:DatabaseSync;currentUser:(req:Request)=>string|undefined;requireLogin:RequestHandler;requireCsrf:RequestHandler;rateLimit:RequestHandler;crossSite:(req:Request)=>boolean;publicUrl:string;independent?:boolean;renderLayout?:typeof layout};

// Device registration and enrollment are shared by the ARC Relay and web service.
export function createReverseSchema(db:DatabaseSync):void {
  db.exec("CREATE TABLE IF NOT EXISTS arc_reverse_devices (device_id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),device_type TEXT NOT NULL CHECK(device_type IN ('phone','emulator','tablet')),token_hash TEXT NOT NULL UNIQUE,enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),created_at INTEGER NOT NULL) STRICT; CREATE INDEX IF NOT EXISTS arc_reverse_owner ON arc_reverse_devices(user_id); CREATE TABLE IF NOT EXISTS arc_enrollment_codes(code_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,name TEXT NOT NULL,device_type TEXT NOT NULL CHECK(device_type IN ('phone','emulator','tablet')),expires_at INTEGER NOT NULL) STRICT; CREATE INDEX IF NOT EXISTS arc_enroll_owner ON arc_enrollment_codes(user_id,expires_at);");
}

export function issueArcCode(db:DatabaseSync,userId:string,name:string,type:string,now=Date.now()):string {
  if (!name || name.length>128 || !['phone','emulator','tablet'].includes(type)) throw Error('invalid_device');
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare('DELETE FROM arc_enrollment_codes WHERE expires_at<=?').run(now);
    const n=(db.prepare('SELECT COUNT(*) AS n FROM arc_reverse_devices WHERE user_id=?').get(userId) as {n:number}).n;
    if(n>=MAX_DEVICES)throw Error('device_capacity');
    // Reissuing for the same named device replaces only that owner's unused code.
    db.prepare('DELETE FROM arc_enrollment_codes WHERE user_id=? AND name=?').run(userId,name);
    const p=(db.prepare('SELECT COUNT(*) AS n FROM arc_enrollment_codes WHERE user_id=?').get(userId) as {n:number}).n;
    if(p>=3)throw Error('pending_capacity');
    const code=randomBytes(24).toString('base64url');
    db.prepare('INSERT INTO arc_enrollment_codes(code_hash,user_id,name,device_type,expires_at) VALUES(?,?,?,?,?)').run(sha(code),userId,name,type,now+TTL);
    db.exec('COMMIT');return code;
  } catch(e){db.exec('ROLLBACK');throw e;}
}

export function redeemArcCode(db:DatabaseSync,code:string,now=Date.now()):{device_id:string;token:string}|null {
  if(!CODE.test(code))return null;
  db.exec('BEGIN IMMEDIATE');
  try{
    const r=db.prepare('SELECT user_id,name,device_type,expires_at FROM arc_enrollment_codes WHERE code_hash=?').get(sha(code)) as CodeRow|undefined;
    if(!r||r.expires_at<=now||accountState(db,r.user_id)!=='active'){db.exec('ROLLBACK');return null;}
    const n=(db.prepare('SELECT COUNT(*) AS n FROM arc_reverse_devices WHERE user_id=?').get(r.user_id) as {n:number}).n;
    if(n>=MAX_DEVICES){db.exec('ROLLBACK');return null;}
    const id=randomUUID(),token='arc_dev_'+randomBytes(32).toString('base64url');
    db.prepare('INSERT INTO arc_reverse_devices(device_id,user_id,name,device_type,token_hash,created_at) VALUES(?,?,?,?,?,?)').run(id,r.user_id,r.name,r.device_type,sha(token),now);
    db.prepare('DELETE FROM arc_enrollment_codes WHERE code_hash=?').run(sha(code));
    db.exec('COMMIT');return {device_id:id,token};
  }catch(e){db.exec('ROLLBACK');throw e;}
}
const rows=(db:DatabaseSync,userId:string):Row[]=>db.prepare('SELECT device_id,name,enabled FROM arc_reverse_devices WHERE user_id=? ORDER BY name').all(userId) as unknown as Row[];

export function registerArcOwnerRoutes(o:Options):void{
  createReverseSchema(o.db);
  createUnregisterSchema(o.db);
  createAccountSchema(o.db);
  const enabled=()=>o.independent===true||process.env.BRC_ARC_REVERSE==='1';
  const renderLayout=o.renderLayout??layout;
  const render=(req:Request,res:Response,code?:string,status=200,notice='',formName='',registration=false)=>{
    const userId=o.currentUser(req)!;
    const devices=rows(o.db,userId);
    const activeCount=devices.filter(d=>!!d.enabled).length;
    const pendingCount=devices.filter(d=>!!pendingRemoval(o.db,'arc',d.device_id)).length;
    const cards=devices.map(d=>{
      const pending=!!pendingRemoval(o.db,'arc',d.device_id);
      const id='<input type="hidden" name="device_id" value="'+esc(d.device_id)+'">';
      return '<div class="device"><form method="post" action="'+PATH+'">'+id+'<div class="device-top"><div><label style="margin-top:0" for="arc-dn-'+esc(d.device_id)+'">기기 이름</label><input id="arc-dn-'+esc(d.device_id)+'" name="name" value="'+esc(d.name)+'" maxlength="128" required></div><span class="pill '+(d.enabled?'ok':'muted')+'"><span class="dot"></span>'+(pending?'등록 해제 대기':d.enabled?'등록 활성':'비활성')+'</span></div><p><code>'+esc(d.device_id)+'</code></p><div class="actions"><button name="action" value="rename" class="secondary">이름 저장</button><button name="action" value="revoke" class="secondary danger" formnovalidate>등록 해제</button></div></form></div>';
    }).join('');
    const enroll=enabled()?'<div class="panel" id="arc-register"><h2>Android 기기 등록</h2><p class="muted">ARC 앱에 입력할 일회용 코드를 발급합니다.</p><form method="post" action="'+PATH+'"><input type="hidden" name="action" value="issue"><label for="arc-name">기기 이름</label><input id="arc-name" name="name" value="'+esc(formName)+'" maxlength="128" required placeholder="예: Galaxy S25 Ultra"><div class="row"><button class="primary">등록 코드 발급</button></div></form></div>':'';
    const issued=code?'<div class="panel" id="arc-issued"><h2>등록 코드 발급 완료</h2><p>ARC 앱에 아래 코드를 입력하세요. 발급 후 5분 동안 한 번만 사용할 수 있습니다.</p><label for="arc-code">일회용 등록 코드</label><input class="mono" id="arc-code" readonly value="'+esc(code)+'" autocomplete="off" spellcheck="false"><div class="row"><button type="button" class="primary" data-copy="arc-code">코드 복사</button></div><p class="muted">같은 이름으로 다시 발급하면 이전 미사용 코드는 무효화됩니다.</p></div>':'';
    res.setHeader('Cache-Control','no-store');
    if(registration||code||notice)return res.status(status).type('html').send(renderLayout('Android 기기 등록','<h1>Android 기기 등록</h1>'+(notice?'<p class="err" role="alert">'+esc(notice)+'</p>':'')+issued+(code?'':enroll)+'<div class="row"><a class="btn secondary" href="'+PATH+'">내 Android 기기</a></div>','auth'));
    return res.status(status).type('html').send(renderLayout('ARC · 내 Android 기기','<div class="section-head"><div><h1>ARC · 내 Android 기기</h1><p>Android 기기와 원격 연결을 관리합니다.</p></div><a class="btn primary" href="/arc/manage?register=1">Android 기기 등록</a></div><div class="panel"><p class="muted">MCP 연결 주소</p><p><code id="arc-mcp">'+esc(o.publicUrl.replace(/\/$/,'')+'/arc/mcp')+'</code></p><button type="button" class="secondary" data-copy="arc-mcp">주소 복사</button> <a class="btn secondary" href="'+(o.independent?'/arc/auth/apikeys':'/auth/apikeys?service=arc')+'">ARC API 키 관리</a></div><div class="grid section"><div class="panel stat"><span class="muted">등록 기기</span><strong>'+devices.length+'대</strong></div><div class="panel stat"><span class="muted">등록 활성</span><strong>'+activeCount+'대</strong></div><div class="panel stat"><span class="muted">등록 해제 대기</span><strong>'+pendingCount+'대</strong></div></div>'+(notice?'<p class="err" role="alert">'+esc(notice)+'</p>':'')+'<div class="section" id="devices"><div class="section-head"><div><h2>기기</h2><p>등록된 기기 '+devices.length+'대</p></div></div><p class="muted">등록 활성은 제어 권한 상태이며 실시간 연결 여부가 아닙니다.</p><div class="device-grid">'+(cards||'<div class="empty">등록된 기기가 없습니다.</div>')+'</div></div>','wide'));
  };
  o.app.get(PATH,o.requireLogin,(req,res)=>req.query.connect!==undefined?(enabled()?accountBrowser(o.db,req,res,o.currentUser(req)!,false,renderLayout):res.sendStatus(503)):render(req,res,undefined,200,'','',req.query.register==='1'));
  o.app.post(PATH,o.requireLogin,o.requireCsrf,o.rateLimit,(req,res)=>{
    if(o.crossSite(req))return res.sendStatus(403);
    const userId=o.currentUser(req)!;const action=req.body?.action;
    if(action==='account_approve')return enabled()?accountBrowser(o.db,req,res,userId,true,renderLayout):res.sendStatus(503);
    const name=typeof req.body?.name==='string'?req.body.name.trim():'';
    // Retain the legacy schema default; transport does not depend on this metadata.
    const type='phone';
    try{
      if(action==='issue'){
        if(!enabled())return render(req,res,undefined,503,'현재 기기 등록을 사용할 수 없습니다.',name);
        return render(req,res,issueArcCode(o.db,userId,name,type),200,'',name);
      }
      const id=String(req.body?.device_id??'');
      // Accept the previous reverse-only form field during refresh; no legacy transport is allowed.
      if(req.body?.transport!==undefined&&req.body.transport!=='reverse')return res.sendStatus(400);
      if(pendingRemoval(o.db,'arc',id)&&!['revoke','force-revoke'].includes(action))return res.sendStatus(409);
      if(action==='rename'&&name&&name.length<=128){
        if(!o.db.prepare('UPDATE arc_reverse_devices SET name=? WHERE device_id=? AND user_id=?').run(name,id,userId).changes)return res.sendStatus(404);
      }else if(action==='revoke'&&req.body?.confirm!=='yes'){
        const d=rows(o.db,userId).find(d=>d.device_id===id);
        if(!d)return res.sendStatus(404);
        return res.type('html').send(renderLayout('기기 삭제','<h1>기기 삭제</h1><p>'+esc(d.name)+' 기기의 등록 정보를 삭제하시겠습니까?</p><p>요청 즉시 원격 제어를 차단하고 앱의 등록 정보 정리 응답을 기다립니다.</p><form method="post" action="'+PATH+'"><input type="hidden" name="device_id" value="'+esc(id)+'"><input type="hidden" name="confirm" value="yes"><div class="row"><button name="action" value="revoke" class="danger secondary">삭제</button><a class="btn secondary" href="'+PATH+'">취소</a></div></form>','auth'));
      }else if(action==='revoke'&&req.body?.confirm==='yes'){
        if(!requestRemoval(o.db,'arc',id,userId))return res.sendStatus(404);
      }else if(action==='force-revoke'&&req.body?.confirm==='yes'){
        if(!forceRemoval(o.db,'arc',id,userId))return res.sendStatus(404);
      }else return res.sendStatus(400);
      return res.redirect(303,PATH);
    }catch(e){
      const reason=e instanceof Error?e.message:'';
      const message=reason==='invalid_device'?'기기 이름을 1~128자로 입력하세요.':reason==='pending_capacity'?'다른 기기의 미사용 등록 코드가 3개 있습니다. 사용하거나 최대 5분 후 다시 발급하세요.':reason==='device_capacity'?'등록 기기 한도(20대)에 도달했습니다. 사용하지 않는 기기를 삭제하세요.':'서버에서 요청을 처리하지 못했습니다. 잠시 후 다시 시도하세요.';
      return render(req,res,undefined,reason==='invalid_device'?400:reason.endsWith('capacity')?409:503,message,name);
    }
  });
  // The application authenticates with the single-use high-entropy code, not a browser cookie.
  o.app.post('/arc/enroll',o.rateLimit,(req,res,next)=>{
    if(!enabled())return res.sendStatus(503);
    // JSON parser is installed specifically for this small request.
    return next();
  });
  // Importing express as a value is deliberately isolated to the JSON parser.
  o.app.post('/arc/enroll',jsonBody,(req,res)=>{
    if(req.body?.action==='account_start'||req.body?.action==='account_finish')return accountApi(o.db,req,res);
    res.setHeader('Cache-Control','no-store');
    const code=typeof req.body?.code==='string'?req.body.code:'';
    try{
      const result=redeemArcCode(o.db,code);
      if(!result)return res.status(400).json({error:'invalid_or_expired_code'});
      return res.status(201).json(result);
    }catch{return res.status(503).json({error:'enrollment_unavailable'});}
  });
}

import express from 'express';
const jsonBody=express.json({limit:'2kb',strict:true});
