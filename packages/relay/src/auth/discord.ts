import {createCipheriv,createDecipheriv,createHash,randomBytes} from 'node:crypto';
import type {DatabaseSync} from 'node:sqlite';
export const groups=[
 ['login','관리자 로그인 반복 실패',3],['mcp','MCP 인증 반복 실패',5],['agent','기기 인증 반복 실패',3],['mfa','이중 인증 실패',1],['limit','요청량 제한',1],['origin','요청 출처 검증 차단',1],['changes','이중 인증·복구 코드·접근 정책 변경',1],['pair','신규 기기 등록 승인',1]
] as const;
type Group=typeof groups[number][0];
const names:Record<string,Group>={login_failed:'login',mcp_auth_failed:'mcp',agent_auth_failed:'agent',mfa_login_failed:'mfa',mfa_change_failed:'mfa',mfa_setup_code_failed:'mfa',security_origin_rejected:'origin',login_cross_site_rejected:'origin',consent_csrf_rejected:'origin',mfa_enabled:'changes',mfa_disabled:'changes',mfa_recovery_regenerated:'changes',access_policy_changed:'changes',device_pairing_approved:'pair'};
type Row={sealed:string;enabled:number;selected:string;last_status:string;last_at:number};
export type DiscordLog=(level:string,message:string)=>void;
export type DiscordOptions={publicUrl?:string;log?:DiscordLog};
export function discordUrl(raw:string):string{
 if(raw.length>512||!/^https:\/\/discord\.com\/api\/(?:v10\/)?webhooks\/[0-9]{17,22}\/[A-Za-z0-9_-]{30,200}$/.test(raw.trim()))throw Error('invalid Discord URL');
 return raw.trim();
}
// Derive the security console link from the relay's configured public URL instead of a fixed host.
export function securityConsoleUrl(publicUrl:string|undefined):string|undefined{
 const raw=(publicUrl??'').trim();if(!raw)return undefined;
 try{
  const base=new URL(raw);
  if(base.protocol!=='https:'&&base.protocol!=='http:')return undefined;
  if(['localhost','127.0.0.1','[::1]'].includes(base.hostname))return undefined;
  return new URL('/auth/security',base).toString();
 }catch{return undefined;}
}
export class DiscordAlerts{
 private key:Buffer;
 private busy=false;
 private stopped=false;
 private controller:AbortController|null=null;
 private retryAt=0;
 private last=new Map<Group,number>();
 private hits=new Map<Group,number[]>();
 private log:DiscordLog;
 private publicUrl?:string;
 constructor(private db:DatabaseSync,secret:string,private send:typeof fetch=fetch,options:DiscordOptions={}){
  this.key=createHash('sha256').update('brc:discord:v1\0').update(secret).digest();
  this.log=options.log??(()=>{});
  this.publicUrl=options.publicUrl;
  db.exec("CREATE TABLE IF NOT EXISTS security_discord (id INTEGER PRIMARY KEY CHECK(id=1), sealed TEXT NOT NULL, enabled INTEGER NOT NULL, selected TEXT NOT NULL, last_status TEXT NOT NULL DEFAULT '', last_at INTEGER NOT NULL DEFAULT 0)");
 }
 private row():Row|undefined{return this.db.prepare('SELECT sealed,enabled,selected,last_status,last_at FROM security_discord WHERE id=1').get() as Row|undefined;}
 view(){const r=this.row();return {configured:!!r,enabled:!!r?.enabled,selected:r?JSON.parse(r.selected) as string[]:groups.map(x=>x[0]),lastStatus:r?.last_status??'',lastAt:r?.last_at??0};}
 private seal(s:string){const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',this.key,iv);return Buffer.concat([iv,c.update(s,'utf8'),c.final(),c.getAuthTag()]).toString('base64url');}
 private open(s:string){const b=Buffer.from(s,'base64url'),d=createDecipheriv('aes-256-gcm',this.key,b.subarray(0,12));d.setAuthTag(b.subarray(-16));return discordUrl(Buffer.concat([d.update(b.subarray(12,-16)),d.final()]).toString('utf8'));}
 save(raw:string,enabled:boolean,selected:string[]){
  if(this.busy)throw Error('delivery in progress');
  if(selected.some(x=>!groups.some(g=>g[0]===x)))throw Error('invalid event selection');
  const old=this.row(),sealed=raw?this.seal(discordUrl(raw)):old?.sealed;
  if(!sealed)throw Error('missing webhook');
  this.db.prepare("INSERT INTO security_discord(id,sealed,enabled,selected) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET sealed=excluded.sealed,enabled=excluded.enabled,selected=excluded.selected,last_status=CASE WHEN security_discord.sealed<>excluded.sealed THEN '' ELSE security_discord.last_status END,last_at=CASE WHEN security_discord.sealed<>excluded.sealed THEN 0 ELSE security_discord.last_at END").run(sealed,enabled?1:0,JSON.stringify([...new Set(selected)]));
  this.last.clear();this.hits.clear();if(raw)this.retryAt=0;
 }
 remove(){if(this.busy)throw Error('delivery in progress');this.db.prepare('DELETE FROM security_discord WHERE id=1').run();this.last.clear();this.hits.clear();this.retryAt=0;}
 async test(){return this.deliver('보안 알림 테스트','BRC 보안 알림의 실제 수신 여부를 확인하는 메시지입니다.',0x2bbbad);}
 notify(kind:string,now=Date.now()){
  if(this.stopped)return;
  const g=kind.startsWith('rate_limit:')?'limit':names[kind];if(!g)return;
  const view=this.view();if(!view.enabled||!view.selected.includes(g))return;
  const rule=groups.find(x=>x[0]===g)!;
  const hits=(this.hits.get(g)??[]).filter(t=>t>now-300000);hits.push(now);this.hits.set(g,hits.slice(-100));
  if(hits.length<rule[2]||this.busy||now<this.retryAt||now-(this.last.get(g)??-Infinity)<300000)return;
  this.last.set(g,now);this.hits.delete(g);
  void this.deliver(rule[1],'최근 5분간 기록된 해당 유형의 보안 이벤트: '+hits.length+'건',g==='changes'||g==='pair'?0x2bbbad:0xe4a11b);
 }
 private async deliver(title:string,description:string,color:number):Promise<boolean>{
  const r=this.row();if(!r||this.busy||this.stopped||Date.now()<this.retryAt)return false;
  this.busy=true;const controller=new AbortController();this.controller=controller;
  const timer=setTimeout(()=>controller.abort(),5000);timer.unref();
  let status='failed';
  try{
   const url=new URL(this.open(r.sealed));url.searchParams.set('wait','true');
   const time=new Intl.DateTimeFormat('sv-SE',{timeZone:'Asia/Seoul',dateStyle:'short',timeStyle:'medium'}).format(Date.now());
   const fields=[{name:'발생 시각 (KST)',value:time}];
   const consoleUrl=securityConsoleUrl(this.publicUrl);
   if(consoleUrl)fields.push({name:'보안 관리',value:consoleUrl});
   const response=await this.send(url,{method:'POST',redirect:'error',signal:controller.signal,headers:{'content-type':'application/json'},body:JSON.stringify({allowed_mentions:{parse:[]},embeds:[{title:'BRC · '+title,description,color,fields}]})});
   if(response.status===429){
    const seconds=Number(response.headers.get('retry-after'));
    const delay=Math.max(1000,Math.min(3600000,Number.isFinite(seconds)&&seconds>0?seconds*1000:60000));
    this.retryAt=Date.now()+delay;status='limited';
    this.log('warn','discord alert rate limited: status=429 retry_after_s='+Math.round(delay/1000));
   }else{
    status=response.ok?'success':'failed';
    if(!response.ok)this.log('warn','discord alert failed: status='+response.status);
   }
   await response.body?.cancel();
   return status==='success';
  }catch(err){
   const name=err instanceof Error?err.name:'unexpected';
   const code=err instanceof Error?(err as {cause?:{code?:unknown}}).cause?.code:undefined;
   this.log('warn','discord alert failed: error='+name+(typeof code==='string'&&/^[A-Z0-9_]{1,32}$/.test(code)?' code='+code:''));
   return false;
  }finally{
   clearTimeout(timer);this.busy=false;this.controller=null;
   if(!this.stopped)try{this.db.prepare('UPDATE security_discord SET last_status=?,last_at=? WHERE id=1').run(status,Date.now());}catch{}
  }
 }
 close(){this.stopped=true;this.controller?.abort();}
}
