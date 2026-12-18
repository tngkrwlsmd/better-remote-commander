import { formatKst } from './time.js';
import type { DatabaseSync } from 'node:sqlite';
import { layout,esc } from './html.js';
import { readFileSync,statSync } from 'node:fs';
type Brc={device_id?:string;unregisterPending?:boolean;canCancel?:boolean;name:string;username:string;platform:string|null;online:boolean;paused:number;last_seen:number|null};
export type ArcInventory={device_id:string;name:string;username:string;enabled:number;created_at:number|null;online:boolean|null;lastSeen:number|null};
export const when=formatKst;
export function arcInventory(db:DatabaseSync):ArcInventory[]{
 const rows:ArcInventory[]=[];
 const now=Date.now();
 let snapshot:Map<string,{online:boolean;lastSeen:number|null}>|null=null;
 try{
  const path='/run/arc-status/status.json';
  if(statSync(path).size>262144)throw Error('snapshot_too_large');
  const data=JSON.parse(readFileSync(path,'utf8'));
  if(!Number.isSafeInteger(data.generatedAt)||data.generatedAt<now-15000||data.generatedAt>now+5000||!Array.isArray(data.devices)||data.devices.length>2000)throw Error('snapshot_stale');
  snapshot=new Map();
  for(const d of data.devices)if(typeof d.deviceId==='string'&&typeof d.online==='boolean'&&(d.lastSeen===null||(Number.isSafeInteger(d.lastSeen)&&d.lastSeen<=now+5000)))snapshot.set(d.deviceId,{online:d.online,lastSeen:d.lastSeen});
 }catch{snapshot=null;}

 if(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='arc_reverse_devices'").get()){
  rows.push(...(db.prepare('SELECT d.device_id,d.name,d.enabled,u.username,d.created_at FROM arc_reverse_devices d JOIN users u ON u.id=d.user_id ORDER BY u.username,d.name').all() as unknown as Omit<ArcInventory,'online'|'lastSeen'>[]).map(d=>{
   const state=snapshot?.get(d.device_id);
   return {...d,online:state?!!d.enabled&&state.online:null,lastSeen:state?.lastSeen??null};
  }));
 }
 return rows;
}
const stat=(label:string,n:number,href:string)=>'<a class="panel stat" href="'+href+'"><span class="muted">'+label+'</span><strong>'+n+'</strong></a>';
export const pill=(ok:boolean,on:string,off:string)=>'<span class="pill '+(ok?'ok':'muted')+'"><span class="dot"></span>'+(ok?on:off)+'</span>';
export const table=(headers:string[],rows:string[])=>'<div class="panel table-wrap admin-table"><table><thead><tr>'+headers.map(h=>'<th>'+h+'</th>').join('')+'</tr></thead><tbody>'+(rows.join('')||'<tr><td colspan="'+headers.length+'">등록 정보가 없습니다.</td></tr>')+'</tbody></table></div>';
export function dashboard(users:number,brc:Brc[],arc:ArcInventory[],clients:number,isolated=false){
 const online=brc.filter(d=>d.online).length,active=arc.filter(d=>d.enabled).length;
 const arcOnline=arc.filter(d=>d.online===true).length,arcOffline=arc.filter(d=>d.online===false).length;
 return layout('대시보드','<h1>대시보드</h1><div class="grid admin-stats section">'+stat('사용자 계정',users,'/admin/accounts')+stat('BRC 등록 기기',brc.length,'/admin/brc')+(isolated?'':stat('ARC 등록 기기',arc.length,'/admin/arc'))+stat('OAuth 클라이언트',clients,'/auth/clients')+'</div><div class="device-grid section"><div class="panel"><div class="section-head"><h2>BRC 기기 현황</h2><a href="/admin/brc">전체 보기</a></div><p>온라인 '+online+'대</p><p>오프라인 '+(brc.length-online)+'대</p></div>'+(isolated?'':'<div class="panel"><div class="section-head"><h2>ARC 기기 현황</h2><a href="/admin/arc">전체 보기</a></div><p>온라인 '+arcOnline+'대 · 오프라인 '+arcOffline+'대'+(arc.length-arcOnline-arcOffline?' · 미확인 '+(arc.length-arcOnline-arcOffline)+'대':'')+'</p><p>등록 활성 '+active+'대 · 비활성 '+(arc.length-active)+'대</p></div>')+'</div>','wide');
}
const manage=(root:string,id:string,action:string,label:string,danger=false)=>'<a class="btn secondary'+(danger?' danger':'')+'" href="'+root+'?id='+esc(encodeURIComponent(id))+'&amp;action='+action+'">'+label+'</a>';
export function accountTable(users:{id?:string;username:string;created_at:number;operator:boolean;state?:string}[]){
 return layout('사용자 계정','<div class="section-head"><h1>사용자 계정</h1><a class="btn primary" href="/admin/invite">가입 초대</a></div><p>전체 계정 '+users.length+'개</p>'+table(['사용자 이름','권한','가입 일시','상태','관리'],users.map(u=>'<tr><td>'+esc(u.username)+'</td><td>'+pill(u.operator,'관리자','일반 사용자')+'</td><td>'+esc(when(u.created_at))+'</td><td>'+esc(u.state==='removing'?'제거 대기':u.state==='disabled'?'비활성':'활성')+'</td><td>'+(!u.operator&&u.id&&u.state!=='removing'?manage('/admin/accounts/confirm',u.id,u.state==='disabled'?'enable':'disable',u.state==='disabled'?'재활성화':'비활성화')+' '+manage('/admin/accounts/confirm',u.id,'remove','제거'):'—')+'</td></tr>')),'wide');
}
export function inventoryTable(rows:Brc[]){
 return layout('BRC 기기 관리','<h1>BRC 기기 관리</h1><p>전체 등록 기기 '+rows.length+'대</p>'+table(['기기 이름','소유 계정','플랫폼','연결 상태','등록 상태','최근 연결','관리'],rows.map(d=>'<tr><td>'+esc(d.name)+'</td><td>'+esc(d.username)+'</td><td>'+esc(d.platform??'미확인')+'</td><td>'+pill(d.online,'온라인','오프라인')+'</td><td>'+(d.unregisterPending?'<span class="pill muted">등록 해제 대기</span>':pill(!d.paused,'활성','비활성'))+'</td><td>'+esc(when(d.last_seen))+'</td><td>'+(d.device_id?(d.unregisterPending?(d.canCancel?manage('/admin/brc/confirm',d.device_id,'cancel','등록 해제 요청 취소'):'정리 완료 대기'):manage('/admin/brc/confirm',d.device_id,d.paused?'enable':'disable',d.paused?'재활성화':'비활성화')+' '+manage('/admin/brc/confirm',d.device_id,'remove','등록 해제',true)):'—')+'</td></tr>')),'wide');
}
