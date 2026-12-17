const FILE_PERMISSIONS_CLIENT_JS=`(() => {
 const panel=document.querySelector('[data-file-permission-panel]');if(!panel)return;
 let busy=false,submitting=false;
 const status=panel.querySelector('[data-permission-connection]');
 const controls=()=>Array.from(panel.querySelectorAll('button,select,input:not([type=hidden])'));
 const labels={draft:'저장됨 · 보호 미적용',unrestricted:'제한 없음',missing:'찾을 수 없음',changed:'대상 변경 · 재지정 필요',unverified:'검사 실패',moved:'이름 변경 · 재지정 필요'};
 function setAvailable(ok){controls().forEach(x=>x.disabled=!ok);if(status)status.textContent=ok?'기기 연결 및 권한 상태 확인됨':'확인 불가 · 기기 연결 또는 보호 기능 상태 확인 필요';}
 panel.addEventListener('submit',e=>{if(!e.defaultPrevented)submitting=true;});
 async function refresh(){if(busy||submitting||document.hidden)return;busy=true;
  try{const r=await fetch('/brc/file-permissions',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({device_id:panel.dataset.device,kind:panel.dataset.kind,csrf:panel.dataset.csrf,action:'list',format:'json'})});
   if(!r.ok)throw Error();const data=await r.json();if(!Array.isArray(data.rules))throw Error();
   setAvailable(true);if(status)status.textContent=data.enforcement==='legacy-blocked'?'기존 보호 정책 집행 불가 · 원격 작업 중지':'기기 연결됨 · 보호 엔진 미지원 (설정 미적용)';for(const cell of panel.querySelectorAll('[data-rule-status]')){const rule=data.rules.find(x=>x.id===cell.dataset.ruleStatus);cell.textContent=rule?(labels[rule.status]||'확인 불가')+(rule.candidatePath?' · '+rule.candidatePath:'')+' · '+new Date(rule.checkedAt).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'}):'설정 변경됨 · 새로고침 필요';}
  }catch{setAvailable(false);for(const cell of panel.querySelectorAll('[data-rule-status]'))cell.textContent='확인 불가';}
  finally{busy=false;}}
 setAvailable(false);refresh();setInterval(refresh,5000);document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});
})();`;
const PRIVACY_CLIENT_JS = `(() => {
 const cards=document.querySelector('[data-privacy-cards]');if(!cards)return;
 let busy=false,submitting=false,lastHtml='';
 cards.addEventListener('submit',e=>{if(!e.defaultPrevented){submitting=true;setTimeout(()=>{if(e.defaultPrevented)submitting=false;},0);}});
 async function refresh(){if(busy||submitting||document.hidden)return;busy=true;
  try{const r=await fetch('/brc/privacy/status',{credentials:'same-origin',cache:'no-store',redirect:'error'});
   if(!r.ok)throw Error('status unavailable');const data=await r.json();if(typeof data.html!=='string')throw Error('status unavailable');
   if(!submitting&&lastHtml!==data.html){cards.innerHTML=data.html;lastHtml=data.html;}
  }catch{lastHtml='';cards.querySelectorAll('button').forEach(b=>b.disabled=true);}finally{busy=false;}}
 setInterval(refresh,2000);document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});
})();`;
const DEVICE_SELECTION_JS = `(() => {
 document.addEventListener('click',e=>{
  const button=e.target instanceof Element?e.target.closest('button[data-device-selection]'):null;
  if(!button)return;
  const form=button.closest('form');
  const mode=button.dataset.deviceSelection;
  if(!form||(mode!=='all'&&mode!=='none'))return;
  form.querySelectorAll('input[type="checkbox"][name="device_ids"]:not(:disabled)').forEach(input=>{input.checked=mode==='all';});
 });
})();`;
const INVITE_LINK_JS = `(() => {
 if(location.pathname!=='/auth/login'||!location.hash.startsWith('#invite='))return;
 const token=location.hash.slice(8),url=new URL(location.href);
 url.hash='';url.searchParams.delete('invite');
 history.replaceState(null,'',url.pathname+url.search);
 const note=document.createElement('p');note.setAttribute('role','status');note.textContent='초대 링크 확인 중…';
 const form=document.querySelector('form[action="/auth/login"]');
 if(form){form.before(note);form.hidden=true;}
 fetch('/auth/invite',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({token})})
  .then(r=>{if(r.status!==204)url.searchParams.set('invite',r.status===409?'signed-in':'invalid');location.replace(url.pathname+url.search);})
  .catch(()=>{if(form)form.hidden=false;note.textContent='초대 링크를 확인할 수 없습니다. 전달받은 링크를 다시 열어 주세요.';});
})();`;
export const UI_CLIENT_JS = FILE_PERMISSIONS_CLIENT_JS + INVITE_LINK_JS + DEVICE_SELECTION_JS + PRIVACY_CLIENT_JS + "(() => {\n document.addEventListener(\"click\",e=>{const b=e.target instanceof Element?e.target.closest(\"button[data-dialog]\"):null;if(b){const d=document.getElementById(b.dataset.dialog);if(d instanceof HTMLDialogElement)d.showModal();}});\n document.addEventListener(\"submit\",e=>{const form=e.target;if(form instanceof HTMLFormElement&&form.dataset.confirm&&!window.confirm(form.dataset.confirm))e.preventDefault();});\n const copyStatus = document.createElement('span'); copyStatus.className='muted';copyStatus.setAttribute('role','status');\n document.addEventListener('click', async e=>{\n  const b=e.target instanceof Element?e.target.closest('button[data-copy]'):null;if(!b)return;\n  const target=document.getElementById(b.dataset.copy);if(!target)return;\n  const value=target instanceof HTMLInputElement||target instanceof HTMLTextAreaElement?target.value:target.textContent;\n  try{await navigator.clipboard.writeText(value??'');copyStatus.textContent='복사되었습니다.';}\n  catch{if(target instanceof HTMLInputElement||target instanceof HTMLTextAreaElement){target.focus();target.select();}else{const range=document.createRange();range.selectNodeContents(target);const selection=getSelection();selection.removeAllRanges();selection.addRange(range);}copyStatus.textContent='자동 복사에 실패했습니다. 선택된 내용을 직접 복사하세요.';}\n  b.insertAdjacentElement('afterend',copyStatus);\n });\n const warning=document.querySelector('[data-session-warning]');if(!warning)return;\n let csrf='',lastTouch=0,busy=false,stopped=false;\n function display(data){\n  if(!data){stopped=true;warning.hidden=false;warning.textContent='로그인 세션이 만료되었습니다. ';const a=document.createElement('a');a.href='/auth/login?returnTo='+encodeURIComponent(location.pathname+location.search);a.textContent='다시 로그인';warning.appendChild(a);return;}\n  csrf=data.csrf;if(data.expiresAt===null){warning.hidden=true;warning.textContent='';return;}const remaining=data.expiresAt-Date.now();warning.hidden=remaining>300000;\n  if(!warning.hidden)warning.textContent='로그인 세션이 약 '+Math.max(1,Math.ceil(remaining/60000))+'분 후 만료됩니다.';\n }\n async function refresh(touch=false){\n  if(stopped||busy||document.hidden)return;busy=true;\n  try{const r=await fetch(touch?'/api/session/activity':'/api/session/status',touch?{method:'POST',credentials:'same-origin',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({csrf})}:{credentials:'same-origin',cache:'no-store'});\n   if(r.status===401){display(null);return;}if(r.ok)display(await r.json());\n  }catch{}finally{busy=false;}\n }\n const activity=e=>{if(!e.isTrusted||!csrf||Date.now()-lastTouch<60000)return;lastTouch=Date.now();refresh(true);};\n document.addEventListener('pointerdown',activity);document.addEventListener('keydown',activity);\n document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});\n refresh();setInterval(()=>refresh(),60000);\n})();";
