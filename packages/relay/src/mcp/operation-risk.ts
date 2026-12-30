/** Observation only: never authorizes, denies, executes or modifies a request. */
import type { DatabaseSync } from 'node:sqlite';
import { GUI_LIMITS, guiRunLimitsValid, scanGuiSensitivity } from 'brc-shared';
export const POLICY_VERSION = 3;
export const MAX_EVENTS = 10000;
const DAY = 86400000;
const known = new Set(['project_context','search','read_files','edit_files','git','run_command','jobs','checks','worktrees','gui_observe','gui_act','gui_run','list_plugin_tools','call_plugin_tool']);
type Args = Record<string,unknown>;
type Finding = {level:number; reasons:string[]; tool:string};
const obj = (v:unknown): Args => v !== null && typeof v==='object' && !Array.isArray(v) ? v as Args : {};
export function assess(tool:string,args:Args): Finding {
  let level=0; const reasons=new Set<string>();
  const mark=(n:number,r:string)=>{level=Math.max(level,n);reasons.add(r);};
  const scan=(value:unknown,write:boolean)=>{
    if(typeof value!=='string')return;
    if(value.length>16384)mark(3,'analysis_incomplete');
    const s=value.slice(0,16384).replace(/\\/g,'/').toLowerCase();
    if(/(?:^|[\s/"'=])(?:\.ssh|\.gnupg|\.aws|\.env(?:\.|\b)|authorized_keys|id_rsa|id_ed25519|shadow|credentials(?:\.json)?|secrets?)(?:[\s/"'=.:]|$)/i.test(s))mark(write?4:3,'credential_path');
    if(/(?:^|[\s"'=])\/(?:etc|boot|root|usr|opt|sys|proc|dev|var\/lib|home\/backups)(?:\/|\b)/.test(s)||/\b[a-z]:\/(?:windows|program files)(?:\/|\b)/.test(s))mark(write?3:2,'system_path');
  };
  const inspect=(name:string,a:Args,depth:number)=>{
    if(depth>2){mark(3,'analysis_incomplete');return;}
    if(!known.has(name)){mark(3,'unknown_tool');return;}
    if(name==='run_command'){
      const literal = typeof a.command==='string' ? a.command.trim() : '';
      const simple = literal.length<=1024 && /^[A-Za-z0-9_ .:/-]+$/.test(literal);
      if(simple && a.program===undefined && a.argv===undefined && /^(?:echo(?: +[A-Za-z0-9_ .:/-]*)?|hostname|pwd|whoami|id|systemctl +(?:status|is-active|is-enabled) +[A-Za-z0-9_.@-]+)$/.test(literal)){
        mark(1,'command_review');scan(a.cwd,false);return;
      }
      const readOnly=simple && a.program===undefined && a.argv===undefined && /^(?:cat|head|tail|stat|ls) +(?:[A-Za-z0-9_./][A-Za-z0-9_./-]* *)+$/.test(literal);
      mark(2,'command_review');
      const strings=[a.command,a.program,...(Array.isArray(a.argv)?a.argv.slice(0,100):[])].filter((x):x is string=>typeof x==='string');
      let joined=''; for(const x of strings){if(joined.length>=32768)break;joined+=(joined?' ':'')+x.slice(0,Math.min(16384,32768-joined.length));}
      if(strings.some(x=>x.length>16384)||strings.reduce((n,x)=>n+x.length,0)>32768)mark(3,'analysis_incomplete');
      const s=joined.toLowerCase();
      if(/\b(sudo|doas|runas|su)\b/.test(s))mark(3,'privileged_command');
      if(/\b(rm|rmdir|unlink|remove-item|del|erase|shred)\b/.test(s))mark(3,'deletion');
      if(/\b(mkfs(?:\.\w+)?|wipefs|fdisk|parted|diskpart|format-volume|clear-disk)\b/.test(s)||/\bdd\b[^\n]*\bof\s*=/.test(s))mark(5,'disk_change');
      if(/\b(systemctl|service|stop-service|restart-service|sc\.exe)\b/.test(s)&&/\b(stop|restart|disable|mask|delete|stop-service|restart-service)\b/.test(s))mark(4,'service_change');
      if(/\b(iptables|ip6tables|nft|ufw|firewall-cmd|netsh|tailscale)\b/.test(s))mark(3,'network_review');
      if(/\b(userdel|usermod|groupdel|passwd|visudo|chmod|chown|icacls|net user)\b/.test(s))mark(3,'access_change');
      if(/\b(apt(?:-get)?|dnf|yum|pacman|winget|choco)\b/.test(s)&&/\b(remove|purge|uninstall)\b/.test(s))mark(4,'package_removal');
      if(/\b(curl|wget|scp|rsync|invoke-webrequest|invoke-restmethod)\b/.test(s))mark(2,'network_transfer_review');
      if(/\b(eval|exec|python[\d.]*|node|bash|powershell|pwsh|sh)\b|\$\(|`|encodedcommand/.test(s))mark(3,'dynamic_execution');
      if(/\b(rm|remove-item|shred)\b/.test(s)&&/(?:\/home\/backups\b|\/boot\b|\/etc\b|\/var\/lib\b)/.test(s))mark(5,'critical_deletion_review');
      scan(joined,!readOnly);scan(a.cwd,false);
    } else if(name==='jobs'){
      if(a.action!=='start'){if(a.action==='cancel')mark(2,'job_change');return;}
      mark(2,'job_start');
      if(typeof a.command==='string')inspect('run_command',a,depth+1);
      if(Array.isArray(a.steps)){
        if(a.steps.length>50)mark(3,'analysis_incomplete');
        for(const step of a.steps.slice(0,50)){
          const x=obj(step);if(typeof x.command==='string')inspect('run_command',x,depth+1);
          else if(typeof x.tool==='string')inspect(x.tool,obj(x.args),depth+1);
          else mark(3,'analysis_incomplete');
        }
      }
    } else if(name==='gui_observe'){
      // Screen observation is read-only.
      mark(1,'gui_observe');
    } else if(name==='gui_act'){
      // Input control over the desktop. Sensitive shortcuts, system windows, password-like
      // input and destructive commands are raised to the sensitive tier.
      mark(2,'gui_input_control');
      const f=scanGuiSensitivity(a);
      if(f.sensitive){mark(4,'gui_sensitive_action');for(const r of f.reasons)reasons.add(r);}
    } else if(name==='gui_run'){
      // Autonomous observe/plan/act loop. Limits are mandatory and the loop is raised when
      // it is long or touches sensitive actions.
      mark(3,'gui_autonomous_loop');
      if(!guiRunLimitsValid(a))mark(4,'gui_limits_missing');
      const f=scanGuiSensitivity(a);
      if(f.sensitive){mark(4,'gui_sensitive_action');for(const r of f.reasons)reasons.add(r);}
      if(guiRunLimitsValid(a)&&(Number(a.maxSteps)>20||Number(a.timeoutMs)>120000))mark(4,'gui_long_run');
      if(Array.isArray(a.actions)&&a.actions.length>GUI_LIMITS.maxActionsPerCall)mark(3,'analysis_incomplete');
    } else {
      const write=(name==='edit_files'&&a.dryRun===false)||(name==='worktrees'&&a.action==='create')||(name==='checks'&&a.action==='run')||name==='call_plugin_tool';
      if(write)mark(name==='call_plugin_tool'||name==='checks'?3:2,'indirect_change');
      scan(a.path,write);scan(a.cwd,false);
      for(const k of ['files','changes','reads','writes'])if(Array.isArray(a[k])){
        const xs=a[k] as unknown[];if(xs.length>100)mark(3,'analysis_incomplete');
        for(const x of xs.slice(0,100)){const p=obj(x);scan(p.path,write);scan(p.file,write);if(typeof a.path==='string'&&typeof p.path==='string')scan(a.path.slice(0,8192)+'/'+p.path.slice(0,8192),write);}
      }
    }
  };
  inspect(tool,args,0);return {level,reasons:[...reasons].sort(),tool:known.has(tool)?tool:'unknown'};
}
export class OperationObserver {
  errors=0; initialized=false;
  constructor(private db:DatabaseSync){
    try{
      db.exec(`CREATE TABLE IF NOT EXISTS operation_risk(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
        tool TEXT NOT NULL, level INTEGER NOT NULL CHECK(level BETWEEN 0 AND 5), reasons TEXT NOT NULL,
        policy INTEGER NOT NULL, outcome INTEGER NOT NULL DEFAULT -1 CHECK(outcome BETWEEN -1 AND 1));
        CREATE INDEX IF NOT EXISTS operation_risk_ts ON operation_risk(ts);`);
      this.initialized=true;this.prune();
    }catch{this.errors++;}
  }
  start(user:string,device:string,tool:string,args:Args):number|undefined{
    try{
      const f=assess(tool,args);
      // Keep ordinary reads out of the extra risk log; normal audit is unchanged.
      if(f.level<1)return;
      const id=Number(this.db.prepare('INSERT INTO operation_risk(ts,user_id,device_id,tool,level,reasons,policy) VALUES(?,?,?,?,?,?,?)').run(Date.now(),user,device,f.tool,f.level,JSON.stringify(f.reasons),POLICY_VERSION).lastInsertRowid);
      this.prune();return id;
    }catch{this.errors++;return;}
  }
  finish(id:number|undefined,ok:boolean):void{
    if(id===undefined)return;
    try{this.db.prepare('UPDATE operation_risk SET outcome=? WHERE id=?').run(ok?1:0,id);}
    catch{this.errors++;}
  }
  prune(now=Date.now()):void{
    try{
      this.db.prepare('DELETE FROM operation_risk WHERE ts < ?').run(now-7*DAY);
      this.db.prepare('DELETE FROM operation_risk WHERE id <= (SELECT id FROM operation_risk ORDER BY id DESC LIMIT 1 OFFSET ?)').run(MAX_EVENTS);
    }catch{this.errors++;}
  }
  recent(){return this.db.prepare('SELECT r.id,r.ts,r.tool,r.level,r.reasons,r.policy,r.outcome,d.name AS device FROM operation_risk r JOIN devices d ON d.device_id=r.device_id WHERE r.ts >= ? ORDER BY r.id DESC LIMIT 100').all(Date.now()-7*DAY);}
  counts(){return this.db.prepare('SELECT level,count(*) AS n FROM operation_risk WHERE ts >= ? GROUP BY level ORDER BY level').all(Date.now()-7*DAY);}
}
