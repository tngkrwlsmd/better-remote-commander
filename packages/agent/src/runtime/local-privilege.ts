import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import path from 'node:path';

export type LocalPrivilege='standard'|'elevated'|'unknown';

/** Detect ambient privilege, not whether a user could request elevation later. */
export function windowsIntegrity(groups:string):LocalPrivilege {
  const levels=[...groups.matchAll(/\bS-1-16-(\d+)\b/g)].map(m=>Number(m[1]));
  if(levels.length!==1||!Number.isSafeInteger(levels[0]))return 'unknown';
  return levels[0]>=12288?'elevated':levels[0]>=0?'standard':'unknown';
}
export function linuxCapabilities(status:string):LocalPrivilege {
  for(const field of ['CapPrm','CapEff','CapAmb']){
    const value=new RegExp('^'+field+':\\s*([a-f0-9]+)\\s*$','im').exec(status)?.[1];
    if(!value)return 'unknown';
    if(BigInt('0x'+value)!==0n)return 'elevated';
  }
  return 'standard';
}
export function detectLocalPrivilege():LocalPrivilege {
  try{
    if(process.platform==='win32'){
      const root=process.env.SystemRoot;
      if(!root||!path.win32.isAbsolute(root))return 'unknown';
      const run=spawnSync(path.win32.join(root,'System32','whoami.exe'),['/groups','/fo','csv','/nh'],
        {encoding:'utf8',timeout:3000,maxBuffer:128*1024,windowsHide:true});
      return run.status===0?windowsIntegrity(run.stdout):'unknown';
    }
    if(typeof process.getuid!=='function'||typeof process.geteuid!=='function')return 'unknown';
    if(process.getuid()===0||process.geteuid()===0)return 'elevated';
    if(process.platform==='linux')return linuxCapabilities(readFileSync('/proc/self/status','utf8'));
    return 'standard';
  }catch{return 'unknown';}
}
