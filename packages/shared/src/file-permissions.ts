export type FileKind='folder'|'file';
export type FileRight='read'|'write'|'create'|'delete';
export type FileRights=Record<FileRight,boolean>;
export type FileRuleStatus='draft'|'unrestricted'|'missing'|'changed'|'moved'|'unverified';
export interface FileRule {id:string;kind:FileKind;path:string;rights:FileRights;status:FileRuleStatus;checkedAt:number;candidatePath?:string}
export interface FilePermissionRequest {
 action:'list'|'browse'|'add'|'update'|'remove'|'retarget'|'restore';
 kind:FileKind;path?:string;id?:string;rights?:FileRights;offset?:number;expectedRevision?:number;restoreRevision?:number;
}
export interface FilePermissionEntry {path:string;name:string;kind:FileKind}
export interface FilePermissionReply {
 rules?:FileRule[];entries?:FilePermissionEntry[];nextOffset?:number;parent?:string|null;
 supported?:boolean;enforcement?:'unavailable'|'legacy-blocked';revision?:number;previousRevision?:number;error?:string;
}
export function validRights(v:unknown,kind:FileKind):v is FileRights {
 if(!v||typeof v!=='object')return false;
 const a=v as Record<string,unknown>;
 return Object.keys(a).length===4&&['read','write','create','delete'].every(k=>typeof a[k]==='boolean')&&(kind==='folder'||a.create===true);
}
export function validFilePermissionRequest(v:unknown):v is FilePermissionRequest{
 if(!v||typeof v!=='object')return false;
 const r=v as FilePermissionRequest;
 return ['list','browse','add','update','remove','retarget','restore'].includes(r.action)&&['folder','file'].includes(r.kind)&&
 (r.path===undefined||(typeof r.path==='string'&&r.path.length<=4096&&!r.path.includes('\0')))&&
 (r.id===undefined||(typeof r.id==='string'&&/^[0-9a-f-]{36}$/.test(r.id)))&&
 (r.rights===undefined||validRights(r.rights,r.kind))&&
 (r.offset===undefined||(Number.isSafeInteger(r.offset)&&r.offset>=0&&r.offset<=1000000))&&
 (r.expectedRevision===undefined||(Number.isSafeInteger(r.expectedRevision)&&r.expectedRevision>=0))&&
 (r.restoreRevision===undefined||(Number.isSafeInteger(r.restoreRevision)&&r.restoreRevision>=0))&&
 (r.action!=='restore'||(r.expectedRevision!==undefined&&r.restoreRevision!==undefined&&r.restoreRevision<r.expectedRevision))&&
 (!['add','retarget'].includes(r.action)||!!r.path)&&
 (!['update','remove','retarget'].includes(r.action)||!!r.id)&&
 (!['add','update'].includes(r.action)||!!r.rights);
}

export function parseFilePermissionReply(value:unknown):FilePermissionReply|null{
 if(!value||typeof value!=='object')return null;
 const r=value as FilePermissionReply;
 if(r.error!==undefined&&(typeof r.error!=='string'||r.error.length>1000))return null;
 if(r.supported!==undefined&&typeof r.supported!=='boolean')return null;
 if(r.enforcement!==undefined&&!['unavailable','legacy-blocked'].includes(r.enforcement))return null;
 if(r.revision!==undefined&&(!Number.isSafeInteger(r.revision)||r.revision<0))return null;
 if(r.previousRevision!==undefined&&(!Number.isSafeInteger(r.previousRevision)||r.previousRevision<0||r.revision===undefined||r.previousRevision>=r.revision))return null;
 const str=(v:unknown,n:number)=>typeof v==='string'&&v.length<=n&&!v.includes('\0');
 if(r.parent!==undefined&&r.parent!==null&&!str(r.parent,4096))return null;
 if(r.nextOffset!==undefined&&(!Number.isSafeInteger(r.nextOffset)||r.nextOffset<0||r.nextOffset>1000000))return null;
 if(r.entries!==undefined&&(!Array.isArray(r.entries)||r.entries.length>100||!r.entries.every(e=>e&&str(e.path,4096)&&str(e.name,4096)&&['file','folder'].includes(e.kind))))return null;
 if(r.rules!==undefined&&(!Array.isArray(r.rules)||r.rules.length>128||!r.rules.every(e=>e&&str(e.id,36)&&str(e.path,4096)&&['file','folder'].includes(e.kind)&&validRights(e.rights,e.kind)&&['draft','unrestricted','missing','changed','moved','unverified'].includes(e.status)&&(e.candidatePath===undefined||str(e.candidatePath,4096))&&Number.isSafeInteger(e.checkedAt))))return null;
 // Reconstruct the allowlisted fields, not arbitrary agent-supplied values.
 return {error:r.error,supported:r.supported,enforcement:r.enforcement,revision:r.revision,previousRevision:r.previousRevision,parent:r.parent,nextOffset:r.nextOffset,
 entries:r.entries?.map(e=>({name:e.name,path:e.path,kind:e.kind})),
 rules:r.rules?.map(e=>({id:e.id,path:e.path,kind:e.kind,rights:{read:e.rights.read,write:e.rights.write,create:e.rights.create,delete:e.rights.delete},status:e.status,checkedAt:e.checkedAt,candidatePath:e.candidatePath}))};
}
