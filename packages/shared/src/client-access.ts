/** Restrictive OAuth client policy shared by BRC and ARC. Device ownership is checked separately. */
export type ClientAccess = {mode:'read'|'full';deviceIds:string[]|null};
export function parseClientAccess(row?: {mode:unknown;device_ids:unknown} | null):ClientAccess {
  if (!row) return {mode:'full',deviceIds:null};
  const ids:unknown = row.device_ids===null?null:JSON.parse(String(row.device_ids));
  if ((row.mode!=='read'&&row.mode!=='full') || (ids!==null&&(!Array.isArray(ids)||ids.length>100||ids.some(id=>typeof id!=='string'||!id)))) throw Error('Invalid client access policy');
  return {mode:row.mode,deviceIds:ids as string[]|null};
}
export function allowedDevice(policy:ClientAccess, service:'brc'|'arc', id:string):boolean {
  return policy.deviceIds===null || policy.deviceIds.includes(service==='arc'?'arc:'+id:id);
}
