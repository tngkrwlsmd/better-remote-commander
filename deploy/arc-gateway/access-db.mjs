import {DatabaseSync,constants as c} from 'node:sqlite';

// Limit every ARC authorization connection to the columns actually needed.
// This is defense in depth, not a filesystem security boundary.
const readable = new Map([
 ['sqlite_master', new Set(['type','name'])],
 ['users',new Set(['id'])],
 ['tokens',new Set(['token_hash','kind','user_id','client_id','scopes','resource','expires_at','revoked'])],
 ['security_client_access',new Set(['client_id','mode','device_ids'])],
 ['arc_reverse_devices',new Set(['device_id','user_id','name','enabled','token_hash'])],
]);

export function openArcAccess(path) {
 const db=new DatabaseSync(path,{readOnly:true,timeout:1000});
 try {
  if(typeof db.setAuthorizer!=='function')throw Error('ARC requires SQLite authorizer support (Node.js 24)');
  db.setAuthorizer((action,table,column,database,source)=>{
   if(action===c.SQLITE_SELECT)return c.SQLITE_OK;
   if(action===c.SQLITE_READ && database==='main' && source===null && readable.get(table)?.has(column))return c.SQLITE_OK;
   return c.SQLITE_DENY;
  });
  return db;
 } catch(e){db.close();throw e;}
}
