import {mcpOriginAllowed,rpcError} from 'brc-shared/relay-transport';
import { randomUUID } from 'node:crypto';
import { allowedDevice } from 'brc-shared/client-access';
const READ_TOOLS=new Set(['arc_list_devices','arc_select_device','arc_get_current_device','android_find_nodes','android_get_node_details','android_get_screen_state','android_get_clipboard','android_list_apps','android_list_files','android_list_storage_locations','android_notification_list','android_read_file','android_wait_for_idle','android_wait_for_node']);

const MAX_BODY=4*1024*1024;
const PROTOCOL='2025-03-26';
const idOk=id=>typeof id==='string'&&/^[A-Za-z0-9_-]{1,80}$/.test(id);
const own=(o,k)=>Object.prototype.hasOwnProperty.call(o,k);
const obj=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const deviceField={type:'string',description:'Device ID from arc_list_devices. Always specify the intended device.'};
const readOnly={readOnlyHint:true,destructiveHint:false,openWorldHint:false};
const textResult=(value,isError=false)=>({content:[{type:'text',text:typeof value==='string'?value:JSON.stringify(value)}],...(isError?{isError:true}:{})});

async function readLimited(stream,max) {
 let size=0;const chunks=[];
 for await(const part of stream){
  const b=Buffer.from(part);size+=b.length;
  if(size>max)throw Error('size_limit');
  chunks.push(b);
 }
 return Buffer.concat(chunks).toString('utf8');
}

export function createArcMcp({catalog,listDevices,resolveDevice,verify,invoke,clock=Date.now,ttl=3600000,maxSessions=1024,perUser=64,maxActive=2,audit,beforeInvoke}){
 if(!Array.isArray(catalog)||!catalog.length||typeof listDevices!=='function'||typeof resolveDevice!=='function'||typeof invoke!=='function')throw Error('missing ARC catalog');
 const names=new Set();
 const android=catalog.map(t=>{
  if(!/^android_[a-z0-9_]+$/.test(t.name)||names.has(t.name)||t.inputSchema?.type!=='object'||own(t.inputSchema.properties??{},'device_id'))throw Error('invalid Android tool catalog');
  names.add(t.name);
  return {...t,description:'Choose the device_id from arc_list_devices before calling. '+(t.description??''),
   inputSchema:{...t.inputSchema,properties:{...t.inputSchema.properties,device_id:deviceField},required:[...new Set([...(t.inputSchema.required??[]),'device_id'])]}};
 });
 const tools=[
  {name:'arc_list_devices',description:'List this account’s registered Android devices, including offline and disabled devices. Returns enabled, online and lastSeen (Unix epoch milliseconds, or null if never observed). Use an enabled, online device_id for Android tool calls.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:readOnly},
  {name:'arc_select_device',description:'Validate the intended device and return its device_id. Selection is local to this MCP session; include device_id in every Android tool call.',inputSchema:{type:'object',properties:{device_id:deviceField},required:['device_id'],additionalProperties:false},annotations:{...readOnly,readOnlyHint:false}},
  {name:'arc_get_current_device',description:'Return the explicitly selected device in this MCP session, if any.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:readOnly},
  ...android
 ];
 const sessions=new Map(), busy=new Set();
 const idle=s=>!s.active&&!s.inFlight;
 const clean=()=>{for(const [key,s] of sessions)if(idle(s)&&clock()-s.touched>=ttl)sessions.delete(key);};
 // Keep limits bounded even when a client initializes for every tool call and
 // never sends DELETE. Only reclaim its own least recently used idle sessions.
 const makeRoom=auth=>{
  const owned=[...sessions].filter(([,v])=>v.userId===auth.userId);
  if(sessions.size<maxSessions&&owned.length<perUser)return true;
  const candidate=owned.filter(([,v])=>v.clientId===auth.clientId&&idle(v))
   .sort(([,a],[,b])=>a.touched-b.touched)[0];
  if(!candidate)return false;
  sessions.delete(candidate[0]);
  return sessions.size<maxSessions&&owned.length-1<perUser;
 };
 const json=(res,status,body,headers={})=>{if(res.destroyed)return;res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers});res.end(JSON.stringify(body));};
 const empty=(res,status)=>{if(!res.destroyed){res.writeHead(status,{'cache-control':'no-store'});res.end();}};
 const error=(res,id,code,message)=>json(res,200,rpcError(id,code,message));
 const result=(res,id,value,headers={})=>json(res,200,{jsonrpc:'2.0',id,result:value},headers);
 let reading=0;
 return async(req,res,route)=>{
  let auth;
  try{auth=await verify(route.audience,req.headers.authorization,clock());}catch{return json(res,503,{error:'authorization_unavailable'});}
  if(auth.status!==200)return json(res,auth.status,{error:auth.error},{'WWW-Authenticate':'Bearer error="'+auth.error+'", scope="mcp:tools", resource_metadata="'+route.metadata+'"'});
  const policy=auth.policy??{mode:'full',deviceIds:null};
  const permits=id=>allowedDevice(policy,'arc',id);
  if(!mcpOriginAllowed(req.headers.origin,new URL(route.audience).origin))return json(res,403,{error:'invalid_origin'});
  clean();
  const sid=req.headers['mcp-session-id'];
  let s=sid===undefined?undefined:sessions.get(sid);
  if(sid!==undefined&&(!s||s.userId!==auth.userId||s.clientId!==auth.clientId))return json(res,404,{error:'session_not_found'});
  if(s){s.touched=clock();s.inFlight++;}
  try{
  if(req.method==='DELETE'){
   if(s&&(s.active||s.inFlight>1))return json(res,409,{error:'session_busy'});
   if(sid)sessions.delete(sid);
   return empty(res,204);
  }
  if(req.method!=='POST')return json(res,405,{error:'method_not_allowed'},{Allow:'POST, DELETE'});
  const url=new URL(req.url,'http://localhost');
  if(url.searchParams.has('device_id'))return json(res,400,{error:'use_tool_device_id'});
  const len=Number(req.headers['content-length']??0);
  if(!Number.isSafeInteger(len)||len<0||len>MAX_BODY)return json(res,413,{error:'request_too_large'});
  if(reading>=4)return json(res,503,{error:'request_capacity_exceeded'});
  let msg;reading++;
  try{msg=JSON.parse(await readLimited(req,MAX_BODY));}
  catch(e){return json(res,e.message==='size_limit'?413:400,{error:'invalid_request'});}
  finally{reading--;}
  const id=msg?.id??null;
  if(!obj(msg)||msg.jsonrpc!=='2.0'||typeof msg.method!=='string'||(own(msg,'id')&&!(typeof id==='string'||Number.isSafeInteger(id)||id===null)))return error(res,null,-32600,'Invalid request');
  if(!own(msg,'id')){
   if(msg.method==='notifications/initialized'||msg.method==='notifications/cancelled')return empty(res,202);
   return empty(res,202);
  }
  if(msg.method==='initialize'){
   if(s)return error(res,id,-32600,'Session already initialized');
   if(!makeRoom(auth))return json(res,503,{error:'session_capacity_exceeded'});
   const newId=randomUUID();
   sessions.set(newId,{userId:auth.userId,clientId:auth.clientId,touched:clock(),selected:null,active:0,inFlight:0});
   return result(res,id,{protocolVersion:PROTOCOL,capabilities:{tools:{listChanged:false}},serverInfo:{name:'arc-relay',version:'1.0.0'},instructions:'List devices and always supply the intended device_id. A session without a selected device must supply device_id.'},{'mcp-session-id':newId});
  }
  if(msg.method==='ping')return result(res,id,{});
  if(msg.method==='tools/list')return result(res,id,{tools:policy.mode==='read'?tools.filter(t=>READ_TOOLS.has(t.name)):tools});
  if(msg.method!=='tools/call')return error(res,id,-32601,'Method not found');
  const name=msg.params?.name,args=msg.params?.arguments??{};
  if(typeof name!=='string'||!obj(args))return error(res,id,-32602,'Invalid tool arguments');
  if(policy.mode==='read'&&!READ_TOOLS.has(name))return result(res,id,textResult('READ_ONLY_CONNECTION: operation is not permitted.',true));
  try{
   if(name==='arc_list_devices'||name==='arc_select_device'||name==='arc_get_current_device'){
    const devices=(await listDevices(auth.userId)).filter(d=>permits(d.device_id));
    if(name==='arc_list_devices')return result(res,id,textResult({devices:devices.map(({device_id,name,enabled,online,lastSeen})=>({device_id,name,enabled,online,lastSeen})),instruction:'Pass device_id on every Android call. Choose an enabled, online device.'}));
    if(name==='arc_get_current_device'){
     const selected=devices.find(d=>d.device_id===s?.selected&&d.enabled!==false);
     return result(res,id,textResult({device:selected?{device_id:selected.device_id,name:selected.name}:null,scope:s?'session':'stateless'}));
    }
    if(!idOk(args.device_id))return result(res,id,textResult('device_id is required.',true));
    const d=devices.find(d=>d.device_id===args.device_id);
    if(!d||!await resolveDevice(auth.userId,d.device_id))return result(res,id,textResult('Device is not authorized or enabled.',true));
    if(s?.active)return result(res,id,textResult('Session is busy; retry after the current call.',true));
    if(s)s.selected=d.device_id;
    return result(res,id,textResult({device_id:d.device_id,name:d.name,scope:s?'session':'stateless',instruction:'Include this device_id explicitly in Android tool calls.'}));
   }
   if(!names.has(name))return error(res,id,-32602,'Unknown tool');
   const requested=own(args,'device_id')?args.device_id:undefined;
   if(requested!==undefined&&!idOk(requested))return result(res,id,textResult('Invalid device_id.',true));
   if(requested===undefined&&!s?.selected)return result(res,id,textResult('Select a device or supply device_id before controlling it.',true));
   const target=requested??s?.selected??undefined;
   if(!permits(target))return result(res,id,textResult('Device is not authorized by the client access policy.',true));
   const b=await resolveDevice(auth.userId,target);
   if(!b)return result(res,id,textResult('Device is not authorized, disabled, or not selected.',true));
   if(beforeInvoke){const checked=await beforeInvoke(req.headers.authorization);if(!checked)return json(res,401,{error:'invalid_token'});if(checked.userId!==auth.userId||checked.clientId!==auth.clientId||!allowedDevice(checked.policy,'arc',target)||(checked.policy.mode==='read'&&!READ_TOOLS.has(name)))return result(res,id,textResult('Device is not authorized by the client access policy.',true));}
   const key=JSON.stringify([auth.userId,b.deviceId]);
   if(busy.size>=maxActive||busy.has(key)||s?.active)return result(res,id,textResult('Device or session is busy; retry after the active call.',true));
   const forwarded={...args};delete forwarded.device_id;
   let finishAudit;
   try{finishAudit=audit?.begin(auth,b.deviceId,name);}catch{return result(res,id,textResult("Audit storage unavailable; request was not dispatched.",true));}
   const record=(ok,error=null)=>{try{finishAudit?.(ok,error);}catch{console.error("ARC audit completion unavailable");}};
   busy.add(key);if(s)s.active++;
   try{const value=await invoke(b,name,forwarded,req.headers.authorization);record(!value?.isError,value?.isError?"device_error":null);return result(res,id,value);}
   catch(e){const msg=e.message;record(false,["gateway_closed_execution_unknown","request_timeout_execution_unknown","connection_lost"].includes(msg)?"execution_unknown":msg==="relay_draining_not_dispatched"?"not_dispatched":"device_request_failed");if(msg==='relay_draining_not_dispatched')return result(res,id,textResult('Relay maintenance: request was not dispatched. Retry after maintenance.',true));if(['gateway_closed_execution_unknown','request_timeout_execution_unknown','connection_lost'].includes(msg))return result(res,id,textResult('Android operation outcome is unknown. Check device state before retrying. No other device was used.',true));return result(res,id,textResult('Android device request failed: '+(/^(device_offline|device_revoked|device_busy|device_request_failed|request_too_large)$/.test(msg)?msg:'connection or timeout')+'. No other device was used.',true));}
   finally{busy.delete(key);if(s){s.active--;s.touched=clock();}}
  }catch{return result(res,id,textResult('Device configuration is unavailable.',true));}
  }finally{if(s){s.inFlight--;s.touched=clock();}}
 };
}
