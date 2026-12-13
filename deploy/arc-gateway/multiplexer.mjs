import { randomUUID } from 'node:crypto';

const PATH='/arc/mcp';
const MAX_BODY=4*1024*1024;
const MAX_REPLY=16*1024*1024;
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

export async function invokeAndroid(backend,name,args){
 const id=randomUUID();
 const r=await fetch('http://'+backend.host+':'+backend.port+'/mcp',{
  method:'POST',redirect:'error',
  headers:{authorization:'Bearer '+backend.token,accept:'application/json, text/event-stream','content-type':'application/json','mcp-protocol-version':PROTOCOL},
  body:JSON.stringify({jsonrpc:'2.0',id,method:'tools/call',params:{name,arguments:args}}),
  signal:AbortSignal.timeout(120000)
 });
 if(!r.ok||!r.body){await r.body?.cancel().catch(()=>{});throw Error('upstream_http_'+r.status);}
 if(r.headers.get('mcp-session-id')){await r.body.cancel().catch(()=>{});throw Error('unexpected_upstream_session');}
 const raw=await readLimited(r.body,MAX_REPLY);
 let values;
 if((r.headers.get('content-type')??'').includes('text/event-stream')){
  values=raw.split(/\r?\n\r?\n/).map(block=>block.split(/\r?\n/).filter(s=>s.startsWith('data:')).map(s=>s.slice(5).trimStart()).join('\n')).filter(Boolean).map(s=>JSON.parse(s));
 }else values=[JSON.parse(raw)];
 const msg=values.find(v=>v?.id===id&&v.jsonrpc==='2.0');
 if(!msg)throw Error('upstream_invalid_response');
 if(msg.error)return textResult('Android MCP rejected the request (code '+String(msg.error.code)+').',true);
 if(!obj(msg.result)||(!Array.isArray(msg.result.content)&&!obj(msg.result.structuredContent)))throw Error('upstream_invalid_result');
 return msg.result;
}

export function createArcMultiplexer({catalog,listDevices,resolveBackend,verify,invoke=invokeAndroid,clock=Date.now,ttl=3600000,maxSessions=1024,perUser=64,maxActive=2}){
 if(!Array.isArray(catalog)||!catalog.length||typeof listDevices!=='function')throw Error('missing ARC catalog');
 const names=new Set();
 const android=catalog.map(t=>{
  if(!/^android_[a-z0-9_]+$/.test(t.name)||names.has(t.name)||t.inputSchema?.type!=='object'||own(t.inputSchema.properties??{},'device_id'))throw Error('invalid Android tool catalog');
  names.add(t.name);
  return {...t,description:'Choose the device_id from arc_list_devices before calling. '+(t.description??''),
   inputSchema:{...t.inputSchema,properties:{...t.inputSchema.properties,device_id:deviceField},required:[...new Set([...(t.inputSchema.required??[]),'device_id'])]}};
 });
 const tools=[
  {name:'arc_list_devices',description:'List Android devices authorized for this account. Use the returned device_id for every Android tool call.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:readOnly},
  {name:'arc_select_device',description:'Validate the intended device and return its device_id. Selection is local to this MCP session; include device_id in every Android tool call.',inputSchema:{type:'object',properties:{device_id:deviceField},required:['device_id'],additionalProperties:false},annotations:{...readOnly,readOnlyHint:false}},
  {name:'arc_get_current_device',description:'Return the explicitly selected device in this MCP session, if any.',inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:readOnly},
  ...android
 ];
 const sessions=new Map(), busy=new Set();
 const clean=()=>{for(const [key,s] of sessions)if(!s.active&&clock()-s.touched>=ttl)sessions.delete(key);};
 const json=(res,status,body,headers={})=>{if(res.destroyed)return;res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers});res.end(JSON.stringify(body));};
 const empty=(res,status)=>{if(!res.destroyed){res.writeHead(status,{'cache-control':'no-store'});res.end();}};
 const error=(res,id,code,message)=>json(res,200,{jsonrpc:'2.0',id, error:{code,message}});
 const result=(res,id,value,headers={})=>json(res,200,{jsonrpc:'2.0',id,result:value},headers);
 let reading=0;
 return async(req,res,route)=>{
  let auth;
  try{auth=verify(route.audience,req.headers.authorization,clock());}catch{return json(res,503,{error:'authorization_unavailable'});}
  if(auth.status!==200)return json(res,auth.status,{error:auth.error},{'WWW-Authenticate':'Bearer error="'+auth.error+'", scope="mcp:tools", resource_metadata="'+route.metadata+'"'});
  if(req.headers.origin&&req.headers.origin!==new URL(route.audience).origin)return json(res,403,{error:'invalid_origin'});
  clean();
  const sid=req.headers['mcp-session-id'];
  let s=sid===undefined?undefined:sessions.get(sid);
  if(sid!==undefined&&(!s||s.userId!==auth.userId||s.clientId!==auth.clientId))return json(res,404,{error:'session_not_found'});
  if(s)s.touched=clock();
  if(req.method==='DELETE'){
   if(s?.active)return json(res,409,{error:'session_busy'});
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
   if(sessions.size>=maxSessions||[...sessions.values()].filter(v=>v.userId===auth.userId).length>=perUser)return json(res,503,{error:'session_capacity_exceeded'});
   const newId=randomUUID();
   sessions.set(newId,{userId:auth.userId,clientId:auth.clientId,touched:clock(),selected:null,active:0});
   return result(res,id,{protocolVersion:PROTOCOL,capabilities:{tools:{listChanged:false}},serverInfo:{name:'unified-arc',version:'1.0.0'},instructions:'List devices and always supply the intended device_id. A session without a selected device must supply device_id. Stateless legacy calls retain the configured default.'},{'mcp-session-id':newId});
  }
  if(msg.method==='ping')return result(res,id,{});
  if(msg.method==='tools/list')return result(res,id,{tools});
  if(msg.method!=='tools/call')return error(res,id,-32601,'Method not found');
  const name=msg.params?.name,args=msg.params?.arguments??{};
  if(typeof name!=='string'||!obj(args))return error(res,id,-32602,'Invalid tool arguments');
  try{
   if(name==='arc_list_devices'||name==='arc_select_device'||name==='arc_get_current_device'){
    const devices=listDevices(auth.userId,PATH);
    if(name==='arc_list_devices')return result(res,id,textResult({devices:devices.map(({device_id,name})=>({device_id,name})),instruction:'Pass device_id on every Android call.'}));
    if(name==='arc_get_current_device'){
     const selected=devices.find(d=>d.device_id===s?.selected);
     return result(res,id,textResult({device:selected?{device_id:selected.device_id,name:selected.name}:null,scope:s?'session':'stateless'}));
    }
    if(!idOk(args.device_id))return result(res,id,textResult('device_id is required.',true));
    const d=devices.find(d=>d.device_id===args.device_id);
    if(!d||!resolveBackend(auth.userId,PATH,d.device_id))return result(res,id,textResult('Device is not authorized or enabled.',true));
    if(s?.active)return result(res,id,textResult('Session is busy; retry after the current call.',true));
    if(s)s.selected=d.device_id;
    return result(res,id,textResult({device_id:d.device_id,name:d.name,scope:s?'session':'stateless',instruction:'Include this device_id explicitly in Android tool calls.'}));
   }
   if(!names.has(name))return error(res,id,-32602,'Unknown tool');
   const requested=own(args,'device_id')?args.device_id:undefined;
   if(requested!==undefined&&!idOk(requested))return result(res,id,textResult('Invalid device_id.',true));
   // New schemas require a target. For old cached phone-only clients, keep
   // the prior default if no explicit target or session selection was supplied.
   if(requested===undefined&&s&&!s.selected)return result(res,id,textResult('Select a device or supply device_id before controlling it.',true));
   const target=requested??s?.selected??undefined;
   const b=resolveBackend(auth.userId,PATH,target);
   if(!b)return result(res,id,textResult('Device is not authorized, disabled, or not selected.',true));
   const key=JSON.stringify([auth.userId,b.deviceId]);
   if(busy.size>=maxActive||busy.has(key)||s?.active)return result(res,id,textResult('Device or session is busy; retry after the active call.',true));
   const forwarded={...args};delete forwarded.device_id;
   busy.add(key);if(s)s.active++;
   try{return result(res,id,await invoke(b,name,forwarded));}
   catch(e){return result(res,id,textResult('Android device request failed: '+(/^(upstream_http_\d+|upstream_invalid_response|upstream_invalid_result|unexpected_upstream_session|size_limit)$/.test(e.message)?e.message:'connection or timeout')+'. No other device was used.',true));}
   finally{busy.delete(key);if(s){s.active--;s.touched=clock();}}
  }catch{return result(res,id,textResult('Device configuration is unavailable.',true));}
 };
}
