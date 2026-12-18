import type { DatabaseSync } from 'node:sqlite';
import express,{type Express,type RequestHandler} from 'express';
import { handleDeviceUnregister, type DeviceKind } from 'brc-shared/device-unregister';
export * from 'brc-shared/device-unregister';

export function registerUnregisterRoutes(app:Express,db:DatabaseSync,rateLimit:RequestHandler,onPending:(kind:DeviceKind,id:string)=>void,onComplete:()=>void=()=>{},service?:DeviceKind):void{
 app.post('/device/unregister/:action',rateLimit,express.json({limit:'2kb',strict:true}),(req,res)=>{
  const auth=typeof req.headers.authorization==='string'?/^Bearer ([A-Za-z0-9_-]{1,128})$/.exec(req.headers.authorization)?.[1]:undefined;
  try{
   const action=req.params.action;
   if(typeof action!=='string')return res.status(404).json({error:'unknown_action'});
   const result=handleDeviceUnregister(db,action,auth,req.body??{},service);
   if(result.pending)onPending(result.pending.kind,result.pending.deviceId);
   if(result.completed)onComplete();
   return res.status(result.status).json(result.body);
  }catch{return res.status(503).json({error:'unregister_unavailable'});}
 });
}
