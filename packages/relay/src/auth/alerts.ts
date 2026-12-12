// Optional administrator-configured HTTPS webhook. No credentials, IPs or request bodies are sent.
type Log=(level:string,message:string)=>void;
export class SecurityAlerts {
  private readonly url:URL|null;
  private readonly last=new Map<string,number>();
  private pending=false;
  private closed=false;
  private controller:AbortController|null=null;
  constructor(raw:string|undefined,private readonly log:Log,private readonly send:typeof fetch=fetch){
    let url:URL|null=null;
    if(raw){
      try{const u=new URL(raw);if(u.protocol!=='https:'||u.username||u.password||u.hash)throw Error('invalid');url=u;}
      catch{log('warn','Security alert webhook configuration invalid; external delivery disabled');}
    }
    this.url=url;
  }
  notify(kind:string,now=Date.now()):void {
    if(this.closed||!this.url||this.pending)return;
    if(!/^(rate_limit:[a-z_]+|mcp_auth_failed|agent_auth_failed|mfa_login_failed|login_failed|mfa_change_failed|security_origin_rejected|consent_csrf_rejected)$/.test(kind))return;
    if(now-(this.last.get(kind)??-Infinity)<300000)return;
    this.last.set(kind,now);this.pending=true;
    const controller=new AbortController();this.controller=controller;
    const timer=setTimeout(()=>controller.abort(),5000);timer.unref();
    void Promise.resolve().then(()=>this.send(this.url!,{method:'POST',redirect:'error',signal:controller.signal,headers:{'content-type':'application/json'},body:JSON.stringify({source:'BRC',event:kind,time:new Date(now).toISOString()})})).then(async r=>{
      await r.body?.cancel();
      this.log(r.ok?'info':'warn',r.ok?'Security alert delivered':'Security alert delivery failed');
    }).catch(()=>this.log('warn','Security alert delivery failed')).finally(()=>{clearTimeout(timer);this.pending=false;this.controller=null;});
  }
  close():void{this.closed=true;this.controller?.abort();}
}
