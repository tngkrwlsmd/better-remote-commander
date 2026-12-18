export class RequestBudget {
  private readonly windows=new Map<string,{start:number;n:number}>();
  constructor(private readonly perIp:number,private readonly total:number,private readonly windowMs=60_000,private readonly maxKeys=2048){}
  allow(ip:string,now=Date.now()):boolean {
    const active=(key:string)=>{const x=this.windows.get(key);return x&&now-x.start<this.windowMs?x:undefined;};
    const global=active('*')??{start:now,n:0};
    if(global.n>=this.total)return false;
    const key='ip:'+ip;
    let row=active(key);
    if(!row){if(this.windows.size>=this.maxKeys){for(const [k,x] of this.windows)if(k!=='*'&&now-x.start>=this.windowMs)this.windows.delete(k);}
      if(!this.windows.has(key)&&this.windows.size>=this.maxKeys)return false;
      row={start:now,n:0};}
    if(row.n>=this.perIp)return false;row.n++;this.windows.set(key,row);global.n++;this.windows.set('*',global);return true;
  }
}
