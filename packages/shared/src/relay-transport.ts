/** Protocol-independent transport checks; the BRC SDK and ARC session wire formats stay separate. */
export function mcpOriginAllowed(origin:unknown,publicOrigin:string):boolean {
  return origin===undefined||origin===publicOrigin;
}
export function rpcError(id:string|number|null,code:number,message:string) {
  return {jsonrpc:'2.0' as const,id,error:{code,message}};
}
export function releasePending(pending:{timer:ReturnType<typeof setTimeout>;cleanup?:()=>void}):void {
  clearTimeout(pending.timer);pending.cleanup?.();
}
