import {homeDir} from '../transport/pairing.js';
import {ManagedFilePermissions,type DraftSnapshot} from './managed-file-permissions.js';
import {LinuxBrokerWorker} from './linux-broker-worker.js';
/** Explicit local development/service mode. Default agents are unchanged.
 * No compiler, socket or executable is supplied by a relay request. */
export async function startManagedProtection(socket:string){
 if(process.platform!=='linux'||!process.getuid||process.getuid()===0||!socket)
  throw Error('Managed file protection requires a dedicated non-root Linux control account');
 const compiler=await import(new URL('./policy-compiler.mjs',import.meta.url).href) as {
  compileDraft(s:DraftSnapshot):Promise<{text:string;inodes:number;names:number}>
 };
 const policy=new ManagedFilePermissions(homeDir(),new LinuxBrokerWorker(socket,compiler.compileDraft));
 try{await policy.initialize();return policy;}
 catch(e){await policy.shutdown();throw e;}
}
