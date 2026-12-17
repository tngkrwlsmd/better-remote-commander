// Keep the tested native compiler as the single source; include it in dist.
import {copyFile,mkdir} from 'node:fs/promises';
const destination=new URL('../dist/runtime/',import.meta.url);
await mkdir(destination,{recursive:true});
for(const name of ['policy-compiler.mjs','mount-boundaries.mjs'])
 await copyFile(new URL('../native/file-protection/linux/'+name,import.meta.url),new URL(name,destination));
