import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { mkdir,lstat,readFile,writeFile,rename,unlink } from 'node:fs/promises';
export type ModelChoice='off'|'large';
const filename='privacy-model-choice.json';
export async function loadModelChoice(home:string):Promise<ModelChoice>{
  const file=path.join(home,filename);
  try {
    const st=await lstat(file);
    if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1||st.size>64)throw Error('Unsafe model preference');
    const v:unknown=JSON.parse(await readFile(file,'utf8'));
    if(v!=='off'&&v!=='large')throw Error('Invalid model preference');
    return v;
  } catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')return 'off';throw e;}
}
export async function saveModelChoice(home:string,choice:ModelChoice){
  if(choice!=='off'&&choice!=='large')throw Error('Invalid model choice');
  await mkdir(home,{recursive:true,mode:0o700});
  const file=path.join(home,filename);
  try{
    const st=await lstat(file);
    if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1)throw Error('Unsafe model preference');
  }catch(e){if((e as NodeJS.ErrnoException).code!=='ENOENT')throw e;}
  const tmp=path.join(home,'.privacy-choice-'+randomUUID()+'.tmp');
  try{await writeFile(tmp,JSON.stringify(choice),{mode:0o600,flag:'wx'});await rename(tmp,file);}
  finally{await unlink(tmp).catch(()=>{});}
}
