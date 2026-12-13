import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createRegistryResolver} from './resolver.mjs';
test('registry maps owners, refuses unknown, duplicate routes and non-tailnet IPs',()=>{
 const dir=mkdtempSync(join(tmpdir(),'registry-'));
 try {
  const a={userId:'A',host:'100.64.0.1',port:8080,tokenFile:'a.token'};
  const b={userId:'B',host:'100.64.0.2',port:8080,tokenFile:'b.token'};
  writeFileSync(join(dir,'a.token'),'test-a'); writeFileSync(join(dir,'b.token'),'test-b');
  const write=x=>writeFileSync(join(dir,'routes.json'),JSON.stringify(x));
  const resolve=createRegistryResolver(dir);
  write([a,b]); assert.deepEqual(resolve('A'),{host:a.host,port:a.port,token:'test-a'});
  assert.deepEqual(resolve('B'),{host:b.host,port:b.port,token:'test-b'});
  assert.equal(resolve('C'),null);
  for(const bad of [[a,{...b,host:a.host}],[a,{...b,userId:'A'}],[a,{...b,tokenFile:a.tokenFile}],[{...a,host:'127.0.0.1'}],[{...a,tokenFile:'../x.token'}]]) {
   write(bad); assert.throws(()=>resolve('A'));
  }
  write([{...a,tokenFile:'missing.token'}]);assert.throws(()=>resolve('A'));
 } finally {rmSync(dir,{recursive:true,force:true})}
});
