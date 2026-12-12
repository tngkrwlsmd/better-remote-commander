import {test} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {buildRelay} from '../dist/app.js';
import {SqliteStore} from '../dist/store/sqlite.js';

const cookieOf = response => (response.headers.get('set-cookie') ?? '').split(';')[0];
const decoder = new TextDecoder();
function nextActivity(reader) {
  let buffer='';
  return async () => {
    for (;;) {
      const boundary=buffer.indexOf('\n\n');
      if (boundary>=0) {
        const frame=buffer.slice(0,boundary);buffer=buffer.slice(boundary+2);
        if (!frame.includes('event: activity')) continue;
        const id=Number(frame.match(/^id: (\d+)$/m)?.[1]);
        const data=JSON.parse(frame.match(/^data: (.+)$/m)?.[1] ?? '{}');
        return {id,data,frame};
      }
      const part=await reader.read();
      if (part.done) throw new Error('SSE stream closed before activity arrived');
      buffer+=decoder.decode(part.value,{stream:true});
    }
  };
}

test('authenticated SSE streams sanitized per-user activity and resumes with Last-Event-ID',async()=>{
  const password=randomBytes(24).toString('hex');
  const relay=buildRelay({port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:3299',trustProxy:false,dbFile:':memory:',sessionSecret:randomBytes(32).toString('hex'),adminUser:'fixture',adminPassword:password,relayVersion:'test'},()=>{});
  await new Promise(resolve=>relay.http.listen(0,'127.0.0.1',resolve));
  const base='http://127.0.0.1:'+relay.http.address().port;
  const controllers=[];
  const get=(url,cookie,headers={})=>fetch(base+url,{redirect:'manual',headers:{...(cookie?{cookie}:{}),...headers}});
  const post=(url,data)=>fetch(base+url,{method:'POST',redirect:'manual',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(data)});
  const login=await post('/auth/login',{username:'fixture',password,returnTo:'/admin'});
  const cookie=cookieOf(login);const userId=relay.store.getUserByName('fixture').id;
  const open=(url='/api/activity/stream?after='+relay.store.activityState(userId).latestId,who=cookie,headers={})=>{
    const controller=new AbortController();controllers.push(controller);
    return fetch(base+url,{headers:{cookie:who,accept:'text/event-stream',...headers},signal:controller.signal});
  };
  try {
    assert.equal(login.status,302);
    assert.equal((await get('/api/activity/stream',undefined)).status,401);
    assert.equal((await get('/api/activity/stream',cookie,{origin:'https://evil.invalid','sec-fetch-site':'cross-site'})).status,403);
    assert.equal((await get('/api/activity/stream?after=01',cookie)).status,400);
    assert.equal((await get('/api/activity/stream?after=999999999',cookie)).status,400);
    const adminPage=await get('/admin',cookie);
    assert.equal(adminPage.status,200);
    const html=await adminPage.text();
    assert.match(html,/data-activity-stream="\/api\/activity\/stream"/);
    assert.match(html,/src="\/assets\/activity\.js"/);
    assert.match(adminPage.headers.get('content-security-policy'),/script-src-elem 'self'/);
    const asset=await (await get('/assets/activity.js')).text();assert.match(asset,/new EventSource/);assert.match(asset,/const result=cell\(row,item\.ok\?'성공':'실패'\)/);assert.match(asset,/const badge=document\.createElement\('span'\)/);assert.doesNotMatch(asset,/cell\(row,item\.ok\?'성공':'실패','td','pill/);assert.ok(asset.includes("text==null||text===''?empty:String(text)"));assert.ok(asset.includes("cell(row,'','td','muted','')"));assert.ok(!asset.includes("cell(row,'—','td','muted')"));assert.doesNotThrow(()=>new Function(asset));

    const first=await open();
    assert.equal(first.status,200);
    assert.match(first.headers.get('content-type'),/text\/event-stream/);
    assert.equal(first.headers.get('x-accel-buffering'),'no');
    const readFirst=nextActivity(first.body.getReader());
    relay.store.audit({ts:Date.now(),user_id:userId,device_id:null,client:'test',tool:'files.read_file',args_hash:'PRIVATE_ARGUMENT_HASH',ok:1,ms:12,error:'PRIVATE_FILE_CONTENT'});
    const one=await readFirst();
    assert.equal(one.data.kind,'mcp_call');
    assert.equal(one.data.tool,'files.read_file');
    assert.equal(one.data.ok,true);
    assert.equal(one.data.ms,12);
    assert.ok(!one.frame.includes('PRIVATE_ARGUMENT_HASH'));
    assert.ok(!one.frame.includes('PRIVATE_FILE_CONTENT'));

    const failedLogin=await post('/auth/login',{username:'fixture',password:'incorrect',returnTo:'/admin'});
    assert.equal(failedLogin.status,401);
    const security=await readFirst();
    assert.equal(security.data.kind,'security_event');
    assert.equal(security.data.event,'login_failed');
    assert.ok(!security.frame.includes('incorrect'));
    controllers[0].abort();
    await new Promise(resolve=>setTimeout(resolve,50));

    relay.store.audit({ts:Date.now(),user_id:userId,device_id:null,client:'test',tool:'files.list_directory',args_hash:'PRIVATE_2',ok:0,ms:3,error:'PRIVATE_2_CONTENT'});
    const resumed=await open('/api/activity/stream',cookie,{'last-event-id':String(security.id)});
    assert.equal(resumed.status,200);
    const two=await nextActivity(resumed.body.getReader())();
    assert.ok(two.id>security.id);
    assert.equal(two.data.tool,'files.list_directory');
    assert.ok(!two.frame.includes('PRIVATE_2'));
    controllers[1].abort();
    await new Promise(resolve=>setTimeout(resolve,50));

    const other=relay.store.upsertUser('other','other-password');
    const otherLogin=await post('/auth/login',{username:'other',password:'other-password',returnTo:'/admin'});
    const otherCookie=cookieOf(otherLogin);
    const otherStream=await open('/api/activity/stream?after='+relay.store.activityState(other.id).latestId,otherCookie);
    assert.equal(otherStream.status,200);
    const readOther=nextActivity(otherStream.body.getReader());
    relay.store.audit({ts:Date.now(),user_id:userId,device_id:null,client:'admin',tool:'admin.only',args_hash:null,ok:1,ms:1,error:null});
    relay.store.audit({ts:Date.now(),user_id:other.id,device_id:null,client:'other',tool:'other.only',args_hash:null,ok:1,ms:2,error:null});
    const otherEvent=await readOther();
    assert.equal(otherEvent.data.tool,'other.only');
    controllers[2].abort();
    await new Promise(resolve=>setTimeout(resolve,50));

    const active=[];
    for(let i=0;i<3;i++){const response=await open();assert.equal(response.status,200);active.push(response);}
    const denied=await get('/api/activity/stream?after='+relay.store.activityState(userId).latestId,cookie);
    assert.equal(denied.status,429,'per-user stream cap is enforced');
    for(let i=3;i<controllers.length;i++)controllers[i].abort();
  } finally {
    for(const controller of controllers)controller.abort();
    await relay.close();
  }
});

test('activity replay retention is bounded and exposes a resync cursor',()=>{
  const store=new SqliteStore(':memory:');
  try {
    const userId=store.upsertUser('fixture',randomBytes(24).toString('hex')).id;
    for(let i=0;i<505;i++)store.recordActivity(userId,'mcp_call',{ts:Date.now(),device:'test',tool:'tool_'+i,ok:true,ms:1});
    const state=store.activityState(userId);
    assert.ok(state.prunedThrough>0);
    assert.equal(store.activityAfter(userId,0,1000).length,500);
    assert.equal(store.activityAfter(userId,state.latestId-1,10).length,1);
  } finally { store.close(); }
});
