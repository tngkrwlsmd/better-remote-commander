import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mountPoints,assertSameMount,readMountTopology} from './mount-boundaries.mjs';
const topology=String.raw`1 0 0:1 / / rw - rootfs rootfs rw
2 1 0:1 /source /protected/bind\040target rw - rootfs rootfs rw
3 1 0:1 /source /other\134name rw - rootfs rootfs rw
4 1 0:1 /source /tab\011line\012break rw - rootfs rootfs rw`+'\n';
test('decode mountinfo paths and reject same-device binds on either side of a policy root',()=>{
 const mounts=mountPoints(topology);
 assert.deepEqual([...mounts],['/','/protected/bind target','/other\\name','/tab\tline\nbreak']);
 for(const p of ['/protected','/protected/bind target','/protected/bind target/a','/other\\name'])assert.throws(()=>assertSameMount(mounts,p),/mount boundary/);
 for(const p of ['/protectedness','/protected/file','/source','/public'])assert.doesNotThrow(()=>assertSameMount(mounts,p));
});
test('reject malformed and incomplete topology',()=>{
 for(const value of ['',topology.slice(0,-1),topology.replace(' / / rw',' / /notroot rw'),topology.replace('\\040','\\041'),topology.replace('0:1','bad'),topology+'broken\n'])assert.throws(()=>mountPoints(value));
});
test('parse the real local Linux mount namespace without changing any mount', {skip:process.platform!=='linux'},async()=>{
 const snapshot=await readMountTopology();assert.ok(snapshot.mounts.has('/'));
});
