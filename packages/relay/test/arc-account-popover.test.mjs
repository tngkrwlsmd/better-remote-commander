import test from 'node:test';
import assert from 'node:assert/strict';
import {arcLayout,arcWorkspace} from '../dist/pages/arc.js';

const popoverOf=html=>html.match(/<div class="account-popover">([\s\S]*?)<\/div>/)[1];

test('ARC account popover matches BRC: only workspace switch and logout, no 내 보안',()=>{
 const ctx={publicOrigin:'https://arc.example.test',brcAdminOrigin:''};
 const user=arcWorkspace.run({...ctx,username:'member',path:'/arc/manage',operator:false},()=>arcLayout('내 Android 기기','x'));
 assert.equal(popoverOf(user),'<a href="/arc/auth/logout">로그아웃</a>');
 assert.match(user,/<a class="nav-link active" href="\/arc\/manage" aria-current="page">/);
 assert.match(user,/<a class="nav-link" href="\/arc\/auth\/security\/personal">/);
 const operatorUser=arcWorkspace.run({...ctx,username:'admin',path:'/arc/manage',operator:true},()=>arcLayout('내 Android 기기','x'));
 assert.equal(popoverOf(operatorUser),'<a href="/arc/admin">관리자 콘솔</a><a href="/arc/auth/logout">로그아웃</a>');
 const operatorAdmin=arcWorkspace.run({...ctx,username:'admin',path:'/arc/admin',operator:true},()=>arcLayout('관리자 대시보드','x'));
 assert.equal(popoverOf(operatorAdmin),'<a href="/arc/manage">사용자 작업 공간</a><a href="/arc/auth/logout">로그아웃</a>');
 for(const html of [user,operatorUser,operatorAdmin])assert.doesNotMatch(popoverOf(html),/내 보안|security\/personal/);
});
