/* Real file I/O test against the loaded CI-only minifilter. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#include "file-identity.h"
static int count,fail;
static void check(const char *name,BOOL ok){
 count++;if(!ok)fail++;printf("%s %s\n",ok?"PASS":"FAIL",name);
}
static void join(WCHAR out[32768],const WCHAR *root,const WCHAR *name){
 if(swprintf_s(out,32768,L"%ls\\%ls",root,name)<0)ExitProcess(2);
}
static DWORD open_error(const WCHAR *p,DWORD access,DWORD disposition,DWORD flags){
 HANDLE h=CreateFileW(p,access,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,disposition,flags,NULL);
 if(h==INVALID_HANDLE_VALUE)return GetLastError();
 CloseHandle(h);return ERROR_SUCCESS;
}
static BOOL create_data(const WCHAR *p){
 HANDLE h=CreateFileW(p,GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,CREATE_NEW,0,NULL);
 if(h==INVALID_HANDLE_VALUE)return FALSE;
 DWORD n=0;BOOL ok=WriteFile(h,"fixture",7,&n,NULL)&&n==7;
 CloseHandle(h);return ok;
}
static DWORD handle_io(HANDLE h,BOOL write,BOOL async){
 char c='s';DWORD n=0;
 if(!async){
  LARGE_INTEGER zero={0};if(!SetFilePointerEx(h,zero,NULL,FILE_BEGIN))return GetLastError();
  BOOL ok=write?WriteFile(h,&c,1,&n,NULL):ReadFile(h,&c,1,&n,NULL);
  return ok&&n==1?0:(ok?ERROR_READ_FAULT:GetLastError());
 }
 OVERLAPPED ov={0};ov.hEvent=CreateEventW(NULL,TRUE,FALSE,NULL);
 if(!ov.hEvent)return GetLastError();
 BOOL ok=write?WriteFile(h,&c,1,&n,&ov):ReadFile(h,&c,1,&n,&ov);
 DWORD e=ok?0:GetLastError();
 if(!ok&&e==ERROR_IO_PENDING){
  ok=GetOverlappedResult(h,&ov,&n,TRUE);e=ok?0:GetLastError();
 }
 CloseHandle(ov.hEvent);
 return ok&&n==1?0:(ok?ERROR_READ_FAULT:e);
}
static BOOL start_child(const WCHAR *program,WCHAR *cmd,DWORD *exit_code){
 STARTUPINFOW si={0};PROCESS_INFORMATION pi={0};si.cb=sizeof(si);
 SECURITY_ATTRIBUTES sa={sizeof(sa),NULL,TRUE};
 HANDLE input=CreateFileW(L"NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,NULL);
 if(input==INVALID_HANDLE_VALUE)return FALSE;
 si.dwFlags=STARTF_USESTDHANDLES;
 si.hStdInput=input;si.hStdOutput=GetStdHandle(STD_OUTPUT_HANDLE);si.hStdError=GetStdHandle(STD_ERROR_HANDLE);
 if(!SetHandleInformation(si.hStdOutput,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)||
    !SetHandleInformation(si.hStdError,HANDLE_FLAG_INHERIT,HANDLE_FLAG_INHERIT)){
  CloseHandle(input);return FALSE;
 }
 BOOL ok=CreateProcessW(program,cmd,NULL,NULL,TRUE,0,NULL,NULL,&si,&pi);
 CloseHandle(input);
 if(!ok)return FALSE;
 CloseHandle(pi.hThread);
 if(WaitForSingleObject(pi.hProcess,90000)!=WAIT_OBJECT_0){
  TerminateProcess(pi.hProcess,2);WaitForSingleObject(pi.hProcess,10000);CloseHandle(pi.hProcess);return FALSE;
 }
 ok=GetExitCodeProcess(pi.hProcess,exit_code);CloseHandle(pi.hProcess);return ok;
}
static int launch_fixture(WCHAR **argv){
 const WCHAR *root=argv[2],*gate=argv[3],*ready=argv[4],*node=argv[5],*script=argv[6];
 WCHAR self[32768],p[32768],cmd[32768];
 DWORD length=GetModuleFileNameW(NULL,self,32768);
 if(!length||length>=32768)return 2;
 HANDLE h[4]={INVALID_HANDLE_VALUE,INVALID_HANDLE_VALUE,INVALID_HANDLE_VALUE,INVALID_HANDLE_VALUE};
 SECURITY_ATTRIBUTES sa={sizeof(sa),NULL,TRUE};
 int rc=2;DWORD exit_code=2;
 for(unsigned i=0;i<4;i++){
  join(p,root,(i%2)?L"public\\a.txt":L"private\\a.txt");
  h[i]=CreateFileW(p,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,&sa,OPEN_EXISTING,i>=2?FILE_FLAG_OVERLAPPED:0,NULL);
  if(h[i]==INVALID_HANDLE_VALUE)goto done;
 }
 {
  HANDLE marker=CreateFileW(ready,GENERIC_WRITE,0,NULL,CREATE_NEW,0,NULL);
  if(marker==INVALID_HANDLE_VALUE)goto done;
  CloseHandle(marker);
 }
 ULONGLONG deadline=GetTickCount64()+120000;
 while(GetFileAttributesW(gate)==INVALID_FILE_ATTRIBUTES){
  if(GetTickCount64()>=deadline)goto done;
  Sleep(50);
 }
 if(swprintf_s(cmd,32768,L"\"%ls\" \"%ls\" --inherited %llx %llx %llx %llx",self,root,
  (unsigned long long)(ULONG_PTR)h[0],(unsigned long long)(ULONG_PTR)h[1],
  (unsigned long long)(ULONG_PTR)h[2],(unsigned long long)(ULONG_PTR)h[3])<0)goto done;
 if(!start_child(self,cmd,&exit_code)||exit_code)goto done;
 for(unsigned i=0;i<4;i++){CloseHandle(h[i]);h[i]=INVALID_HANDLE_VALUE;}
 if(swprintf_s(cmd,32768,L"\"%ls\" \"%ls\" \"%ls\"",node,script,root)<0)goto done;
 if(!start_child(node,cmd,&exit_code)||exit_code)goto done;
 rc=0;
done:
 for(unsigned i=0;i<4;i++)if(h[i]!=INVALID_HANDLE_VALUE)CloseHandle(h[i]);
 return rc;
}
int wmain(int argc,WCHAR **argv){
 if(argc==7&&wcscmp(argv[1],L"--launch")==0)return launch_fixture(argv);
 if(argc==3&&wcscmp(argv[1],L"--id")==0){
  brc_windows_identity id={0};
  brc_windows_identity repeat={0};
  if(!brc_identity_from_path(argv[2],&id)||!brc_identity_from_path(argv[2],&repeat)||!brc_same_identity(&id,&repeat))return 2;
  printf("%016llx ",(unsigned long long)id.volume_serial);
  for(unsigned i=0;i<16;i++)printf("%02x",(unsigned int)id.file_id[i]);
  printf("\n");return 0;
 }
 if(argc==3&&wcscmp(argv[1],L"--name")==0){
  HANDLE h=CreateFileW(argv[2],FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
  if(h==INVALID_HANDLE_VALUE)return 2;
  WCHAR buf[32768];DWORD n=GetFinalPathNameByHandleW(h,buf,32768,VOLUME_NAME_NT);CloseHandle(h);
  if(!n||n>=32768)return 2;
  wprintf(L"%ls\n",buf);return 0;
 }
 if(argc!=2&&(argc!=7||wcscmp(argv[2],L"--inherited")))return 2;
 WCHAR p[32768],q[32768];
 join(p,argv[1],L"public\\a.txt");
 check("ordinary read",open_error(p,GENERIC_READ,OPEN_EXISTING,0)==0);
 check("ordinary write",open_error(p,GENERIC_WRITE,OPEN_EXISTING,0)==0);
 join(p,argv[1],L"public\\new.txt");
 check("ordinary create",open_error(p,GENERIC_WRITE,CREATE_NEW,0)==0);
 check("ordinary delete",DeleteFileW(p));
 join(p,argv[1],L"private\\a.txt");
 check("private read denied",open_error(p,GENERIC_READ,OPEN_EXISTING,0)==ERROR_ACCESS_DENIED);
 check("private write denied",open_error(p,GENERIC_WRITE,OPEN_EXISTING,0)==ERROR_ACCESS_DENIED);
 check("private truncate denied",open_error(p,GENERIC_WRITE,TRUNCATE_EXISTING,0)==ERROR_ACCESS_DENIED);
 check("private delete denied",!DeleteFileW(p)&&GetLastError()==ERROR_ACCESS_DENIED);
 join(q,argv[1],L"public\\moved.txt");
 check("private move denied",!MoveFileExW(p,q,MOVEFILE_WRITE_THROUGH)&&GetLastError()==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"private\\new.txt");
 check("private create denied",open_error(p,GENERIC_WRITE,CREATE_NEW,0)==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"private");
 check("private directory list denied",open_error(p,FILE_LIST_DIRECTORY,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS)==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"individual\\keep.txt");
 check("individual protected file denied",open_error(p,GENERIC_READ,OPEN_EXISTING,0)==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"individual\\other.txt");
 check("unrelated sibling read",open_error(p,GENERIC_READ,OPEN_EXISTING,0)==0);
 check("unrelated sibling delete",DeleteFileW(p));
 join(p,argv[1],L"readonly\\old.txt");
 check("readonly existing read allowed",open_error(p,GENERIC_READ,OPEN_EXISTING,0)==0);
 check("readonly existing write denied",open_error(p,GENERIC_WRITE,OPEN_EXISTING,0)==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"readonly\\new.txt");
 check("readonly create and initial data write allowed",create_data(p));
 check("readonly reopen write denied",open_error(p,GENERIC_WRITE,OPEN_EXISTING,0)==ERROR_ACCESS_DENIED);
 check("readonly delete allowed",DeleteFileW(p));
 join(p,argv[1],L"no-create\\new.txt");
 check("create-denied new file blocked",open_error(p,GENERIC_WRITE,CREATE_NEW,0)==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"no-create\\old.txt");
 check("create-denied existing write allowed",open_error(p,GENERIC_WRITE,OPEN_EXISTING,0)==0);
 join(p,argv[1],L"backup\\new.txt");
 check("backup create allowed",open_error(p,GENERIC_WRITE,CREATE_NEW,0)==0);
 join(p,argv[1],L"backup\\old.txt");
 check("backup existing write denied",open_error(p,GENERIC_WRITE,OPEN_EXISTING,0)==ERROR_ACCESS_DENIED);
 check("backup existing delete denied",!DeleteFileW(p)&&GetLastError()==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"public\\a.txt");
 join(q,argv[1],L"no-create\\incoming.txt");
 check("rename destination create denied",!MoveFileExW(p,q,MOVEFILE_WRITE_THROUGH)&&GetLastError()==ERROR_ACCESS_DENIED);
 check("source survives denied rename",open_error(p,GENERIC_READ,OPEN_EXISTING,0)==0);
 check("hardlink destination create denied",!CreateHardLinkW(q,p,NULL)&&GetLastError()==ERROR_ACCESS_DENIED);
 join(q,argv[1],L"public\\ordinary-alias.txt");
 check("unprotected hardlink allowed",CreateHardLinkW(q,p,NULL));
 check("unprotected hardlink delete allowed",DeleteFileW(q));
 join(q,argv[1],L"public\\ordinary-move.txt");
 check("unprotected rename allowed",MoveFileExW(p,q,MOVEFILE_WRITE_THROUGH));
 check("unprotected rename back allowed",MoveFileExW(q,p,MOVEFILE_WRITE_THROUGH));
 join(p,argv[1],L"individual");
 join(q,argv[1],L"public\\individual-moved");
 check("ancestor of selected file cannot move",!MoveFileExW(p,q,MOVEFILE_WRITE_THROUGH)&&GetLastError()==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"read-denied\\old.txt");
 join(q,argv[1],L"public\\read-leak.txt");
 check("read-denied source rename denied",!MoveFileExW(p,q,MOVEFILE_WRITE_THROUGH)&&GetLastError()==ERROR_ACCESS_DENIED);
 check("read-denied source delete allowed",DeleteFileW(p));
 join(p,argv[1],L"public\\private-alias.txt");
 check("preexisting descendant hardlink read denied by identity",open_error(p,GENERIC_READ,OPEN_EXISTING,0)==ERROR_ACCESS_DENIED);
 check("preexisting descendant hardlink truncate denied",open_error(p,GENERIC_WRITE,TRUNCATE_EXISTING,0)==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"public\\keep-alias.txt");
 check("individual hardlink delete denied by identity",!DeleteFileW(p)&&GetLastError()==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"public\\later-alias.txt");
 check("owner-created later hardlink read denied by identity",open_error(p,GENERIC_READ,OPEN_EXISTING,0)==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"public\\owner-moved.txt");
 check("owner-renamed object read denied by identity",open_error(p,GENERIC_READ,OPEN_EXISTING,0)==ERROR_ACCESS_DENIED);
 check("owner-renamed object write denied by identity",open_error(p,GENERIC_WRITE,OPEN_EXISTING,0)==ERROR_ACCESS_DENIED);
 join(q,argv[1],L"public\\owner-moved-again.txt");
 check("owner-renamed object cannot be moved by worker",!MoveFileExW(p,q,MOVEFILE_WRITE_THROUGH)&&GetLastError()==ERROR_ACCESS_DENIED);
 join(p,argv[1],L"individual\\keep.txt");
 check("replacement at registered path remains protected",open_error(p,GENERIC_READ,OPEN_EXISTING,0)==ERROR_ACCESS_DENIED);
 if(argc==7){
  HANDLE h[4];
  for(unsigned i=0;i<4;i++)h[i]=(HANDLE)(ULONG_PTR)_wcstoui64(argv[i+3],NULL,16);
  check("inherited protected synchronous read denied",handle_io(h[0],FALSE,FALSE)==ERROR_ACCESS_DENIED);
  check("inherited protected synchronous write denied",handle_io(h[0],TRUE,FALSE)==ERROR_ACCESS_DENIED);
  check("inherited ordinary synchronous read allowed",handle_io(h[1],FALSE,FALSE)==0);
  check("inherited ordinary synchronous write allowed",handle_io(h[1],TRUE,FALSE)==0);
  check("inherited protected asynchronous read denied",handle_io(h[2],FALSE,TRUE)==ERROR_ACCESS_DENIED);
  check("inherited protected asynchronous write denied",handle_io(h[2],TRUE,TRUE)==ERROR_ACCESS_DENIED);
  check("inherited ordinary asynchronous read allowed",handle_io(h[3],FALSE,TRUE)==0);
  check("inherited ordinary asynchronous write allowed",handle_io(h[3],TRUE,TRUE)==0);
  for(unsigned i=0;i<4;i++)CloseHandle(h[i]);
 }
 printf("BRC_WINDOWS_KERNEL_FIXTURE_%s %d/%d\n",fail?"FAIL":"PASS",count-fail,count);
 return fail?1:0;
}
