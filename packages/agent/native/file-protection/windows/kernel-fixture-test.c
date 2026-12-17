/* Real file I/O test against the loaded CI-only minifilter. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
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
int wmain(int argc,WCHAR **argv){
 if(argc==3&&wcscmp(argv[1],L"--name")==0){
  HANDLE h=CreateFileW(argv[2],FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
  if(h==INVALID_HANDLE_VALUE)return 2;
  WCHAR buf[32768];DWORD n=GetFinalPathNameByHandleW(h,buf,32768,VOLUME_NAME_NT);CloseHandle(h);
  if(!n||n>=32768)return 2;
  wprintf(L"%ls\n",buf);return 0;
 }
 if(argc!=2)return 2;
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
 check("readonly create allowed",open_error(p,GENERIC_WRITE,CREATE_NEW,0)==0);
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
 printf("BRC_WINDOWS_KERNEL_FIXTURE_%s %d/%d\n",fail?"FAIL":"PASS",count-fail,count);
 return fail?1:0;
}
