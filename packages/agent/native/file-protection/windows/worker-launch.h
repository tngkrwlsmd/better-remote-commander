/* Trusted Windows worker-launch component. The caller supplies a fixed
 * executable, explicit environment and stdio. No privileged command broker.
 * A restricted token is not an independent account or a complete sandbox.
 */
#ifndef BRC_WINDOWS_WORKER_LAUNCH_H
#define BRC_WINDOWS_WORKER_LAUNCH_H
#include <windows.h>
#include <wchar.h>

static BOOL brc_drain_job(HANDLE job){
 if(!TerminateJobObject(job,125))return FALSE;
 ULONGLONG until=GetTickCount64()+10000;
 for(;;){
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a={0};
  if(!QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&a,sizeof(a),NULL))return FALSE;
  if(!a.ActiveProcesses)return TRUE;
  if(GetTickCount64()>=until){SetLastError(ERROR_TIMEOUT);return FALSE;}
  Sleep(20);
 }
}
static BOOL brc_launch_restricted(const WCHAR *exe,WCHAR *cmd,WCHAR *env,const WCHAR *cwd,
 HANDLE input,HANDLE output,HANDLE error,DWORD *exit_code,BOOL *descendant_drained){
 HANDLE token=NULL,restricted=NULL,job=NULL,stdio[3]={NULL,NULL,NULL};
 HANDLE sources[3]={input,output,error};
 SIZE_T bytes=0;LPPROC_THREAD_ATTRIBUTE_LIST attrs=NULL;BOOL initialized=FALSE,assigned=FALSE,ok=FALSE;
 PROCESS_INFORMATION pi={0};STARTUPINFOEXW si={0};
 DWORD saved=ERROR_INVALID_PARAMETER;
 if(!exe||!cmd||!env||!cwd||!exit_code||!descendant_drained)goto done;
 *descendant_drained=FALSE;
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY|TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY,&token))goto failed;
 if(!CreateRestrictedToken(token,DISABLE_MAX_PRIVILEGE|LUA_TOKEN,0,NULL,0,NULL,0,NULL,&restricted))goto failed;
 job=CreateJobObjectW(NULL,NULL);if(!job)goto failed;
 JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};
 limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
 if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))goto failed;
 for(unsigned i=0;i<3;i++){
  if(!DuplicateHandle(GetCurrentProcess(),sources[i],GetCurrentProcess(),&stdio[i],0,TRUE,DUPLICATE_SAME_ACCESS))goto failed;
 }
 (void)InitializeProcThreadAttributeList(NULL,1,0,&bytes);
 if(!bytes)goto failed;
 attrs=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,bytes);
 if(!attrs){SetLastError(ERROR_OUTOFMEMORY);goto failed;}
 if(!InitializeProcThreadAttributeList(attrs,1,0,&bytes))goto failed;
 initialized=TRUE;
 if(!UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,stdio,sizeof(stdio),NULL,NULL))goto failed;
 si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
 si.StartupInfo.hStdInput=stdio[0];si.StartupInfo.hStdOutput=stdio[1];si.StartupInfo.hStdError=stdio[2];
 si.lpAttributeList=attrs;
 if(!CreateProcessAsUserW(restricted,exe,cmd,NULL,NULL,TRUE,
   CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT,env,cwd,&si.StartupInfo,&pi))goto failed;
 if(!AssignProcessToJobObject(job,pi.hProcess))goto failed;
 assigned=TRUE;
 if(ResumeThread(pi.hThread)!=(DWORD)1){SetLastError(ERROR_INVALID_STATE);goto failed;}
 DWORD waited=WaitForSingleObject(pi.hProcess,90000);
 if(waited!=WAIT_OBJECT_0){SetLastError(waited==WAIT_TIMEOUT?ERROR_TIMEOUT:ERROR_GEN_FAILURE);goto failed;}
 if(!GetExitCodeProcess(pi.hProcess,exit_code))goto failed;
 JOBOBJECT_BASIC_ACCOUNTING_INFORMATION before={0};
 if(!QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&before,sizeof(before),NULL))goto failed;
 if(!brc_drain_job(job))goto failed;
 *descendant_drained=before.ActiveProcesses>0;
 ok=TRUE;saved=ERROR_SUCCESS;goto done;
failed:saved=GetLastError();
done:
 if(!ok&&pi.hProcess){
  if(assigned)(void)brc_drain_job(job);
  else (void)TerminateProcess(pi.hProcess,126);
  (void)WaitForSingleObject(pi.hProcess,10000);
 }
 if(pi.hThread)CloseHandle(pi.hThread);
 if(pi.hProcess)CloseHandle(pi.hProcess);
 if(initialized)DeleteProcThreadAttributeList(attrs);
 if(attrs)HeapFree(GetProcessHeap(),0,attrs);
 for(unsigned i=0;i<3;i++)if(stdio[i])CloseHandle(stdio[i]);
 if(job)CloseHandle(job);
 if(restricted)CloseHandle(restricted);
 if(token)CloseHandle(token);
 SetLastError(saved);return ok;
}
#endif
