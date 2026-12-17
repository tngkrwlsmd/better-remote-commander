/* DEVELOPMENT FIXTURE ONLY. Never package or install on user machines.
 * The disposable CI runner supplies a synthetic root and a trusted launcher.
 * This tests real Filter Manager pre-create decisions, not general path/ID
 * race safety, paging attribution, or a production policy resolver. */
#include "kernel-scope.h"
#include "nt-event.h"
static PFLT_FILTER Filter;
static WCHAR RootBuffer[1024];
static UNICODE_STRING Root;
#define MAX_RULES 16
struct raw_rule {ULONG mask,folder;WCHAR relative[260];};
struct native_rule {ULONG mask,folder;UNICODE_STRING path;WCHAR buffer[1284];};
static struct native_rule Rules[MAX_RULES];
static ULONG RuleCount;
static UCHAR RuleData[4+MAX_RULES*sizeof(struct raw_rule)+64];
C_ASSERT(sizeof(struct raw_rule)==528);

static NTSTATUS read_config(PUNICODE_STRING registry,ULONG *pid){
 OBJECT_ATTRIBUTES oa;HANDLE key=NULL;
 InitializeObjectAttributes(&oa,registry,OBJ_KERNEL_HANDLE|OBJ_CASE_INSENSITIVE,NULL,NULL);
 NTSTATUS s=ZwOpenKey(&key,KEY_QUERY_VALUE,&oa);if(!NT_SUCCESS(s))return s;
 // Registry values are from the isolated runner administrator. Fixed limits.
 UCHAR storage[2304];ULONG returned=0;
 PKEY_VALUE_PARTIAL_INFORMATION info=(PKEY_VALUE_PARTIAL_INFORMATION)storage;
 UNICODE_STRING name=RTL_CONSTANT_STRING(L"FixtureRoot");
 s=ZwQueryValueKey(key,&name,KeyValuePartialInformation,storage,sizeof(storage),&returned);
 if(!NT_SUCCESS(s))goto done;
 if(info->Type!=REG_SZ||info->DataLength<sizeof(WCHAR)*2||info->DataLength>sizeof(RootBuffer)||info->DataLength%sizeof(WCHAR)){s=STATUS_INVALID_PARAMETER;goto done;}
 USHORT bytes=(USHORT)(info->DataLength-sizeof(WCHAR));
 if(((WCHAR*)info->Data)[bytes/sizeof(WCHAR)]!=0){s=STATUS_INVALID_PARAMETER;goto done;}
 RtlCopyMemory(RootBuffer,info->Data,info->DataLength);
 RtlInitUnicodeString(&Root,RootBuffer);
 UNICODE_STRING prefix=RTL_CONSTANT_STRING(L"\\Device\\HarddiskVolume");
 UNICODE_STRING marker=RTL_CONSTANT_STRING(L"\\brc-kernel-fixture-");
 if(!RtlPrefixUnicodeString(&prefix,&Root,TRUE)||Root.Length!=bytes||RootBuffer[bytes/sizeof(WCHAR)-1]==L'\\'){s=STATUS_INVALID_PARAMETER;goto done;}
 // Require a deliberately named fixture directory, not an arbitrary path.
 BOOLEAN matched=FALSE;
 for(USHORT i=0;i+marker.Length<=Root.Length;i+=sizeof(WCHAR)){
  UNICODE_STRING tail={Root.Length-i,Root.Length-i,(PWCHAR)((PUCHAR)Root.Buffer+i)};
  if(RtlPrefixUnicodeString(&marker,&tail,TRUE)){matched=TRUE;break;}
 }
 if(!matched){s=STATUS_INVALID_PARAMETER;goto done;}
 RtlInitUnicodeString(&name,L"FixtureRules");
 s=ZwQueryValueKey(key,&name,KeyValuePartialInformation,RuleData,sizeof(RuleData),&returned);
 if(!NT_SUCCESS(s))goto done;
 PKEY_VALUE_PARTIAL_INFORMATION ri=(PKEY_VALUE_PARTIAL_INFORMATION)RuleData;
 ULONG count=0;
 if(ri->Type!=REG_BINARY||ri->DataLength<4){s=STATUS_INVALID_PARAMETER;goto done;}
 RtlCopyMemory(&count,ri->Data,4);
 if(!count||count>MAX_RULES||ri->DataLength!=4+count*sizeof(struct raw_rule)){s=STATUS_INVALID_PARAMETER;goto done;}
 for(ULONG i=0;i<count;i++){
  struct raw_rule r;RtlCopyMemory(&r,ri->Data+4+i*sizeof(r),sizeof(r));
  if(!r.mask||r.mask>BRC_ALL||r.folder>1||r.relative[0]!=L'\\'){s=STATUS_INVALID_PARAMETER;goto done;}
  ULONG len=0,segment=0;
  for(ULONG j=1;j<260;j++){
   WCHAR ch=r.relative[j];
   if(ch==0||ch==L'\\'){
    if(!segment||r.relative[j-1]==L'.'){s=STATUS_INVALID_PARAMETER;goto done;}
    if(!ch){len=j;break;}segment=0;continue;
   }
   if(!((ch>=L'a'&&ch<=L'z')||(ch>=L'A'&&ch<=L'Z')||(ch>=L'0'&&ch<=L'9')||ch==L'.'||ch==L'_'||ch==L'-')){s=STATUS_INVALID_PARAMETER;goto done;}
   segment++;
  }
  if(!len){s=STATUS_INVALID_PARAMETER;goto done;}
  Rules[i].mask=r.mask;Rules[i].folder=r.folder;
  RtlInitEmptyUnicodeString(&Rules[i].path,Rules[i].buffer,sizeof(Rules[i].buffer));
  s=RtlAppendUnicodeStringToString(&Rules[i].path,&Root);if(!NT_SUCCESS(s))goto done;
  s=RtlAppendUnicodeToString(&Rules[i].path,r.relative);if(!NT_SUCCESS(s))goto done;
 }
 RuleCount=count;
 RtlInitUnicodeString(&name,L"FixtureLauncherPid");
 s=ZwQueryValueKey(key,&name,KeyValuePartialInformation,storage,sizeof(storage),&returned);
 if(!NT_SUCCESS(s))goto done;
 if(info->Type!=REG_DWORD||info->DataLength!=sizeof(ULONG)){s=STATUS_INVALID_PARAMETER;goto done;}
 RtlCopyMemory(pid,info->Data,sizeof(*pid));
 if(*pid<4)s=STATUS_INVALID_PARAMETER;
done:
 ZwClose(key);return s;
}
static BOOLEAN within(PUNICODE_STRING root,PUNICODE_STRING name){
 if(!RtlPrefixUnicodeString(root,name,TRUE))return FALSE;
 return name->Length==root->Length||name->Buffer[root->Length/sizeof(WCHAR)]==L'\\';
}
static FLT_PREOP_CALLBACK_STATUS deny(PFLT_CALLBACK_DATA data){
 data->IoStatus.Status=STATUS_ACCESS_DENIED;data->IoStatus.Information=0;return FLT_PREOP_COMPLETE;
}
static FLT_PREOP_CALLBACK_STATUS pre_create(PFLT_CALLBACK_DATA data,PCFLT_RELATED_OBJECTS objects,PVOID *context){
 UNREFERENCED_PARAMETER(objects);UNREFERENCED_PARAMETER(context);
 BRC_REQUEST_SCOPE scope=BrcGetRequestScope(data);
 if(scope==BrcRequestOrdinary)return FLT_PREOP_SUCCESS_NO_CALLBACK;
 // An unknown requestor is not equivalent to an ordinary process. Fail closed
 // until the trusted scope tracker can classify it.
 if(scope!=BrcRequestWorker)return deny(data);
 // Fixture only: inspect actual normalized file name in the create request.
 PFLT_FILE_NAME_INFORMATION info=NULL;
 NTSTATUS s=FltGetFileNameInformation(data,FLT_FILE_NAME_NORMALIZED|FLT_FILE_NAME_QUERY_DEFAULT,&info);
 if(!NT_SUCCESS(s))return deny(data);
 ULONG mask=0;int directory=0;
 for(ULONG i=0;i<RuleCount;i++){
  struct native_rule *r=&Rules[i];
  BOOLEAN exact=RtlEqualUnicodeString(&r->path,&info->Name,TRUE);
  BOOLEAN stream=RtlPrefixUnicodeString(&r->path,&info->Name,TRUE)&&info->Name.Length>r->path.Length&&info->Name.Buffer[r->path.Length/sizeof(WCHAR)]==L':';
  if(exact||stream||(r->folder&&within(&r->path,&info->Name))){
   mask|=r->mask;if(exact&&r->folder)directory=1;
  }
 }
 FltReleaseFileNameInformation(info);
 if(!mask)return FLT_PREOP_SUCCESS_NO_CALLBACK;
 PFLT_IO_PARAMETER_BLOCK io=data->Iopb;
 if(!io->Parameters.Create.SecurityContext)return deny(data);
 ULONG desired=io->Parameters.Create.SecurityContext->DesiredAccess;
 ULONG disposition=io->Parameters.Create.Options>>24,options=io->Parameters.Create.Options&0xffffffu;
 if(options&FILE_DIRECTORY_FILE)directory=1;
 struct brc_access a=brc_nt_open(desired,disposition,options,directory,disposition==FILE_CREATE?BRC_MISSING:BRC_EXISTS);
 if(disposition==FILE_OPEN_IF||disposition==FILE_OVERWRITE_IF||disposition==FILE_SUPERSEDE){
  struct brc_access missing=brc_nt_open(desired,disposition,options,directory,BRC_MISSING);
  a.source|=missing.source;a.known=a.known&&missing.known;
 }
 return (!a.known||(a.source&mask))?deny(data):FLT_PREOP_SUCCESS_NO_CALLBACK;
}
static NTSTATUS instance_setup(PCFLT_RELATED_OBJECTS objects,FLT_INSTANCE_SETUP_FLAGS flags,DEVICE_TYPE device,FLT_FILESYSTEM_TYPE fs){
 UNREFERENCED_PARAMETER(objects);UNREFERENCED_PARAMETER(flags);UNREFERENCED_PARAMETER(device);
 return fs==FLT_FSTYPE_NTFS?STATUS_SUCCESS:STATUS_FLT_DO_NOT_ATTACH;
}
static NTSTATUS unload(FLT_FILTER_UNLOAD_FLAGS flags){
 UNREFERENCED_PARAMETER(flags);
 // Do not detach while scoped children are alive.
 NTSTATUS s=BrcStopScopeTracking();if(!NT_SUCCESS(s))return s;
 FltUnregisterFilter(Filter);Filter=NULL;return STATUS_SUCCESS;
}
static const FLT_OPERATION_REGISTRATION Operations[]={
 {IRP_MJ_CREATE,0,pre_create,NULL},
 {IRP_MJ_OPERATION_END}
};
static const FLT_REGISTRATION Registration={
 .Size=sizeof(FLT_REGISTRATION),.Version=FLT_REGISTRATION_VERSION,
 .Flags=FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP,
 .OperationRegistration=Operations,.FilterUnloadCallback=unload,.InstanceSetupCallback=instance_setup
};
/* Test-only stage markers in the ephemeral service key. Never log file
 * contents or alter boot policy. Distinguish loader from DriverEntry errors. */
static VOID stage(PUNICODE_STRING registry,ULONG step,NTSTATUS status){
 OBJECT_ATTRIBUTES oa;HANDLE key=NULL;
 InitializeObjectAttributes(&oa,registry,OBJ_KERNEL_HANDLE|OBJ_CASE_INSENSITIVE,NULL,NULL);
 if(!NT_SUCCESS(ZwOpenKey(&key,KEY_SET_VALUE,&oa)))return;
 UNICODE_STRING a,b;RtlInitUnicodeString(&a,L"FixtureDriverStage");RtlInitUnicodeString(&b,L"FixtureDriverStatus");
 (void)ZwSetValueKey(key,&a,0,REG_DWORD,&step,sizeof(step));
 (void)ZwSetValueKey(key,&b,0,REG_DWORD,&status,sizeof(status));
 ZwClose(key);
}
DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT driver,PUNICODE_STRING registry){
 stage(registry,1,STATUS_SUCCESS);
 ULONG pid=0;NTSTATUS s=read_config(registry,&pid);stage(registry,2,s);if(!NT_SUCCESS(s))return s;
 PEPROCESS launcher=NULL;
 s=PsLookupProcessByProcessId(ULongToHandle(pid),&launcher);stage(registry,3,s);if(!NT_SUCCESS(s))return s;
 s=BrcStartScopeTracking();stage(registry,4,s);
 if(!NT_SUCCESS(s)){ObDereferenceObject(launcher);return s;}
 s=BrcEnrollTrustedLauncher(launcher);ObDereferenceObject(launcher);stage(registry,5,s);
 if(!NT_SUCCESS(s)){(void)BrcStopScopeTracking();return s;}
 s=FltRegisterFilter(driver,&Registration,&Filter);stage(registry,6,s);
 if(!NT_SUCCESS(s)){(void)BrcStopScopeTracking();return s;}
 s=FltStartFiltering(Filter);stage(registry,7,s);
 if(!NT_SUCCESS(s)){FltUnregisterFilter(Filter);Filter=NULL;(void)BrcStopScopeTracking();}
 return s;
}
