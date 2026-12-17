/* DEVELOPMENT FIXTURE ONLY. Never package or install on user machines.
 * The disposable CI runner supplies a synthetic root and a trusted launcher.
 * This tests real Filter Manager pre-create decisions, not general path/ID
 * race safety, paging attribution, or a production policy resolver. */
#include "kernel-scope.h"
#include "nt-event.h"
static PFLT_FILTER Filter;
static WCHAR RootBuffer[1024],PrivateBuffer[1100],KeepBuffer[1100];
static UNICODE_STRING Root,Private,Keep;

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
 RtlInitEmptyUnicodeString(&Private,PrivateBuffer,sizeof(PrivateBuffer));
 RtlInitEmptyUnicodeString(&Keep,KeepBuffer,sizeof(KeepBuffer));
 s=RtlAppendUnicodeStringToString(&Private,&Root);if(!NT_SUCCESS(s))goto done;
 s=RtlAppendUnicodeToString(&Private,L"\\private");if(!NT_SUCCESS(s))goto done;
 s=RtlAppendUnicodeStringToString(&Keep,&Root);if(!NT_SUCCESS(s))goto done;
 s=RtlAppendUnicodeToString(&Keep,L"\\individual\\keep.txt");if(!NT_SUCCESS(s))goto done;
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
 if(BrcGetRequestScope(data)!=BrcRequestWorker)return FLT_PREOP_SUCCESS_NO_CALLBACK;
 // Fixture only: inspect actual normalized file name in the create request.
 PFLT_FILE_NAME_INFORMATION info=NULL;
 NTSTATUS s=FltGetFileNameInformation(data,FLT_FILE_NAME_NORMALIZED|FLT_FILE_NAME_QUERY_DEFAULT,&info);
 if(!NT_SUCCESS(s))return FLT_PREOP_SUCCESS_NO_CALLBACK;
 BOOLEAN block=within(&Private,&info->Name)||RtlEqualUnicodeString(&Keep,&info->Name,TRUE);
 FltReleaseFileNameInformation(info);
 return block?deny(data):FLT_PREOP_SUCCESS_NO_CALLBACK;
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
