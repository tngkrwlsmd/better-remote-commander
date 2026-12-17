/* Compiled WDK building block, intentionally not registered on any host.
 * Lifecycle calls must be serialized by a trusted controller. */
#include "kernel-scope.h"
#include "process-scope-table.h"

static KSPIN_LOCK ScopeLock;
static struct brc_process_table Table;
static BOOLEAN Tracking=FALSE;
static BOOLEAN Draining=FALSE;
static PVOID ObjectCallbacks=NULL;

/* Object Manager permits removing these documented modifiable rights.
 * Protect the enrolled trusted launcher from worker handle acquisition.
 * This is not a replacement for a separate account or full IPC isolation.
 * PROCESS_VM_READ and THREAD_GET_CONTEXT are not claimed here. */
#define BRC_PROCESS_MUTATING_RIGHTS ((ACCESS_MASK)0x00000bebu)
#define BRC_THREAD_MUTATING_RIGHTS ((ACCESS_MASK)0x000007b3u)
static OB_PREOP_CALLBACK_STATUS ProtectLauncherHandle(PVOID Context,POB_PRE_OPERATION_INFORMATION Info){
 UNREFERENCED_PARAMETER(Context);
 if(!Info||Info->KernelHandle||!Info->Object)return OB_PREOP_SUCCESS;
 PEPROCESS object=NULL;
 ACCESS_MASK remove=0;
 if(Info->ObjectType==*PsProcessType){object=(PEPROCESS)Info->Object;remove=BRC_PROCESS_MUTATING_RIGHTS;}
 else if(Info->ObjectType==*PsThreadType){object=IoThreadToProcess((PETHREAD)Info->Object);remove=BRC_THREAD_MUTATING_RIGHTS;}
 else return OB_PREOP_SUCCESS;
 if(!object)return OB_PREOP_SUCCESS;
 PEPROCESS caller=IoThreadToProcess(PsGetCurrentThread());
 PEPROCESS destination=NULL;
 ACCESS_MASK *desired=NULL;
 if(Info->Operation==OB_OPERATION_HANDLE_CREATE)desired=&Info->Parameters->CreateHandleInformation.DesiredAccess;
 else if(Info->Operation==OB_OPERATION_HANDLE_DUPLICATE){
  desired=&Info->Parameters->DuplicateHandleInformation.DesiredAccess;
  destination=(PEPROCESS)Info->Parameters->DuplicateHandleInformation.TargetProcess;
 }else return OB_PREOP_SUCCESS;
 KIRQL irql;KeAcquireSpinLock(&ScopeLock,&irql);
 int restrict_access=brc_process_find(&Table,object)==BRC_PROCESS_LAUNCHER&&
  ((caller&&brc_process_find(&Table,caller)==BRC_PROCESS_WORKER)||
   (destination&&brc_process_find(&Table,destination)==BRC_PROCESS_WORKER));
 KeReleaseSpinLock(&ScopeLock,irql);
 if(restrict_access)*desired&=~remove;
 return OB_PREOP_SUCCESS;
}
static NTSTATUS StartObjectTracking(void){
 OB_OPERATION_REGISTRATION ops[2]={0};
 ops[0].ObjectType=PsProcessType;ops[1].ObjectType=PsThreadType;
 for(unsigned i=0;i<2;i++){
  ops[i].Operations=OB_OPERATION_HANDLE_CREATE|OB_OPERATION_HANDLE_DUPLICATE;
  ops[i].PreOperation=ProtectLauncherHandle;
 }
 OB_CALLBACK_REGISTRATION reg={0};
 reg.Version=OB_FLT_REGISTRATION_VERSION;
 reg.OperationRegistrationCount=2;
 RtlInitUnicodeString(&reg.Altitude,L"370123.73");
 reg.OperationRegistration=ops;
 return ObRegisterCallbacks(&reg,&ObjectCallbacks);
}

static VOID ProcessNotify(PEPROCESS Process,HANDLE ProcessId,PPS_CREATE_NOTIFY_INFO CreateInfo){
 UNREFERENCED_PARAMETER(ProcessId);
 KIRQL irql;
 if(!CreateInfo){
  KeAcquireSpinLock(&ScopeLock,&irql);
  int removed=brc_process_remove(&Table,Process);
  KeReleaseSpinLock(&ScopeLock,irql);
  if(removed)ObDereferenceObject(Process);
  return;
 }
 if(!NT_SUCCESS(CreateInfo->CreationStatus))return;
 // The creator's process is authoritative even if a different inherited
 // parent was selected with a process-creation attribute.
 // The notification runs in the creating thread's context. Obtain its
 // owning process, not a user-supplied parent or an APC-attached process.
 PEPROCESS creator=IoThreadToProcess(PsGetCurrentThread());
 if(!creator)return;
 ObReferenceObject(Process);
 KeAcquireSpinLock(&ScopeLock,&irql);
 enum brc_process_role role=brc_process_child_role(&Table,creator);
 int added=0;
 if(role==BRC_PROCESS_WORKER){
  if(!Draining)added=brc_process_add(&Table,Process,role);
  if(!added)CreateInfo->CreationStatus=STATUS_INSUFFICIENT_RESOURCES;
 }
 KeReleaseSpinLock(&ScopeLock,irql);
 if(!added)ObDereferenceObject(Process);

}
NTSTATUS BrcStartScopeTracking(void){
 PAGED_CODE();
 if(Tracking)return STATUS_DEVICE_BUSY;
 KeInitializeSpinLock(&ScopeLock);
 RtlZeroMemory(&Table,sizeof(Table));Draining=FALSE;
 NTSTATUS status=PsSetCreateProcessNotifyRoutineEx(ProcessNotify,FALSE);
 if(!NT_SUCCESS(status))return status;
 status=StartObjectTracking();
 if(!NT_SUCCESS(status)){(void)PsSetCreateProcessNotifyRoutineEx(ProcessNotify,TRUE);return status;}
 Tracking=TRUE;return STATUS_SUCCESS;
}
NTSTATUS BrcEnrollTrustedLauncher(PEPROCESS Launcher){
 PAGED_CODE();
 if(!Launcher||!Tracking)return STATUS_INVALID_DEVICE_STATE;
 ObReferenceObject(Launcher);
 KIRQL irql;KeAcquireSpinLock(&ScopeLock,&irql);
 int added=!Draining&&brc_process_add(&Table,Launcher,BRC_PROCESS_LAUNCHER);
 KeReleaseSpinLock(&ScopeLock,irql);
 if(!added)ObDereferenceObject(Launcher);
 return added?STATUS_SUCCESS:STATUS_DEVICE_BUSY;
}
NTSTATUS BrcStopScopeTracking(void){
 PAGED_CODE();
 if(!Tracking)return STATUS_INVALID_DEVICE_STATE;
 KIRQL irql;KeAcquireSpinLock(&ScopeLock,&irql);
 // Stop admission first. A caller must terminate and wait for workers
 // before retrying removal. The table is never discarded while work lives.
 Draining=TRUE;
 for(unsigned i=0;i<BRC_SCOPE_CAPACITY;i++){
  if(Table.entries[i].role==BRC_PROCESS_WORKER){
   KeReleaseSpinLock(&ScopeLock,irql);return STATUS_DEVICE_BUSY;
  }
 }
 KeReleaseSpinLock(&ScopeLock,irql);
 NTSTATUS status=PsSetCreateProcessNotifyRoutineEx(ProcessNotify,TRUE);
 if(!NT_SUCCESS(status))return status;
 if(ObjectCallbacks){ObUnRegisterCallbacks(ObjectCallbacks);ObjectCallbacks=NULL;}
 Tracking=FALSE;
 // Removal waits for in-flight process callbacks. The trusted caller also
 // must quiesce the minifilter before freeing the tracking component.
 for(unsigned i=0;i<BRC_SCOPE_CAPACITY;i++){
  if(Table.entries[i].object){
   ObDereferenceObject((PVOID)Table.entries[i].object);
   Table.entries[i].object=NULL;Table.entries[i].role=BRC_PROCESS_NONE;
  }
 }
 return STATUS_SUCCESS;
}
BRC_REQUEST_SCOPE BrcGetRequestScope(PFLT_CALLBACK_DATA Data){
 if(!Data||!Tracking||KeGetCurrentIrql()>DISPATCH_LEVEL)return BrcRequestUnknown;
 PEPROCESS process=FltGetRequestorProcess(Data);
 if(!process)return BrcRequestUnknown;
 KIRQL irql;KeAcquireSpinLock(&ScopeLock,&irql);
 enum brc_process_role role=brc_process_find(&Table,process);
 KeReleaseSpinLock(&ScopeLock,irql);
 return role==BRC_PROCESS_WORKER?BrcRequestWorker:BrcRequestOrdinary;
}
NTSTATUS BrcQueryOpenedFileId(PCFLT_RELATED_OBJECTS Objects,FILE_ID_INFORMATION *Identity){
 if(!Objects||!Objects->Instance||!Objects->FileObject||!Identity)return STATUS_INVALID_PARAMETER;
 if(KeGetCurrentIrql()!=PASSIVE_LEVEL||KeAreAllApcsDisabled()||IoGetTopLevelIrp()!=NULL)return STATUS_INVALID_DEVICE_STATE;
 RtlZeroMemory(Identity,sizeof(*Identity));
 ULONG returned=0;
 NTSTATUS status=FltQueryInformationFile(Objects->Instance,Objects->FileObject,Identity,
  sizeof(*Identity),FileIdInformation,&returned);
 if(!NT_SUCCESS(status))return status;
 if(returned!=sizeof(*Identity))return STATUS_INFO_LENGTH_MISMATCH;
 BOOLEAN nonzero=FALSE;
 for(unsigned i=0;i<sizeof(Identity->FileId.Identifier);i++)
  if(Identity->FileId.Identifier[i])nonzero=TRUE;
 return nonzero?STATUS_SUCCESS:STATUS_DATA_ERROR;
}
