/* Compiled WDK building block, intentionally not registered on any host.
 * Lifecycle calls must be serialized by a trusted controller. */
#include "kernel-scope.h"
#include "process-scope-table.h"

static KSPIN_LOCK ScopeLock;
static struct brc_process_table Table;
static BOOLEAN Tracking=FALSE;
static BOOLEAN Draining=FALSE;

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
 PEPROCESS creator=NULL;
 NTSTATUS status=PsLookupProcessByProcessId(CreateInfo->CreatingThreadId.UniqueProcess,&creator);
 if(!NT_SUCCESS(status)){
  // Attribution failure cannot be treated as an ordinary child.
  CreateInfo->CreationStatus=STATUS_ACCESS_DENIED;
  return;
 }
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
 ObDereferenceObject(creator);
}
NTSTATUS BrcStartScopeTracking(void){
 PAGED_CODE();
 if(Tracking)return STATUS_DEVICE_BUSY;
 KeInitializeSpinLock(&ScopeLock);
 RtlZeroMemory(&Table,sizeof(Table));Draining=FALSE;
 NTSTATUS status=PsSetCreateProcessNotifyRoutineEx(ProcessNotify,FALSE);
 if(NT_SUCCESS(status))Tracking=TRUE;
 return status;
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
