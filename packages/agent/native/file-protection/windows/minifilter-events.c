/* WDK-compiled minifilter pre-operation component.
 * Not a standalone driver: no DriverEntry, service, INF, communication port,
 * host loader or process-name policy. Registration requires a future trusted
 * process attribution and race-safe filesystem-object resolver. */
#include <fltKernel.h>
#include "nt-event.h"
C_ASSERT(FILE_SUPERSEDE==BRC_SUPERSEDE);
C_ASSERT(FILE_OPEN==BRC_OPEN);
C_ASSERT(FILE_CREATE==BRC_NEW);
C_ASSERT(FILE_OPEN_IF==BRC_OPEN_IF);
C_ASSERT(FILE_OVERWRITE==BRC_OVERWRITE);
C_ASSERT(FILE_OVERWRITE_IF==BRC_OVERWRITE_IF);
C_ASSERT(FILE_DELETE_ON_CLOSE==0x1000u);
C_ASSERT(FILE_READ_DATA==1u);
C_ASSERT(FILE_WRITE_DATA==2u);
C_ASSERT(FILE_APPEND_DATA==4u);
C_ASSERT(DELETE==0x10000u);
C_ASSERT(MAXIMUM_ALLOWED==0x02000000u);
struct brc_nt_resolution {
 struct brc_resolved policy;
 enum brc_exists exists;
 int is_directory;
 int newly_created_handle;
 int destination_replaces;
 int disposition_deletes;
};
typedef BOOLEAN (*BRC_RESOLVE)(PFLT_CALLBACK_DATA,PCFLT_RELATED_OBJECTS,struct brc_nt_resolution*);
static struct brc_access classify(PFLT_CALLBACK_DATA data,struct brc_nt_resolution r){
 PFLT_IO_PARAMETER_BLOCK io=data->Iopb;
 switch(io->MajorFunction){
 case IRP_MJ_CREATE:
  if(!io->Parameters.Create.SecurityContext)return brc_unknown();
  return brc_nt_open(io->Parameters.Create.SecurityContext->DesiredAccess,
   io->Parameters.Create.Options>>24,io->Parameters.Create.Options&0xffffffu,r.is_directory,r.exists);
 case IRP_MJ_READ:return brc_event(BRC_READ,0,0,0);
 case IRP_MJ_WRITE:return brc_event(r.newly_created_handle?BRC_CREATE:BRC_WRITE,0,0,0);
 case IRP_MJ_QUERY_INFORMATION:case IRP_MJ_QUERY_EA:case IRP_MJ_QUERY_SECURITY:
  return brc_event(BRC_READ,0,0,0);
 case IRP_MJ_DIRECTORY_CONTROL:return brc_event(BRC_READ,0,0,0);
 case IRP_MJ_SET_EA:case IRP_MJ_SET_SECURITY:return brc_event(BRC_WRITE,0,0,0);
 case IRP_MJ_SET_INFORMATION:
  switch(io->Parameters.SetFileInformation.FileInformationClass){
  case FileDispositionInformation:case FileDispositionInformationEx:
   return r.disposition_deletes?brc_event(BRC_DELETE,0,1,0):brc_event(0,0,0,0);
  case FileRenameInformation:case FileRenameInformationEx:
   return brc_nt_rename(r.destination_replaces,0);
  case FileLinkInformation:case FileLinkInformationEx:
   return brc_nt_rename(r.destination_replaces,1);
  case FileBasicInformation:case FileEndOfFileInformation:case FileAllocationInformation:
  case FileValidDataLengthInformation:case FileShortNameInformation:
   return brc_event(BRC_WRITE,0,0,0);
  case FilePositionInformation:return brc_event(0,0,0,0);
  default:return brc_unknown();
  }
 case IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION:
  if(io->Parameters.AcquireForSectionSynchronization.SyncType!=SyncTypeCreateSection)return brc_event(0,0,0,0);
  return brc_nt_section(io->Parameters.AcquireForSectionSynchronization.PageProtection);
 case IRP_MJ_CLEANUP:case IRP_MJ_CLOSE:return brc_event(0,0,0,0);
 default:return brc_unknown();
 }
}
/* This pre-operation component only runs with a verified resolver. It does not
 * query paths after a destructive create. If the required target information
 * is missing, it returns a failure instead of pretending the operation is safe.
 * Never register cleanup/close for denial, and never register this component
 * without a real process-attribution provider. */
FLT_PREOP_CALLBACK_STATUS BrcEvaluatePreOperation(PFLT_CALLBACK_DATA data,PCFLT_RELATED_OBJECTS objects,BRC_RESOLVE resolve){
 struct brc_nt_resolution r={0};
 if(data->Iopb->MajorFunction==IRP_MJ_CLEANUP||data->Iopb->MajorFunction==IRP_MJ_CLOSE)return FLT_PREOP_SUCCESS_NO_CALLBACK;
 if(!resolve||!resolve(data,objects,&r)){
  data->IoStatus.Status=STATUS_ACCESS_DENIED;data->IoStatus.Information=0;return FLT_PREOP_COMPLETE;
 }
 enum brc_decision result=brc_decide(classify(data,r),r.policy);
 if(result==BRC_ALLOW)return FLT_PREOP_SUCCESS_NO_CALLBACK;
 data->IoStatus.Status=STATUS_ACCESS_DENIED;data->IoStatus.Information=0;
 return FLT_PREOP_COMPLETE;
}
