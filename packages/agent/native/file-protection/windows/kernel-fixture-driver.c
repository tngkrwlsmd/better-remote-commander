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
#define MAX_OBJECTS 512
struct raw_object_rule {ULONGLONG volume;UCHAR id[16];ULONG mask,reserved;};
static struct raw_object_rule Objects[MAX_OBJECTS];
static ULONG ObjectCount;
static UCHAR ObjectData[4+MAX_OBJECTS*sizeof(struct raw_object_rule)+64];
C_ASSERT(sizeof(struct raw_object_rule)==32);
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
 RtlInitUnicodeString(&name,L"FixtureObjectRules");
 s=ZwQueryValueKey(key,&name,KeyValuePartialInformation,ObjectData,sizeof(ObjectData),&returned);
 if(!NT_SUCCESS(s))goto done;
 PKEY_VALUE_PARTIAL_INFORMATION oi=(PKEY_VALUE_PARTIAL_INFORMATION)ObjectData;
 if(oi->Type!=REG_BINARY||oi->DataLength<4){s=STATUS_INVALID_PARAMETER;goto done;}
 RtlCopyMemory(&count,oi->Data,4);
 if(!count||count>MAX_OBJECTS||oi->DataLength!=4+count*sizeof(struct raw_object_rule)){s=STATUS_INVALID_PARAMETER;goto done;}
 for(ULONG i=0;i<count;i++){
  struct raw_object_rule *r=&Objects[i];
  RtlCopyMemory(r,oi->Data+4+i*sizeof(*r),sizeof(*r));
  BOOLEAN nonzero=FALSE;for(ULONG j=0;j<16;j++)if(r->id[j])nonzero=TRUE;
  if(!nonzero||!r->mask||r->mask>BRC_ALL||r->reserved){s=STATUS_INVALID_PARAMETER;goto done;}
 }
 ObjectCount=count;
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
/* Only the NTFS volume containing the synthetic fixture is in scope for
 * opened-object alias checks outside the registered path prefix. */
static BOOLEAN fixture_volume(PUNICODE_STRING name){
 UNICODE_STRING prefix=RTL_CONSTANT_STRING(L"\\Device\\HarddiskVolume");
 if(!RtlPrefixUnicodeString(&prefix,&Root,TRUE))return FALSE;
 for(USHORT i=prefix.Length/sizeof(WCHAR);i<Root.Length/sizeof(WCHAR);i++){
  if(Root.Buffer[i]==L'\\'){
   UNICODE_STRING volume={(USHORT)((i+1)*sizeof(WCHAR)),(USHORT)((i+1)*sizeof(WCHAR)),Root.Buffer};
   return RtlPrefixUnicodeString(&volume,name,TRUE);
  }
 }
 return FALSE;
}
static FLT_PREOP_CALLBACK_STATUS deny(PFLT_CALLBACK_DATA data){
 data->IoStatus.Status=STATUS_ACCESS_DENIED;data->IoStatus.Information=0;return FLT_PREOP_COMPLETE;
}
static ULONG path_mask(PUNICODE_STRING name,int *directory){
 ULONG mask=0;
 *directory=0;
 for(ULONG i=0;i<RuleCount;i++){
  struct native_rule *r=&Rules[i];
  BOOLEAN exact=RtlEqualUnicodeString(&r->path,name,TRUE);
  BOOLEAN stream=RtlPrefixUnicodeString(&r->path,name,TRUE)&&name->Length>r->path.Length&&name->Buffer[r->path.Length/sizeof(WCHAR)]==L':';
  if(exact||stream||(r->folder&&within(&r->path,name))){
   mask|=r->mask;if(exact&&r->folder)*directory=1;
  }
 }
 return mask;
}
static ULONG identity_mask(const FILE_ID_INFORMATION *identity){
 ULONG mask=0;
 for(ULONG i=0;i<ObjectCount;i++){
  if(Objects[i].volume==identity->VolumeSerialNumber&&
     RtlCompareMemory(Objects[i].id,identity->FileId.Identifier,16)==16)mask|=Objects[i].mask;
 }
 return mask;
}
/* Synthetic NTFS fixture only. Open the existing target for attributes
 * below this filter, without creating/truncating or changing ACLs.
 * This is evidence at lookup time, NOT an atomic pre-create binding:
 * production must still solve concurrent rename/reparse/replace races. */
static NTSTATUS probe_existing(PCFLT_RELATED_OBJECTS objects,PUNICODE_STRING name,ULONG *mask,int *directory){
 if(KeGetCurrentIrql()!=PASSIVE_LEVEL||KeAreAllApcsDisabled()||IoGetTopLevelIrp()!=NULL)return STATUS_INVALID_DEVICE_STATE;
 OBJECT_ATTRIBUTES oa;IO_STATUS_BLOCK ios={0};HANDLE h=NULL;PFILE_OBJECT file=NULL;
 InitializeObjectAttributes(&oa,name,OBJ_KERNEL_HANDLE|OBJ_CASE_INSENSITIVE,NULL,NULL);
 NTSTATUS s=FltCreateFileEx(Filter,objects->Instance,&h,&file,FILE_READ_ATTRIBUTES|SYNCHRONIZE,&oa,&ios,
  NULL,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,FILE_OPEN,
  FILE_SYNCHRONOUS_IO_NONALERT,NULL,0,0);
 if(!NT_SUCCESS(s))return s;
 FILE_ID_INFORMATION id={0};FILE_STANDARD_INFORMATION standard={0};ULONG returned=0;
 s=FltQueryInformationFile(objects->Instance,file,&id,sizeof(id),FileIdInformation,&returned);
 if(NT_SUCCESS(s)&&returned!=sizeof(id))s=STATUS_INFO_LENGTH_MISMATCH;
 if(NT_SUCCESS(s)){
  BOOLEAN nonzero=FALSE;for(ULONG j=0;j<16;j++)if(id.FileId.Identifier[j])nonzero=TRUE;
  if(!nonzero)s=STATUS_DATA_ERROR;
 }
 if(NT_SUCCESS(s))s=FltQueryInformationFile(objects->Instance,file,&standard,sizeof(standard),FileStandardInformation,&returned);
 if(NT_SUCCESS(s)&&returned!=sizeof(standard))s=STATUS_INFO_LENGTH_MISMATCH;
 if(NT_SUCCESS(s)){*mask|=identity_mask(&id);*directory=standard.Directory?1:0;}
 FltClose(h);ObDereferenceObject(file);return s;
}
static BOOLEAN contains_rule(PUNICODE_STRING name){
 for(ULONG i=0;i<RuleCount;i++){
  if(name->Length<Rules[i].path.Length&&within(name,&Rules[i].path))return TRUE;
 }
 return FALSE;
}
static FLT_PREOP_CALLBACK_STATUS pre_create(PFLT_CALLBACK_DATA data,PCFLT_RELATED_OBJECTS objects,PVOID *context){
 *context=NULL;
 BRC_REQUEST_SCOPE scope=BrcGetRequestScope(data);
 if(scope==BrcRequestOrdinary)return FLT_PREOP_SUCCESS_NO_CALLBACK;
 // An unknown requestor is not equivalent to an ordinary process. Fail closed
 // until the trusted scope tracker can classify it.
 if(scope!=BrcRequestWorker)return deny(data);
 // Fixture only: inspect actual normalized file name in the create request.
 PFLT_FILE_NAME_INFORMATION info=NULL;
 NTSTATUS s=FltGetFileNameInformation(data,FLT_FILE_NAME_NORMALIZED|FLT_FILE_NAME_QUERY_DEFAULT,&info);
 if(!NT_SUCCESS(s))return deny(data);
 int directory=0;
 ULONG mask=path_mask(&info->Name,&directory);
 BOOLEAN fixture=within(&Root,&info->Name);
 BOOLEAN same_volume=fixture_volume(&info->Name);
 PFLT_IO_PARAMETER_BLOCK io=data->Iopb;
 if(!io->Parameters.Create.SecurityContext){FltReleaseFileNameInformation(info);return deny(data);}
 ULONG desired=io->Parameters.Create.SecurityContext->DesiredAccess;
 ULONG disposition=io->Parameters.Create.Options>>24,options=io->Parameters.Create.Options&0xffffffu;
 // Resolve aliases on the selected volume before operations that can
 // modify an existing object before post-create verification is possible.
 BOOLEAN destructive=disposition==FILE_SUPERSEDE||disposition==FILE_OVERWRITE||
    disposition==FILE_OVERWRITE_IF||(options&FILE_DELETE_ON_CLOSE);
 if(fixture||(same_volume&&destructive)){
  s=probe_existing(objects,&info->Name,&mask,&directory);
  if(!NT_SUCCESS(s)&&s!=STATUS_OBJECT_NAME_NOT_FOUND&&s!=STATUS_OBJECT_PATH_NOT_FOUND&&s!=STATUS_NO_SUCH_FILE){
   FltReleaseFileNameInformation(info);return deny(data);
  }
 }
 FltReleaseFileNameInformation(info);
 // An opened, non-destructive handle has an authoritative file ID. Always
 // validate it before delivering the handle, even if the name is an alias
 // outside the registered fixture root. Never claim to undo a truncation.
 BOOLEAN verify_open=same_volume&&(disposition==FILE_OPEN||disposition==FILE_OPEN_IF)&&!(options&FILE_DELETE_ON_CLOSE);
 if(verify_open)*context=UlongToPtr(1);
 if(!mask)return (fixture||verify_open)?FLT_PREOP_SUCCESS_WITH_CALLBACK:FLT_PREOP_SUCCESS_NO_CALLBACK;
 if(options&FILE_DIRECTORY_FILE)directory=1;
 struct brc_access a=brc_nt_open(desired,disposition,options,directory,disposition==FILE_CREATE?BRC_MISSING:BRC_EXISTS);
 if(disposition==FILE_OPEN_IF||disposition==FILE_OVERWRITE_IF||disposition==FILE_SUPERSEDE){
  struct brc_access missing=brc_nt_open(desired,disposition,options,directory,BRC_MISSING);
  a.source|=missing.source;a.known=a.known&&missing.known;
 }
 return (!a.known||(a.source&mask))?deny(data):((fixture||verify_open)?FLT_PREOP_SUCCESS_WITH_CALLBACK:FLT_PREOP_SUCCESS_NO_CALLBACK);
}
struct brc_created_handle {ULONG created;};
static FLT_POSTOP_CALLBACK_STATUS post_create(PFLT_CALLBACK_DATA data,PCFLT_RELATED_OBJECTS objects,PVOID context,FLT_POST_OPERATION_FLAGS flags){
 if((flags&FLTFL_POST_OPERATION_DRAINING)||!NT_SUCCESS(data->IoStatus.Status)||data->IoStatus.Status==STATUS_REPARSE)
  return FLT_POSTOP_FINISHED_PROCESSING;
 if(context&&data->IoStatus.Information==FILE_OPENED){
  FILE_ID_INFORMATION id={0};
  NTSTATUS verified=BrcQueryOpenedFileId(objects,&id);
  ULONG mask=NT_SUCCESS(verified)?identity_mask(&id):0;
  // Query the actual opened object rather than trusting the pre-create probe.
  // Failure to identify a file on the selected volume is not an allow.
  BOOLEAN blocked=!NT_SUCCESS(verified);
  if(mask){
   PFLT_IO_PARAMETER_BLOCK io=data->Iopb;
   ULONG desired=io->Parameters.Create.SecurityContext->DesiredAccess;
   ULONG options=io->Parameters.Create.Options&0xffffffu;
   struct brc_access a=brc_nt_open(desired,FILE_OPEN,options,(options&FILE_DIRECTORY_FILE)!=0,BRC_EXISTS);
   blocked=!a.known||(a.source&mask)!=0;
  }
  if(blocked){
   FltCancelFileOpen(objects->Instance,objects->FileObject);
   data->IoStatus.Status=STATUS_ACCESS_DENIED;data->IoStatus.Information=0;
   return FLT_POSTOP_FINISHED_PROCESSING;
  }
 }
 if(data->IoStatus.Information!=FILE_CREATED)return FLT_POSTOP_FINISHED_PROCESSING;
 struct brc_created_handle *h=NULL;
 NTSTATUS s=FltAllocateContext(Filter,FLT_STREAMHANDLE_CONTEXT,sizeof(*h),NonPagedPoolNx,(PFLT_CONTEXT*)&h);
 if(NT_SUCCESS(s)){
  h->created=1;
  (void)FltSetStreamHandleContext(objects->Instance,objects->FileObject,FLT_SET_CONTEXT_KEEP_IF_EXISTS,h,NULL);
  FltReleaseContext(h);
 }
 return FLT_POSTOP_FINISHED_PROCESSING;
}
/* Actual non-paging I/O. Paging and inherited section objects remain outside
 * the scope of this isolated test component. */
static FLT_PREOP_CALLBACK_STATUS pre_read_write(PFLT_CALLBACK_DATA data,PCFLT_RELATED_OBJECTS objects,PVOID *context){
 UNREFERENCED_PARAMETER(context);
 BRC_REQUEST_SCOPE scope=BrcGetRequestScope(data);
 if(scope==BrcRequestOrdinary)return FLT_PREOP_SUCCESS_NO_CALLBACK;
 if(FLT_IS_FASTIO_OPERATION(data))return FLT_PREOP_DISALLOW_FASTIO;
 if(scope!=BrcRequestWorker)return deny(data);
 PFLT_FILE_NAME_INFORMATION info=NULL;
 NTSTATUS s=FltGetFileNameInformation(data,FLT_FILE_NAME_NORMALIZED|FLT_FILE_NAME_QUERY_DEFAULT,&info);
 if(!NT_SUCCESS(s))return deny(data);
 BOOLEAN same_volume=fixture_volume(&info->Name);
 int dir=0;ULONG mask=path_mask(&info->Name,&dir);
 FltReleaseFileNameInformation(info);
 if(!same_volume)return FLT_PREOP_SUCCESS_NO_CALLBACK;
 FILE_ID_INFORMATION id={0};
 if(!NT_SUCCESS(BrcQueryOpenedFileId(objects,&id)))return deny(data);
 mask|=identity_mask(&id);
 ULONG bits=data->Iopb->MajorFunction==IRP_MJ_READ?BRC_READ:BRC_WRITE;
 if(bits==BRC_WRITE){
  struct brc_created_handle *h=NULL;
  if(NT_SUCCESS(FltGetStreamHandleContext(objects->Instance,objects->FileObject,(PFLT_CONTEXT*)&h))){
   if(h->created==1)bits=BRC_CREATE;
   FltReleaseContext(h);
  }
 }
 return (mask&bits)?deny(data):FLT_PREOP_SUCCESS_NO_CALLBACK;
}
/* Fixture checks actual rename/link requests, including the destination.
 * No cached name is persisted across operations. This is deliberately not a
 * complete race-safe object/namespace resolver. */
static FLT_PREOP_CALLBACK_STATUS pre_set_information(PFLT_CALLBACK_DATA data,PCFLT_RELATED_OBJECTS objects,PVOID *context){
 UNREFERENCED_PARAMETER(context);
 BRC_REQUEST_SCOPE scope=BrcGetRequestScope(data);
 if(scope==BrcRequestOrdinary)return FLT_PREOP_SUCCESS_NO_CALLBACK;
 if(scope!=BrcRequestWorker)return deny(data);
 PFLT_IO_PARAMETER_BLOCK io=data->Iopb;
 FILE_INFORMATION_CLASS cls=io->Parameters.SetFileInformation.FileInformationClass;
 ULONG bits=0;
 BOOLEAN rename=cls==FileRenameInformation||cls==FileRenameInformationEx;
 BOOLEAN link=cls==FileLinkInformation||cls==FileLinkInformationEx;
 BOOLEAN mutation=FALSE;
 if(rename||link){bits=BRC_READ|BRC_WRITE|BRC_DELETE;mutation=rename;}
 else if(cls==FileDispositionInformation||cls==FileDispositionInformationEx){
  if(!io->Parameters.SetFileInformation.InfoBuffer)return deny(data);
  if(cls==FileDispositionInformation){
   if(io->Parameters.SetFileInformation.Length<sizeof(FILE_DISPOSITION_INFORMATION))return deny(data);
   if(!((PFILE_DISPOSITION_INFORMATION)io->Parameters.SetFileInformation.InfoBuffer)->DeleteFile)return FLT_PREOP_SUCCESS_NO_CALLBACK;
  }else{
   if(io->Parameters.SetFileInformation.Length<sizeof(FILE_DISPOSITION_INFORMATION_EX))return deny(data);
   if(!(((PFILE_DISPOSITION_INFORMATION_EX)io->Parameters.SetFileInformation.InfoBuffer)->Flags&FILE_DISPOSITION_DELETE))return FLT_PREOP_SUCCESS_NO_CALLBACK;
  }
  bits=BRC_DELETE;mutation=TRUE;
 }else{
  switch(cls){
   case FileBasicInformation:case FileEndOfFileInformation:case FileAllocationInformation:
   case FileValidDataLengthInformation:case FileShortNameInformation:bits=BRC_WRITE;break;
   case FilePositionInformation:case FileModeInformation:case FileIoPriorityHintInformation:
   case FileCompletionInformation:case FileReplaceCompletionInformation:return FLT_PREOP_SUCCESS_NO_CALLBACK;
   default:bits=BRC_ALL;break; /* unknown user mutation on protected objects fails closed */
  }
 }
 PFLT_FILE_NAME_INFORMATION src=NULL;
 NTSTATUS s=FltGetFileNameInformation(data,FLT_FILE_NAME_NORMALIZED|FLT_FILE_NAME_QUERY_DEFAULT,&src);
 if(!NT_SUCCESS(s))return deny(data);
 int dir=0;
 ULONG source_mask=path_mask(&src->Name,&dir);
 if(fixture_volume(&src->Name)){
  FILE_ID_INFORMATION id={0};
  if(!NT_SUCCESS(BrcQueryOpenedFileId(objects,&id))){FltReleaseFileNameInformation(src);return deny(data);}
  source_mask|=identity_mask(&id);
 }
 BOOLEAN blocked=(source_mask&bits)!=0;
 if(mutation&&contains_rule(&src->Name))blocked=TRUE;
 FltReleaseFileNameInformation(src);
 if(blocked)return deny(data);
 if(rename||link){
  // Both legacy and Ex rename/link structures share the RootDirectory,
  // FileNameLength and FileName layout; first word is BOOLEAN or flags.
  C_ASSERT(FIELD_OFFSET(FILE_RENAME_INFORMATION,FileName)==FIELD_OFFSET(FILE_LINK_INFORMATION,FileName));
  ULONG offset=FIELD_OFFSET(FILE_RENAME_INFORMATION,FileName);
  ULONG length=io->Parameters.SetFileInformation.Length;
  PFILE_RENAME_INFORMATION info=(PFILE_RENAME_INFORMATION)io->Parameters.SetFileInformation.InfoBuffer;
  if(!info||length<offset||!info->FileNameLength||info->FileNameLength%sizeof(WCHAR)||info->FileNameLength>length-offset)return deny(data);
  BOOLEAN replace=FALSE;
  if(cls==FileRenameInformationEx||cls==FileLinkInformationEx)
   replace=(*(PULONG)info&1u)!=0;
  else replace=info->ReplaceIfExists;
  PFLT_FILE_NAME_INFORMATION dst=NULL;
  s=FltGetDestinationFileNameInformation(objects->Instance,objects->FileObject,info->RootDirectory,info->FileName,info->FileNameLength,
      FLT_FILE_NAME_NORMALIZED|FLT_FILE_NAME_QUERY_DEFAULT,&dst);
  if(!NT_SUCCESS(s))return deny(data);
  ULONG rights=replace?(BRC_CREATE|BRC_WRITE|BRC_DELETE):BRC_CREATE;
  ULONG destination_mask=path_mask(&dst->Name,&dir);
  if(within(&Root,&dst->Name)||(replace&&fixture_volume(&dst->Name))){
   s=probe_existing(objects,&dst->Name,&destination_mask,&dir);
   if(!NT_SUCCESS(s)&&s!=STATUS_OBJECT_NAME_NOT_FOUND&&s!=STATUS_OBJECT_PATH_NOT_FOUND&&s!=STATUS_NO_SUCH_FILE){
    FltReleaseFileNameInformation(dst);return deny(data);
   }
  }
  blocked=(destination_mask&rights)!=0;
  if(replace&&contains_rule(&dst->Name))blocked=TRUE;
  FltReleaseFileNameInformation(dst);
  if(blocked)return deny(data);
 }
 return FLT_PREOP_SUCCESS_NO_CALLBACK;
}
/* Actual metadata and filesystem-control I/O on already-opened handles.
 * A handle opened before admission must not bypass a later scoped policy.
 * Never block an unscoped owner or kernel maintenance operation. Unknown
 * user FSCTLs on selected objects are conservatively classified as all
 * rights; this is not a claim of arbitrary paging attribution.
 */
static FLT_PREOP_CALLBACK_STATUS pre_metadata(PFLT_CALLBACK_DATA data,PCFLT_RELATED_OBJECTS objects,PVOID *context){
 UNREFERENCED_PARAMETER(context);
 BRC_REQUEST_SCOPE scope=BrcGetRequestScope(data);
 if(scope==BrcRequestOrdinary)return FLT_PREOP_SUCCESS_NO_CALLBACK;
 if(scope!=BrcRequestWorker)return deny(data);
 PFLT_IO_PARAMETER_BLOCK io=data->Iopb;
 ULONG bits=BRC_WRITE;
 if(io->MajorFunction==IRP_MJ_FILE_SYSTEM_CONTROL){
  if(io->MinorFunction!=IRP_MN_USER_FS_REQUEST)return FLT_PREOP_SUCCESS_NO_CALLBACK;
  switch(io->Parameters.FileSystemControl.Common.FsControlCode){
   case FSCTL_GET_COMPRESSION:case FSCTL_GET_REPARSE_POINT:
   case FSCTL_QUERY_ALLOCATED_RANGES:bits=BRC_READ;break;
   case FSCTL_SET_ZERO_DATA:case FSCTL_SET_SPARSE:case FSCTL_SET_COMPRESSION:
   case FSCTL_SET_REPARSE_POINT:case FSCTL_DELETE_REPARSE_POINT:bits=BRC_WRITE;break;
   default:bits=BRC_ALL;break;
  }
 }
 PFLT_FILE_NAME_INFORMATION info=NULL;
 NTSTATUS s=FltGetFileNameInformation(data,FLT_FILE_NAME_NORMALIZED|FLT_FILE_NAME_QUERY_DEFAULT,&info);
 if(!NT_SUCCESS(s))return deny(data);
 int directory=0;ULONG mask=path_mask(&info->Name,&directory);
 BOOLEAN volume=fixture_volume(&info->Name);
 FltReleaseFileNameInformation(info);
 if(volume){
  FILE_ID_INFORMATION id={0};
  if(!NT_SUCCESS(BrcQueryOpenedFileId(objects,&id)))return deny(data);
  mask|=identity_mask(&id);
 }
 return (mask&bits)?deny(data):FLT_PREOP_SUCCESS_NO_CALLBACK;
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
 {IRP_MJ_CREATE,0,pre_create,post_create},
 {IRP_MJ_READ,FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO,pre_read_write,NULL},
 {IRP_MJ_WRITE,FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO,pre_read_write,NULL},
 {IRP_MJ_SET_INFORMATION,0,pre_set_information,NULL},
 {IRP_MJ_SET_SECURITY,0,pre_metadata,NULL},
 {IRP_MJ_SET_EA,0,pre_metadata,NULL},
 {IRP_MJ_FILE_SYSTEM_CONTROL,0,pre_metadata,NULL},
 {IRP_MJ_OPERATION_END}
};
static const FLT_CONTEXT_REGISTRATION Contexts[]={
 {FLT_STREAMHANDLE_CONTEXT,0,NULL,sizeof(struct brc_created_handle),0x42726353},
 {FLT_CONTEXT_END}
};
static const FLT_REGISTRATION Registration={
 .Size=sizeof(FLT_REGISTRATION),.Version=FLT_REGISTRATION_VERSION,
 .Flags=FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP,
 .ContextRegistration=Contexts,.OperationRegistration=Operations,.FilterUnloadCallback=unload,.InstanceSetupCallback=instance_setup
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
