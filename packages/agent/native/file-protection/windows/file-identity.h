/* User-mode NTFS identity helper for the isolated native tests.
 * This is not a kernel resolver or an enforcement mechanism. */
#ifndef BRC_WINDOWS_FILE_IDENTITY_H
#define BRC_WINDOWS_FILE_IDENTITY_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string.h>
#include <wchar.h>

typedef struct brc_windows_identity {
 ULONGLONG volume_serial;
 unsigned char file_id[16];
} brc_windows_identity;

static BOOL brc_identity_from_handle(HANDLE h,brc_windows_identity *out){
 FILE_ID_INFO info;
 WCHAR fs[32];
 if(h==INVALID_HANDLE_VALUE||!out||GetFileType(h)!=FILE_TYPE_DISK)return FALSE;
 if(!GetVolumeInformationByHandleW(h,NULL,0,NULL,NULL,NULL,fs,32))return FALSE;
 if(_wcsicmp(fs,L"NTFS")!=0){SetLastError(ERROR_NOT_SUPPORTED);return FALSE;}
 if(!GetFileInformationByHandleEx(h,FileIdInfo,&info,sizeof(info)))return FALSE;
 unsigned char zero[16]={0};
 if(memcmp(info.FileId.Identifier,zero,sizeof(zero))==0){SetLastError(ERROR_INVALID_DATA);return FALSE;}
 out->volume_serial=info.VolumeSerialNumber;
 memcpy(out->file_id,info.FileId.Identifier,sizeof(out->file_id));
 return TRUE;
}
static HANDLE brc_open_identity(const WCHAR *path){
 // Follow the resolved target, while retaining the open object across renames.
 return CreateFileW(path,FILE_READ_ATTRIBUTES,
   FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,
   FILE_FLAG_BACKUP_SEMANTICS,NULL);
}
static BOOL brc_identity_from_path(const WCHAR *path,brc_windows_identity *out){
 HANDLE h=brc_open_identity(path);if(h==INVALID_HANDLE_VALUE)return FALSE;
 BOOL result=brc_identity_from_handle(h,out);DWORD err=GetLastError();
 CloseHandle(h);SetLastError(err);return result;
}
static BOOL brc_same_identity(const brc_windows_identity *a,const brc_windows_identity *b){
 return a->volume_serial==b->volume_serial&&memcmp(a->file_id,b->file_id,sizeof(a->file_id))==0;
}
#endif
