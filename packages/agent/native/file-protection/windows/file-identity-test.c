/* Real NTFS file-ID tests in a runner-owned disposable directory.
 * No driver installation, no global permissions, no user machine access. */
#include "file-identity.h"
#include <stdio.h>
static int count,failed;
static void expect(const char *name,BOOL ok){
 count++;if(!ok)failed++;
 printf("%s %s\n",ok?"PASS":"FAIL",name);
}
static BOOL path_join(WCHAR out[32768],const WCHAR *root,const WCHAR *name){
 return swprintf_s(out,32768,L"%ls\\%ls",root,name)>0;
}
static BOOL create_file(const WCHAR *p){
 HANDLE h=CreateFileW(p,GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
 if(h==INVALID_HANDLE_VALUE)return FALSE;
 const char text[]="synthetic fixture";DWORD written=0;
 BOOL ok=WriteFile(h,text,(DWORD)(sizeof(text)-1),&written,NULL)&&written==sizeof(text)-1;
 CloseHandle(h);return ok;
}
int wmain(int argc,WCHAR **argv){
 if(argc!=2)return 2;
 WCHAR target[32768],alias[32768],moved[32768],ordinary[32768],folder[32768],junction[32768],via[32768],missing[32768];
 if(!path_join(target,argv[1],L"target.txt")||!path_join(alias,argv[1],L"alias.txt")||
    !path_join(moved,argv[1],L"moved.txt")||!path_join(ordinary,argv[1],L"ordinary.txt")||
    !path_join(folder,argv[1],L"folder")||!path_join(junction,argv[1],L"junction")||
    !path_join(via,argv[1],L"junction\\inside.txt")||!path_join(missing,argv[1],L"missing.txt"))return 2;
 if(!create_file(target)||!create_file(ordinary)||!CreateHardLinkW(alias,target,NULL))return 2;
 HANDLE held=brc_open_identity(target);
 if(held==INVALID_HANDLE_VALUE)return 2;
 brc_windows_identity original={0},other={0},link={0},after={0},same_handle={0},replacement={0},dir={0},j={0},inside={0},through={0};
 expect("open target file ID",brc_identity_from_handle(held,&original));
 expect("hardlink resolves to identical NTFS ID",brc_identity_from_path(alias,&link)&&brc_same_identity(&original,&link));
 expect("unrelated file has different ID",brc_identity_from_path(ordinary,&other)&&!brc_same_identity(&original,&other));
 expect("rename while original handle stays open",MoveFileExW(target,moved,MOVEFILE_WRITE_THROUGH));
 expect("rename preserves file identity",brc_identity_from_path(moved,&after)&&brc_same_identity(&original,&after));
 expect("retained handle still identifies same object",brc_identity_from_handle(held,&same_handle)&&brc_same_identity(&original,&same_handle));
 expect("replacement at original name has different ID",create_file(target)&&brc_identity_from_path(target,&replacement)&&!brc_same_identity(&original,&replacement));
 expect("hardlink retains old identity after replacement",brc_identity_from_path(alias,&link)&&brc_same_identity(&original,&link));
 expect("junction resolves to same directory ID",brc_identity_from_path(folder,&dir)&&brc_identity_from_path(junction,&j)&&brc_same_identity(&dir,&j));
 WCHAR actual[32768];if(!path_join(actual,argv[1],L"folder\\inside.txt"))return 2;
 expect("junction descendant has same file ID",brc_identity_from_path(actual,&inside)&&brc_identity_from_path(via,&through)&&brc_same_identity(&inside,&through));
 expect("missing target is not treated as valid identity",!brc_identity_from_path(missing,&other));
 CloseHandle(held);
 printf("BRC_WINDOWS_IDENTITY_%s %d/%d\n",failed?"FAIL":"PASS",count-failed,count);
 return failed?1:0;
}
