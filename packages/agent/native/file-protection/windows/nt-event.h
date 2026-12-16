/* NT I/O classification, used by the WDK callback adapter.
 * Constants are checked against the WDK during compilation. */
#ifndef BRC_NT_EVENT_H
#define BRC_NT_EVENT_H
#include "../file-event.h"
enum brc_exists { BRC_MISSING=0, BRC_EXISTS=1, BRC_EXISTENCE_UNKNOWN=2 };
enum brc_nt_disposition { BRC_SUPERSEDE=0,BRC_OPEN=1,BRC_NEW=2,BRC_OPEN_IF=3,BRC_OVERWRITE=4,BRC_OVERWRITE_IF=5 };
static inline struct brc_access brc_nt_open(brc_u32 desired,brc_u32 disposition,brc_u32 options,int is_directory,enum brc_exists exists){
 if(exists==BRC_EXISTENCE_UNKNOWN||disposition>BRC_OVERWRITE_IF)return brc_unknown();
 // MAXIMUM_ALLOWED and unresolved generic bits must be mapped by the OS resolver.
 if(desired&0xf2000000u)return brc_unknown();
 brc_u32 rights=0;
 int creating=exists==BRC_MISSING&&(disposition==BRC_NEW||disposition==BRC_OPEN_IF||disposition==BRC_OVERWRITE_IF||disposition==BRC_SUPERSEDE);
 if(desired&(0x0001u|0x0008u|0x0020u|0x0080u))rights|=BRC_READ;
 if(desired&(0x0010u|0x0100u|0x00040000u|0x00080000u))rights|=creating?BRC_CREATE:BRC_WRITE;
 if(desired&(0x0002u|0x0004u))rights|=(is_directory||creating)?BRC_CREATE:BRC_WRITE;
 // A directory handle's delete-child capability is not a deletion of an individual child.
 // Each real disposition/rename operation must still check its own object.
 if((desired&0x00010000u)||(options&0x00001000u))rights|=BRC_DELETE;
 if(creating)rights|=BRC_CREATE;
 if(exists==BRC_EXISTS&&(disposition==BRC_OVERWRITE||disposition==BRC_OVERWRITE_IF))rights|=BRC_WRITE;
 if(exists==BRC_EXISTS&&disposition==BRC_SUPERSEDE)rights|=BRC_WRITE|BRC_DELETE|BRC_CREATE;
 return brc_event(rights,0,!!(rights&BRC_DELETE),0);
}
static inline struct brc_access brc_nt_rename(int replacement,int hardlink){
 return brc_event(BRC_READ|BRC_WRITE|BRC_DELETE,replacement?(BRC_WRITE|BRC_DELETE):BRC_CREATE,!hardlink,replacement);
}
static inline struct brc_access brc_nt_section(brc_u32 protection){
 // PAGE_GUARD, NOCACHE and WRITECOMBINE do not change the base access class.
 switch(protection&0xffu){
 case 0x01:return brc_event(0,0,0,0); // NOACCESS
 case 0x02:case 0x08:case 0x10:case 0x20:case 0x80:return brc_event(BRC_READ,0,0,0);
 case 0x04:case 0x40:return brc_event(BRC_READ|BRC_WRITE,0,0,0);
 default:return brc_unknown();
 }
}
#endif
