/* Native Windows x64 console test, no CRT or driver installation.
 * Runs pure classification and resolved-policy decisions, not kernel callbacks. */
#include "nt-event.h"
__declspec(dllimport) void __stdcall ExitProcess(unsigned long);
__declspec(dllimport) void *__stdcall GetStdHandle(unsigned long);
__declspec(dllimport) int __stdcall WriteFile(void*,const void*,unsigned long,unsigned long*,void*);
static int count,fail;
static void check(int ok){count++;if(!ok)fail++;}
static enum brc_decision eval(struct brc_access a,brc_u32 s,brc_u32 d){
 struct brc_resolved r={1,1,1,1,s,d,0,0};return brc_decide(a,r);
}
void mainCRTStartup(void){
 check(eval(brc_nt_open(1,BRC_OPEN,0,0,BRC_EXISTS),BRC_READ,0)==BRC_DENY);
 check(eval(brc_nt_open(1,BRC_OPEN,0,0,BRC_EXISTS),BRC_WRITE,0)==BRC_ALLOW);
 check(eval(brc_nt_open(2,BRC_OPEN,0,0,BRC_EXISTS),BRC_WRITE,0)==BRC_DENY);
 check(eval(brc_nt_open(2,BRC_NEW,0,0,BRC_MISSING),BRC_WRITE,0)==BRC_ALLOW);
 check(eval(brc_nt_open(2,BRC_NEW,0,0,BRC_MISSING),BRC_CREATE,0)==BRC_DENY);
 check(eval(brc_nt_open(2,BRC_OPEN_IF,0,0,BRC_EXISTS),BRC_CREATE,0)==BRC_ALLOW);
 check(eval(brc_nt_open(0,BRC_OVERWRITE,0,0,BRC_EXISTS),BRC_WRITE,0)==BRC_DENY);
 check(eval(brc_nt_open(0,BRC_SUPERSEDE,0,0,BRC_EXISTS),BRC_DELETE,0)==BRC_DENY);
 check(eval(brc_nt_open(0,BRC_OPEN,0x1000,0,BRC_EXISTS),BRC_DELETE,0)==BRC_DENY);
 check(eval(brc_nt_open(0x02000000,BRC_OPEN,0,0,BRC_EXISTS),0,0)==BRC_UNVERIFIED);
 check(eval(brc_nt_open(0,BRC_OPEN_IF,0,0,BRC_EXISTENCE_UNKNOWN),0,0)==BRC_UNVERIFIED);
 check(eval(brc_event(BRC_DELETE,0,1,0),BRC_DELETE,0)==BRC_DENY);
 check(eval(brc_event(BRC_DELETE,0,1,0),0,0)==BRC_ALLOW);
 check(eval(brc_nt_rename(0,0),BRC_READ,0)==BRC_DENY);
 check(eval(brc_nt_rename(0,0),0,BRC_CREATE)==BRC_DENY);
 check(eval(brc_nt_rename(1,0),0,BRC_DELETE)==BRC_DENY);
 check(eval(brc_nt_rename(0,1),BRC_DELETE,0)==BRC_DENY);
 check(eval(brc_nt_section(0x02),BRC_WRITE,0)==BRC_ALLOW);
 check(eval(brc_nt_section(0x04),BRC_WRITE,0)==BRC_DENY);
 check(eval(brc_nt_section(0x08),BRC_READ,0)==BRC_DENY);
 struct brc_resolved r={0,1,0,0,BRC_ALL,BRC_ALL,1,1};
 check(brc_decide(brc_unknown(),r)==BRC_ALLOW);
 r.scoped=1;check(brc_decide(brc_event(BRC_READ,0,0,0),r)==BRC_UNVERIFIED);
 r.source_known=1;r.source_denied=0;check(brc_decide(brc_event(BRC_DELETE,0,1,0),r)==BRC_DENY);
 check(brc_decide(brc_event(BRC_READ,0,0,0),r)==BRC_ALLOW);
 const char *out=fail?"BRC_WINDOWS_EVENT_FAIL\r\n":"BRC_WINDOWS_EVENT_PASS 24/24\r\n";
 unsigned long n=0;while(out[n])n++;unsigned long written=0;
 WriteFile(GetStdHandle((unsigned long)-11),out,n,&written,0);
 ExitProcess(fail?1:0);
}
