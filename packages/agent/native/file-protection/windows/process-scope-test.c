/* Userspace tests of the same table used by the WDK component.
 * No kernel callback execution is claimed. */
#include "process-scope-table.h"
#include <stdio.h>
static int count,failed;
static void check(int ok){count++;if(!ok)failed++;}
int main(void){
 struct brc_process_table t={0};
 int object[BRC_SCOPE_CAPACITY+3]={0};
 check(brc_process_add(&t,&object[0],BRC_PROCESS_LAUNCHER));
 check(brc_process_find(&t,&object[0])==BRC_PROCESS_LAUNCHER);
 check(brc_process_child_role(&t,&object[0])==BRC_PROCESS_WORKER);
 check(brc_process_add(&t,&object[1],brc_process_child_role(&t,&object[0])));
 check(brc_process_child_role(&t,&object[1])==BRC_PROCESS_WORKER);
 check(brc_process_child_role(&t,&object[2])==BRC_PROCESS_NONE);
 check(!brc_process_add(&t,&object[1],BRC_PROCESS_LAUNCHER));
 check(brc_process_remove(&t,&object[0]));
 check(brc_process_find(&t,&object[0])==BRC_PROCESS_NONE);
 check(brc_process_find(&t,&object[1])==BRC_PROCESS_WORKER);
 check(brc_process_child_role(&t,&object[1])==BRC_PROCESS_WORKER);
 check(!brc_process_remove(&t,&object[0]));
 check(!brc_process_add(&t,NULL,BRC_PROCESS_WORKER));
 check(brc_process_add(&t,&object[0],BRC_PROCESS_LAUNCHER));
 int full=1;
 for(unsigned i=2;i<BRC_SCOPE_CAPACITY;i++)if(!brc_process_add(&t,&object[i],BRC_PROCESS_WORKER))full=0;
 check(full);
 check(!brc_process_add(&t,&object[BRC_SCOPE_CAPACITY],BRC_PROCESS_WORKER));
 check(brc_process_remove(&t,&object[20]));
 check(brc_process_add(&t,&object[BRC_SCOPE_CAPACITY],BRC_PROCESS_WORKER));
 check(brc_process_find(&t,&object[20])==BRC_PROCESS_NONE);
 printf("BRC_WINDOWS_SCOPE_%s %d/%d\n",failed?"FAIL":"PASS",count-failed,count);
 return failed?1:0;
}
