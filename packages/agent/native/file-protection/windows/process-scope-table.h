/* Fixed-capacity process-object attribution table.
 * Callers serialize operations and retain a kernel object reference for each
 * live entry. A numeric PID is never used as the stored identity. */
#ifndef BRC_PROCESS_SCOPE_TABLE_H
#define BRC_PROCESS_SCOPE_TABLE_H
#define BRC_SCOPE_CAPACITY 256
enum brc_process_role { BRC_PROCESS_NONE=0,BRC_PROCESS_LAUNCHER=1,BRC_PROCESS_WORKER=2 };
struct brc_process_entry {const void *object;enum brc_process_role role;};
struct brc_process_table {struct brc_process_entry entries[BRC_SCOPE_CAPACITY];};
static inline enum brc_process_role brc_process_find(const struct brc_process_table *t,const void *object){
 if(!object)return BRC_PROCESS_NONE;
 for(unsigned i=0;i<BRC_SCOPE_CAPACITY;i++)if(t->entries[i].object==object)return t->entries[i].role;
 return BRC_PROCESS_NONE;
}
static inline int brc_process_add(struct brc_process_table *t,const void *object,enum brc_process_role role){
 if(!object||role==BRC_PROCESS_NONE||brc_process_find(t,object)!=BRC_PROCESS_NONE)return 0;
 for(unsigned i=0;i<BRC_SCOPE_CAPACITY;i++)if(!t->entries[i].object){
  t->entries[i].object=object;t->entries[i].role=role;return 1;
 }
 return 0;
}
static inline int brc_process_remove(struct brc_process_table *t,const void *object){
 if(!object)return 0;
 for(unsigned i=0;i<BRC_SCOPE_CAPACITY;i++)if(t->entries[i].object==object){
  t->entries[i].object=0;t->entries[i].role=BRC_PROCESS_NONE;return 1;
 }
 return 0;
}
// Actual creator object, not the user-selectable inherited parent PID.
static inline enum brc_process_role brc_process_child_role(const struct brc_process_table *t,const void *creator){
 return brc_process_find(t,creator)!=BRC_PROCESS_NONE?BRC_PROCESS_WORKER:BRC_PROCESS_NONE;
}
#endif
