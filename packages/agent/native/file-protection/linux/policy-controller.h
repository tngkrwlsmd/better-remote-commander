/* SPDX-License-Identifier: MIT
 * Serialized Linux policy transactions with a durable intent record.
 * Requires exclusively managed cgroup and maps, root-owned state directory,
 * and already attached/pinned LSM links. No host installer or service broker.
 */
#ifndef BRC_POLICY_CONTROLLER_H
#define BRC_POLICY_CONTROLLER_H
#include <sys/file.h>
#include <inttypes.h>
#include "policy-generation.h"
extern int bpf_map_get_next_key(int,const void *,void *);

struct brc_controller {
 int dir,lock,scope_dir,scopes,rules,names;
 uint64_t scope;
};
struct brc_intent {
 uint64_t magic,scope,active,next;
 uint32_t active_i,active_n,next_i,next_n;
};
#define BRC_INTENT_MAGIC 0x425243504f4c3031ull
static int controller_error(int e){errno=e;return -1;}
static int controller_open(struct brc_controller *c,int dir,int scope_dir,int scopes,int rules,int names){
 struct stat st,sc;
 if(fstat(dir,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=0||(st.st_mode&077)!=0)return controller_error(EPERM);
 if(fstat(scope_dir,&sc)||!S_ISDIR(sc.st_mode)||sc.st_uid!=0)return controller_error(EPERM);
 int fd=openat(dir,"lock",O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600);
 if(fd<0)return -1;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=0||st.st_nlink!=1||(st.st_mode&077)!=0){
  close(fd);return controller_error(EPERM);
 }
 if(flock(fd,LOCK_EX|LOCK_NB)){int e=errno;close(fd);return controller_error(e);}
 *c=(struct brc_controller){dir,fd,scope_dir,scopes,rules,names,sc.st_ino};
 return 0;
}
static void controller_close(struct brc_controller *c){close(c->lock);c->lock=-1;}
static int controller_active(struct brc_controller *c,uint64_t *active){
 *active=0;
 if(!bpf_map_lookup_elem(c->scopes,&c->scope,active))return 0;
 if(errno==ENOENT){*active=0;return 0;}
 return -1;
}
/* Missing state is legal only for an unused scope. A damaged/mismatched
 * record refuses admission; never interpret an unreadable record as allow. */
static int controller_read(struct brc_controller *c,struct brc_intent *s){
 memset(s,0,sizeof(*s));
 int fd=openat(c->dir,"state",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
 if(fd<0){
  if(errno!=ENOENT)return -1;
  s->magic=BRC_INTENT_MAGIC;s->scope=c->scope;return 0;
 }
 struct stat st;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=0||st.st_nlink!=1||(st.st_mode&077)!=0||st.st_size!=(off_t)sizeof(*s)){
  close(fd);return controller_error(EINVAL);
 }
 ssize_t n=read(fd,s,sizeof(*s));int e=errno;close(fd);
 if(n!=(ssize_t)sizeof(*s))return controller_error(n<0?e:EIO);
 if(s->magic!=BRC_INTENT_MAGIC||s->scope!=c->scope||s->active==UINT64_MAX||s->next==UINT64_MAX||
    (s->next&&s->active==s->next)||(!s->active&&(s->active_i||s->active_n))||
    (!s->next&&(s->next_i||s->next_n))||s->active_i>BRC_PLAN_INODE_LIMIT||s->active_n>BRC_NAME_LIMIT||
    s->next_i>BRC_PLAN_INODE_LIMIT||s->next_n>BRC_NAME_LIMIT)return controller_error(EINVAL);
 return 0;
}
/* A complete state record is written and synced before rename; sync the
 * directory as well. The lock serializes all writers and recovery. */
static int controller_write(struct brc_controller *c,const struct brc_intent *s){
 if(unlinkat(c->dir,"state.new",0)&&errno!=ENOENT)return -1;
 int fd=openat(c->dir,"state.new",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
 if(fd<0)return -1;
 ssize_t n=write(fd,s,sizeof(*s));int e=errno;
 if(n!=(ssize_t)sizeof(*s)){close(fd);return controller_error(n<0?e:EIO);}
 if(fsync(fd)){e=errno;close(fd);return controller_error(e);}
 if(close(fd))return -1;
 if(renameat(c->dir,"state.new",c->dir,"state"))return -1;
 return fsync(c->dir);
}
/* Collect before deletion to avoid hash-map iterator restart after deletion.
 * Bounded by the native map capacity. Keys are generation-prefixed. */
static int controller_keys(int fd,size_t size,uint64_t id,int remove,uint32_t *count){
 uint32_t limit=size==sizeof(struct object_key)?BRC_INODE_MAP_LIMIT:BRC_NAME_LIMIT;
 unsigned char *keys=remove?calloc(limit,size):NULL,*cursor=calloc(2,size);
 if((remove&&!keys)||!cursor){free(keys);free(cursor);return controller_error(ENOMEM);}
 uint32_t n=0,total=0;int result=-1,have=0;
 for(;;){
  if(bpf_map_get_next_key(fd,have?cursor:NULL,cursor+size)){
   if(errno==ENOENT)break;
   goto done;
  }
  if(++total>limit){errno=EOVERFLOW;goto done;}
  memcpy(cursor,cursor+size,size);have=1;
  uint64_t gen;memcpy(&gen,cursor,sizeof(gen));
  if(gen==id){
   if(!remove&&size==sizeof(struct object_key)){
    struct object_key k;memcpy(&k,cursor,sizeof(k));
    if(k.reserved){
     uint32_t mask=0;
     if(bpf_map_lookup_elem(fd,&k,&mask))goto done;
     if(k.ino&&(k.reserved==0x101u||k.reserved==0x102u||k.reserved==0x108u)&&mask==(k.reserved&15u))continue;
     if(k.reserved==2&&!k.ino&&!k.dev&&mask<=1)continue;
     errno=ESTALE;goto done;
    }
   }
   if(remove)memcpy(keys+n*size,cursor,size);
   n++;
  }
 }
 if(remove)for(uint32_t i=0;i<n;i++){
  if(bpf_map_delete_elem(fd,keys+i*size)&&errno!=ENOENT)goto done;
 }
 *count=n;result=0;
done:{
 int e=errno;free(keys);free(cursor);errno=e;return result;
 }
}
static int controller_counts(struct brc_controller *c,uint64_t id,uint32_t *ni,uint32_t *nn){
 *ni=*nn=0;
 if(!id)return 0;
 return controller_keys(c->rules,sizeof(struct object_key),id,0,ni)||
        controller_keys(c->names,sizeof(struct name_key),id,0,nn)?-1:0;
}
static int controller_verify(struct brc_controller *c,uint64_t id,uint32_t ni,uint32_t nn){
 uint32_t i,n;
 if(controller_counts(c,id,&i,&n))return -1;
 return i==ni&&n==nn?0:controller_error(ESTALE);
}
/* Durable exact rule manifest. Counts alone cannot detect altered rights
 * or a substituted key. The trusted state directory stores every expected
 * key and mask, in a canonical order, before a generation is staged. */
static int controller_manifest_name(uint64_t id,char name[40]){
 if(!id||id==UINT64_MAX)return controller_error(EINVAL);
 int n=snprintf(name,40,"generation-%016" PRIx64,id);
 return n>0&&n<40?0:controller_error(EINVAL);
}
static int controller_full_io(int fd,void *buf,size_t len,int writing){
 unsigned char *p=buf;
 while(len){
  ssize_t n=writing?write(fd,p,len):read(fd,p,len);
  if(n<0&&errno==EINTR)continue;
  if(n<=0)return n<0?-1:controller_error(EIO);
  p+=n;len-=(size_t)n;
 }
 return 0;
}
static int controller_inode_order(const void *a,const void *b){
 return memcmp(&((const struct brc_plan_inode*)a)->key,&((const struct brc_plan_inode*)b)->key,sizeof(struct object_key));
}
static int controller_name_order(const void *a,const void *b){
 return memcmp(&((const struct brc_plan_name*)a)->key,&((const struct brc_plan_name*)b)->key,sizeof(struct name_key));
}
static int controller_manifest_write(struct brc_controller *c,struct brc_generation *p){
 char name[40];if(controller_manifest_name(p->id,name))return -1;
 qsort(p->inodes,p->ni,sizeof(*p->inodes),controller_inode_order);
 qsort(p->names,p->nn,sizeof(*p->names),controller_name_order);
 for(unsigned i=1;i<p->ni;i++)if(!controller_inode_order(&p->inodes[i-1],&p->inodes[i]))return controller_error(EEXIST);
 for(unsigned i=1;i<p->nn;i++)if(!controller_name_order(&p->names[i-1],&p->names[i]))return controller_error(EEXIST);
 int fd=openat(c->dir,name,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
 if(fd<0)return -1;
 uint64_t id=p->id;uint32_t sizes[2]={p->ni,p->nn};
 size_t len=sizeof(id)+sizeof(sizes)+(sizeof(struct object_key)+sizeof(uint32_t))*(size_t)p->ni+
            (sizeof(struct name_key)+sizeof(uint32_t))*(size_t)p->nn;
 unsigned char *data=malloc(len);
 if(!data){close(fd);return controller_error(ENOMEM);}
 unsigned char *cursor=data;
 memcpy(cursor,&id,sizeof(id));cursor+=sizeof(id);
 memcpy(cursor,sizes,sizeof(sizes));cursor+=sizeof(sizes);
 for(unsigned i=0;i<p->ni;i++){
  memcpy(cursor,&p->inodes[i].key,sizeof(p->inodes[i].key));cursor+=sizeof(p->inodes[i].key);
  memcpy(cursor,&p->inodes[i].mask,sizeof(uint32_t));cursor+=sizeof(uint32_t);
 }
 for(unsigned i=0;i<p->nn;i++){
  memcpy(cursor,&p->names[i].key,sizeof(p->names[i].key));cursor+=sizeof(p->names[i].key);
  memcpy(cursor,&p->names[i].mask,sizeof(uint32_t));cursor+=sizeof(uint32_t);
 }
 int rc=controller_full_io(fd,data,len,1);free(data);
 if(!rc)rc=fsync(fd);
 int e=errno;
 if(close(fd)&&!rc)return -1;
 if(rc)return controller_error(e);
 return fsync(c->dir);
}
static int controller_verify_manifest(struct brc_controller *c,uint64_t id,uint32_t ni,uint32_t nn){
 if(ni>BRC_PLAN_INODE_LIMIT||nn>BRC_NAME_LIMIT)return controller_error(EINVAL);
 if(controller_verify(c,id,ni,nn))return -1;
 if(!id)return 0;
 char name[40];if(controller_manifest_name(id,name))return -1;
 int fd=openat(c->dir,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
 if(fd<0)return -1;
 struct stat st;uint64_t recorded=0;uint32_t sizes[2]={0};
 size_t len=sizeof(recorded)+sizeof(sizes)+(sizeof(struct object_key)+sizeof(uint32_t))*(size_t)ni+
            (sizeof(struct name_key)+sizeof(uint32_t))*(size_t)nn;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=0||st.st_nlink!=1||(st.st_mode&077)!=0||st.st_size!=(off_t)len){
  close(fd);return controller_error(ESTALE);
 }
 unsigned char *data=malloc(len);
 if(!data){close(fd);return controller_error(ENOMEM);}
 int rc=controller_full_io(fd,data,len,0);int e=errno;
 if(close(fd)&&!rc){free(data);return -1;}
 if(rc){free(data);return controller_error(e);}
 const unsigned char *cursor=data;
 memcpy(&recorded,cursor,sizeof(recorded));cursor+=sizeof(recorded);
 memcpy(sizes,cursor,sizeof(sizes));cursor+=sizeof(sizes);
 if(recorded!=id||sizes[0]!=ni||sizes[1]!=nn)goto invalid;
 struct object_key prev_i={0};
 struct name_key prev_n={0};
 for(uint32_t i=0;i<ni;i++){
  struct object_key k;uint32_t expected,actual;
  memcpy(&k,cursor,sizeof(k));cursor+=sizeof(k);
  memcpy(&expected,cursor,sizeof(expected));cursor+=sizeof(expected);
  if(k.scope!=id||k.reserved||!k.ino||!expected||expected>63||
     (i&&memcmp(&prev_i,&k,sizeof(k))>=0)||bpf_map_lookup_elem(c->rules,&k,&actual)||actual!=expected)goto invalid;
  prev_i=k;
 }
 for(uint32_t i=0;i<nn;i++){
  struct name_key k;uint32_t expected,actual;
  memcpy(&k,cursor,sizeof(k));cursor+=sizeof(k);
  memcpy(&expected,cursor,sizeof(expected));cursor+=sizeof(expected);
  if(k.parent.scope!=id||k.parent.reserved||!k.parent.ino||!k.name[0]||!memchr(k.name,0,sizeof(k.name))||
     !expected||expected>31||(i&&memcmp(&prev_n,&k,sizeof(k))>=0)||
     bpf_map_lookup_elem(c->names,&k,&actual)||actual!=expected)goto invalid;
  prev_n=k;
 }
 free(data);return 0;
invalid:
 free(data);return controller_error(ESTALE);
}
static int controller_manifest_remove(struct brc_controller *c,uint64_t id){
 if(!id)return 0;
 char name[40];if(controller_manifest_name(id,name))return -1;
 if(unlinkat(c->dir,name,0)&&errno!=ENOENT)return -1;
 return fsync(c->dir);
}
/* A generation can be removed only if no cgroup currently references it. */
static int controller_unreferenced(struct brc_controller *c,uint64_t id){
 uint64_t key=0,next=0,value=0;int have=0;unsigned n=0;
 for(;;){
  if(bpf_map_get_next_key(c->scopes,have?&key:NULL,&next))return errno==ENOENT?0:-1;
  if(++n>32)return controller_error(EOVERFLOW);
  key=next;have=1;
  if(bpf_map_lookup_elem(c->scopes,&key,&value))return -1;
  if(value==id)return controller_error(EBUSY);
 }
}
static int controller_remove(struct brc_controller *c,uint64_t id){
 uint32_t n;
 if(!id)return 0;
 if(controller_unreferenced(c,id))return -1;
 if(controller_keys(c->rules,sizeof(struct object_key),id,1,&n)||
    controller_keys(c->names,sizeof(struct name_key),id,1,&n))return -1;
 return controller_manifest_remove(c,id);
}
/* Recover a controller interruption: if the pointer was not committed,
 * discard only the unused candidate; if it was committed, keep it and
 * discard the previous generation. No new worker is admitted while intent
 * is pending. A mismatch or missing entries leaves admission suspended. */
static int controller_recover(struct brc_controller *c){
 struct brc_intent s;uint64_t current;
 if(controller_read(c,&s)||controller_active(c,&current))return -1;
 if(!s.next){
  if(current!=s.active)return controller_error(ESTALE);
  return controller_verify_manifest(c,current,s.active_i,s.active_n);
 }
 if(current!=s.active&&current!=s.next)return controller_error(ESTALE);
 if(scope_drain(c->scope_dir))return -1;
 if(current==s.next){
  if(controller_verify_manifest(c,s.next,s.next_i,s.next_n)||controller_remove(c,s.active))return -1;
  s.active=s.next;s.active_i=s.next_i;s.active_n=s.next_n;
 }else{
  if(controller_verify_manifest(c,s.active,s.active_i,s.active_n)||controller_remove(c,s.next))return -1;
 }
 s.next=0;s.next_i=s.next_n=0;
 return controller_write(c,&s);
}
static int controller_prepare(struct brc_controller *c,struct brc_generation *p){
 struct brc_intent s;uint64_t current;
 if(!p||!p->id||p->id==UINT64_MAX||p->inserted_i||p->inserted_n||p->seeded)return controller_error(EINVAL);
 if(controller_read(c,&s)||controller_active(c,&current))return -1;
 if(s.next||current!=s.active||p->id==current)return controller_error(ESTALE);
 if(controller_verify_manifest(c,current,s.active_i,s.active_n)||controller_unreferenced(c,p->id)||controller_verify(c,p->id,0,0))return -1;
 s.next=p->id;s.next_i=p->ni;s.next_n=p->nn;
 if(controller_write(c,&s)||controller_manifest_write(c,p))return -1;
 return generation_stage(p,c->rules,c->names);
}
static int controller_publish(struct brc_controller *c,const struct brc_generation *p){
 struct brc_intent s;
 if(controller_read(c,&s))return -1;
 if(!p||!s.next||p->id!=s.next||p->ni!=s.next_i||p->nn!=s.next_n)return controller_error(ESTALE);
 if(controller_verify_manifest(c,s.next,s.next_i,s.next_n)||scope_drain(c->scope_dir))return -1;
 return generation_publish(c->scopes,c->scope_dir,s.active,p);
}
static int controller_admit(struct brc_controller *c,uint64_t expected,pid_t child){
 struct brc_intent s;
 if(controller_read(c,&s))return -1;
 if(s.next||!s.active||s.active!=expected)return controller_error(ESTALE);
 if(controller_verify_manifest(c,s.active,s.active_i,s.active_n)||generation_healthy(c->rules,s.active)){
  int e=errno;if(scope_drain(c->scope_dir))return -1;return controller_error(e);
 }
 return generation_admit(c->scopes,c->scope_dir,expected,child);
}
#endif
