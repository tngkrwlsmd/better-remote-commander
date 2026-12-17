/* SPDX-License-Identifier: MIT
 * Bounded policy staging and generation publication. The caller must be the
 * exclusive trusted owner of the cgroup, and serialize admission, publication
 * and recovery. This component does not install an LSM on its host.
 */
#ifndef BRC_POLICY_GENERATION_H
#define BRC_POLICY_GENERATION_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "scope-lifecycle.h"
extern int bpf_map_update_elem(int,const void *,const void *,uint64_t);
extern int bpf_map_lookup_elem(int,const void *,void *);
extern int bpf_map_delete_elem(int,const void *);
struct object_key {uint64_t scope;uint32_t dev,reserved;uint64_t ino;};
struct name_key {struct object_key parent;char name[256];};
#define BRC_INODE_MAP_LIMIT 262144u
#define BRC_PLAN_INODE_LIMIT 120000u
#define BRC_NAME_LIMIT 8192u
struct brc_plan_inode {struct object_key key;uint32_t mask;};
struct brc_plan_name {struct name_key key;uint32_t mask;};
struct brc_generation {
 uint64_t id;
 struct brc_plan_inode *inodes;
 struct brc_plan_name *names;
 unsigned ni,nn,inserted_i,inserted_n,seeded;
};
/* reserved=0 is the exact compiled manifest; reserved=0x100|right is
 * an observed sticky file identity/right; reserved=2 is the preallocated generation health
 * word. The worker fails closed when that word is missing or nonzero. */
static inline struct object_key generation_health_key(uint64_t id){
 return (struct object_key){.scope=id,.reserved=2};
}
static inline int generation_seed(int rules,uint64_t id){
 struct object_key key=generation_health_key(id);uint32_t healthy=0;
 return bpf_map_update_elem(rules,&key,&healthy,1);
}
static inline int generation_healthy(int rules,uint64_t id){
 struct object_key key=generation_health_key(id);uint32_t flags=0;
 if(bpf_map_lookup_elem(rules,&key,&flags)||flags){errno=ESTALE;return -1;}
 return 0;
}
static void generation_free(struct brc_generation *p){
 free(p->inodes);free(p->names);memset(p,0,sizeof(*p));
}
static int hex_digit(unsigned char c){
 if(c>='0'&&c<='9')return c-'0';
 if(c>='a'&&c<='f')return c-'a'+10;
 return -1;
}
/* Parse complete bounded plans before touching kernel maps. An empty plan is
 * one newline, representing a fully permissive selected worker scope. */
static int generation_read(const char *file,uint64_t id,struct brc_generation *p){
 if(!file||!p||!id||id==UINT64_MAX){errno=EINVAL;return -1;}
 memset(p,0,sizeof(*p));p->id=id;
 p->inodes=calloc(BRC_PLAN_INODE_LIMIT,sizeof(*p->inodes));
 p->names=calloc(BRC_NAME_LIMIT,sizeof(*p->names));
 if(!p->inodes||!p->names){generation_free(p);errno=ENOMEM;return -1;}
 FILE *f=fopen(file,"r");
 if(!f){int e=errno;generation_free(p);errno=e;return -1;}
 char line[640],hex[511];unsigned int dev,mask;unsigned long long ino;int empty=0;
 while(fgets(line,sizeof(line),f)){
  int n=0;
  if(!strcmp(line,"\n")&&!p->ni&&!p->nn&&!empty){empty=1;continue;}
  if(empty)goto invalid;
  if(line[0]=='I'){
   if(sscanf(line,"I %u %llu %u%n",&dev,&ino,&mask,&n)!=3||strcmp(line+n,"\n")||!mask||mask>63||!ino||p->ni>=BRC_PLAN_INODE_LIMIT)goto invalid;
   struct brc_plan_inode *x=&p->inodes[p->ni++];
   x->key=(struct object_key){.scope=id,.dev=dev,.ino=ino};x->mask=mask;
  }else if(line[0]=='N'){
   if(sscanf(line,"N %u %llu %u %510s%n",&dev,&ino,&mask,hex,&n)!=4||strcmp(line+n,"\n")||!mask||mask>31||!ino||p->nn>=BRC_NAME_LIMIT)goto invalid;
   size_t len=strlen(hex);if(!len||(len&1)||len>510)goto invalid;
   struct brc_plan_name *x=&p->names[p->nn++];
   x->key.parent=(struct object_key){.scope=id,.dev=dev,.ino=ino};x->mask=mask;
   for(size_t i=0;i<len;i+=2){
    int a=hex_digit(hex[i]),b=hex_digit(hex[i+1]);
    if(a<0||b<0)goto invalid;
    unsigned byte=(unsigned)((a<<4)|b);if(!byte||byte=='/')goto invalid;
    x->key.name[i/2]=(char)byte;
   }
  }else goto invalid;
 }
 if(ferror(f)||(!empty&&!p->ni&&!p->nn))goto invalid;
 fclose(f);return 0;
invalid:
 fclose(f);generation_free(p);errno=EINVAL;return -1;
}
/* Only remove keys successfully inserted by this staged generation. Never
 * delete a conflicting preexisting key. Errors are returned, not hidden. */
static int generation_remove(struct brc_generation *p,int rules,int names){
 int first=0;
 for(unsigned i=0;i<p->inserted_i;i++)
  if(bpf_map_delete_elem(rules,&p->inodes[i].key)&&errno!=ENOENT&&!first)first=errno;
 for(unsigned i=0;i<p->inserted_n;i++)
  if(bpf_map_delete_elem(names,&p->names[i].key)&&errno!=ENOENT&&!first)first=errno;
 if(p->seeded){
  struct object_key key=generation_health_key(p->id);
  if(bpf_map_delete_elem(rules,&key)&&errno!=ENOENT&&!first)first=errno;
 }
 if(first){errno=first;return -1;}
 p->inserted_i=p->inserted_n=p->seeded=0;return 0;
}
static int generation_stage(struct brc_generation *p,int rules,int names){
 if(!p||!p->id||p->inserted_i||p->inserted_n||p->seeded){errno=EINVAL;return -1;}
 if(generation_seed(rules,p->id))return -1;
 p->seeded=1;
 for(unsigned i=0;i<p->ni;i++){
  if(bpf_map_update_elem(rules,&p->inodes[i].key,&p->inodes[i].mask,1))goto failed;
  p->inserted_i++;
 }
 for(unsigned i=0;i<p->nn;i++){
  if(bpf_map_update_elem(names,&p->names[i].key,&p->names[i].mask,1))goto failed;
  p->inserted_n++;
 }
 return 0;
failed:{
 int e=errno;
 if(generation_remove(p,rules,names))return -1;
 errno=e;return -1;
 }
}
/* Publication is a single BPF map update, only after the complete candidate
 * is staged and all old processes/mappings have exited. Admission must not
 * run concurrently with this call. A failed publish keeps the previous
 * pointer and candidate cleanup remains the caller's responsibility. */
static int generation_publish(int scopes,int dir,uint64_t expected,const struct brc_generation *p){
 if(!p||!p->id||p->id==UINT64_MAX||p->id==expected||!p->seeded||p->inserted_i!=p->ni||p->inserted_n!=p->nn){errno=EINVAL;return -1;}
 struct stat st;if(fstat(dir,&st)||!S_ISDIR(st.st_mode)){errno=EINVAL;return -1;}
 uint64_t scope=st.st_ino,actual=0;
 int populated=scope_populated(dir);
 if(populated<0)return -1;
 if(populated){errno=EBUSY;return -1;}
 int found=bpf_map_lookup_elem(scopes,&scope,&actual)==0;
 if(!found&&errno!=ENOENT)return -1;
 if((found&&actual!=expected)||(!found&&expected)){errno=ESTALE;return -1;}
 return bpf_map_update_elem(scopes,&scope,&p->id,found?2:1);
}
static int generation_admit(int scopes,int dir,uint64_t expected,pid_t child){
 struct stat st;if(fstat(dir,&st)||!S_ISDIR(st.st_mode)){errno=EINVAL;return -1;}
 uint64_t scope=st.st_ino,active=0;
 if(!expected||bpf_map_lookup_elem(scopes,&scope,&active)||active!=expected){errno=ESTALE;return -1;}
 return scope_admit(dir,child);
}
#endif
