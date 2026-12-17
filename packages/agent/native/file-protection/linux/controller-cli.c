/* SPDX-License-Identifier: MIT
 * Root-local controller entry point for a separately provisioned Linux scope.
 * Never setuid. The trusted supervisor supplies the paths and worker entry
 * point, not a remote tool call. No installer and no LSM attachment here.
 */
#define _GNU_SOURCE
#include <linux/bpf.h>
#include <linux/magic.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <inttypes.h>
#include "worker-launch.h"
extern int bpf_obj_get(const char *);
extern int bpf_obj_get_info_by_fd(int,void *,uint32_t *);
extern int bpf_prog_get_fd_by_id(uint32_t);

static int root_dir(const char *p,long fs_type,int private){
 if(!p||p[0]!='/')return controller_error(EINVAL);
 int fd=open(p,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)return -1;
 struct stat s;struct statfs fs;
 if(fstat(fd,&s)||s.st_uid!=0||(s.st_mode&(private?077:022))||
    (fs_type&&(fstatfs(fd,&fs)||fs.f_type!=fs_type))){
  close(fd);return controller_error(EPERM);
 }
 return fd;
}
static int pin_get(const char *root,const char *name){
 char p[4096];int n=snprintf(p,sizeof(p),"%s/%s",root,name);
 if(n<0||(size_t)n>=sizeof(p))return controller_error(ENAMETOOLONG);
 return bpf_obj_get(p);
}
static int map_check(int fd,const char *name,uint32_t type,uint32_t key,uint32_t value,uint32_t capacity,uint32_t *id){
 struct bpf_map_info info={0};uint32_t len=sizeof(info);
 if(fd<0||bpf_obj_get_info_by_fd(fd,&info,&len))return -1;
 if(info.type!=type||info.key_size!=key||info.value_size!=value||
    info.max_entries!=capacity||strncmp(info.name,name,sizeof(info.name))||!info.id)return controller_error(ESTALE);
 *id=info.id;return 0;
}
/* A missing link or a link attached to unrelated programs/maps is not healthy.
 * Root-only provisioning of the pinned program image is still a prerequisite. */
static int links_check(const char *pins,const uint32_t ids[5]){
 const char *names[]={"brc_file_open","brc_file_permission","brc_file_truncate","brc_inode_create","brc_inode_mkdir",
  "brc_inode_mknod","brc_inode_symlink","brc_inode_unlink","brc_inode_rmdir","brc_inode_rename",
  "brc_inode_link","brc_inode_setattr","brc_mmap_file","brc_file_mprotect"};
 unsigned seen=0;
 for(unsigned i=0;i<sizeof(names)/sizeof(*names);i++){
  char name[32];snprintf(name,sizeof(name),"link%u",i);
  int link=pin_get(pins,name);
  if(link<0)return -1;
  struct bpf_link_info li={0};uint32_t len=sizeof(li);
  int rc=bpf_obj_get_info_by_fd(link,&li,&len);int e=errno;close(link);
  if(rc)return controller_error(e);
  if(li.type!=BPF_LINK_TYPE_TRACING||li.tracing.attach_type!=BPF_LSM_MAC||!li.prog_id)return controller_error(ESTALE);
  int prog=bpf_prog_get_fd_by_id(li.prog_id);if(prog<0)return -1;
  struct bpf_prog_info pi={0};uint32_t map_ids[16]={0};
  pi.nr_map_ids=16;pi.map_ids=(uint64_t)(uintptr_t)map_ids;len=sizeof(pi);
  rc=bpf_obj_get_info_by_fd(prog,&pi,&len);e=errno;close(prog);
  if(rc)return controller_error(e);
  if(pi.type!=BPF_PROG_TYPE_LSM||pi.nr_map_ids!=5)return controller_error(ESTALE);
  unsigned found=0;
  for(unsigned j=0;j<sizeof(names)/sizeof(*names);j++)
   if(!strncmp(pi.name,names[j],BPF_OBJ_NAME_LEN-1))found|=1u<<j;
  if(!found||(found&(found-1))||(seen&found))return controller_error(ESTALE);
  seen|=found;
  for(unsigned j=0;j<5;j++){
   int match=0;for(unsigned k=0;k<5;k++)if(map_ids[k]==ids[j])match=1;
   if(!match)return controller_error(ESTALE);
  }
 }
 return seen==((1u<<14)-1)?0:controller_error(ESTALE);
}
static int parse_id(const char *s,uint64_t *id){
 if(!s||!*s||*s<'1'||*s>'9')return controller_error(EINVAL);
 char *end=NULL;errno=0;unsigned long long n=strtoull(s,&end,10);
 if(errno||!end||*end||!n||n==UINT64_MAX)return controller_error(EINVAL);
 *id=(uint64_t)n;return 0;
}
static int status(struct brc_controller *c,uint64_t expected){
 struct brc_intent s;uint64_t actual;
 if(controller_read(c,&s)||controller_active(c,&actual))return -1;
 if(s.next||!s.active||actual!=s.active||actual!=expected)return controller_error(ESTALE);
 return controller_verify_manifest(c,actual,s.active_i,s.active_n);
}
static int lifetime_lock(int dir){
 int fd=openat(dir,"run.lock",O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600);
 if(fd<0)return -1;
 struct stat s;
 if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=0||s.st_nlink!=1||(s.st_mode&077)){
  close(fd);return controller_error(EPERM);
 }
 if(flock(fd,LOCK_EX|LOCK_NB)){int e=errno;close(fd);return controller_error(e);}
 return fd;
}
static int reopen(struct brc_controller *c,int state,int scope,int scopes,int rules,int names){
 const struct timespec delay={.tv_nsec=10000000};
 for(unsigned i=0;i<500;i++){
  if(!controller_open(c,state,scope,scopes,rules,names))return 0;
  if(errno!=EWOULDBLOCK)return -1;
  nanosleep(&delay,NULL);
 }
 return controller_error(ETIMEDOUT);
}
int main(int argc,char **argv){
 if(getuid()!=0||geteuid()!=0||argc<5){fprintf(stderr,"root-local controller only\n");return 2;}
 const char *op=argv[1],*pins=argv[2];
 int state=-1,scope=-1,pin_dir=-1,scopes=-1,rules=-1,names=-1,ac=-1,ae=-1,runlock=-1,held=0,result=2;
 struct brc_controller c={0};struct brc_generation plan={0};
 pin_dir=root_dir(pins,BPF_FS_MAGIC,1);
 state=root_dir(argv[3],0,1);
 scope=root_dir(argv[4],CGROUP2_SUPER_MAGIC,0);
 if(pin_dir<0||state<0||scope<0)goto done;
 scopes=pin_get(pins,"scopes");rules=pin_get(pins,"rules");names=pin_get(pins,"names");
 ac=pin_get(pins,"audit_counts");ae=pin_get(pins,"audit_events");
 uint32_t ids[5];
 if(map_check(scopes,"scopes",BPF_MAP_TYPE_HASH,sizeof(uint64_t),sizeof(uint64_t),32,&ids[0])||
    map_check(rules,"rules",BPF_MAP_TYPE_HASH,sizeof(struct object_key),sizeof(uint32_t),BRC_INODE_MAP_LIMIT,&ids[1])||
    map_check(names,"names",BPF_MAP_TYPE_HASH,sizeof(struct name_key),sizeof(uint32_t),BRC_NAME_LIMIT,&ids[2])||
    map_check(ac,"audit_counts",BPF_MAP_TYPE_ARRAY,4,8,7,&ids[3])||
    map_check(ae,"audit_events",BPF_MAP_TYPE_RINGBUF,0,0,65536,&ids[4])||
    links_check(pins,ids))goto done;
 if(!strcmp(op,"run")){runlock=lifetime_lock(state);if(runlock<0)goto done;}
 if(controller_open(&c,state,scope,scopes,rules,names))goto done;
 held=1;uint64_t id=0;
 if(!strcmp(op,"drain")&&argc==5){
  if(scope_drain(scope))goto done;
 }else if(!strcmp(op,"recover")&&argc==5){
  if(scope_drain(scope)||controller_recover(&c))goto done;
 }else if(!strcmp(op,"apply")&&argc==7){
  if(parse_id(argv[5],&id)||controller_recover(&c)||generation_read(argv[6],id,&plan)||
     controller_prepare(&c,&plan)||controller_publish(&c,&plan)||controller_recover(&c)||status(&c,id))goto done;
 }else if(!strcmp(op,"status")&&argc==6){
  if(parse_id(argv[5],&id)||status(&c,id))goto done;
 }else if(!strcmp(op,"remove")&&argc==6){
  // Explicit removal of this exclusively provisioned scope, after its workers
  // have stopped. State stays unavailable until a new generation is applied.
  if(parse_id(argv[5],&id)||status(&c,id)||scope_drain(scope)||bpf_map_delete_elem(scopes,&c.scope)||
     controller_remove(&c,id)||unlinkat(state,"state",0)||fsync(state))goto done;
 }else if(!strcmp(op,"run")&&argc==11){
  uint64_t uid,gid;
  if(parse_id(argv[5],&id)||parse_id(argv[6],&uid)||parse_id(argv[7],&gid)||
     uid>=UINT32_MAX||gid>=UINT32_MAX||argv[8][0]!='/'||argv[9][0]!='/'||argv[10][0]!='/'||
     status(&c,id)||scope_populated(scope)!=0)goto done;
  char *args[]={argv[8],argv[10],NULL};
  char home[4096];int n=snprintf(home,sizeof(home),"HOME=%s",argv[9]);
  if(n<0||(size_t)n>=sizeof(home)){errno=EINVAL;goto done;}
  char *env[]={"PATH=/usr/bin:/bin","LC_ALL=C","BRC_PLUGINS=none",home,NULL};
  struct brc_worker_spec spec={argv[8],argv[9],args,env,(uid_t)uid,(gid_t)gid,0,1,2};
  pid_t child;int st;
  if(worker_launch(&c,id,&spec,&child))goto done;
  controller_close(&c);held=0;
  pid_t waited;do{waited=waitpid(child,&st,0);}while(waited<0&&errno==EINTR);
  if(waited!=child||reopen(&c,state,scope,scopes,rules,names))goto done;
  held=1;
  // run.lock prevents another same-generation launch while cleaning up.
  if(scope_drain(scope))goto done;
  result=WIFEXITED(st)?WEXITSTATUS(st):128+WTERMSIG(st);
  goto done;
 }else{errno=EINVAL;goto done;}
 result=0;
done:
 if(result==2)fprintf(stderr,"controller %s failed: %s\n",op,strerror(errno));
 if(held)controller_close(&c);
 generation_free(&plan);
 int fds[]={runlock,ac,ae,names,rules,scopes,scope,state,pin_dir};
 for(unsigned i=0;i<sizeof(fds)/sizeof(*fds);i++)if(fds[i]>=0)close(fds[i]);
 return result;
}
