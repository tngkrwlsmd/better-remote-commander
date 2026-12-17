/* SPDX-License-Identifier: MIT
 * Root-local controller entry point for a separately provisioned Linux scope.
 * Never setuid. The trusted supervisor supplies the paths and worker entry
 * point, not a remote tool call. Provisioning requires a separately allocated,
 * empty bpffs directory and dedicated cgroup. Never modifies boot settings.
 */
#define _GNU_SOURCE
#include <linux/bpf.h>
#include <linux/magic.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <inttypes.h>
#include <dirent.h>
#include <linux/openat2.h>
#include "worker-launch.h"
#include "audit-journal.h"
#include "access-audit.h"
extern int bpf_obj_get(const char *);
extern int bpf_obj_get_info_by_fd(int,void *,uint32_t *);
extern int bpf_prog_get_fd_by_id(uint32_t);
struct bpf_object;struct bpf_program;struct bpf_link;
extern struct bpf_object *bpf_object__open_file(const char *,const void *);
extern long libbpf_get_error(const void *);
extern int bpf_object__load(struct bpf_object *);
extern struct bpf_program *bpf_object__next_program(const struct bpf_object *,struct bpf_program *);
extern struct bpf_link *bpf_program__attach_lsm(const struct bpf_program *);
extern int bpf_object__find_map_fd_by_name(const struct bpf_object *,const char *);
extern int bpf_link__pin(struct bpf_link *,const char *);
extern int bpf_obj_pin(int,const char *);
extern int bpf_link__destroy(struct bpf_link *);
extern void bpf_object__close(struct bpf_object *);
#define BRC_LINK_COUNT 15

static int root_dir(const char *p,long fs_type,int private){
 if(!p||p[0]!='/')return controller_error(EINVAL);
 struct open_how how={.flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC,
  .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
 int fd=(int)syscall(SYS_openat2,AT_FDCWD,p,&how,sizeof(how));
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
static int links_check(const char *pins,const uint32_t ids[7],int held_links[BRC_LINK_COUNT]){
 const char *names[]={"brc_file_open","brc_file_receive","brc_file_permission","brc_file_truncate","brc_inode_create","brc_inode_mkdir",
  "brc_inode_mknod","brc_inode_symlink","brc_inode_unlink","brc_inode_rmdir","brc_inode_rename",
  "brc_inode_link","brc_inode_setattr","brc_mmap_file","brc_file_mprotect"};
 unsigned seen=0;
 for(unsigned i=0;i<sizeof(names)/sizeof(*names);i++){
  char name[32];snprintf(name,sizeof(name),"link%u",i);
  int link=pin_get(pins,name);
  if(link<0)return -1;
  struct bpf_link_info li={0};uint32_t len=sizeof(li);
  held_links[i]=link;
  int rc=bpf_obj_get_info_by_fd(link,&li,&len);int e=errno;
  if(rc)return controller_error(e);
  if(li.type!=BPF_LINK_TYPE_TRACING||li.tracing.attach_type!=BPF_LSM_MAC||!li.prog_id)return controller_error(ESTALE);
  int prog=bpf_prog_get_fd_by_id(li.prog_id);if(prog<0)return -1;
  struct bpf_prog_info pi={0};uint32_t map_ids[16]={0};
  pi.nr_map_ids=16;pi.map_ids=(uint64_t)(uintptr_t)map_ids;len=sizeof(pi);
  rc=bpf_obj_get_info_by_fd(prog,&pi,&len);e=errno;close(prog);
  if(rc)return controller_error(e);
  if(pi.type!=BPF_PROG_TYPE_LSM||pi.nr_map_ids!=7)return controller_error(ESTALE);
  unsigned found=0;
  for(unsigned j=0;j<sizeof(names)/sizeof(*names);j++)
   if(!strncmp(pi.name,names[j],BPF_OBJ_NAME_LEN-1))found|=1u<<j;
  if(!found||(found&(found-1))||(seen&found))return controller_error(ESTALE);
  seen|=found;
  for(unsigned j=0;j<7;j++){
   int match=0;for(unsigned k=0;k<7;k++)if(map_ids[k]==ids[j])match=1;
   if(!match)return controller_error(ESTALE);
  }
 }
 return seen==((1u<<BRC_LINK_COUNT)-1)?0:controller_error(ESTALE);
}
static int empty_directory(int dir,int state){
 int fd=openat(dir,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 if(fd<0)return -1;
 DIR *d=fdopendir(fd);if(!d){close(fd);return -1;}
 struct dirent *e;int rc=0;
 errno=0;
 while((e=readdir(d))){
  if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  if(state&&(!strcmp(e->d_name,"lock")||!strcmp(e->d_name,"run.lock")))continue;
  if(state&&audit_name(e->d_name)){
   if(audit_validate(dir,e->d_name,0)){rc=errno;break;}
   errno=0;continue;
  }
  rc=EBUSY;break;
 }
 if(!rc)rc=errno;
 closedir(d);return rc?controller_error(rc):0;
}
static int empty_map(int fd,void *key){
 if(!bpf_map_get_next_key(fd,NULL,key))return controller_error(EBUSY);
 return errno==ENOENT?0:-1;
}
static int pin_path(char out[4096],const char *root,const char *name){
 int n=snprintf(out,4096,"%s/%s",root,name);
 return n>0&&n<4096?0:controller_error(ENAMETOOLONG);
}
/* Only a trusted local caller may provision a new engine. No existing
 * pin or state is overwritten. On partial failure, remove only pins
 * created by this invocation. A crash leaves a nonempty directory
 * which is rejected on restart rather than adopted as a valid engine. */
static int provision(const char *pins,int pin_dir,int state,int scope,const char *image){
 if(empty_directory(pin_dir,0)||empty_directory(state,1))return -1;
 int populated=scope_populated(scope);
 if(populated!=0)return populated<0?-1:controller_error(EBUSY);
 struct stat st;
 if(!image||image[0]!='/'||lstat(image,&st)||!S_ISREG(st.st_mode)||st.st_uid!=0||(st.st_mode&022)||st.st_nlink!=1)
  return controller_error(EPERM);
 struct bpf_object *obj=bpf_object__open_file(image,NULL);
 if(!obj||libbpf_get_error(obj))return controller_error(EINVAL);
 struct bpf_link *links[BRC_LINK_COUNT]={0};
 const char *map_names[]={"scopes","rules","names","audit_counts","audit_events","events","losses"};
 const uint32_t types[]={BPF_MAP_TYPE_HASH,BPF_MAP_TYPE_HASH,BPF_MAP_TYPE_HASH,BPF_MAP_TYPE_ARRAY,BPF_MAP_TYPE_RINGBUF,BPF_MAP_TYPE_RINGBUF,BPF_MAP_TYPE_ARRAY};
 const uint32_t key_sizes[]={sizeof(uint64_t),sizeof(struct object_key),sizeof(struct name_key),4,0,0,4};
 const uint32_t val_sizes[]={sizeof(uint64_t),sizeof(uint32_t),sizeof(uint32_t),8,0,0,8};
 const uint32_t capacities[]={32,BRC_INODE_MAP_LIMIT,BRC_NAME_LIMIT,7,65536,BRC_ACCESS_RING_SIZE,1};
 uint32_t ids[7]={0};int maps[7]={-1,-1,-1,-1,-1,-1,-1},verified[BRC_LINK_COUNT];
 for(unsigned i=0;i<BRC_LINK_COUNT;i++)verified[i]=-1;
 unsigned linked=0,pinned_links=0,pinned_maps=0;int rc=-1;
 char p[4096],name[32];
 if(bpf_object__load(obj))goto done;
 for(unsigned i=0;i<7;i++){
  maps[i]=bpf_object__find_map_fd_by_name(obj,map_names[i]);
  if(map_check(maps[i],map_names[i],types[i],key_sizes[i],val_sizes[i],capacities[i],&ids[i]))goto done;
 }
 struct bpf_program *prog=NULL;
 while((prog=bpf_object__next_program(obj,prog))){
  if(linked>=BRC_LINK_COUNT){errno=EINVAL;goto done;}
  struct bpf_link *l=bpf_program__attach_lsm(prog);
  if(!l||libbpf_get_error(l))goto done;
  links[linked++]=l;
 }
 if(linked!=BRC_LINK_COUNT){errno=EINVAL;goto done;}
 for(unsigned i=0;i<7;i++){
  if(pin_path(p,pins,map_names[i])||bpf_obj_pin(maps[i],p))goto done;
  pinned_maps++;
 }
 for(unsigned i=0;i<linked;i++){
  snprintf(name,sizeof(name),"link%u",i);
  if(pin_path(p,pins,name)||bpf_link__pin(links[i],p))goto done;
  pinned_links++;
 }
 if(links_check(pins,ids,verified))goto done;
 rc=0;
done:{
 int e=errno?errno:EIO;
 for(unsigned i=0;i<BRC_LINK_COUNT;i++)if(verified[i]>=0)close(verified[i]);
 if(rc){
  for(unsigned i=0;i<pinned_links;i++){snprintf(name,sizeof(name),"link%u",i);if(unlinkat(pin_dir,name,0))e=errno;}
  for(unsigned i=0;i<pinned_maps;i++)if(unlinkat(pin_dir,map_names[i],0))e=errno;
 }
 for(unsigned i=0;i<linked;i++)bpf_link__destroy(links[i]);
 bpf_object__close(obj);errno=e;return rc;
 }
}
/* Only retire an empty, verified engine. All known link handles remain
 * open during unlink, so a partially failed unlink cannot prematurely
 * detach links during this operation. Unexpected pins are not deleted. */
static int retire(int pins,int state,int scope,int scopes,int rules,int names){
 int populated=scope_populated(scope);
 if(populated!=0)return populated<0?-1:controller_error(EBUSY);
 uint64_t k;struct object_key i;struct name_key n;
 if(empty_directory(state,1)||empty_map(scopes,&k)||empty_map(rules,&i)||empty_map(names,&n))return -1;
 // Count the expected pins and reject any unknown entries before changing state.
 int fd=openat(pins,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)return -1;
 DIR *d=fdopendir(fd);if(!d){close(fd);return -1;}
 unsigned count=0;struct dirent *entry;int invalid=0;
 errno=0;
 while((entry=readdir(d))){
  const char *s=entry->d_name;
  if(!strcmp(s,".")||!strcmp(s,".."))continue;
  int known=!strcmp(s,"scopes")||!strcmp(s,"rules")||!strcmp(s,"names")||!strcmp(s,"audit_counts")||!strcmp(s,"audit_events")||!strcmp(s,"events")||!strcmp(s,"losses");
  for(unsigned j=0;j<BRC_LINK_COUNT;j++){
   char name[32];snprintf(name,sizeof(name),"link%u",j);
   if(!strcmp(s,name))known=1;
  }
  if(!known){invalid=1;break;}count++;
 }
 if(errno)invalid=1;
 closedir(d);
 if(invalid||count!=BRC_LINK_COUNT+7)return controller_error(ESTALE);
 for(unsigned j=0;j<BRC_LINK_COUNT;j++){
  char name[32];snprintf(name,sizeof(name),"link%u",j);
  if(unlinkat(pins,name,0))return -1;
 }
 if(unlinkat(pins,"scopes",0)||unlinkat(pins,"rules",0)||unlinkat(pins,"names",0)||unlinkat(pins,"audit_counts",0)||unlinkat(pins,"audit_events",0)||unlinkat(pins,"events",0)||unlinkat(pins,"losses",0))return -1;
 return empty_directory(pins,0);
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
 if(controller_verify_manifest(c,actual,s.active_i,s.active_n)){
  int e=errno;
  if(scope_drain(c->scope_dir))return -1;
  return controller_error(e);
 }
 return 0;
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
/* Empty cgroup does not imply the old supervisor released run.lock or
 * flushed its audit. Wait without holding the transaction lock, which
 * that supervisor needs during finalization. Keep the acquired lifetime
 * lock until the drain response is committed. */
static int wait_lifetime_lock(int state){
 const struct timespec delay={.tv_nsec=20000000};
 struct timespec start,now;
 if(clock_gettime(CLOCK_MONOTONIC,&start))return -1;
 for(;;){
  int fd=lifetime_lock(state);
  if(fd>=0)return fd;
  if(errno!=EWOULDBLOCK&&errno!=EAGAIN)return -1;
  if(clock_gettime(CLOCK_MONOTONIC,&now))return -1;
  if(now.tv_sec-start.tv_sec>=30)return controller_error(ETIMEDOUT);
  nanosleep(&delay,NULL);
 }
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
/* Revalidate the exact pinned objects, not just their names. The original
 * references stay alive until the entire managed scope is empty. */
static int verify_pins(const char *pins,const uint32_t ids[7],int original[BRC_LINK_COUNT]){
 const char *maps[]={"scopes","rules","names","audit_counts","audit_events","events","losses"};
 const uint32_t types[]={BPF_MAP_TYPE_HASH,BPF_MAP_TYPE_HASH,BPF_MAP_TYPE_HASH,BPF_MAP_TYPE_ARRAY,BPF_MAP_TYPE_RINGBUF,BPF_MAP_TYPE_RINGBUF,BPF_MAP_TYPE_ARRAY};
 const uint32_t key[]={sizeof(uint64_t),sizeof(struct object_key),sizeof(struct name_key),4,0,0,4};
 const uint32_t val[]={sizeof(uint64_t),sizeof(uint32_t),sizeof(uint32_t),8,0,0,8};
 const uint32_t limit[]={32,BRC_INODE_MAP_LIMIT,BRC_NAME_LIMIT,7,65536,BRC_ACCESS_RING_SIZE,1};
 for(unsigned i=0;i<7;i++){
  int fd=pin_get(pins,maps[i]);uint32_t id=0;
  int rc=map_check(fd,maps[i],types[i],key[i],val[i],limit[i],&id),e=errno;
  if(fd>=0)close(fd);
  if(rc)return controller_error(e);
  if(id!=ids[i])return controller_error(ESTALE);
 }
 int current[BRC_LINK_COUNT];for(unsigned i=0;i<BRC_LINK_COUNT;i++)current[i]=-1;
 int rc=links_check(pins,ids,current),e=errno;
 if(!rc)for(unsigned i=0;i<BRC_LINK_COUNT;i++){
  struct bpf_link_info a={0},b={0};uint32_t alen=sizeof(a),blen=sizeof(b);
  if(bpf_obj_get_info_by_fd(original[i],&a,&alen)||bpf_obj_get_info_by_fd(current[i],&b,&blen)){
   rc=-1;e=errno;break;
  }
  if(a.id!=b.id){rc=-1;e=ESTALE;break;}
 }
 for(unsigned i=0;i<BRC_LINK_COUNT;i++)if(current[i]>=0)close(current[i]);
 return rc?controller_error(e):0;
}
static volatile sig_atomic_t stopping;
static void stop_signal(int signo){(void)signo;stopping=1;}
/* One supervisor owns run.lock for the whole worker lifetime. No external
 * caller is needed to notice missing pins or policy manifest corruption.
 * The health check is periodic, not a claim of instantaneous revocation. */
static int supervise_worker(struct brc_controller *c,int state,int scope,int scopes,int rules,int names,
 const char *pins,const uint32_t ids[7],int links[BRC_LINK_COUNT],uint64_t id,pid_t child,int *st,struct access_collector *audit){
 const struct timespec pause={.tv_nsec=100000000};
 unsigned ticks=0;
 for(;;){
  if(access_collect(audit))return -1;
  pid_t w=waitpid(child,st,WNOHANG);
  if(w==child)return 0;
  if(w<0&&errno!=EINTR)return -1;
  if(stopping)return controller_error(ECANCELED);
  if(++ticks>=20){
   ticks=0;
   if(reopen(c,state,scope,scopes,rules,names))return -1;
   int rc=verify_pins(pins,ids,links);
   if(!rc)rc=status(c,id);
   int e=errno;controller_close(c);
   if(rc)return controller_error(e);
  }
  nanosleep(&pause,NULL);
 }
}
int main(int argc,char **argv){
 if(getuid()!=0||geteuid()!=0||argc<5){fprintf(stderr,"root-local controller only\n");return 2;}
 const char *op=argv[1],*pins=argv[2];
 int state=-1,scope=-1,pin_dir=-1,scopes=-1,rules=-1,names=-1,ac=-1,ae=-1,events=-1,losses=-1,runlock=-1,held=0,result=2;
 struct access_collector access_audit={.lock=-1};
 uint64_t id=0;
 int audited=0;
 struct brc_controller c={0};struct brc_generation plan={0};
 int held_links[BRC_LINK_COUNT];for(unsigned i=0;i<BRC_LINK_COUNT;i++)held_links[i]=-1;
 pin_dir=root_dir(pins,BPF_FS_MAGIC,1);
 state=root_dir(argv[3],0,1);
 scope=root_dir(argv[4],CGROUP2_SUPER_MAGIC,0);
 if(state<0||scope<0)goto done;
 // Safety operations remain available if the audit storage has failed.
 if(audit_op(op)&&strcmp(op,"status")){
  if(argc>=6&&(!strcmp(op,"apply")||!strcmp(op,"remove")||!strcmp(op,"run"))){
   uint64_t candidate=0;if(!parse_id(argv[5],&candidate))id=candidate;
  }
  if(audit_append(state,op,"start",id,0,0)){
   if(strcmp(op,"drain")&&strcmp(op,"recover"))goto done;
   fprintf(stderr,"audit unavailable; safety operation continues\n");
  }else audited=1;
 }
 // Drain is a safety operation and must not require healthy kernel pins.
 if(!strcmp(op,"drain")&&argc==5){
  if(reopen(&c,state,scope,-1,-1,-1))goto done;
  held=1;if(scope_drain(scope))goto done;
  controller_close(&c);held=0;
  runlock=wait_lifetime_lock(state);if(runlock<0)goto done;
  if(reopen(&c,state,scope,-1,-1,-1))goto done;
  held=1;
  if(scope_populated(scope)!=0){errno=EBUSY;goto done;}
  result=0;goto done;
 }
 if(pin_dir<0)goto done;
 if(!strcmp(op,"run")){runlock=lifetime_lock(state);if(runlock<0)goto done;}
 if(reopen(&c,state,scope,-1,-1,-1))goto done;
 held=1;
 if(!strcmp(op,"provision")&&argc==6){
  if(provision(pins,pin_dir,state,scope,argv[5]))goto done;
  result=0;goto done;
 }
 scopes=pin_get(pins,"scopes");rules=pin_get(pins,"rules");names=pin_get(pins,"names");
 c.scopes=scopes;c.rules=rules;c.names=names;
 ac=pin_get(pins,"audit_counts");ae=pin_get(pins,"audit_events");
 events=pin_get(pins,"events");losses=pin_get(pins,"losses");
 uint32_t ids[7];
 if(map_check(scopes,"scopes",BPF_MAP_TYPE_HASH,sizeof(uint64_t),sizeof(uint64_t),32,&ids[0])||
    map_check(rules,"rules",BPF_MAP_TYPE_HASH,sizeof(struct object_key),sizeof(uint32_t),BRC_INODE_MAP_LIMIT,&ids[1])||
    map_check(names,"names",BPF_MAP_TYPE_HASH,sizeof(struct name_key),sizeof(uint32_t),BRC_NAME_LIMIT,&ids[2])||
    map_check(ac,"audit_counts",BPF_MAP_TYPE_ARRAY,4,8,7,&ids[3])||
    map_check(ae,"audit_events",BPF_MAP_TYPE_RINGBUF,0,0,65536,&ids[4])||
    map_check(events,"events",BPF_MAP_TYPE_RINGBUF,0,0,BRC_ACCESS_RING_SIZE,&ids[5])||
    map_check(losses,"losses",BPF_MAP_TYPE_ARRAY,4,8,1,&ids[6])||
    links_check(pins,ids,held_links)){
  int e=errno;if(scope_drain(scope))goto done;errno=e;goto done;
 }
 if(!strcmp(op,"retire")&&argc==5){
  if(retire(pin_dir,state,scope,scopes,rules,names))goto done;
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
     uid>=UINT32_MAX||gid>=UINT32_MAX||argv[8][0]!='/'||argv[9][0]!='/'||argv[10][0]!='/'){errno=EINVAL;goto done;}
  if(status(&c,id))goto done;
  int populated=scope_populated(scope);
  if(populated!=0){if(populated>0)errno=EBUSY;goto done;}
  char *args[]={argv[8],argv[10],NULL};
  char home[4096];int n=snprintf(home,sizeof(home),"HOME=%s",argv[9]);
  if(n<0||(size_t)n>=sizeof(home)){errno=EINVAL;goto done;}
  char *env[]={"PATH=/usr/bin:/bin","LC_ALL=C","BRC_PLUGINS=none",home,NULL};
  struct brc_worker_spec spec={argv[8],argv[9],args,env,(uid_t)uid,(gid_t)gid,0,1,2};
  pid_t child;int st;
  struct sigaction sa={0};sa.sa_handler=stop_signal;sigemptyset(&sa.sa_mask);
  if(sigaction(SIGTERM,&sa,NULL)||sigaction(SIGINT,&sa,NULL))goto done;
  if(access_init(&access_audit,state,events,losses)||worker_launch(&c,id,&spec,&child))goto done;
  controller_close(&c);held=0;
  int monitored;
  if(audit_append(state,op,"admitted",id,0,0))monitored=-1;
  else monitored=supervise_worker(&c,state,scope,scopes,rules,names,pins,ids,held_links,id,child,&st,&access_audit);
  int health_errno=errno;
  // run.lock prevents another launch while draining, even if the
  // transaction lock is broken. Retain the link FDs during cleanup.
  if(!reopen(&c,state,scope,scopes,rules,names))held=1;
  int drained=scope_drain(scope),drain_errno=errno;
  if(!drained&&access_collect(&access_audit)){drained=-1;drain_errno=errno;}
  if(monitored){
   if(drained)kill(child,SIGKILL);
   while(waitpid(child,&st,0)<0&&errno==EINTR){}
   (void)audit_append(state,op,"health-failure",id,2,health_errno);
   fprintf(stderr,"worker health supervision failed: %s\n",strerror(health_errno));
   errno=drained?drain_errno:health_errno;goto done;
  }
  if(drained){errno=drain_errno;goto done;}
  result=WIFEXITED(st)?WEXITSTATUS(st):128+WTERMSIG(st);
  goto done;
 }else{errno=EINVAL;goto done;}
 result=0;
done:;
 int operation_errno=result==2?errno:0;
 if(state>=0&&audit_op(op)&&(audited||result==2||!strcmp(op,"drain")||!strcmp(op,"recover"))){
  if(audit_append(state,op,"end",id,result,operation_errno)){
   fprintf(stderr,"control audit record failed: %s\n",strerror(errno));
   if(result==0&&strcmp(op,"drain")&&strcmp(op,"recover")){result=2;operation_errno=EIO;}
  }
 }
 errno=operation_errno;
 if(result==2)fprintf(stderr,"controller %s failed: %s\n",op,strerror(errno));
 if(held)controller_close(&c);
 generation_free(&plan);
 // A running supervisor keeps kernel link references until its worker and
 // all descendants have drained, even if a pin is accidentally removed.
 for(unsigned i=0;i<BRC_LINK_COUNT;i++)if(held_links[i]>=0)close(held_links[i]);
 access_close(&access_audit);
 int fds[]={runlock,events,losses,ac,ae,names,rules,scopes,scope,state,pin_dir};
 for(unsigned i=0;i<sizeof(fds)/sizeof(*fds);i++)if(fds[i]>=0)close(fds[i]);
 return result;
}
