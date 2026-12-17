/* Isolated VM harness, never executed on the host. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <grp.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/reboot.h>
#include <linux/bpf.h>
#include "scope-lifecycle.h"

struct bpf_object; struct bpf_program; struct bpf_link;
extern struct bpf_object *bpf_object__open_file(const char *,const void *);
extern long libbpf_get_error(const void *);
extern int bpf_object__load(struct bpf_object *);
extern struct bpf_program *bpf_object__next_program(const struct bpf_object *,struct bpf_program *);
extern struct bpf_link *bpf_program__attach_lsm(const struct bpf_program *);
extern const char *bpf_program__name(const struct bpf_program *);
extern int bpf_object__find_map_fd_by_name(const struct bpf_object *,const char *);
extern int bpf_map_update_elem(int,const void *,const void *,uint64_t);
extern int bpf_link__destroy(struct bpf_link *);
extern void bpf_object__close(struct bpf_object *);
extern int bpf_link__pin(struct bpf_link *,const char *);
extern int bpf_obj_pin(int,const char *);
extern int bpf_obj_get(const char *);
extern int bpf_obj_get_info_by_fd(int,void *,uint32_t *);
extern int bpf_link_get_fd_by_id(uint32_t);
struct ring_buffer;
extern struct ring_buffer *ring_buffer__new(int,int (*)(void *,void *,size_t),void *,const void *);
extern int ring_buffer__consume(struct ring_buffer *);
extern void ring_buffer__free(struct ring_buffer *);
struct audit_event {uint64_t generation,ino;uint32_t dev,rights,verdict,level;};
struct audit_probe {uint64_t generation,ino;unsigned seen,matched,bad;struct audit_event recent[100];};
static int audit_sample(void *ctx,void *data,size_t size){
 struct audit_probe *p=ctx;struct audit_event e;
 if(size!=sizeof(e)){p->bad++;return 0;}
 memcpy(&e,data,sizeof(e));p->recent[p->seen%100]=e;p->seen++;
 if((e.generation!=p->generation&&!(e.generation==UINT64_MAX&&e.verdict==2))||e.verdict<1||e.verdict>3||e.level!=(e.verdict==1?4:e.verdict==2?3:5)||e.rights>15)p->bad++;
 if(e.ino==p->ino&&(e.rights&1)&&e.verdict==1&&e.level==4)p->matched++;
 return 0;
}


#define R 1u
#define W 2u
#define C 4u
#define D 8u
#define FOLDER 16u
#define ANCESTOR 32u
#include "worker-launch.h"
#include "audit-journal.h"
#include "access-event.h"
static int failures,tests;
#define WORKER_UID 10001
#define WORKER_GID 10001
static void die(const char *s){fprintf(stderr,"BRC_GUEST_ERROR %s: %s\n",s,strerror(errno));fflush(NULL);exit(2);}
static void make_dir(const char *p){if(mkdir(p,0755)&&errno!=EEXIST)die(p);}
static void file(const char *p,const char *data){int fd=open(p,O_CREAT|O_EXCL|O_WRONLY,0644);if(fd<0)die(p);if(write(fd,data,strlen(data))!=(ssize_t)strlen(data))die("write fixture");close(fd);}
/* Only synthetic data is transferred to the dedicated non-root worker.
 * The controller, policy store and cgroup hierarchy remain root-owned. */
static void own_fixture(const char *p){
 struct stat s;if(lstat(p,&s))die("stat fixture");
 if(lchown(p,WORKER_UID,WORKER_GID))die("chown fixture");
 if(!S_ISDIR(s.st_mode))return;
 DIR *d=opendir(p);if(!d)die("open fixture");
 struct dirent *e;
 while((e=readdir(d))){
  if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  char child[4096];int n=snprintf(child,sizeof(child),"%s/%s",p,e->d_name);
  if(n<0||(size_t)n>=sizeof(child))die("fixture path length");
  own_fixture(child);
 }
 closedir(d);
}
/* QEMU has no NIC. Bring up guest-local loopback for the real HTTP/WS test. */
static void setup_loopback(void){
 int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);if(fd<0)die("loopback socket");
 struct ifreq req={0};strcpy(req.ifr_name,"lo");
 struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr={.s_addr=htonl(INADDR_LOOPBACK)}};
 memcpy(&req.ifr_addr,&addr,sizeof(addr));
 if(ioctl(fd,SIOCSIFADDR,&req))die("loopback address");
 if(ioctl(fd,SIOCGIFFLAGS,&req))die("loopback flags");
 req.ifr_flags|=IFF_UP;
 if(ioctl(fd,SIOCSIFFLAGS,&req))die("loopback up");
 close(fd);
}
static void drop_worker_privileges(void){
 if(setgroups(0,NULL)||setgid(WORKER_GID)||setuid(WORKER_UID))die("drop worker identity");
 if(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))die("no new privileges");
 if(getuid()!=WORKER_UID||geteuid()!=WORKER_UID||getgid()!=WORKER_GID||getegid()!=WORKER_GID)die("worker identity mismatch");
}
static int rd(const char *p){char c;int fd=open(p,O_RDONLY);if(fd<0)return -1;int r=read(fd,&c,1)<0?-1:0;int e=errno;close(fd);errno=e;return r;}
static int wr(const char *p,int create){int fd=open(p,O_WRONLY|(create?(O_CREAT|O_EXCL):0),0644);if(fd<0)return -1;int r=write(fd,"x",1)==1?0:-1;int e=errno;close(fd);errno=e;return r;}
static int list(const char *p){DIR *d=opendir(p);if(!d)return -1;errno=0;readdir(d);int e=errno;closedir(d);errno=e;return e?-1:0;}
static void expect(const char *name,int result,int want){int e=errno;tests++;int ok=want?(result==0):(result<0&&(e==EACCES||e==EPERM));printf("%s %s rc=%d errno=%d\n",ok?"PASS":"FAIL",name,result,e);if(!ok)failures++;}
static void rule(int fd,uint64_t scope,const char *p,uint32_t mask){
 struct stat s;if(stat(p,&s))die(p);
 struct object_key k={.scope=scope,.dev=(uint32_t)((major(s.st_dev)<<20)|minor(s.st_dev)),.ino=s.st_ino};
 if(bpf_map_update_elem(fd,&k,&mask,0))die("map rule");
}
static void name_rule(int fd,uint64_t scope,const char *parent,const char *name,uint32_t mask){
 struct stat s;if(stat(parent,&s))die(parent);
 struct name_key k={.parent={.scope=scope,.dev=(uint32_t)((major(s.st_dev)<<20)|minor(s.st_dev)),.ino=s.st_ino}};
 if(strlen(name)>255)die("name too long");
 strcpy(k.name,name);
 if(bpf_map_update_elem(fd,&k,&mask,0))die("map name rule");
}
/* Read the trusted supervisor's bounded plan before releasing the worker.
 * Reject malformed/duplicate-overflow records rather than partially activating. */
static void load_plan(int rules,int names,uint64_t scope){
 struct brc_generation p={0};
 if(generation_read("/brc-policy.plan",scope,&p)||generation_stage(&p,rules,names))die("load complete compiled policy");
 printf("BRC_DRAFT_POLICY_LOADED %u %u\n",p.ni,p.nn);
 generation_free(&p); /* kernel retains successfully staged entries */
}
static int run_external(const char *program,const char *arg1,const char *arg2){
 pid_t p=fork();if(p<0)die("fork external");
 if(!p){execl(program,program,arg1,arg2,NULL);_exit(99);}
 int status;if(waitpid(p,&status,0)<0)die("wait external");
 return WIFEXITED(status)&&WEXITSTATUS(status)==0?0:-1;
}
/* A deliberately saturated ring must not relax protection. No host access:
 * this process is gated into the disposable guest's synthetic cgroup. */
static void audit_worker(int dir,int loops,int unverified){
 int *gate=mmap(NULL,sizeof(int),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
 if(gate==MAP_FAILED)die("audit gate");
 *gate=0;
 pid_t p=fork();if(p<0)die("audit fork");
 if(!p){
  const struct timespec delay={.tv_nsec=1000000};
  int ready=0;for(int i=0;i<5000;i++){if(__atomic_load_n(gate,__ATOMIC_ACQUIRE)){ready=1;break;}nanosleep(&delay,NULL);}
  if(!ready)_exit(90);
  munmap(gate,sizeof(int));drop_worker_privileges();
  for(int i=0;i<loops;i++)if(rd("/fixture/private/a")==0||errno!=EACCES)_exit(91);
  if(!unverified&&rd("/fixture/public/a"))_exit(92);
  _exit(0);
 }
 if(scope_admit(dir,p))die("audit admit");
 __atomic_store_n(gate,1,__ATOMIC_RELEASE);munmap(gate,sizeof(int));
 int status;if(waitpid(p,&status,0)<0||!WIFEXITED(status)||WEXITSTATUS(status))die("audit worker failed");
}
static void audit_snapshot(const uint64_t *counts,const struct audit_probe *probe){
 make_dir("/data");make_dir("/data/file-access-audit");
 if(chmod("/data/file-access-audit",0700))die("audit directory");
 const char *tmp="/data/file-access-audit/status.new";
 int fd=open(tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
 if(fd<0)die("audit snapshot open");
 FILE *f=fdopen(fd,"w");if(!f)die("audit snapshot stream");
 fprintf(f,"{\"schema\":1,\"mode\":\"fixture\",\"time\":%lld,\"counts\":[",(long long)time(NULL));
 for(unsigned i=1;i<=5;i++)fprintf(f,"%s%llu",i==1?"":",",(unsigned long long)counts[i]);
 fprintf(f,"],\"received\":%u,\"lost\":%llu,\"records\":[",probe->seen,(unsigned long long)counts[6]);
 unsigned start=probe->seen>100?probe->seen-100:0;
 for(unsigned i=start;i<probe->seen;i++){
  const struct audit_event *e=&probe->recent[i%100];
  fprintf(f,"%s{\"generation\":\"%llu\",\"ino\":\"%llu\",\"dev\":%u,\"rights\":%u,\"verdict\":%u,\"level\":%u}",i==start?"":",",
  (unsigned long long)e->generation,(unsigned long long)e->ino,e->dev,e->rights,e->verdict,e->level);
 }
 fputs("]}\n",f);
 if(fflush(f)||ferror(f)||fsync(fd)||fclose(f)||rename(tmp,"/data/file-access-audit/status.json"))die("audit snapshot publish");
 int dir=open("/data/file-access-audit",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 if(dir<0||fsync(dir)||close(dir))die("audit snapshot sync");
}
static int run_cli(char *const argv[]){
 pid_t p=fork();if(p<0)die("controller cli fork");
 if(!p){execv("/brc-controller",argv);_exit(99);}
 int s;if(waitpid(p,&s,0)<0)die("controller cli wait");
 return WIFEXITED(s)?WEXITSTATUS(s):128+WTERMSIG(s);
}
/* The guest owns this temporary directory. Exercise the same rotation
 * helper for both streams with distinct markers across the full quota. */
static void audit_retention_tests(int dir,const char *prefix){
 char name[32],buf[64];struct stat st;
 for(unsigned generation=1;generation<=BRC_AUDIT_SEGMENTS+3;generation++){
  if(audit_segment(name,prefix,0))die("journal active name");
  int fd=audit_open(dir,name);if(fd<0)die("journal retention open");
  int n=snprintf(buf,sizeof(buf),"fixture-%u\n",generation);
  if(n<0||write(fd,buf,(size_t)n)!=n||fdatasync(fd)||close(fd))die("journal retention marker");
  if(generation<=BRC_AUDIT_SEGMENTS+2&&audit_rotate(dir,prefix))die("journal retention rotate");
 }
 for(unsigned i=0;i<BRC_AUDIT_SEGMENTS;i++){
  if(audit_segment(name,prefix,i)||fstatat(dir,name,&st,AT_SYMLINK_NOFOLLOW)||!audit_stat_valid(&st))die("journal retained segment");
  int fd=openat(dir,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)die("journal retained open");
  memset(buf,0,sizeof(buf));ssize_t n=read(fd,buf,sizeof(buf)-1);close(fd);
  char wanted[64];snprintf(wanted,sizeof(wanted),"fixture-%u\n",BRC_AUDIT_SEGMENTS+3-i);
  if(n<=0||strcmp(buf,wanted))die("journal retained order");
 }
 // An unsafe old slot must be rejected before even the active segment moves.
 if(audit_segment(name,prefix,BRC_AUDIT_SEGMENTS-1)||unlinkat(dir,name,0)||
    symlinkat("/control/policy",dir,name))die("journal unsafe old slot");
 expect("journal rotation refuses unsafe retained slot",audit_rotate(dir,prefix)<0&&errno==EPERM?0:-1,1);
 if(audit_segment(name,prefix,0)||fstatat(dir,name,&st,AT_SYMLINK_NOFOLLOW)||!audit_stat_valid(&st))die("active segment preserved");
 for(unsigned i=0;i<BRC_AUDIT_SEGMENTS;i++){
  if(audit_segment(name,prefix,i)||unlinkat(dir,name,0))die("retention fixture cleanup");
 }
}
static void audit_tests(void){
 const char *p="/control/audit-test";
 if(mkdir(p,0700))die("audit test directory");
 int dir=open(p,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
 if(dir<0)die("audit test open");
 if(audit_append(dir,"apply","start",17,0,0)||audit_append(dir,"apply","end",17,0,0))die("audit append");
 struct stat s;
 if(fstatat(dir,"audit.log",&s,AT_SYMLINK_NOFOLLOW))die("audit stat");
 expect("audit records root private and durable",audit_stat_valid(&s)&&s.st_size>0?0:-1,1);
 int fd=openat(dir,"audit.log",O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
 if(fd<0||ftruncate(fd,BRC_AUDIT_LIMIT)||close(fd))die("audit rotation setup");
 if(audit_append(dir,"run","end",18,2,ESTALE))die("audit rotation");
 struct stat old;
 if(fstatat(dir,"audit.old",&old,AT_SYMLINK_NOFOLLOW)||fstatat(dir,"audit.log",&s,AT_SYMLINK_NOFOLLOW))die("audit rotation stat");
 expect("audit rotation bounded and previous retained",audit_stat_valid(&old)&&old.st_size==BRC_AUDIT_LIMIT&&s.st_size>0&&s.st_size<256?0:-1,1);
 fd=openat(dir,"audit.log",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
 char buf[256]={0};ssize_t n=fd<0?-1:read(fd,buf,sizeof(buf)-1);
 if(fd>=0)close(fd);
 expect("audit stores only fixed operation metadata",n>0&&strstr(buf,"run end generation=18 result=2 errno=")?0:-1,1);
 if(unlinkat(dir,"audit.log",0)||symlinkat("/control/policy",dir,"audit.log"))die("audit link test");
 expect("audit refuses redirected log",audit_append(dir,"run","start",19,0,0)<0&&errno==EPERM?0:-1,1);
 if(unlinkat(dir,"audit.log",0)||unlinkat(dir,"audit.old",0)||unlinkat(dir,"audit.lock",0))die("audit cleanup");
 audit_retention_tests(dir,"audit");audit_retention_tests(dir,"access");
 printf("BRC_BOUNDED_AUDIT_RETENTION_PASS segments=%u streams=2\n",BRC_AUDIT_SEGMENTS);
 close(dir);if(rmdir(p))die("audit directory cleanup");
 printf("BRC_CONTROL_AUDIT_ROTATION_PASS\n");
}
static pid_t launch_broker(const char *pins,const char *state,const char *scope){
 pid_t p=fork();if(p<0)die("broker fork");
 if(!p){
  execl("/brc-broker","/brc-broker","/brc-broker-socket","/brc-controller",pins,state,scope,"10002","10001","10001","/usr/bin/node","/fixture/live-worker","/brc-worker-rpc.mjs",NULL);
  _exit(99);
 }
 return p;
}
static void await_broker(pid_t broker,const char *sock){
 const struct timespec delay={.tv_nsec=20000000};
 struct sockaddr_un addr={.sun_family=AF_UNIX};strcpy(addr.sun_path,sock);
 for(unsigned i=0;i<500;i++){
  if(waitpid(broker,NULL,WNOHANG)==broker)die("broker exited before ready");
  int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
  if(fd<0)die("broker readiness socket");
  int rc=connect(fd,(struct sockaddr*)&addr,sizeof(addr));
  close(fd);
  if(!rc)return;
  nanosleep(&delay,NULL);
 }
 die("broker readiness timeout");
}
static void broker_tests(void){
 if(access("/brc-broker-client-test.mjs",F_OK))return;
 const char *pins="/sys/fs/bpf/brc-broker-test",*state="/control/broker-test",*scope="/sys/fs/cgroup/brc-broker-test";
 if(mkdir(pins,0700)||mkdir(state,0700)||mkdir(scope,0755)||mkdir("/brc-broker-socket",0711)||mkdir("/fixture/live-worker",0755)||mkdir("/control-peer-policy",0700)||chown("/control-peer-policy",10002,10002))die("broker fixture directories");
 file("/fixture/live-worker/one","one-fixture");file("/fixture/live-worker/two","two-fixture");
 own_fixture("/fixture/live-worker");
 char *provision[]={"/brc-controller","provision",(char*)pins,(char*)state,(char*)scope,"/protection.bpf.o",NULL};
 char *retire[]={"/brc-controller","retire",(char*)pins,(char*)state,(char*)scope,NULL};
 if(run_cli(provision))die("broker provision");
 const char *sock="/brc-broker-socket/control.sock";
 pid_t broker=launch_broker(pins,state,scope);
 await_broker(broker,sock);
 pid_t duplicate=launch_broker(pins,state,scope);int duplicate_status;
 if(waitpid(duplicate,&duplicate_status,0)!=duplicate)die("duplicate broker wait");
 expect("second broker cannot take active socket or scope",WIFEXITED(duplicate_status)&&WEXITSTATUS(duplicate_status)==2?0:-1,1);
 // A root peer is deliberately not the configured control identity.
 // The filesystem allows root to connect, so this checks SO_PEERCRED.
 int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
 struct sockaddr_un addr={.sun_family=AF_UNIX};strcpy(addr.sun_path,sock);
 if(fd<0||connect(fd,(struct sockaddr*)&addr,sizeof(addr)))die("unauthorized peer connect");
 char reply[64]={0};ssize_t bytes=read(fd,reply,sizeof(reply)-1);close(fd);
 expect("broker rejects non-control peer by kernel credentials",bytes>0&&!strncmp(reply,"ERROR ",6)?0:-1,1);
 pid_t control=fork();if(control<0)die("control peer fork");
 if(!control){
  if(setgroups(0,NULL)||setgid(10002)||setuid(10002)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))_exit(98);
  execl("/usr/bin/node","/usr/bin/node","/brc-broker-client-test.mjs",NULL);_exit(99);
 }
 int s;if(waitpid(control,&s,0)!=control)die("broker control wait");
 int passed=WIFEXITED(s)&&WEXITSTATUS(s)==0;
 if(kill(broker,SIGTERM)||waitpid(broker,&s,0)!=broker)die("broker shutdown");
 expect("broker worker integration",passed?0:-1,1);
 expect("broker graceful shutdown",WIFEXITED(s)&&WEXITSTATUS(s)==0?0:-1,1);
 expect("broker socket removed",access(sock,F_OK)<0&&errno==ENOENT?0:-1,1);
 if(!passed)die("broker control integration");
 // Start a new broker and a genuinely active worker with a descendant.
 broker=launch_broker(pins,state,scope);await_broker(broker,sock);
 control=fork();if(control<0)die("crash control fork");
 if(!control){
  if(setgroups(0,NULL)||setgid(10002)||setuid(10002)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))_exit(98);
  execl("/usr/bin/node","/usr/bin/node","/brc-broker-client-test.mjs","crash",NULL);_exit(99);
 }
 const char *marker="/fixture/live-worker/crash-ready";
 struct timespec delay={.tv_nsec=20000000},start,now;
 if(clock_gettime(CLOCK_MONOTONIC,&start))die("broker crash fixture clock");
 while(access(marker,F_OK)){
  int early=0;pid_t waited=waitpid(control,&early,WNOHANG);
  if(waited==control){
   fprintf(stderr,"crash fixture control exited before descendant ready: status=%d\n",early);
   die("broker crash fixture control early exit");
  }
  if(waited<0)die("crash fixture control wait");
  if(clock_gettime(CLOCK_MONOTONIC,&now))die("broker crash fixture clock");
  if(now.tv_sec-start.tv_sec>=45)die("broker crash fixture readiness deadline");
  nanosleep(&delay,NULL);
 }
 int scfd=open(scope,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
 if(scfd<0)die("broker crash scope");
 expect("active broker scope before crash",scope_populated(scfd)==1?0:-1,1);
 if(kill(broker,SIGKILL)||waitpid(broker,&s,0)!=broker||!WIFSIGNALED(s))die("broker crash injection");
 expect("crashed broker leaves socket for validated recovery",access(sock,F_OK),1);
 // Startup must recover persisted state and drain old workers before listen.
 broker=launch_broker(pins,state,scope);await_broker(broker,sock);
 expect("restart drains old worker and descendants before admission",scope_populated(scfd),1);
 close(scfd);
 if(waitpid(control,&s,0)!=control||!WIFEXITED(s)||WEXITSTATUS(s))die("crash control exit");
 char *status[]={"/brc-controller","status",(char*)pins,(char*)state,(char*)scope,"8201",NULL};
 char *remove[]={"/brc-controller","remove",(char*)pins,(char*)state,(char*)scope,"8201",NULL};
 expect("restart preserves committed policy generation",run_cli(status),1);
 if(run_cli(remove))die("remove recovered policy");
 if(kill(broker,SIGTERM)||waitpid(broker,&s,0)!=broker||!WIFEXITED(s)||WEXITSTATUS(s))die("restarted broker shutdown");
 expect("restarted broker socket removed",access(sock,F_OK)<0&&errno==ENOENT?0:-1,1);
 if(unlink(marker)||unlink("/brc-broker-socket/broker.lock"))die("broker crash fixture cleanup");
 printf("BRC_BROKER_CRASH_RESTART_PASS\n");
 if(run_cli(retire))die("broker retire");
 char path[256];const char *files[]={"lock","run.lock","audit.log","audit.lock","audit.old","access.log","access.lock","access.old"};
 for(unsigned i=0;i<sizeof(files)/sizeof(*files);i++){
  snprintf(path,sizeof(path),"%s/%s",state,files[i]);
  if(unlink(path)&&errno!=ENOENT)die("broker state cleanup");
 }
 for(unsigned i=2;i<BRC_AUDIT_SEGMENTS;i++){
  char name[32];if(audit_segment(name,"access",i))die("broker archive name");
  snprintf(path,sizeof(path),"%s/%s",state,name);if(unlink(path)&&errno!=ENOENT)die("broker archive cleanup");
  if(audit_segment(name,"audit",i))die("broker control archive name");
  snprintf(path,sizeof(path),"%s/%s",state,name);if(unlink(path)&&errno!=ENOENT)die("broker control archive cleanup");
 }
 if(rmdir(pins)||rmdir(state)||rmdir(scope)||rmdir("/brc-broker-socket")||
    run_external("/usr/bin/rm","-rf","/fixture/live-worker")||
    run_external("/usr/bin/rm","-rf","/control-peer-policy"))die("broker cleanup");
 printf("BRC_PRIVILEGED_BROKER_PEER_AND_CLEANUP_PASS\n");
}
static void provision_tests(void){
 if(access("/brc-generation-b.plan",F_OK))return;
 char *pins="/sys/fs/bpf/brc-provision-test",*state="/control/provision-test",*scope="/sys/fs/cgroup/brc-provision-test";
 if(mkdir(pins,0700)||mkdir(state,0700)||mkdir(scope,0755))die("provision test directories");
 char *provision[]={"/brc-controller","provision",pins,state,scope,"/protection.bpf.o",NULL};
 char audit_path[256];snprintf(audit_path,sizeof(audit_path),"%s/audit.log",state);
 if(symlink("/control/policy",audit_path))die("audit failure setup");
 expect("provision fails closed on unsafe audit log",run_cli(provision)==2?0:-1,1);
 if(unlink(audit_path))die("unsafe audit cleanup");
 char *invalid[]={"/brc-controller","provision",pins,state,scope,"/missing-bpf-image",NULL};
 char *apply[]={"/brc-controller","apply",pins,state,scope,"7001","/brc-generation-b.plan",NULL};
 char *status[]={"/brc-controller","status",pins,state,scope,"7001",NULL};
 char *run[]={"/brc-controller","run",pins,state,scope,"7001","10001","10001","/init","/fixture/public","/brc-launch-test",NULL};
 char *retire[]={"/brc-controller","retire",pins,state,scope,NULL};
 char *remove[]={"/brc-controller","remove",pins,state,scope,"7001",NULL};
 char *drain[]={"/brc-controller","drain",pins,state,scope,NULL};
 expect("provision rejects absent object",run_cli(invalid)==2?0:-1,1);
 int provision_rc=run_cli(provision);
 expect("standalone engine provision",provision_rc,1);
 if(provision_rc)die("standalone engine provision prerequisite");
 expect("provision refuses existing engine",run_cli(provision)==2?0:-1,1);
 int apply_rc=run_cli(apply);
 expect("standalone provisioned engine accepts policy",apply_rc,1);
 if(apply_rc)die("standalone engine policy prerequisite");
 expect("standalone provisioned engine health",run_cli(status),1);
 expect("retire refuses committed policy",run_cli(retire)==2?0:-1,1);
 int run_rc=run_cli(run);
 expect("standalone provisioned engine enforces worker access",run_rc,1);
 if(run_rc)die("standalone engine worker prerequisite");
 // Actual mount changes in the owner namespace must not change what an
 // admitted worker sees. Underlying normal file changes remain shared.
 make_dir("/fixture/public/mount-view");make_dir("/fixture/public/mount-source");
 file("/fixture/public/mount-view/data","A");file("/fixture/public/mount-source/data","B");
 char *isolated[]={"/brc-controller","run",pins,state,scope,"7001","10001","10001","/init","/fixture/public","/brc-mount-isolation-test",NULL};
 pid_t mp=fork();if(mp<0)die("mount isolation fork");
 if(!mp){execv("/brc-controller",isolated);_exit(99);}
 const struct timespec mpause={.tv_nsec=20000000};
 unsigned mloops=0;
 while(access("/fixture/public/mount-ready",F_OK)){
  if(++mloops>500||waitpid(mp,NULL,WNOHANG)==mp)die("mount isolation readiness");
  nanosleep(&mpause,NULL);
 }
 if(mount("/fixture/public/mount-source","/fixture/public/mount-view",NULL,MS_BIND,NULL))die("owner runtime bind mount");
 int mfd=open("/fixture/public/mount-view/data",O_RDONLY);char mc=0;
 if(mfd<0||read(mfd,&mc,1)!=1||mc!='B')die("owner new mount visible");
 close(mfd);
 file("/fixture/public/mount-continue","go");
 int ms,finished_mount=0;
 for(unsigned i=0;i<500;i++){
  pid_t w=waitpid(mp,&ms,WNOHANG);
  if(w==mp){finished_mount=1;break;}
  if(w<0)die("mount isolation wait");
  nanosleep(&mpause,NULL);
 }
 if(!finished_mount){(void)run_cli(drain);die("mount isolation timed out");}
 expect("owner mount change not propagated to native worker; async and namespace boundary inherited",WIFEXITED(ms)&&WEXITSTATUS(ms)==0?0:-1,1);
 if(umount("/fixture/public/mount-view")||unlink("/fixture/public/mount-view/data")||
    unlink("/fixture/public/mount-source/data")||unlink("/fixture/public/mount-ready")||
    unlink("/fixture/public/mount-continue")||rmdir("/fixture/public/mount-view")||rmdir("/fixture/public/mount-source"))die("mount isolation cleanup");
 printf("BRC_WORKER_MOUNT_AND_ASYNC_BOUNDARY_PASS\n");
 // Remove one pin while a trusted controller is supervising a live child.
 // The controller owns a reference; the kernel link must still exist.
 char *hold[]={"/brc-controller","run",pins,state,scope,"7001","10001","10001","/init","/fixture/public","/brc-link-hold-test",NULL};
 pid_t p=fork();if(p<0)die("hold controller fork");
 if(!p){execv("/brc-controller",hold);_exit(99);}
 struct timespec delay={.tv_nsec=20000000};
 unsigned loops=0;
 while(access("/fixture/public/link-ready",F_OK)){
  if(++loops>500)die("hold worker readiness");
  nanosleep(&delay,NULL);
 }
 char name[256];snprintf(name,sizeof(name),"%s/link0",pins);
 int fd=bpf_obj_get(name);if(fd<0)die("open test link");
 struct bpf_link_info info={0};uint32_t len=sizeof(info);
 if(bpf_obj_get_info_by_fd(fd,&info,&len)||!info.id)die("test link identity");
 close(fd);
 if(unlink(name))die("remove test pin");
 fd=bpf_link_get_fd_by_id(info.id);
 expect("live supervisor retains unpinned kernel link",fd>=0?0:-1,1);
 // Do not call status/drain first: the running supervisor must discover
 // pin loss and terminate the whole scope on its own.
 int s,finished=0;
 for(unsigned i=0;i<1000;i++){
  pid_t w=waitpid(p,&s,WNOHANG);
  if(w==p){finished=1;break;}
  if(w<0)die("wait monitored worker");
  nanosleep(&delay,NULL);
 }
 if(!finished){(void)run_cli(drain);die("automatic pin-loss drain timed out");}
 expect("automatic pin-loss supervisor failure",WIFEXITED(s)&&WEXITSTATUS(s)==2?0:-1,1);
 int scfd=open(scope,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
 if(scfd<0)die("monitor scope open");
 expect("automatic pin-loss drained all descendants",scope_populated(scfd),1);
 expect("missing pin fails health check",run_cli(status)==2?0:-1,1);
 expect("drain available with missing pin",run_cli(drain),1);
 if(fd<0||bpf_obj_pin(fd,name))die("restore test pin");
 close(fd);
 if(unlink("/fixture/public/link-ready"))die("remove readiness marker");
 expect("restored pin permits verified launch",run_cli(run),1);
 // Independently mutate one committed mask, without asking status to drain.
 p=fork();if(p<0)die("manifest monitor fork");
 if(!p){execv("/brc-controller",hold);_exit(99);}
 loops=0;
 while(access("/fixture/public/link-ready",F_OK)){
  if(++loops>500)die("manifest worker readiness");
  nanosleep(&delay,NULL);
 }
 int map=bpf_obj_get("/sys/fs/bpf/brc-provision-test/rules");
 struct brc_generation plan={0};
 if(map<0||generation_read("/brc-generation-b.plan",7001,&plan)||!plan.ni)die("manifest monitor setup");
 uint32_t changed=plan.inodes[0].mask^R;
 if(bpf_map_update_elem(map,&plan.inodes[0].key,&changed,2))die("manifest monitor tamper");
 finished=0;
 for(unsigned i=0;i<1000;i++){
  pid_t w=waitpid(p,&s,WNOHANG);
  if(w==p){finished=1;break;}
  if(w<0)die("wait manifest monitor");
  nanosleep(&delay,NULL);
 }
 if(!finished){(void)run_cli(drain);die("automatic manifest drain timed out");}
 expect("automatic manifest supervisor failure",WIFEXITED(s)&&WEXITSTATUS(s)==2?0:-1,1);
 expect("automatic manifest drained all descendants",scope_populated(scfd),1);
 if(bpf_map_update_elem(map,&plan.inodes[0].key,&plan.inodes[0].mask,2))die("restore monitored manifest");
 generation_free(&plan);close(map);
 if(unlink("/fixture/public/link-ready"))die("manifest readiness cleanup");
 expect("restored manifest permits verified launch",run_cli(run),1);
 // Graceful supervisor stop must drain descendants, not just the main PID.
 p=fork();if(p<0)die("signal monitor fork");
 if(!p){execv("/brc-controller",hold);_exit(99);}
 loops=0;
 while(access("/fixture/public/link-ready",F_OK)){
  if(++loops>500)die("signal worker readiness");
  nanosleep(&delay,NULL);
 }
 if(kill(p,SIGTERM))die("stop supervisor");
 if(waitpid(p,&s,0)<0)die("wait stopped supervisor");
 expect("supervisor stop drains descendants",scope_populated(scfd),1);
 close(scfd);
 if(unlink("/fixture/public/link-ready"))die("signal readiness cleanup");
 printf("BRC_CONTINUOUS_HEALTH_SUPERVISION_PASS\n");
 // Drain must not return while the previous controller still owns the
 // lifetime lock. This exercises the actual supervisor and native worker.
 p=fork();if(p<0)die("drain barrier fork");
 if(!p){execv("/brc-controller",hold);_exit(99);}
 loops=0;
 while(access("/fixture/public/link-ready",F_OK)){
  if(++loops>1000)die("drain barrier worker readiness");
  nanosleep(&delay,NULL);
 }
 if(run_cli(drain))die("drain barrier operation");
 char lifetime_path[256];snprintf(lifetime_path,sizeof(lifetime_path),"%s/run.lock",state);
 int lifetime=open(lifetime_path,O_RDWR|O_CLOEXEC|O_NOFOLLOW);
 if(lifetime<0||flock(lifetime,LOCK_EX|LOCK_NB))die("drain returned before lifetime lock released");
 close(lifetime);
 if(waitpid(p,&s,0)!=p)die("drain barrier supervisor wait");
 if(unlink("/fixture/public/link-ready"))die("drain barrier marker cleanup");
 expect("next verified worker can launch immediately after drain",run_cli(run),1);
 printf("BRC_DRAIN_SUPERVISOR_BARRIER_PASS\n");
 expect("remove policy before engine retirement",run_cli(remove),1);
 expect("standalone engine retirement",run_cli(retire),1);
 expect("retired engine cannot admit",run_cli(run)==2?0:-1,1);
 expect("fresh provision after retirement",run_cli(provision),1);
 expect("fresh empty engine retirement",run_cli(retire),1);
 char lock[256];snprintf(lock,sizeof(lock),"%s/lock",state);if(unlink(lock))die("provision lock cleanup");
 snprintf(lock,sizeof(lock),"%s/run.lock",state);if(unlink(lock))die("provision run lock cleanup");
 // Audit remains after retirement and reprovisioning.
 FILE *journal=fopen(audit_path,"r");if(!journal)die("provision audit read");
 char row[256];int started=0,admitted=0,health=0,retired=0;
 while(fgets(row,sizeof(row),journal)){
  if(strstr(row,"provision start "))started=1;
  if(strstr(row,"run admitted "))admitted=1;
  if(strstr(row,"run health-failure "))health=1;
  if(strstr(row,"retire end ")&&strstr(row,"result=0"))retired=1;
 }
 fclose(journal);
 expect("control audit survives engine retirement",started&&admitted&&health&&retired?0:-1,1);
 if(unlink(audit_path))die("provision audit cleanup");
 snprintf(audit_path,sizeof(audit_path),"%s/audit.lock",state);if(unlink(audit_path))die("provision audit lock cleanup");
 // The launched worker reads one allowed and one denied synthetic file.
 // Confirm actual kernel decisions survived engine retirement.
 snprintf(audit_path,sizeof(audit_path),"%s/access.log",state);
 FILE *access_log=fopen(audit_path,"rb");if(!access_log)die("access audit open");
 struct brc_access_event event;int allowed=0,denied=0;struct stat identity;
 if(stat("/fixture/swap/two",&identity))die("audit target identity");
 while(fread(&event,sizeof(event),1,access_log)==1){
  if(event.generation!=7001||event.operation!=BRC_AUDIT_OPEN||!(event.bits&R))continue;
  if(event.ino==(uint64_t)identity.st_ino&&event.decision==-EACCES)denied=1;
  if(event.decision==0)allowed=1;
 }
 if(ferror(access_log)||fclose(access_log))die("access audit read");
 expect("actual kernel access decisions persisted",allowed&&denied?0:-1,1);
 if(unlink(audit_path))die("access audit cleanup");
 snprintf(audit_path,sizeof(audit_path),"%s/access.lock",state);if(unlink(audit_path))die("access lock cleanup");
 snprintf(audit_path,sizeof(audit_path),"%s/access.old",state);if(unlink(audit_path)&&errno!=ENOENT)die("access old cleanup");
 printf("BRC_KERNEL_ACCESS_AUDIT_PASS\n");
 if(rmdir(pins)||rmdir(state)||rmdir(scope))die("provision directory cleanup");
 printf("BRC_STANDALONE_ENGINE_LIFECYCLE_PASS\n");
}
static int send_fixture_fd(int sock,const char *path){
 int fd=open(path,O_RDONLY|O_CLOEXEC);if(fd<0)return -1;
 char payload='f';struct iovec iov={.iov_base=&payload,.iov_len=1};
 union {struct cmsghdr alignment;char bytes[CMSG_SPACE(sizeof(int))];} control={0};
 struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
 struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));
 memcpy(CMSG_DATA(c),&fd,sizeof(fd));ssize_t n=sendmsg(sock,&msg,0);int e=errno;close(fd);
 if(n!=1){errno=n<0?e:EIO;return -1;}return 0;
}
static int receive_fixture_fd(int sock){
 char payload=0;struct iovec iov={.iov_base=&payload,.iov_len=1};
 union {struct cmsghdr alignment;char bytes[CMSG_SPACE(sizeof(int))];} control={0};
 struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control.bytes)};
 ssize_t n=recvmsg(sock,&msg,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
 if(n<0)return -1;
 struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
 if(n!=1||payload!='f'){errno=EIO;return -1;}
 if(!c){errno=(msg.msg_flags&MSG_CTRUNC)?EACCES:EIO;return -1;}
 if(c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_RIGHTS||c->cmsg_len!=CMSG_LEN(sizeof(int))){errno=EIO;return -1;}
 int fd=-1;memcpy(&fd,CMSG_DATA(c),sizeof(fd));
 if(fd<0){errno=EIO;return -1;}return fd;
}
static int worker(void){
 setenv("PATH","/bin:/usr/bin",1);setenv("HOME","/fixture/public",1);setenv("LC_ALL","C",1);

 expect("non-root worker identity",getuid()==WORKER_UID&&geteuid()==WORKER_UID&&getgid()==WORKER_GID&&getegid()==WORKER_GID?0:-1,1);
 expect("no-new-privileges flag",prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1?0:-1,1);
 expect("worker cannot regain root",setuid(0),0);
 if(geteuid()==0)return 1;
 expect("worker cannot inspect supervisor policy",rd("/control/policy"),0);
 expect("worker cannot change supervisor policy",wr("/control/policy",0),0);
 expect("worker cannot move itself to root cgroup",wr("/sys/fs/cgroup/cgroup.procs",0),0);
 expect("worker cannot signal privileged supervisor",kill(1,0),0);
 expect("public read",rd("/fixture/public/a"),1);
 expect("public write",wr("/fixture/public/a",0),1);
 expect("public create",wr("/fixture/public/new",1),1);
 expect("public delete",unlink("/fixture/public/new"),1);
 expect("parent listing",list("/fixture"),1);
 expect("private listing",list("/fixture/private"),0);
 expect("private read",rd("/fixture/private/a"),0);
 expect("private write",wr("/fixture/private/a",0),0);
 expect("private create",wr("/fixture/private/new",1),0);
 expect("private mkdir",mkdir("/fixture/private/sub",0755),0);
 expect("private delete",unlink("/fixture/private/a"),0);
 expect("private chmod",chmod("/fixture/private/a",0600),0);
 expect("private rename",rename("/fixture/private/a","/fixture/public/moved"),0);
 expect("file hardlink read",rd("/fixture/public/alias"),0);
 expect("file hardlink delete",unlink("/fixture/public/alias"),0);
 expect("symlink target read",rd("/fixture/public/symlink"),0);
 expect("individual file protected delete",unlink("/fixture/individual/keep"),0);
 expect("individual sibling delete",unlink("/fixture/individual/other"),1);
 expect("protected ancestor rename",rename("/fixture/individual","/fixture/renamed"),0);
 expect("backup existing write",wr("/fixture/backup/old",0),0);
 expect("backup create with data",wr("/fixture/backup/new",1),1);
 expect("backup reopen write",wr("/fixture/backup/new",0),0);
 expect("backup delete",unlink("/fixture/backup/old"),0);
 expect("create-only denial",wr("/fixture/no-create/new",1),0);
 expect("create-only existing write",wr("/fixture/no-create/old",0),1);
 expect("file truncate",truncate("/fixture/private/a",0),0);
 expect("indexed folder descendant hardlink",rd("/fixture/public/private-alias"),0);
 expect("owner-created later alias stays protected",rd("/fixture/public/later-alias"),0);
 expect("rename exchange cannot expose destination", (int)syscall(SYS_renameat2,AT_FDCWD,"/fixture/public/exchange",AT_FDCWD,"/fixture/read-blocked/a",2),0);
 expect("exchange source remains ordinary",rd("/fixture/public/exchange"),1);
 expect("read denial cannot be moved outside",rename("/fixture/read-blocked/a","/fixture/public/leak"),0);
 expect("ordinary overwrite needs write/delete but not read",rename("/fixture/public/exchange","/fixture/read-blocked/a"),1);
 expect("replacement remains read-protected",rd("/fixture/read-blocked/a"),0);
 expect("renamed file retains identity protection",rd("/fixture/relocated/moved"),0);
 expect("replacement at registered name remains protected",rd("/fixture/relocated/selected"),0);
 expect("reserved original name cannot be recreated",wr("/fixture/relocated/absent",1),0);
 int passed=receive_fixture_fd(51);
 expect("protected SCM_RIGHTS descriptor refused at receipt",passed<0?-1:0,0);
 if(passed>=0)close(passed);
 passed=receive_fixture_fd(51);
 expect("ordinary SCM_RIGHTS descriptor received",passed>=0?0:-1,1);
 if(passed>=0){char x;expect("ordinary received descriptor readable",read(passed,&x,1)==1?0:-1,1);close(passed);}
 close(51);
 printf("BRC_SCM_RIGHTS_RECEIVE_TESTED\n");
 char held;expect("inherited open handle rechecked",read(50,&held,1)<0?-1:0,0);
 void *held_map=mmap(NULL,1,PROT_READ,MAP_PRIVATE,50,0);expect("inherited handle mmap denied",held_map==MAP_FAILED?-1:0,0);if(held_map!=MAP_FAILED)munmap(held_map,1);
 int fd=open("/fixture/readonly/a",O_RDONLY);
 if(fd>=0){void *m=mmap(NULL,1,PROT_READ,MAP_PRIVATE,fd,0);expect("read-only mmap read",m==MAP_FAILED?-1:0,1);if(m!=MAP_FAILED)munmap(m,1);close(fd);}
 else expect("read-only open",fd,1);
 pid_t p=fork();if(p<0)die("fork descendant");
 if(!p){execl("/init","/init","--descendant",NULL);_exit(99);}
 int s;if(waitpid(p,&s,0)<0)die("wait descendant");
 expect("exec descendant inherits policy",WIFEXITED(s)&&WEXITSTATUS(s)==0?0:-1,1);
 pid_t readers[2];
 for(int i=0;i<2;i++){
  readers[i]=fork();if(readers[i]<0)die("fork concurrent worker");
  if(!readers[i]){
   char own[128];snprintf(own,sizeof(own),"/fixture/public/concurrent-%d",i);
   for(int j=0;j<100;j++){
    if(rd("/fixture/public/a")||rd("/fixture/private/a")==0||errno!=EACCES)_exit(1);
    if(wr(own,1)||unlink(own))_exit(2);
   }
   _exit(0);
  }
 }
 int concurrent_ok=1;
 for(int i=0;i<2;i++){if(waitpid(readers[i],&s,0)<0||!WIFEXITED(s)||WEXITSTATUS(s))concurrent_ok=0;}
 expect("parallel allowed and denied file I/O",concurrent_ok?0:-1,1);
 expect("real shell pipeline and redirection",run_external("/bin/sh","-c",
   "set -eu; cat /fixture/public/a | cat > /fixture/public/copied; "
   "if cat /fixture/private/a > /fixture/public/denied; then exit 1; fi; "
   "if (printf x > /fixture/private/a); then exit 1; fi; "
   "mkdir /fixture/public/work; rm /fixture/public/copied"),1);
 expect("real Git repository operations",run_external("/bin/sh","-c",
   "set -eu; git init --quiet --template='' /fixture/public/repo; "
   "git -C /fixture/public/repo status --porcelain"),1);
 expect("real Python script file operations",run_external("/usr/bin/python3","-c",
   "assert open('/fixture/public/a').read();\n"
   "try:\n open('/fixture/private/a').read()\n"
   "except PermissionError:\n pass\n"
   "else:\n raise RuntimeError('policy was not enforced')\n"),1);
 if(access("/brc-test.mjs",F_OK)==0)expect("real BRC dispatcher and jobs",run_external("/usr/bin/node","/brc-test.mjs",NULL),1);
 printf("BRC_GUEST_TESTS %d fail=%d\n",tests,failures);
 return failures?1:0;
}
/* Validate revocation of an already-mapped page by draining the entire old
 * process generation before publishing any stricter policy. There is no
 * claim that an LSM hook can revoke memory already mapped by a live task. */
static int mapping_worker(int ready){
 drop_worker_privileges();
 int fd=open("/fixture/revoke/a",O_RDONLY);if(fd<0)_exit(91);
 volatile char *m=mmap(NULL,1,PROT_READ,MAP_PRIVATE,fd,0);
 if(m==MAP_FAILED||m[0]!='r')_exit(92);
 pid_t descendant=fork();if(descendant<0)_exit(93);
 if(descendant==0){close(ready);for(;;)pause();}
 if(write(ready,"1",1)!=1)_exit(94);
 close(ready);
 for(;;)pause();
}
static int launch_mapping_worker(int dir){
 int gate[2],ready[2];if(pipe(gate)||pipe(ready))die("lifecycle pipe");
 pid_t child=fork();if(child<0)die("lifecycle fork");
 if(!child){
  close(gate[1]);close(ready[0]);char x;
  if(read(gate[0],&x,1)!=1)_exit(90);
  close(gate[0]);_exit(mapping_worker(ready[1]));
 }
 close(gate[0]);close(ready[1]);
 if(scope_admit(dir,child))die("lifecycle scope admit");
 if(write(gate[1],"1",1)!=1)die("lifecycle release");
 close(gate[1]);char x;
 if(read(ready[0],&x,1)!=1)die("mapping worker readiness");
 close(ready[0]);return child;
}
static int access_worker(int dir,int want_denied){
 int gate[2];if(pipe(gate))die("access gate");
 pid_t child=fork();if(child<0)die("access fork");
 if(!child){
  close(gate[1]);char x;if(read(gate[0],&x,1)!=1)_exit(90);
  close(gate[0]);drop_worker_privileges();
  int r=rd("/fixture/revoke/a");int e=errno;
  if(rd("/fixture/public/a"))_exit(93);
  _exit(want_denied?(r<0&&e==EACCES?0:1):(r==0?0:1));
 }
 close(gate[0]);if(scope_admit(dir,child))die("access admit");
 if(write(gate[1],"1",1)!=1)die("access release");
 close(gate[1]);int s;if(waitpid(child,&s,0)<0)die("access wait");
 return WIFEXITED(s)&&WEXITSTATUS(s)==0?0:-1;
}
/* Two complete policy generations are staged with disjoint map keys. Test
 * real kernel access, invalid plans and busy/stale publication. */
static int swap_worker(int scopes,int dir,uint64_t gen,int first_denied){
 int gate[2];if(pipe(gate))die("swap gate");
 pid_t p=fork();if(p<0)die("swap fork");
 if(!p){
  close(gate[1]);char x;if(read(gate[0],&x,1)!=1)_exit(90);
  close(gate[0]);drop_worker_privileges();
  for(int i=0;i<200;i++){
   int a=rd("/fixture/swap/one"),ae=errno;
   int b=rd("/fixture/swap/two"),be=errno;
   if(first_denied?!(a<0&&ae==EACCES&&b==0):!(a==0&&b<0&&be==EACCES))_exit(91);
  }
  _exit(0);
 }
 close(gate[0]);
 if(generation_admit(scopes,dir,gen,p)){close(gate[1]);waitpid(p,NULL,0);return -1;}
 if(write(gate[1],"1",1)!=1)die("swap release");
 close(gate[1]);int s;if(waitpid(p,&s,0)<0)die("swap wait");
 return WIFEXITED(s)&&WEXITSTATUS(s)==0?0:-1;
}
static void generation_tests(int scopes,int rules,int names){
 if(access("/brc-generation-a.plan",F_OK))return;
 make_dir("/sys/fs/cgroup/brc-swap");
 int dir=open("/sys/fs/cgroup/brc-swap",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 if(dir<0)die("swap scope open");
 struct stat st;if(fstat(dir,&st))die("swap scope stat");
 uint64_t scope=st.st_ino;
 uint64_t g1=0x4000000000000001ull,g2=0x4000000000000002ull,g3=0x4000000000000003ull;
 struct brc_generation a={0},b={0},bad={0};
 if(generation_read("/brc-generation-a.plan",g1,&a)||
    generation_read("/brc-generation-b.plan",g2,&b))die("generation plans");
 expect("unpublished generation rejects admission",swap_worker(scopes,dir,g1,1)<0?0:-1,1);
 if(generation_stage(&a,rules,names)||generation_publish(scopes,dir,0,&a))die("publish generation A");
 expect("complete generation A has expected rights",swap_worker(scopes,dir,g1,1),1);
 if(generation_stage(&b,rules,names))die("stage generation B");
 expect("staging B leaves complete generation A active",swap_worker(scopes,dir,g1,1),1);
 // A malformed plan cannot insert any keys. A duplicate valid record
 // exercises rollback after an actual successful map insertion.
 int invalid=generation_read("/brc-generation-invalid.plan",g3,&bad);
 expect("malformed plan rejected before publication",invalid<0&&errno==EINVAL?0:-1,1);
 generation_free(&bad);
 if(generation_read("/brc-generation-duplicate.plan",g3,&bad))die("duplicate plan parse");
 int dup=generation_stage(&bad,rules,names);
 expect("duplicate staged record rejected",dup<0&&errno==EEXIST?0:-1,1);
 expect("partial generation rolled back",!bad.inserted_i&&!bad.inserted_n?0:-1,1);
 generation_free(&bad);
 expect("failed staging preserves generation A",swap_worker(scopes,dir,g1,1),1);
 pid_t live=launch_mapping_worker(dir);
 int busy=generation_publish(scopes,dir,g1,&b);
 expect("publication rejected with live mapped descendants",busy<0&&errno==EBUSY?0:-1,1);
 if(scope_drain(dir))die("drain swap generation");
 int s;if(waitpid(live,&s,0)<0||!WIFSIGNALED(s)||WTERMSIG(s)!=SIGKILL)die("wait swap generation");
 expect("stale generation cannot publish",generation_publish(scopes,dir,g3,&b)<0&&errno==ESTALE?0:-1,1);
 if(generation_publish(scopes,dir,g1,&b))die("publish generation B");
 expect("complete generation B reverses both rights",swap_worker(scopes,dir,g2,0),1);
 expect("old generation admission rejected",swap_worker(scopes,dir,g1,1)<0?0:-1,1);
 if(generation_remove(&a,rules,names))die("remove old generation");
 uint32_t value=0;
 expect("old inode map entry removed",bpf_map_lookup_elem(rules,&a.inodes[0].key,&value)<0&&errno==ENOENT?0:-1,1);
 expect("new generation unaffected by cleanup",swap_worker(scopes,dir,g2,0),1);
 if(scope_populated(dir)!=0||bpf_map_delete_elem(scopes,&scope)||generation_remove(&b,rules,names))die("clean swap generation");
 generation_free(&a);generation_free(&b);close(dir);
 if(rmdir("/sys/fs/cgroup/brc-swap"))die("remove swap scope");
 printf("BRC_ATOMIC_GENERATION_REPLACEMENT_COMPLETE\n");
}
/* Real kernel maps, process death at transaction boundaries, serialized
 * admission, and live old worker draining. All files are guest-local. */
static int controller_worker(struct brc_controller *ctl,uint64_t gen,int first_denied){
 int gate[2];if(pipe(gate))die("controller gate");
 pid_t p=fork();if(p<0)die("controller fork");
 if(!p){
  close(gate[1]);close(ctl->lock);char x;
  if(read(gate[0],&x,1)!=1)_exit(90);
  close(gate[0]);drop_worker_privileges();
  int a=rd("/fixture/swap/one"),ae=errno;
  int b=rd("/fixture/swap/two"),be=errno;
  _exit(first_denied?!(a<0&&ae==EACCES&&b==0):!(a==0&&b<0&&be==EACCES));
 }
 close(gate[0]);int admitted=controller_admit(ctl,gen,p);
 if(!admitted&&write(gate[1],"1",1)!=1)die("controller release");
 close(gate[1]);int s;if(waitpid(p,&s,0)<0)die("controller wait");
 return !admitted&&WIFEXITED(s)&&WEXITSTATUS(s)==0?0:-1;
}
static void controller_crash(int state,int dir,int scopes,int rules,int names,uint64_t gen,int publish,int partial){
 pid_t p=fork();if(p<0)die("controller crash fork");
 if(!p){
  struct brc_controller c;
  struct brc_generation plan={0};
  if(controller_open(&c,state,dir,scopes,rules,names)||
     generation_read("/brc-generation-b.plan",gen,&plan))_exit(70);
  if(partial){
   struct brc_intent s;
   if(controller_read(&c,&s))_exit(71);
   s.next=gen;s.next_i=plan.ni;s.next_n=plan.nn;
   if(controller_write(&c,&s)||bpf_map_update_elem(rules,&plan.inodes[0].key,&plan.inodes[0].mask,1))_exit(72);
  }else{
   if(controller_prepare(&c,&plan))_exit(73);
   if(publish&&controller_publish(&c,&plan))_exit(74);
  }
  // Simulate abrupt controller exit, not a graceful rollback.
  _exit(75);
 }
 int s;if(waitpid(p,&s,0)<0||!WIFEXITED(s)||WEXITSTATUS(s)!=75)die("controller crash injection");
}
static int launcher_test_worker(void){
 uid_t r,e,s;gid_t gr,ge,gs;
 if(getresuid(&r,&e,&s)||getresgid(&gr,&ge,&gs)||r!=WORKER_UID||e!=WORKER_UID||s!=WORKER_UID||
    gr!=WORKER_GID||ge!=WORKER_GID||gs!=WORKER_GID||getgroups(0,NULL)!=0||
    prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1)return 1;
 for(int fd=3;fd<1024;fd++){if(fcntl(fd,F_GETFD)>=0||errno!=EBADF)return 2;}
 if(getenv("BRC_SUPERVISOR_FIXTURE_SECRET"))return 3;
 if(setuid(0)==0||geteuid()==0)return 4;
 if(rd("/control/policy")==0)return 5;
 int a=rd("/fixture/swap/one"),b=rd("/fixture/swap/two"),be=errno;
 return a==0&&b<0&&be==EACCES?0:6;
}
static void launcher_tests(struct brc_controller *c,uint64_t generation){
 char *args[]={"/init","--launch-test",NULL};
 char *env[]={"PATH=/usr/bin:/bin","HOME=/fixture/public","LC_ALL=C",NULL};
 int in=open("/dev/null",O_RDONLY|O_CLOEXEC);
 int secret=open("/control/policy",O_RDONLY);if(in<0||secret<0)die("launcher test descriptors");
 if(setenv("BRC_SUPERVISOR_FIXTURE_SECRET","synthetic",1))die("launcher env");
 struct brc_worker_spec spec={"/init","/fixture/public",args,env,WORKER_UID,WORKER_GID,in,1,2};
 pid_t p;int s;
 expect("launcher rejects stale generation",worker_launch(c,generation-1,&spec,&p)<0&&errno==ESTALE?0:-1,1);
 spec.uid=0;
 expect("launcher refuses privileged worker",worker_launch(c,generation,&spec,&p)<0&&errno==EINVAL?0:-1,1);
 spec.uid=WORKER_UID;spec.executable="/missing-brc-worker";
 expect("launcher reports exec failure",worker_launch(c,generation,&spec,&p)<0&&errno==ENOENT?0:-1,1);
 spec.executable="/init";
 if(worker_launch(c,generation,&spec,&p))die("launch isolated worker");
 if(waitpid(p,&s,0)<0)die("launch wait");
 expect("native launcher closes secret descriptors and environment and enforces scope",WIFEXITED(s)&&WEXITSTATUS(s)==0?0:-1,1);
 // Start the unmodified BRC dispatcher in a separate admitted worker.
 char *node[]={"/usr/bin/node","/brc-launch-agent-test.mjs",NULL};
 spec.executable=node[0];spec.argv=node;
 if(worker_launch(c,generation,&spec,&p))die("launch BRC dispatcher");
 if(waitpid(p,&s,0)<0)die("wait BRC dispatcher");
 expect("original BRC dispatcher through native supervisor",WIFEXITED(s)&&WEXITSTATUS(s)==0?0:-1,1);
 close(secret);close(in);unsetenv("BRC_SUPERVISOR_FIXTURE_SECRET");
 printf("BRC_NATIVE_WORKER_LAUNCH_COMPLETE\n");
}
static void controller_tests(int scopes,int rules,int names){
 if(access("/brc-generation-a.plan",F_OK))return;
 make_dir("/sys/fs/cgroup/brc-controller");
 make_dir("/control/transaction");if(chmod("/control/transaction",0700))die("controller state permissions");
 int dir=open("/sys/fs/cgroup/brc-controller",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 int state=open("/control/transaction",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 if(dir<0||state<0)die("controller directories");
 struct brc_controller c,other;struct brc_generation a={0};
 uint64_t g1=0x5000000000000001ull,g2=0x5000000000000002ull,g3=0x5000000000000003ull,g4=0x5000000000000004ull;
 if(controller_open(&c,state,dir,scopes,rules,names))die("controller lock");
 expect("second controller cannot acquire lock",controller_open(&other,state,dir,scopes,rules,names)<0&&errno==EWOULDBLOCK?0:-1,1);
 expect("initial state cannot admit unprotected work",controller_worker(&c,g1,1)<0?0:-1,1);
 if(generation_read("/brc-generation-a.plan",g1,&a)||controller_prepare(&c,&a))die("controller first prepare");
 expect("pending transaction cannot admit worker",controller_worker(&c,g1,1)<0?0:-1,1);
 if(controller_publish(&c,&a)||controller_recover(&c))die("controller first commit");
 expect("committed controller policy enforced",controller_worker(&c,g1,1),1);
 controller_close(&c);
 controller_crash(state,dir,scopes,rules,names,g2,0,1);
 if(controller_open(&c,state,dir,scopes,rules,names))die("controller reopen partial");
 expect("partial stage blocks admission until recovery",controller_worker(&c,g1,1)<0?0:-1,1);
 if(controller_recover(&c))die("recover partial stage");
 expect("partial stage removed",controller_verify(&c,g2,0,0),1);
 expect("previous policy survives partial stage crash",controller_worker(&c,g1,1),1);
 controller_close(&c);
 controller_crash(state,dir,scopes,rules,names,g3,0,0);
 if(controller_open(&c,state,dir,scopes,rules,names)||controller_recover(&c))die("recover staged generation");
 expect("fully staged unused candidate removed",controller_verify(&c,g3,0,0),1);
 expect("previous policy survives staged crash",controller_worker(&c,g1,1),1);
 // Keep a real mapped worker alive before the next update.
 controller_close(&c);pid_t live=launch_mapping_worker(dir);
 controller_crash(state,dir,scopes,rules,names,g4,1,0);
 int s;if(waitpid(live,&s,0)<0||!WIFSIGNALED(s)||WTERMSIG(s)!=SIGKILL)die("controller drain mapping");
 if(controller_open(&c,state,dir,scopes,rules,names))die("recover published generation");
 expect("published but uncommitted state blocks admission",controller_worker(&c,g4,0)<0?0:-1,1);
 if(controller_recover(&c))die("recover published generation");
 expect("published policy survives controller death",controller_worker(&c,g4,0),1);
 expect("old generation removed after recovery",controller_verify(&c,g1,0,0),1);
 expect("recovery idempotent",controller_recover(&c),1);
 expect("stale expected generation cannot admit",controller_worker(&c,g1,1)<0?0:-1,1);
 // A missing committed map record must prevent recovery and admission.
 struct brc_generation b={0};if(generation_read("/brc-generation-b.plan",g4,&b))die("load committed plan");
 if(bpf_map_delete_elem(rules,&b.inodes[0].key))die("inject missing map entry");
 expect("recovery rejects incomplete committed generation",controller_recover(&c)<0&&errno==ESTALE?0:-1,1);
 expect("incomplete committed generation refuses admission",controller_worker(&c,g4,0)<0?0:-1,1);
 if(bpf_map_update_elem(rules,&b.inodes[0].key,&b.inodes[0].mask,1)||controller_recover(&c))die("restore fixture map");
 // Same number of map entries is not enough: mutate a mask and replace a key.
 uint32_t altered=b.inodes[0].mask^R;
 if(bpf_map_update_elem(rules,&b.inodes[0].key,&altered,2))die("inject changed mask");
 expect("same-count mask tampering refuses recovery",controller_recover(&c)<0&&errno==ESTALE?0:-1,1);
 expect("same-count mask tampering refuses admission",controller_worker(&c,g4,0)<0?0:-1,1);
 if(bpf_map_update_elem(rules,&b.inodes[0].key,&b.inodes[0].mask,2)||controller_recover(&c))die("restore changed mask");
 struct object_key wrong=b.inodes[0].key;wrong.ino=UINT64_MAX-1;
 if(bpf_map_delete_elem(rules,&b.inodes[0].key)||bpf_map_update_elem(rules,&wrong,&b.inodes[0].mask,1))die("substitute key");
 expect("same-count key substitution refuses admission",controller_worker(&c,g4,0)<0?0:-1,1);
 if(bpf_map_delete_elem(rules,&wrong)||bpf_map_update_elem(rules,&b.inodes[0].key,&b.inodes[0].mask,1)||controller_recover(&c))die("restore substituted key");
 char manifest[40];if(controller_manifest_name(g4,manifest)||renameat(state,manifest,state,"manifest.valid"))die("save manifest");
 expect("missing exact manifest refuses admission",controller_worker(&c,g4,0)<0?0:-1,1);
 if(renameat(state,"manifest.valid",state,manifest)||controller_recover(&c))die("restore manifest");
 printf("BRC_EXACT_POLICY_MANIFEST_VERIFIED\n");
 // Invalid durable record fails closed.
 if(renameat(state,"state",state,"state.valid"))die("save state");
 int fd=openat(state,"state",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
 if(fd<0||write(fd,"bad",3)!=3||close(fd))die("corrupt state fixture");
 expect("corrupt state refuses admission",controller_worker(&c,g4,0)<0?0:-1,1);
 expect("corrupt state refuses recovery",controller_recover(&c)<0&&errno==EINVAL?0:-1,1);
 if(renameat(state,"state.valid",state,"state")||controller_recover(&c))die("restore valid state");
 expect("restored committed state retains protection",controller_worker(&c,g4,0),1);
 launcher_tests(&c,g4);
 if(scope_drain(dir)||bpf_map_delete_elem(scopes,&c.scope)||controller_remove(&c,g4))die("controller cleanup");
 generation_free(&a);generation_free(&b);controller_close(&c);
 if(unlinkat(state,"state",0)||unlinkat(state,"lock",0))die("controller state cleanup");
 close(state);close(dir);
 if(rmdir("/control/transaction")||rmdir("/sys/fs/cgroup/brc-controller"))die("controller directories cleanup");
 printf("BRC_SERIALIZED_CONTROLLER_CRASH_RECOVERY_COMPLETE\n");
}
static int refresh_test_worker(void){
 int a=rd("/fixture/dynamic/old"),ae=errno;
 int b=rd("/fixture/dynamic/renamed"),be=errno;
 int c=rd("/fixture/public/dynamic-alias"),ce=errno;
 return a<0&&ae==EACCES&&b<0&&be==EACCES&&c<0&&ce==EACCES&&rd("/fixture/public/a")==0?0:1;
}
static void refresh_tests(int scopes,int rules,int names){
 if(access("/brc-refresh-b.plan",F_OK))return;
 make_dir("/sys/fs/cgroup/brc-refresh");make_dir("/control/refresh");
 if(chmod("/control/refresh",0700))die("refresh control mode");
 int dir=open("/sys/fs/cgroup/brc-refresh",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 int state=open("/control/refresh",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 if(dir<0||state<0)die("refresh directory");
 struct brc_controller c;struct brc_generation a={0},b={0};
 uint64_t ga=0x6000000000000001ull,gb=0x6000000000000002ull;
 if(controller_open(&c,state,dir,scopes,rules,names)||
    generation_read("/brc-refresh-a.plan",ga,&a)||generation_read("/brc-refresh-b.plan",gb,&b))die("refresh plans");
 if(controller_prepare(&c,&a)||controller_publish(&c,&a)||controller_recover(&c))die("refresh initial policy");
 if(controller_prepare(&c,&b)||controller_publish(&c,&b)||controller_recover(&c))die("refresh new policy");
 char *args[]={"/init","--refresh-test",NULL};
 char *env[]={"PATH=/usr/bin:/bin","HOME=/fixture/public","LC_ALL=C",NULL};
 int in=open("/dev/null",O_RDONLY|O_CLOEXEC);if(in<0)die("refresh input");
 struct brc_worker_spec spec={"/init","/fixture/public",args,env,WORKER_UID,WORKER_GID,in,1,2};
 pid_t child;int status;
 if(worker_launch(&c,gb,&spec,&child)||waitpid(child,&status,0)<0||!WIFEXITED(status)||WEXITSTATUS(status))die("refresh actual worker");
 expect("refresh leaves direct owner access unchanged",rd("/fixture/public/dynamic-alias"),1);
 if(scope_drain(dir)||bpf_map_delete_elem(scopes,&c.scope)||controller_remove(&c,gb))die("refresh cleanup");
 generation_free(&a);generation_free(&b);controller_close(&c);close(in);
 if(unlinkat(state,"state",0)||unlinkat(state,"lock",0))die("refresh state cleanup");
 close(state);close(dir);
 if(rmdir("/control/refresh")||rmdir("/sys/fs/cgroup/brc-refresh"))die("refresh directories cleanup");
 printf("BRC_QUIESCENT_REFRESH_KERNEL_PASS\n");
}
static uint64_t monotonic_ns(void){
 struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))die("monotonic clock");
 return (uint64_t)t.tv_sec*1000000000ull+(uint64_t)t.tv_nsec;
}
static uint64_t benchmark_worker(int dir,int scoped){
 int gate[2],result[2];if(pipe(gate)||pipe(result))die("benchmark pipe");
 pid_t p=fork();if(p<0)die("benchmark fork");
 if(!p){
  close(gate[1]);close(result[0]);char x;
  if(read(gate[0],&x,1)!=1)_exit(90);
  close(gate[0]);drop_worker_privileges();
  uint64_t start=monotonic_ns();
  for(int i=0;i<5000;i++)if(rd("/fixture/public/a"))_exit(91);
  uint64_t ns=monotonic_ns()-start;
  if(write(result[1],&ns,sizeof(ns))!=(ssize_t)sizeof(ns))_exit(92);
  _exit(0);
 }
 close(gate[0]);close(result[1]);
 if(scoped&&scope_admit(dir,p))die("benchmark admission");
 if(write(gate[1],"1",1)!=1)die("benchmark release");
 close(gate[1]);uint64_t ns=0;
 ssize_t n=read(result[0],&ns,sizeof(ns));close(result[0]);
 int s;if(waitpid(p,&s,0)<0||!WIFEXITED(s)||WEXITSTATUS(s)||n!=(ssize_t)sizeof(ns)||!ns)die("benchmark failed");
 return ns;
}
static uint64_t median3(uint64_t *v){
 if(v[0]>v[1]){uint64_t t=v[0];v[0]=v[1];v[1]=t;}
 if(v[1]>v[2]){uint64_t t=v[1];v[1]=v[2];v[2]=t;}
 if(v[0]>v[1]){uint64_t t=v[0];v[0]=v[1];v[1]=t;}
 return v[1];
}
static void benchmark(int dir){
 uint64_t base[3],protected[3];
 // Warm the same files and alternate two workers with the same UID.
 (void)benchmark_worker(dir,0);(void)benchmark_worker(dir,1);
 for(int i=0;i<3;i++){base[i]=benchmark_worker(dir,0);protected[i]=benchmark_worker(dir,1);}
 uint64_t a=median3(base),b=median3(protected);
 printf("BRC_FILE_BENCHMARK opens_per_sample=5000 baseline_ns=%llu scoped_ns=%llu ratio=%.3f\n",
  (unsigned long long)a,(unsigned long long)b,(double)b/(double)a);
 // This is a gross regression guard in an emulated fixture, not a production SLA.
 expect("file access gross regression guard",b<20*a&&b<30000000000ull?0:-1,1);
}
static void lifecycle_tests(int rules,uint64_t scope,int dir){
 expect("generation starts empty",scope_populated(dir)==0?0:-1,1);
 // The previous fixture worker must have exited before policy changes.
 if(scope_populated(dir)!=0)die("previous generation still populated");
 expect("read permitted before tightening",access_worker(dir,0),1);
 pid_t old=launch_mapping_worker(dir);
 expect("mapped worker generation is populated",scope_populated(dir)==1?0:-1,1);
 if(scope_drain(dir))die("drain mapped worker and descendants");
 int status;if(waitpid(old,&status,0)<0)die("wait revoked worker");
 expect("old mapping holder terminated",WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL?0:-1,1);
 expect("all descendants drained",scope_populated(dir)==0?0:-1,1);
 // An independent, newly admitted process must observe the tighter rules.
 rule(rules,scope,"/fixture/revoke/a",R|W|D);
 expect("new worker sees tightened rule",access_worker(dir,1),1);
 if(scope_populated(dir)!=0)die("generation still populated");
 // Recovery: restart the test worker while retaining kernel policy.
 expect("restarted worker retains tightened rule",access_worker(dir,1),1);
 expect("unscoped owner unaffected by update",rd("/fixture/revoke/a"),1);
 printf("BRC_GENERATION_LIFECYCLE_COMPLETE\n");
}
static int guest(void){
 if(getpid()!=1){fprintf(stderr,"Refusing host execution: requires isolated guest PID 1\n");return 2;}
 setvbuf(stdout,NULL,_IONBF,0);
 struct rlimit rl={RLIM_INFINITY,RLIM_INFINITY};setrlimit(RLIMIT_MEMLOCK,&rl);
 make_dir("/dev");if(mount("devtmpfs","/dev","devtmpfs",0,NULL)&&errno!=EBUSY)die("mount guest devtmpfs");
 make_dir("/proc");make_dir("/sys");make_dir("/sys/fs");make_dir("/sys/fs/cgroup");
 if(mount("proc","/proc","proc",0,NULL)&&errno!=EBUSY)die("mount proc");
 if(mount("sysfs","/sys","sysfs",0,NULL)&&errno!=EBUSY)die("mount sysfs");
 struct stat btf; if(stat("/sys/kernel/btf/vmlinux",&btf))die("guest kernel BTF missing");
 printf("Guest kernel BTF bytes: %lld\n",(long long)btf.st_size);
 make_dir("/sys/fs/cgroup");
 if(mount("none","/sys/fs/cgroup","cgroup2",0,NULL)&&errno!=EBUSY)die("mount cgroup2");
 make_dir("/sys/fs/cgroup/brc-fixture");
 struct stat cg;if(stat("/sys/fs/cgroup/brc-fixture",&cg))die("scope stat");uint64_t scope=cg.st_ino;
 make_dir("/fixture");const char *dirs[]={"public","private","individual","backup","no-create","readonly","relocated","read-blocked","revoke","swap","dynamic"};
 for(unsigned i=0;i<sizeof(dirs)/sizeof(*dirs);i++){char p[128];snprintf(p,sizeof(p),"/fixture/%s",dirs[i]);make_dir(p);}
 file("/fixture/public/a","public");file("/fixture/private/a","private");
 file("/fixture/private/later","protected");file("/fixture/public/exchange","ordinary");
 file("/fixture/individual/keep","keep");file("/fixture/individual/other","other");
 file("/fixture/backup/old","backup");file("/fixture/no-create/old","old");file("/fixture/readonly/a","r");
 file("/fixture/revoke/a","revocable");
 file("/fixture/swap/one","one");file("/fixture/swap/two","two");
 file("/fixture/dynamic/old","old");
 file("/fixture/relocated/selected","selected");file("/fixture/read-blocked/a","restricted read");
 if(link("/fixture/individual/keep","/fixture/public/alias")||link("/fixture/private/a","/fixture/public/private-alias")||symlink("/fixture/private/a","/fixture/public/symlink"))die("links");
 make_dir("/control");if(chmod("/control",0700))die("controller directory mode");
 file("/control/policy","synthetic supervisor policy");
 if(chmod("/control/policy",0600))die("controller policy mode");
 audit_tests();
 make_dir("/etc");
 file("/etc/passwd","root:x:0:0:root:/root:/bin/sh\nbrcworker:x:10001:10001:Test worker:/fixture/public:/bin/sh\n");
 file("/etc/group","root:x:0:\nbrcworker:x:10001:\n");
 own_fixture("/fixture");
 int held=open("/fixture/private/a",O_RDONLY);if(held<0||dup2(held,50)<0)die("fixture handle");if(held!=50)close(held);
 struct bpf_object *obj=bpf_object__open_file("/protection.bpf.o",NULL);
 if(!obj||libbpf_get_error(obj))die("open BPF object");
 if(bpf_object__load(obj))die("load BPF");
 struct bpf_link *links[32];int n=0;struct bpf_program *prog=NULL;
 while((prog=bpf_object__next_program(obj,prog))){
  if(n>=32)die("too many links");
  struct bpf_link *l=bpf_program__attach_lsm(prog);
  if(!l||libbpf_get_error(l)){fprintf(stderr,"attach failed %s\n",bpf_program__name(prog));die("attach LSM");}
  links[n++]=l;printf("ATTACHED %s\n",bpf_program__name(prog));
 }
 if(n!=15)die("unexpected hook count");
 int scopes=bpf_object__find_map_fd_by_name(obj,"scopes"),rules=bpf_object__find_map_fd_by_name(obj,"rules");
 int names=bpf_object__find_map_fd_by_name(obj,"names");if(scopes<0||rules<0||names<0)die("maps");
 if(access("/brc-policy-plan.mjs",F_OK)==0){
  // Bind mounts can share the same st_dev as the protected root.
  const char *target="/fixture/private/bind target";
  make_dir(target);
  if(mount("/fixture/public",target,NULL,MS_BIND,NULL))die("fixture bind mount");
  int bound=run_external("/usr/bin/node","/brc-mount-boundary-test.mjs","bound");
  if(umount(target))die("fixture bind unmount");
  int unbound=run_external("/usr/bin/node","/brc-mount-boundary-test.mjs","unbound");
  if(rmdir(target))die("fixture bind cleanup");
  if(bound||unbound)die("mount boundary compiler verification");
  setup_loopback();
  if(run_external("/usr/bin/node","/brc-policy-plan.mjs",NULL))die("compile saved policy");
  load_plan(rules,names,scope);
 }else{
 rule(rules,scope,"/fixture/private",R|W|C|D|FOLDER);
 rule(rules,scope,"/fixture/individual/keep",R|W|D);
 rule(rules,scope,"/fixture/individual",ANCESTOR);
 rule(rules,scope,"/fixture/backup",W|D|FOLDER);
 rule(rules,scope,"/fixture/no-create",C|FOLDER);
 rule(rules,scope,"/fixture/readonly",W|FOLDER);
 rule(rules,scope,"/fixture/private/a",R|W|D);
 rule(rules,scope,"/fixture/private/later",R|W|D);
 rule(rules,scope,"/fixture/read-blocked",R|FOLDER);
 rule(rules,scope,"/fixture/relocated/selected",R|W|D);
 name_rule(names,scope,"/fixture/relocated","selected",R|W|C|D);
 name_rule(names,scope,"/fixture/relocated","absent",R|W|C|D);
 }
 if(bpf_map_update_elem(scopes,&scope,&scope,1))die("publish initial generation");
 if(link("/fixture/private/later","/fixture/public/later-alias"))die("owner later alias");
 if(rename("/fixture/relocated/selected","/fixture/relocated/moved"))die("owner rename");
 file("/fixture/relocated/selected","replacement");
 int sockets[2];if(socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,sockets))die("fixture descriptor socket");
 if(send_fixture_fd(sockets[0],"/fixture/private/a")||send_fixture_fd(sockets[0],"/fixture/public/a"))die("queue fixture descriptors");
 int gate[2];if(pipe(gate))die("pipe");
 pid_t p=fork();if(p<0)die("fork worker");
 if(!p){
  close(sockets[0]);close(gate[1]);
  if(dup2(sockets[1],51)<0||fcntl(51,F_SETFD,0))_exit(97);
  if(sockets[1]!=51)close(sockets[1]);
  char x;if(read(gate[0],&x,1)!=1)_exit(98);close(gate[0]);drop_worker_privileges();execl("/init","/init","--worker",NULL);_exit(99);
 }
 close(sockets[0]);close(sockets[1]);
 close(gate[0]);int fd=open("/sys/fs/cgroup/brc-fixture/cgroup.procs",O_WRONLY);if(fd<0)die("scope procs");
 char pid[32];int len=snprintf(pid,sizeof(pid),"%d",p);if(write(fd,pid,len)!=len)die("scope assignment");close(fd);
 if(write(gate[1],"1",1)!=1)die("release worker");
 close(gate[1]);
 int s;if(waitpid(p,&s,0)<0)die("wait worker");
 if(!WIFEXITED(s)||WEXITSTATUS(s))die("initial worker failed");
 int ac=bpf_object__find_map_fd_by_name(obj,"audit_counts"),ae=bpf_object__find_map_fd_by_name(obj,"audit_events");
 int events=bpf_object__find_map_fd_by_name(obj,"events"),losses=bpf_object__find_map_fd_by_name(obj,"losses");
 if(events<0||losses<0)die("access audit maps");
 if(ac<0||ae<0)die("audit maps");
 uint64_t counts[7]={0};
 for(uint32_t i=0;i<7;i++)if(bpf_map_lookup_elem(ac,&i,&counts[i]))die("audit read");
 if(!counts[1]||!counts[2]||!counts[4]||!counts[5])die("missing actual hook decisions");
 struct stat selected;if(stat("/fixture/private/a",&selected))die("audit fixture stat");
 struct audit_probe probe={.generation=scope,.ino=selected.st_ino};
 struct ring_buffer *rb=ring_buffer__new(ae,audit_sample,&probe,NULL);
 if(!rb||libbpf_get_error(rb))die("audit ring");
 if(ring_buffer__consume(rb)<0||!probe.seen||!probe.matched||probe.bad)die("audit event contract");
 if(rd("/fixture/private/a"))die("owner baseline audit read");
 for(uint32_t i=0;i<7;i++){uint64_t v;if(bpf_map_lookup_elem(ac,&i,&v)||v!=counts[i])die("unscoped owner must not enter scoped audit");}
 printf("BRC_KERNEL_AUDIT_PASS levels=%llu,%llu,%llu,%llu,%llu events=%u lost=%llu\n",
 (unsigned long long)counts[1],(unsigned long long)counts[2],(unsigned long long)counts[3],
 (unsigned long long)counts[4],(unsigned long long)counts[5],probe.seen,(unsigned long long)counts[6]);

 int scope_dir=open("/sys/fs/cgroup/brc-fixture",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 if(scope_dir<0)die("scope directory");
 uint64_t before_loss=counts[6];
 audit_worker(scope_dir,3000,0);
 if(ring_buffer__consume(rb)<0||probe.bad)die("overflow audit ring");
 uint64_t invalid_generation=0;
 if(bpf_map_update_elem(scopes,&scope,&invalid_generation,2))die("fixture unverified scope");
 audit_worker(scope_dir,1,1);
 if(bpf_map_update_elem(scopes,&scope,&scope,2))die("restore fixture scope");
 if(ring_buffer__consume(rb)<0||probe.bad)die("unverified audit ring");
 ring_buffer__free(rb);
 for(uint32_t i=0;i<7;i++)if(bpf_map_lookup_elem(ac,&i,&counts[i]))die("audit reread");
 if(!counts[3]||counts[6]<=before_loss||counts[3]+counts[4]+counts[5]!=probe.seen+counts[6])die("audit loss accounting");
 audit_snapshot(counts,&probe);
 printf("BRC_KERNEL_AUDIT_LOSS_PASS received=%u lost=%llu unverified=%llu\n",probe.seen,(unsigned long long)counts[6],(unsigned long long)counts[3]);
 if(access("/brc-audit-web-test.mjs",F_OK)==0&&run_external("/usr/bin/node","/brc-audit-web-test.mjs",NULL))die("actual kernel audit web");
 lifecycle_tests(rules,scope,scope_dir);
 generation_tests(scopes,rules,names);
 controller_tests(scopes,rules,names);
 refresh_tests(scopes,rules,names);
 benchmark(scope_dir);
 // Persist the kernel references in a root-only guest bpffs. Closing every
 // controller descriptor must not detach the policy from live/restarted tasks.
 make_dir("/sys/fs/bpf");
 if(mount("bpf","/sys/fs/bpf","bpf",0,"mode=0700")&&errno!=EBUSY)die("mount guest bpffs");
 // Only the isolated guest bpffs is changed. The trusted broker requires a private ancestor.
 if(chmod("/sys/fs/bpf",0700))die("guest bpffs root mode");
 make_dir("/sys/fs/bpf/brc");
 if(chmod("/sys/fs/bpf/brc",0700))die("pin directory permissions");
 for(int i=0;i<n;i++){
  char pin[128];snprintf(pin,sizeof(pin),"/sys/fs/bpf/brc/link%d",i);
  if(bpf_link__pin(links[i],pin))die("pin LSM link");
 }
 if(bpf_obj_pin(rules,"/sys/fs/bpf/brc/rules")||
    bpf_obj_pin(names,"/sys/fs/bpf/brc/names")||
    bpf_obj_pin(scopes,"/sys/fs/bpf/brc/scopes")||bpf_obj_pin(ac,"/sys/fs/bpf/brc/audit_counts")||bpf_obj_pin(ae,"/sys/fs/bpf/brc/audit_events")||bpf_obj_pin(events,"/sys/fs/bpf/brc/events")||bpf_obj_pin(losses,"/sys/fs/bpf/brc/losses"))die("pin policy maps");
 for(int i=n-1;i>=0;i--)bpf_link__destroy(links[i]);
 bpf_object__close(obj);
 expect("policy retained after controller handles close",access_worker(scope_dir,1),1);
 int recovered=bpf_obj_get("/sys/fs/bpf/brc/rules");
 int recovered_names=bpf_obj_get("/sys/fs/bpf/brc/names");
 int recovered_scopes=bpf_obj_get("/sys/fs/bpf/brc/scopes");
 if(recovered<0||recovered_names<0||recovered_scopes<0)die("recover pinned policy");
 if(scope_populated(scope_dir)!=0)die("recovery scope populated");
 provision_tests();
 broker_tests();
 if(access("/brc-live-control-test.mjs",F_OK)==0)expect("live web policy changes through independent controller and persistent worker",run_external("/usr/bin/node","/brc-live-control-test.mjs",NULL),1);
 rule(recovered,scope,"/fixture/revoke/a",W|D);
 expect("recovered controller can apply policy after drain",access_worker(scope_dir,0),1);
 rule(recovered,scope,"/fixture/revoke/a",R|W|D);
 expect("recovered controller can restore restriction",access_worker(scope_dir,1),1);
 close(recovered);close(recovered_names);close(recovered_scopes);
 make_dir("/data/file-access-audit/collector");
 if(chmod("/data/file-access-audit/collector",0700))die("collector state directory");
 pid_t collect=fork();if(collect<0)die("collector fork");
 if(!collect){execl("/audit-collector","/audit-collector","/sys/fs/bpf/brc","/data/file-access-audit/collector","--once",NULL);_exit(99);}
 int cs;if(waitpid(collect,&cs,0)<0||!WIFEXITED(cs)||WEXITSTATUS(cs))die("collector initial snapshot");
 if(access("/brc-audit-web-test.mjs",F_OK)==0&&run_external("/usr/bin/node","/brc-audit-web-test.mjs","collector-first"))die("collector first verification");
 audit_worker(scope_dir,5,0);
 collect=fork();if(collect<0)die("collector restart");
 if(!collect){execl("/audit-collector","/audit-collector","/sys/fs/bpf/brc","/data/file-access-audit/collector","--once",NULL);_exit(99);}
 if(waitpid(collect,&cs,0)<0||!WIFEXITED(cs)||WEXITSTATUS(cs))die("collector restarted snapshot");
 if(access("/brc-audit-web-test.mjs",F_OK)==0&&run_external("/usr/bin/node","/brc-audit-web-test.mjs","collector-second"))die("collector restart verification");
 printf("BRC_AUDIT_COLLECTOR_RESTART_PASS\n");
 if(scope_drain(scope_dir))die("final scope drain");
 close(scope_dir);
 printf("BRC_PINNED_POLICY_RECOVERY_COMPLETE\n");
 expect("unscoped owner still reads",rd("/fixture/private/a"),1);
 expect("unscoped owner still writes",wr("/fixture/private/a",0),1);
 expect("supervisor retains control-file access",rd("/control/policy"),1);
 for(int i=n-1;i>=0;i--){
  char pin[128];snprintf(pin,sizeof(pin),"/sys/fs/bpf/brc/link%d",i);
  if(unlink(pin))die("unpin LSM link");
 }
 if(unlink("/sys/fs/bpf/brc/rules")||unlink("/sys/fs/bpf/brc/names")||unlink("/sys/fs/bpf/brc/scopes")||unlink("/sys/fs/bpf/brc/audit_counts")||unlink("/sys/fs/bpf/brc/audit_events")||unlink("/sys/fs/bpf/brc/events")||unlink("/sys/fs/bpf/brc/losses")||
    rmdir("/sys/fs/bpf/brc")||umount("/sys/fs/bpf"))die("cleanup pinned guest policy");
 if(!WIFEXITED(s)||WEXITSTATUS(s)||failures){printf("BRC_GUEST_FAIL\n");return 1;}
 printf("BRC_GUEST_PASS\n");return 0;
}
int main(int argc,char **argv){
 if(argc==2&&!strcmp(argv[1],"--descendant")){int r=rd("/fixture/private/a");return (r<0&&(errno==EACCES||errno==EPERM))?0:1;}
 if(argc==2&&!strcmp(argv[1],"--worker"))return worker();
 if(argc==2&&(!strcmp(argv[1],"--launch-test")||!strcmp(argv[1],"/brc-launch-test")))return launcher_test_worker();
 if(argc==2&&!strcmp(argv[1],"/brc-mount-isolation-test")){
  if(getuid()!=WORKER_UID||prctl(PR_GET_SECCOMP,0,0,0,0)!=SECCOMP_MODE_FILTER)return 2;
  // Kernel submission and namespace entry return fixed errors before
  // processing arguments. This is a restriction, not async I/O support.
  if(syscall(SYS_io_uring_setup,0,NULL)!=-1||errno!=ENOSYS)return 3;
  if(syscall(SYS_io_setup,0,NULL)!=-1||errno!=ENOSYS)return 4;
  if(unshare(0)!=-1||errno!=EPERM)return 5;
  pid_t p=fork();if(p<0)return 6;
  if(!p){
   if(syscall(SYS_io_uring_enter,-1,0,0,0,NULL,0)!=-1||errno!=ENOSYS)_exit(7);
   if(unshare(CLONE_NEWUSER)!=-1||errno!=EPERM)_exit(8);
   _exit(rd("/fixture/public/a")?9:0);
  }
  int s;if(waitpid(p,&s,0)!=p||!WIFEXITED(s)||WEXITSTATUS(s))return 10;
  file("/fixture/public/mount-ready","ready");
  const struct timespec delay={.tv_nsec=20000000};
  unsigned loops=0;
  while(access("/fixture/public/mount-continue",F_OK)){
   if(++loops>500)return 11;
   nanosleep(&delay,NULL);
  }
  int fd=open("/fixture/public/mount-view/data",O_RDONLY);char c=0;
  if(fd<0||read(fd,&c,1)!=1||c!='A')return 12;
  close(fd);return 0;
 }
 if(argc==2&&!strcmp(argv[1],"/brc-link-hold-test")){
  if(getuid()!=WORKER_UID)return 2;
  int fd=open("/fixture/public/link-ready",O_CREAT|O_EXCL|O_WRONLY,0600);
  if(fd<0)return 2;
  close(fd);pid_t descendant=fork();if(descendant<0)return 2;
  // The health monitor must drain both the direct worker and its descendant.
  for(;;)pause();
 }
 if(argc==2&&!strcmp(argv[1],"--refresh-test"))return refresh_test_worker();
 if(getpid()!=1){fprintf(stderr,"Guest only\n");return 2;}
 int r=guest();printf("BRC_GUEST_EXIT %d\n",r);sync();reboot(RB_POWER_OFF);return r;
}
