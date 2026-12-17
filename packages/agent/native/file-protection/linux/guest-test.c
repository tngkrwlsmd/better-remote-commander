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
#include <sys/uio.h>
#include <sys/sendfile.h>
#include <linux/aio_abi.h>
#include <linux/io_uring.h>
#include <poll.h>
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
static int run_cli(char *const argv[]){
 pid_t p=fork();if(p<0)die("controller cli fork");
 if(!p){execv("/brc-controller",argv);_exit(99);}
 int s;if(waitpid(p,&s,0)<0)die("controller cli wait");
 return WIFEXITED(s)?WEXITSTATUS(s):128+WTERMSIG(s);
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
 close(dir);if(rmdir(p))die("audit directory cleanup");
 printf("BRC_CONTROL_AUDIT_ROTATION_PASS\n");
}
static pid_t launch_broker(const char *socket_dir,const char *pins,const char *state,const char *scope){
 pid_t p=fork();if(p<0)die("broker fork");
 if(!p){
  execl("/brc-broker","/brc-broker",socket_dir,"/brc-controller",pins,state,scope,"10002","10001","10001","/usr/bin/node","/fixture/live-worker","/brc-worker-rpc.mjs","/protection.bpf.o",NULL);
  _exit(99);
 }
 return p;
}
static void await_broker(pid_t broker,const char *sock){
 const struct timespec delay={.tv_nsec=20000000};
 struct sockaddr_un addr={.sun_family=AF_UNIX};strcpy(addr.sun_path,sock);
 // Fresh BPF verification is much slower than opening existing pins
 // on a software-emulated guest. Keep the explicit startup deadline.
 for(unsigned i=0;i<6000;i++){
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
 if(mkdir(pins,0700)||mkdir(state,0700)||mkdir(scope,0755)||mkdir("/brc-broker-socket",0711)||mkdir("/fixture/live-worker",0755)||mkdir("/brc-broker-control",0700)||chown("/brc-broker-control",10002,10002))die("broker fixture directories");
 file("/fixture/live-worker/one","one-fixture");file("/fixture/live-worker/two","two-fixture");
 own_fixture("/fixture/live-worker");
 char *retire[]={"/brc-controller","retire",(char*)pins,(char*)state,(char*)scope,NULL};
 const char *sock="/brc-broker-socket/control.sock";
 // Fresh startup must never overwrite unrelated state or incomplete pins.
 const char *unknown="/control/broker-test/unexpected";
 file(unknown,"preserve");
 int s0;
 pid_t refused=launch_broker("/brc-broker-socket",pins,state,scope);
 if(waitpid(refused,&s0,0)!=refused)die("unknown-state startup wait");
 expect("fresh broker rejects unknown state",WIFEXITED(s0)&&WEXITSTATUS(s0)==2?0:-1,1);
 expect("unknown state preserved",access(unknown,F_OK),1);
 expect("no socket on failed provisioning",access(sock,F_OK)<0&&errno==ENOENT?0:-1,1);
 if(unlink(unknown))die("remove synthetic unknown state");
 const char *partial="/sys/fs/bpf/brc-broker-test/unexpected";
 if(mkdir(partial,0700))die("synthetic incomplete pins");
 refused=launch_broker("/brc-broker-socket",pins,state,scope);
 if(waitpid(refused,&s0,0)!=refused)die("partial pin startup wait");
 expect("broker refuses incomplete pin set",WIFEXITED(s0)&&WEXITSTATUS(s0)==2?0:-1,1);
 expect("unknown pin directory preserved",access(partial,F_OK),1);
 if(rmdir(partial))die("remove synthetic incomplete pins");
 pid_t broker=launch_broker("/brc-broker-socket",pins,state,scope);
 await_broker(broker,sock);
 expect("fresh broker provisions real LSM links",access("/sys/fs/bpf/brc-broker-test/link0",F_OK),1);
 puts("BRC_BROKER_FRESH_PROVISION_PASS");
 pid_t duplicate=launch_broker("/brc-broker-socket",pins,state,scope);int duplicate_status;
 if(waitpid(duplicate,&duplicate_status,0)!=duplicate)die("duplicate broker wait");
 expect("second broker cannot take active socket or scope",WIFEXITED(duplicate_status)&&WEXITSTATUS(duplicate_status)==2?0:-1,1);
 if(mkdir("/brc-broker-alt",0711))die("alternate socket directory");
 duplicate=launch_broker("/brc-broker-alt",pins,state,scope);
 if(waitpid(duplicate,&duplicate_status,0)!=duplicate)die("alternate broker wait");
 expect("alternate socket cannot bypass shared state lock",WIFEXITED(duplicate_status)&&WEXITSTATUS(duplicate_status)==2?0:-1,1);
 expect("alternate socket not exposed",access("/brc-broker-alt/control.sock",F_OK)<0&&errno==ENOENT?0:-1,1);
 if(unlink("/brc-broker-alt/broker.lock")||rmdir("/brc-broker-alt"))die("alternate socket cleanup");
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
 broker=launch_broker("/brc-broker-socket",pins,state,scope);await_broker(broker,sock);
 control=fork();if(control<0)die("crash control fork");
 if(!control){
  if(setgroups(0,NULL)||setgid(10002)||setuid(10002)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))_exit(98);
  execl("/usr/bin/node","/usr/bin/node","/brc-broker-client-test.mjs","crash",NULL);_exit(99);
 }
 const char *marker="/fixture/live-worker/crash-ready";
 struct timespec delay={.tv_nsec=20000000};unsigned loops=0;
 while(access(marker,F_OK)){
  if(++loops>500||waitpid(control,NULL,WNOHANG)==control)die("broker crash fixture readiness");
  nanosleep(&delay,NULL);
 }
 int scfd=open(scope,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
 if(scfd<0)die("broker crash scope");
 expect("active broker scope before crash",scope_populated(scfd)==1?0:-1,1);
 if(kill(broker,SIGKILL)||waitpid(broker,&s,0)!=broker||!WIFSIGNALED(s))die("broker crash injection");
 expect("crashed broker leaves socket for validated recovery",access(sock,F_OK),1);
 // Startup must recover persisted state and drain old workers before listen.
 broker=launch_broker("/brc-broker-socket",pins,state,scope);await_broker(broker,sock);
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
 char path[256];const char *files[]={"lock","run.lock","broker.lock","audit.log","audit.lock","access.log","access.lock","access.old"};
 for(unsigned i=0;i<sizeof(files)/sizeof(*files);i++){
  snprintf(path,sizeof(path),"%s/%s",state,files[i]);
  if(unlink(path)&&errno!=ENOENT)die("broker state cleanup");
 }
 if(rmdir(pins)||rmdir(state)||rmdir(scope)||rmdir("/brc-broker-socket")||
    run_external("/usr/bin/rm","-rf","/fixture/live-worker")||
    run_external("/usr/bin/rm","-rf","/brc-broker-control"))die("broker cleanup");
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
 // Drain must synchronize with the native supervisor, not just cgroup.kill.
 p=fork();if(p<0)die("drain completion controller fork");
 if(!p){execv("/brc-controller",hold);_exit(99);}
 loops=0;
 while(access("/fixture/public/link-ready",F_OK)){
  if(++loops>500||waitpid(p,&s,WNOHANG)==p)die("drain completion readiness");
  nanosleep(&delay,NULL);
 }
 expect("explicit drain completes supervisor transaction",run_cli(drain),1);
 char completion_lock[256];
 const char *completion_files[]={"run.lock","access.lock"};
 for(unsigned i=0;i<2;i++){
  snprintf(completion_lock,sizeof(completion_lock),"%s/%s",state,completion_files[i]);
  int f=open(completion_lock,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
  if(f<0)die("drain completion lock");
  expect("drain returns with supervisor and collector locks released",flock(f,LOCK_SH|LOCK_NB),1);
  close(f);
 }
 if(waitpid(p,&s,0)!=p)die("drain completion supervisor wait");
 if(unlink("/fixture/public/link-ready"))die("drain completion marker cleanup");
 puts("BRC_DRAIN_SUPERVISOR_COMPLETION_PASS");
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
/* Actual legacy Linux AIO requests on descriptors opened before admission.
 * Errors can be returned by submission or by the completion event. */
static int aio_byte(int fd,int write_op){
 aio_context_t ctx=0;char byte='z';
 if(syscall(SYS_io_setup,2,&ctx))return -1;
 struct iocb cb={.aio_lio_opcode=write_op?IOCB_CMD_PWRITE:IOCB_CMD_PREAD,
  .aio_fildes=(uint32_t)fd,.aio_buf=(uint64_t)(uintptr_t)&byte,.aio_nbytes=1};
 struct iocb *list[]={&cb};struct io_event event={0};
 struct timespec timeout={.tv_sec=5};
 long submitted=syscall(SYS_io_submit,ctx,1,list);int e=errno,rc=-1;
 if(submitted==1){
  long n=syscall(SYS_io_getevents,ctx,1,1,&event,&timeout);
  if(n==1){if(event.res==1)rc=0;else e=event.res<0?(int)-event.res:EIO;}
  else e=n<0?errno:ETIMEDOUT;
 }else if(submitted>=0)e=EIO;
 if(syscall(SYS_io_destroy,ctx)&&!rc){rc=-1;e=errno;}
 errno=e;return rc;
}
/* Submit actual io_uring requests from the managed non-root task, including
 * forced io-wq execution and registered descriptors. No liburing dependency. */
static int uring_byte(int fd,int writing,int fixed,int async){
 struct io_uring_params p={0};
 int ring=(int)syscall(SYS_io_uring_setup,2,&p);
 if(ring<0)return -1;
 size_t sq_size=p.sq_off.array+p.sq_entries*sizeof(uint32_t);
 size_t cq_size=p.cq_off.cqes+p.cq_entries*sizeof(struct io_uring_cqe);
 int shared=!!(p.features&IORING_FEAT_SINGLE_MMAP);
 if(shared&&cq_size>sq_size)sq_size=cq_size;
 size_t entries_size=p.sq_entries*sizeof(struct io_uring_sqe);
 void *sq=MAP_FAILED,*cq=MAP_FAILED,*entries=MAP_FAILED;
 int rc=-1,e=EIO;char byte='z';
 sq=mmap(NULL,sq_size,PROT_READ|PROT_WRITE,MAP_SHARED,ring,IORING_OFF_SQ_RING);
 if(sq==MAP_FAILED){e=errno;goto done;}
 cq=shared?sq:mmap(NULL,cq_size,PROT_READ|PROT_WRITE,MAP_SHARED,ring,IORING_OFF_CQ_RING);
 if(cq==MAP_FAILED){e=errno;goto done;}
 entries=mmap(NULL,entries_size,PROT_READ|PROT_WRITE,MAP_SHARED,ring,IORING_OFF_SQES);
 if(entries==MAP_FAILED){e=errno;goto done;}
 if(fixed&&syscall(SYS_io_uring_register,ring,IORING_REGISTER_FILES,&fd,1)<0){e=errno;goto done;}
 unsigned char *s=sq,*c=cq;
 uint32_t *tail=(uint32_t*)(s+p.sq_off.tail),*array=(uint32_t*)(s+p.sq_off.array);
 uint32_t mask=*(uint32_t*)(s+p.sq_off.ring_mask),t=__atomic_load_n(tail,__ATOMIC_RELAXED);
 unsigned index=t&mask;
 struct io_uring_sqe *request=&((struct io_uring_sqe*)entries)[index];
 memset(request,0,sizeof(*request));request->opcode=writing?IORING_OP_WRITE:IORING_OP_READ;
 request->fd=fixed?0:fd;request->flags=(fixed?IOSQE_FIXED_FILE:0)|(async?IOSQE_ASYNC:0);
 request->addr=(uint64_t)(uintptr_t)&byte;request->len=1;request->off=0;request->user_data=0x425243;
 array[index]=index;__atomic_store_n(tail,t+1,__ATOMIC_RELEASE);
 long submitted=syscall(SYS_io_uring_enter,ring,1,0,0,NULL,0);
 if(submitted!=1){e=submitted<0?errno:EIO;goto done;}
 struct pollfd wait={.fd=ring,.events=POLLIN};
 int n=poll(&wait,1,5000);
 if(n!=1){e=n<0?errno:ETIMEDOUT;goto done;}
 uint32_t *head=(uint32_t*)(c+p.cq_off.head),*complete=(uint32_t*)(c+p.cq_off.tail);
 uint32_t h=__atomic_load_n(head,__ATOMIC_RELAXED);
 if(h==__atomic_load_n(complete,__ATOMIC_ACQUIRE))goto done;
 struct io_uring_cqe *result=&((struct io_uring_cqe*)(c+p.cq_off.cqes))[h&*(uint32_t*)(c+p.cq_off.ring_mask)];
 if(result->user_data!=0x425243)goto done;
 if(result->res==1)rc=0;else e=result->res<0?-result->res:EIO;
 __atomic_store_n(head,h+1,__ATOMIC_RELEASE);
done:
 // Closing the ring first cancels any outstanding requests before local
 // buffers go out of scope; all mappings are removed on every path.
 close(ring);
 if(entries!=MAP_FAILED)munmap(entries,entries_size);
 if(cq!=MAP_FAILED&&!shared)munmap(cq,cq_size);
 if(sq!=MAP_FAILED)munmap(sq,sq_size);
 errno=e;return rc;
}
static void special_io_tests(void){
 int ordinary=open("/fixture/public/a",O_RDWR),out=open("/fixture/public/special-io",O_RDWR|O_CREAT|O_EXCL,0600),p[2];
 if(ordinary<0||out<0||pipe(p))die("special I/O fixture");
 char byte='z';struct iovec vec={&byte,1};
 expect("protected inherited preadv denied",preadv(50,&vec,1,0)<0?-1:0,0);
 expect("ordinary preadv allowed",preadv(ordinary,&vec,1,0)==1?0:-1,1);
 expect("protected inherited pwritev denied",pwritev(50,&vec,1,0)<0?-1:0,0);
 expect("ordinary pwritev allowed",pwritev(ordinary,&vec,1,0)==1?0:-1,1);
 off_t offset=0;
 expect("protected sendfile denied",sendfile(out,50,&offset,1)<0?-1:0,0);
 offset=0;expect("ordinary sendfile allowed",sendfile(out,ordinary,&offset,1)==1?0:-1,1);
 offset=0;expect("protected splice read denied",splice(50,&offset,p[1],NULL,1,0)<0?-1:0,0);
 offset=0;expect("ordinary splice read allowed",splice(ordinary,&offset,p[1],NULL,1,0)==1?0:-1,1);
 offset=0;expect("protected splice write denied",splice(p[0],NULL,50,&offset,1,0)<0?-1:0,0);
 offset=0;expect("ordinary splice write allowed",splice(p[0],NULL,ordinary,&offset,1,0)==1?0:-1,1);
 expect("protected Linux AIO read denied",aio_byte(50,0),0);
 expect("ordinary Linux AIO read allowed",aio_byte(ordinary,0),1);
 expect("protected Linux AIO write denied",aio_byte(50,1),0);
 expect("ordinary Linux AIO write allowed",aio_byte(ordinary,1),1);
 for(int fixed=0;fixed<2;fixed++)for(int async=0;async<2;async++)for(int writing=0;writing<2;writing++){
  char label[128];
  snprintf(label,sizeof(label),"ordinary io_uring %s %s %s",writing?"write":"read",fixed?"fixed":"direct",async?"async":"inline");
  expect(label,uring_byte(ordinary,writing,fixed,async),1);
  snprintf(label,sizeof(label),"protected io_uring %s %s %s",writing?"write":"read",fixed?"fixed":"direct",async?"async":"inline");
  expect(label,uring_byte(50,writing,fixed,async),0);
 }
 printf("BRC_IO_URING_TESTED\n");
 void *view=mmap(NULL,4096,PROT_NONE,MAP_PRIVATE,50,0);
 expect("protected PROT_NONE mapping has no access",view==MAP_FAILED?-1:0,1);
 if(view!=MAP_FAILED){
  expect("protected mprotect cannot acquire read",mprotect(view,4096,PROT_READ),0);
  munmap(view,4096);
 }
 view=mmap(NULL,4096,PROT_NONE,MAP_PRIVATE,ordinary,0);
 expect("ordinary PROT_NONE mapping allowed",view==MAP_FAILED?-1:0,1);
 if(view!=MAP_FAILED){
  expect("ordinary mprotect can acquire read",mprotect(view,4096,PROT_READ),1);
  munmap(view,4096);
 }
 close(p[0]);close(p[1]);close(ordinary);close(out);
 if(unlink("/fixture/public/special-io"))die("special I/O cleanup");
 printf("BRC_SPECIAL_IO_TESTED\n");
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
 expect("new descendant alias denied after publication",rd("/fixture/public/dynamic-alias"),0);
 expect("new descendant rename denied after publication",rd("/fixture/public/dynamic-moved"),0);
 expect("ordinary existing alias denied after owner links into protected tree",rd("/fixture/public/dynamic-incoming"),0);
 printf("BRC_DYNAMIC_REGULAR_ALIAS_TRACKING_PASS\n");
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
 special_io_tests();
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
static int namespace_worker_test(void){
 if(prctl(PR_GET_SECCOMP,0,0,0,0)!=SECCOMP_MODE_FILTER)return 10;
 if(syscall(SYS_unshare,CLONE_NEWUSER)!=-1||errno!=EPERM)return 11;
 if(syscall(SYS_unshare,CLONE_NEWNS)!=-1||errno!=EPERM)return 12;
 if(syscall(SYS_setns,-1,0)!=-1||errno!=EPERM)return 13;
#ifdef SYS_clone3
 if(syscall(SYS_clone3,NULL,0)!=-1||errno!=ENOSYS)return 14;
#endif
 long ns=syscall(SYS_clone,CLONE_NEWUSER|SIGCHLD,0,0,0,0);
 if(ns==0)_exit(20);
 if(ns>0){int status;waitpid((pid_t)ns,&status,0);return 15;}
 if(errno!=EPERM)return 16;
 // The legacy process-creation path must still support ordinary descendants.
 pid_t p=fork();if(p<0)return 17;
 if(!p){
  if(prctl(PR_GET_SECCOMP,0,0,0,0)!=SECCOMP_MODE_FILTER||
     syscall(SYS_setns,-1,0)!=-1||errno!=EPERM)_exit(21);
  _exit(0);
 }
 int s;if(waitpid(p,&s,0)!=p||!WIFEXITED(s)||WEXITSTATUS(s))return 18;
 puts("BRC_WORKER_NAMESPACE_MUTATION_BLOCKED_PASS");
 return 0;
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
 int ns=namespace_worker_test();if(ns)return ns;
 int a=rd("/fixture/swap/one"),b=rd("/fixture/swap/two"),be=errno;
 return a==0&&b<0&&be==EACCES?0:6;
}
static int read_byte(const char *path,char wanted){
 int fd=open(path,O_RDONLY|O_CLOEXEC);if(fd<0)return -1;
 char value;ssize_t n=read(fd,&value,1);int e=errno;close(fd);
 if(n!=1){errno=n<0?e:EIO;return -1;}
 if(value!=wanted){errno=EIO;return -1;}return 0;
}
static int mount_worker(void){
 const char *target="/fixture/public/mount-worker-target/value";
 if(getuid()!=WORKER_UID||read_byte(target,'a'))return 2;
 int fd=open("/fixture/public/mount-worker-ready",O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC,0600);
 if(fd<0)return 2;
 close(fd);
 struct timespec delay={.tv_nsec=20000000};
 for(unsigned i=0;i<500;i++){
  if(!access("/fixture/public/mount-worker-go",F_OK)){
   if(read_byte(target,'a'))return 2;
   if(rd("/fixture/swap/two")==0||errno!=EACCES)return 2;
   return 0;
  }
  nanosleep(&delay,NULL);
 }
 return 2;
}
static void mount_namespace_test(struct brc_controller *c,uint64_t generation,struct brc_worker_spec *spec){
 const char *src="/fixture/public/mount-worker-source",*dst="/fixture/public/mount-worker-target";
 if(mkdir(src,0755)||mkdir(dst,0755))die("mount namespace fixture directories");
 file("/fixture/public/mount-worker-source/value","b");
 file("/fixture/public/mount-worker-target/value","a");
 char *args[]={"/init","--mount-worker-test",NULL};
 struct brc_worker_spec child=*spec;child.argv=args;
 pid_t p;int s;
 if(worker_launch(c,generation,&child,&p))die("mount namespace worker launch");
 struct timespec delay={.tv_nsec=20000000};
 unsigned i;
 for(i=0;i<500;i++){
  if(!access("/fixture/public/mount-worker-ready",F_OK))break;
  if(waitpid(p,&s,WNOHANG)==p)die("mount namespace worker exited early");
  nanosleep(&delay,NULL);
 }
 if(i==500){kill(p,SIGKILL);waitpid(p,&s,0);die("mount namespace readiness timeout");}
 if(mount(src,dst,NULL,MS_BIND,NULL))die("owner test bind mount");
 expect("owner sees its new bind mount",read_byte("/fixture/public/mount-worker-target/value",'b'),1);
 file("/fixture/public/mount-worker-go","go");
 if(waitpid(p,&s,0)!=p)die("mount namespace worker wait");
 expect("worker retains private mount topology and protected read denial",WIFEXITED(s)&&WEXITSTATUS(s)==0?0:-1,1);
 if(umount(dst))die("owner test bind unmount");
 expect("owner mount unmounted normally",read_byte("/fixture/public/mount-worker-target/value",'a'),1);
 const char *paths[]={"/fixture/public/mount-worker-ready","/fixture/public/mount-worker-go",
  "/fixture/public/mount-worker-source/value","/fixture/public/mount-worker-target/value"};
 for(unsigned j=0;j<sizeof(paths)/sizeof(*paths);j++)if(unlink(paths[j]))die("mount namespace cleanup");
 if(rmdir(src)||rmdir(dst))die("mount namespace directory cleanup");
 puts("BRC_WORKER_PRIVATE_MOUNT_NAMESPACE_PASS");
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
 mount_namespace_test(c,generation,&spec);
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
 make_dir("/fixture");const char *dirs[]={"public","private","individual","backup","no-create","readonly","relocated","read-blocked","revoke","swap"};
 for(unsigned i=0;i<sizeof(dirs)/sizeof(*dirs);i++){char p[128];snprintf(p,sizeof(p),"/fixture/%s",dirs[i]);make_dir(p);}
 file("/fixture/public/a","public");file("/fixture/private/a","private");
 file("/fixture/private/later","protected");file("/fixture/public/exchange","ordinary");
 file("/fixture/individual/keep","keep");file("/fixture/individual/other","other");
 file("/fixture/backup/old","backup");file("/fixture/no-create/old","old");file("/fixture/readonly/a","r");
 file("/fixture/revoke/a","revocable");
 file("/fixture/swap/one","one");file("/fixture/swap/two","two");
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
 int held=open("/fixture/private/a",O_RDWR);if(held<0||dup2(held,50)<0)die("fixture handle");if(held!=50)close(held);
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
 int names=bpf_object__find_map_fd_by_name(obj,"names"),events=bpf_object__find_map_fd_by_name(obj,"events"),losses=bpf_object__find_map_fd_by_name(obj,"losses");
 int scratch=bpf_object__find_map_fd_by_name(obj,"name_scratch");
 if(scopes<0||rules<0||names<0||events<0||losses<0||scratch<0)die("maps");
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
 if(generation_seed(rules,scope))die("seed initial generation");
 }
 if(bpf_map_update_elem(scopes,&scope,&scope,1))die("publish initial generation");
 if(link("/fixture/private/later","/fixture/public/later-alias"))die("owner later alias");
 // Both files were created after publication; they have no static inode key.
 file("/fixture/private/dynamic-link","dynamic synthetic");
 file("/fixture/private/dynamic-move","dynamic synthetic");
 if(link("/fixture/private/dynamic-link","/fixture/public/dynamic-alias")||
    rename("/fixture/private/dynamic-move","/fixture/public/dynamic-moved"))die("owner dynamic aliases");
 // Existing ordinary alias gains restrictions when the same inode is linked
 // into a protected folder.
 file("/fixture/public/dynamic-incoming","dynamic synthetic");
 if(link("/fixture/public/dynamic-incoming","/fixture/private/incoming"))die("owner incoming alias");
 if(rd("/fixture/public/dynamic-alias")||rd("/fixture/public/dynamic-moved")||rd("/fixture/public/dynamic-incoming"))die("owner dynamic file access");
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
 int scope_dir=open("/sys/fs/cgroup/brc-fixture",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 if(scope_dir<0)die("scope directory");
 lifecycle_tests(rules,scope,scope_dir);
 generation_tests(scopes,rules,names);
 controller_tests(scopes,rules,names);
 benchmark(scope_dir);
 // Persist the kernel references in a root-only guest bpffs. Closing every
 // controller descriptor must not detach the policy from live/restarted tasks.
 make_dir("/sys/fs/bpf");
 if(mount("bpf","/sys/fs/bpf","bpf",0,"mode=0700")&&errno!=EBUSY)die("mount guest bpffs");
 // This is the diskless test guest's own bpffs, never the runner's mount.
 if(chmod("/sys/fs/bpf",0700))die("guest bpffs root mode");
 make_dir("/sys/fs/bpf/brc");
 if(chmod("/sys/fs/bpf/brc",0700))die("pin directory permissions");
 for(int i=0;i<n;i++){
  char pin[128];snprintf(pin,sizeof(pin),"/sys/fs/bpf/brc/link%d",i);
  if(bpf_link__pin(links[i],pin))die("pin LSM link");
 }
 if(bpf_obj_pin(rules,"/sys/fs/bpf/brc/rules")||
    bpf_obj_pin(names,"/sys/fs/bpf/brc/names")||
    bpf_obj_pin(scopes,"/sys/fs/bpf/brc/scopes")||
    bpf_obj_pin(events,"/sys/fs/bpf/brc/events")||
    bpf_obj_pin(losses,"/sys/fs/bpf/brc/losses")||bpf_obj_pin(scratch,"/sys/fs/bpf/brc/name_scratch"))die("pin policy maps");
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
 if(access("/brc-managed-service-guest.py",F_OK)==0){
  make_dir("/run");
  if(mount("tmpfs","/run","tmpfs",0,"mode=0755")&&errno!=EBUSY)die("managed service runtime mount");
  expect("managed service actual fresh engine and persistent audit",run_external("/usr/bin/python3","/brc-managed-service-guest.py",NULL),1);
  if(umount("/run"))die("managed service runtime cleanup");
 }
 if(access("/brc-live-control-test.mjs",F_OK)==0)expect("live web policy changes through independent controller and persistent worker",run_external("/usr/bin/node","/brc-live-control-test.mjs",NULL),1);
 rule(recovered,scope,"/fixture/revoke/a",W|D);
 expect("recovered controller can apply policy after drain",access_worker(scope_dir,0),1);
 rule(recovered,scope,"/fixture/revoke/a",R|W|D);
 expect("recovered controller can restore restriction",access_worker(scope_dir,1),1);
 close(recovered);close(recovered_names);close(recovered_scopes);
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
 if(unlink("/sys/fs/bpf/brc/rules")||unlink("/sys/fs/bpf/brc/names")||unlink("/sys/fs/bpf/brc/scopes")||
    unlink("/sys/fs/bpf/brc/events")||unlink("/sys/fs/bpf/brc/losses")||unlink("/sys/fs/bpf/brc/name_scratch")||
    rmdir("/sys/fs/bpf/brc"))die("cleanup pinned guest policy");
 if(umount("/sys/fs/bpf"))die("unmount guest bpffs");
 if(!WIFEXITED(s)||WEXITSTATUS(s)||failures){printf("BRC_GUEST_FAIL\n");return 1;}
 printf("BRC_GUEST_PASS\n");return 0;
}
int main(int argc,char **argv){
 if(argc==2&&!strcmp(argv[1],"--descendant")){int r=rd("/fixture/private/a");return (r<0&&(errno==EACCES||errno==EPERM))?0:1;}
 if(argc==2&&!strcmp(argv[1],"--worker"))return worker();
 if(argc==2&&!strcmp(argv[1],"--mount-worker-test"))return mount_worker();
 if(argc==2&&(!strcmp(argv[1],"--launch-test")||!strcmp(argv[1],"/brc-launch-test")))return launcher_test_worker();
 if(argc==2&&!strcmp(argv[1],"/brc-link-hold-test")){
  if(getuid()!=WORKER_UID)return 2;
  int fd=open("/fixture/public/link-ready",O_CREAT|O_EXCL|O_WRONLY,0600);
  if(fd<0)return 2;
  close(fd);pid_t descendant=fork();if(descendant<0)return 2;
  // The health monitor must drain both the direct worker and its descendant.
  for(;;)pause();
 }
 if(getpid()!=1){fprintf(stderr,"Guest only\n");return 2;}
 int r=guest();printf("BRC_GUEST_EXIT %d\n",r);sync();reboot(RB_POWER_OFF);return r;
}
