/* Root-local, fixed-operation protection broker. No arbitrary privileged
 * executable, arguments, filesystem path, or environment supplied by peers.
 * Only the configured control UID is accepted; the worker has a different UID.
 * Development/isolated-test entry point, not a default agent installer. */
#define _GNU_SOURCE
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "audit-journal.h"
#include "access-event.h"
#define MAX_CHILDREN 16
#define MAX_PLAN (32u*1024u*1024u)
static volatile sig_atomic_t stopping;
static void onstop(int signo){(void)signo;stopping=1;}
struct broker {const char *controller,*pins,*state,*scope,*uid,*gid,*exe,*cwd,*entry,*audit;uid_t control;};
static int number(const char *s,uint64_t *n){
 if(!s||!*s||*s<'1'||*s>'9')return -1;
 uint64_t v=0;
 for(;*s;s++){if(*s<'0'||*s>'9'||v>(UINT64_MAX-(unsigned)(*s-'0'))/10)return -1;v=v*10+(unsigned)(*s-'0');}
 if(!v||v==UINT64_MAX)return -1;
 *n=v;return 0;
}
static int trusted(const char *path,int directory,int private){
 char resolved[PATH_MAX];struct stat s;
 if(!path||path[0]!='/'||!realpath(path,resolved)||strcmp(path,resolved)||lstat(path,&s))return 0;
 if(s.st_uid!=0||(s.st_mode&(private?077:022)))return 0;
 if(directory?!S_ISDIR(s.st_mode):!S_ISREG(s.st_mode)||s.st_nlink!=1)return 0;
 // A root-owned leaf under a writable ancestor is not immutable.
 for(char *end=strrchr(resolved,'/');end;end=strrchr(resolved,'/')){
  if(end==resolved){if(lstat("/",&s)||s.st_uid||!S_ISDIR(s.st_mode)||(s.st_mode&022))return 0;break;}
  *end=0;
  if(lstat(resolved,&s)||s.st_uid||!S_ISDIR(s.st_mode)||(s.st_mode&022))return 0;
 }
 return 1;
}
static int parent_guard(pid_t parent){
 if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent){errno=ECANCELED;return -1;}
 return 0;
}
/* The lock survives in a live request/controller after a broker crash, but
 * not in the unprivileged worker (worker_launch closes inherited FDs).
 * A replacement broker cannot admit or recover across an old transaction. */
static int broker_lock(const char *dir){
 int d=open(dir,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(d<0)return -1;
 int fd=openat(d,"broker.lock",O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
 close(d);
 if(fd<0)return -1;
 struct stat s;
 if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid||s.st_nlink!=1||(s.st_mode&077)){close(fd);errno=EPERM;return -1;}
 const struct timespec pause={.tv_nsec=10000000};
 for(unsigned i=0;i<200;i++){
  if(!flock(fd,LOCK_EX|LOCK_NB))return fd;
  if(errno!=EWOULDBLOCK)break;
  nanosleep(&pause,NULL);
 }
 close(fd);errno=EBUSY;return -1;
}
/* Never adopt or delete unknown pins. Only a genuinely empty dedicated
 * directory can be provisioned; the controller independently checks state,
 * scope, filesystem type and every pin. */
static int pins_empty(const char *path){
 int fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)return -1;
 DIR *d=fdopendir(fd);if(!d){close(fd);return -1;}
 struct dirent *e;int empty=1;errno=0;
 while((e=readdir(d))){
  if(strcmp(e->d_name,".")&&strcmp(e->d_name,"..")){empty=0;break;}
 }
 int error=errno;closedir(d);
 if(error){errno=error;return -1;}
 return empty;
}
static int remove_stale_socket(const struct sockaddr_un *addr,uid_t owner){
 struct stat s;
 if(lstat(addr->sun_path,&s))return errno==ENOENT?0:-1;
 if(!S_ISSOCK(s.st_mode)||s.st_uid!=owner||s.st_nlink!=1||(s.st_mode&0777)!=0600){errno=EPERM;return -1;}
 int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
 if(fd<0)return -1;
 int rc=connect(fd,(const struct sockaddr*)addr,sizeof(*addr)),e=errno;close(fd);
 if(!rc||e!=ECONNREFUSED){errno=EBUSY;return -1;}
 return unlink(addr->sun_path);
}
static int64_t now_ms(void){
 struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static ssize_t receive(int fd,void *buf,size_t size,int64_t until){
 for(;;){
  int64_t now=now_ms();if(now<0||now>=until){errno=ETIMEDOUT;return -1;}
  struct pollfd p={.fd=fd,.events=POLLIN};
  int rc=poll(&p,1,(int)(until-now));
  if(rc<0&&errno==EINTR)continue;
  if(rc<=0){if(!rc)errno=ETIMEDOUT;return -1;}
  ssize_t n=recv(fd,buf,size,MSG_DONTWAIT);
  if(n<0&&(errno==EINTR||errno==EAGAIN))continue;
  return n;
 }
}
static int header(int fd,char out[128]){
 int64_t end=now_ms()+5000;
 for(unsigned i=0;i<127;i++){
  unsigned char c;
  if(receive(fd,&c,1,end)!=1)return -1;
  if(c=='\n'){out[i]=0;return i?0:-1;}
  if(c<32||c>126)return -1;
  out[i]=(char)c;
 }
 return -1;
}
static void reply(int fd,const char *kind,int code){
 char buf[64];int n=snprintf(buf,sizeof(buf),"%s %d\n",kind,code);
 if(n>0&&(size_t)n<sizeof(buf))(void)send(fd,buf,(size_t)n,MSG_NOSIGNAL|MSG_DONTWAIT);
}
static int plan_fd(int sock,size_t count){
 int fd=memfd_create("brc-policy-plan",MFD_CLOEXEC|MFD_ALLOW_SEALING);
 if(fd<0)return -1;
 char buf[8192];int64_t end=now_ms()+30000;
 while(count){
  size_t wanted=count<sizeof(buf)?count:sizeof(buf);
  ssize_t n=receive(sock,buf,wanted,end);
  if(n<=0)goto fail;
  for(ssize_t i=0;i<n;){
   ssize_t w=write(fd,buf+i,(size_t)(n-i));
   if(w<0&&errno==EINTR)continue;
   if(w<=0)goto fail;
   i+=w;
  }
  count-=(size_t)n;
 }
 if(lseek(fd,0,SEEK_SET)<0||fcntl(fd,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE)<0)goto fail;
 return fd;
fail:close(fd);return -1;
}
static void execute(const struct broker *b,const char *op,const char *id,const char *plan,int inherited){
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);
 if(null<0)_exit(125);
 if(inherited>=0){
  if(dup2(inherited,STDIN_FILENO)<0||dup2(inherited,STDOUT_FILENO)<0||dup2(null,STDERR_FILENO)<0)_exit(125);
 }else{
  if(dup2(null,0)<0||dup2(null,1)<0)_exit(125);
  // Root-selected image provisioning diagnostics go only to the local
  // service manager. Peer-supplied operations never forward stderr.
  if(strcmp(op,"provision")&&dup2(null,2)<0)_exit(125);
 }
 if(null>2)close(null);
 if(inherited>2)close(inherited);
 char *args[12]={(char*)b->controller,(char*)op,(char*)b->pins,(char*)b->state,(char*)b->scope,NULL};
 if(id)args[5]=(char*)id;
 if(plan)args[6]=(char*)plan;
 if(!strcmp(op,"run")){
  args[6]=(char*)b->uid;args[7]=(char*)b->gid;args[8]=(char*)b->exe;args[9]=(char*)b->cwd;args[10]=(char*)b->entry;
 }
 char audit_env[PATH_MAX+32];char *env[]={"PATH=/usr/bin:/bin","LC_ALL=C",NULL,NULL};
 if(b->audit){
  int len=snprintf(audit_env,sizeof(audit_env),"BRC_NATIVE_AUDIT_DIR=%s",b->audit);
  if(len<0||(size_t)len>=sizeof(audit_env))_exit(125);
  env[2]=audit_env;
 }
 execve(b->controller,args,env);_exit(126);
}
static int controller(const struct broker *b,const char *op,const char *id,const char *plan,int fd){
 pid_t parent=getpid(),p=fork();if(p<0)return 125;
 if(!p){
  if(parent_guard(parent))_exit(125);
  if(fd>=0&&fcntl(fd,F_SETFD,0))_exit(125);
  execute(b,op,id,plan,-1);
 }
 int s;pid_t w;do{w=waitpid(p,&s,0);}while(w<0&&errno==EINTR);
 return w==p&&WIFEXITED(s)?WEXITSTATUS(s):125;
}
/* Export only bounded fixed-format access records after collection has
 * stopped. The shared lifetime lock prevents a concurrent collector or
 * rotation; the control peer never supplies a path. */
static int send_all(int sock,const void *data,size_t size){
 const unsigned char *p=data;int64_t end=now_ms()+10000;
 while(size){
  int64_t now=now_ms();if(now<0||now>=end)return -1;
  struct pollfd ready={.fd=sock,.events=POLLOUT};
  int rc=poll(&ready,1,(int)(end-now));
  if(rc<0&&errno==EINTR)continue;
  if(rc<=0)return -1;
  ssize_t n=send(sock,p,size,MSG_NOSIGNAL|MSG_DONTWAIT);
  if(n<0&&(errno==EINTR||errno==EAGAIN))continue;
  if(n<=0)return -1;
  p+=n;size-=(size_t)n;
 }
 return 0;
}
static int audit_snapshot(const struct broker *b,int sock){
 int dir=open(b->audit?b->audit:b->state,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),lock=-1,fd=-1,rc=-1;
 unsigned char *buf=NULL;size_t size=0;
 if(dir<0)goto done;
 lock=openat(dir,"access.lock",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
 struct stat st;
 if(lock<0||fstat(lock,&st)||!audit_stat_valid(&st)||flock(lock,LOCK_SH|LOCK_NB))goto done;
 buf=malloc(2u*BRC_AUDIT_LIMIT);if(!buf)goto done;
 const char *logs[]={"access.old","access.log"};
 for(unsigned i=0;i<2;i++){
  fd=openat(dir,logs[i],O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
  if(fd<0){if(errno==ENOENT)continue;goto done;}
  if(fstat(fd,&st)||!audit_stat_valid(&st)||st.st_size<0||st.st_size>BRC_AUDIT_LIMIT||
     st.st_size%(off_t)sizeof(struct brc_access_event)){errno=EINVAL;goto done;}
  size_t left=(size_t)st.st_size;
  while(left){
   ssize_t n=read(fd,buf+size,left);
   if(n<0&&errno==EINTR)continue;
   if(n<=0){errno=EIO;goto done;}
   size+=(size_t)n;left-=(size_t)n;
  }
  close(fd);fd=-1;
 }
 if(!size){errno=ENOENT;goto done;}
 close(lock);lock=-1; // The immutable in-memory copy is now independent.
 char head[64];int n=snprintf(head,sizeof(head),"AUDIT %zu\n",size);
 if(n<=0||(size_t)n>=sizeof(head)||send_all(sock,head,(size_t)n)||send_all(sock,buf,size)){errno=EIO;goto done;}
 rc=0;
done:{
 int e=errno;if(fd>=0)close(fd);if(lock>=0)close(lock);if(dir>=0)close(dir);free(buf);errno=e;return rc;
 }
}
static void serve(const struct broker *b,int sock){
 char line[128];if(header(sock,line)){reply(sock,"ERROR",EINVAL);return;}
 char *save=NULL,*op=strtok_r(line," ",&save),*id=strtok_r(NULL," ",&save),*length=strtok_r(NULL," ",&save);
 if(!op||strtok_r(NULL," ",&save)){reply(sock,"ERROR",EINVAL);return;}
 if(!strcmp(op,"audit")){
  if(id){reply(sock,"ERROR",EINVAL);return;}
  if(audit_snapshot(b,sock))reply(sock,"ERROR",errno?errno:EIO);
  return;
 }
 if(!strcmp(op,"drain")||!strcmp(op,"recover")){
  if(id){reply(sock,"ERROR",EINVAL);return;}
  reply(sock,"RESULT",controller(b,op,NULL,NULL,-1));return;
 }
 uint64_t gen;
 if(number(id,&gen)){reply(sock,"ERROR",EINVAL);return;}
 if(!strcmp(op,"apply")){
  uint64_t n;if(number(length,&n)||n>MAX_PLAN){reply(sock,"ERROR",EINVAL);return;}
  int fd=plan_fd(sock,(size_t)n);
  if(fd<0){reply(sock,"ERROR",EIO);return;}
  char path[64];int written=snprintf(path,sizeof(path),"/proc/self/fd/%d",fd);
  int rc=written>0&&(size_t)written<sizeof(path)?controller(b,op,id,path,fd):125;
  close(fd);reply(sock,"RESULT",rc);return;
 }
 if(length){reply(sock,"ERROR",EINVAL);return;}
 if(!strcmp(op,"run")){
  // After this fixed header, bytes go directly to the unprivileged worker.
  // The worker's real readiness message, not a broker acknowledgement,
  // confirms successful kernel admission.
  execute(b,op,id,NULL,sock);
 }
 if(!strcmp(op,"status")||!strcmp(op,"remove")){
  reply(sock,"RESULT",controller(b,op,id,NULL,-1));return;
 }
 reply(sock,"ERROR",EINVAL);
}
static void reap(pid_t children[MAX_CHILDREN]){
 for(unsigned i=0;i<MAX_CHILDREN;i++)if(children[i]){
  pid_t p=waitpid(children[i],NULL,WNOHANG);
  if(p==children[i]||(p<0&&errno==ECHILD))children[i]=0;
 }
}
/* A systemd Type=notify service becomes ready only after the kernel
 * recovery, socket ownership and listen have succeeded. The manager's
 * endpoint is trusted local startup configuration, never a client input. */
static int notify_ready(void){
 const char *name=getenv("NOTIFY_SOCKET");
 if(!name||!*name)return 0;
 struct sockaddr_un addr={.sun_family=AF_UNIX};
 size_t n=strlen(name);
 if((name[0]!='/'&&name[0]!='@')||n>=sizeof(addr.sun_path)){errno=EINVAL;return -1;}
 memcpy(addr.sun_path,name,n+1);
 if(name[0]=='@')addr.sun_path[0]=0;
 int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
 if(fd<0)return -1;
 const char message[]="READY=1\nSTATUS=Native protection broker recovered";
 socklen_t length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+n+(name[0]=='/'?1:0));
 ssize_t size=sendto(fd,message,sizeof(message)-1,MSG_NOSIGNAL,(struct sockaddr*)&addr,length);
 int e=errno;close(fd);errno=e;
 return size==(ssize_t)(sizeof(message)-1)?0:-1;
}
int main(int argc,char **argv){
 // socket-directory controller pins state scope control-uid worker-uid
 // worker-gid worker-executable worker-cwd worker-entry [trusted-bpf-image [audit-directory]]
 // An explicit image enables fresh provisioning, never replacement of pins.
 if((argc<12||argc>14)||getuid()!=0||geteuid()!=0)return 2;
 uint64_t control,worker,gid;
 if(number(argv[6],&control)||number(argv[7],&worker)||number(argv[8],&gid)||
    control>=UINT32_MAX||worker>=UINT32_MAX||gid>=UINT32_MAX||control==worker||argv[10][0]!='/')return 2;
 const unsigned indices[]={1,2,3,4,5,9,11},dirs[]={1,0,1,1,1,0,0},privacy[]={0,0,1,1,0,0,0};
 for(unsigned i=0;i<sizeof(indices)/sizeof(*indices);i++){
  if(!trusted(argv[indices[i]],dirs[i],privacy[i])){
   fprintf(stderr,"broker rejected untrusted configured path slot %u\n",indices[i]);return 2;
  }
 }
 if(argc>=13&&!trusted(argv[12],0,0)){fprintf(stderr,"broker rejected untrusted BPF image\n");return 2;}
 if(argc==14&&(!trusted(argv[13],1,1)||!strcmp(argv[4],argv[13]))){fprintf(stderr,"broker rejected audit directory\n");return 2;}
 struct broker b={argv[2],argv[3],argv[4],argv[5],argv[7],argv[8],argv[9],argv[10],argv[11],argc==14?argv[13]:NULL,(uid_t)control};
 struct sockaddr_un addr={.sun_family=AF_UNIX};
 int n=snprintf(addr.sun_path,sizeof(addr.sun_path),"%s/control.sock",argv[1]);
 if(n<0||(size_t)n>=sizeof(addr.sun_path))return 2;
 struct stat existing;
 umask(077);
 int lock=broker_lock(argv[1]);if(lock<0){perror("broker lifetime lock");return 2;}
 // A different socket directory must not bypass exclusive state ownership.
 int state_lock=broker_lock(b.state);
 if(state_lock<0){perror("broker state lifetime lock");close(lock);return 2;}
 // Reject unrecognized paths or live older listeners before any recovery.
 if(remove_stale_socket(&addr,b.control)){perror("broker socket recovery");return 2;}
 if(argc>=13){
  int empty=pins_empty(b.pins);
  if(empty<0||(empty==1&&controller(&b,"provision",argv[12],NULL,-1))){
   fprintf(stderr,"broker fresh provisioning rejected\n");return 2;
  }
 }
 // Recover a durable transaction and empty the dedicated scope before
 // publishing the listening socket. No new peer can race boot recovery.
 if(controller(&b,"recover",NULL,NULL,-1)){fprintf(stderr,"broker startup recovery rejected\n");return 2;}
 int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
 if(listener<0){close(lock);return 2;}
 if(bind(listener,(struct sockaddr*)&addr,sizeof(addr))){close(listener);close(lock);return 2;}
 if(chown(addr.sun_path,b.control,b.control)||chmod(addr.sun_path,0600)||listen(listener,16)){
  close(listener);unlink(addr.sun_path);return 2;
 }
 struct stat own;if(lstat(addr.sun_path,&own)){close(listener);return 2;}
 struct sigaction sa={0};sa.sa_handler=onstop;sigemptyset(&sa.sa_mask);
 if(sigaction(SIGTERM,&sa,NULL)||sigaction(SIGINT,&sa,NULL)){close(listener);unlink(addr.sun_path);return 2;}
 if(notify_ready()){perror("broker readiness notification");close(listener);unlink(addr.sun_path);return 2;}
 pid_t children[MAX_CHILDREN]={0};int result=0;
 while(!stopping){
  reap(children);
  struct pollfd p={.fd=listener,.events=POLLIN};
  int rc=poll(&p,1,100);
  if(rc<0){if(errno==EINTR)continue;result=2;break;}
  if(!rc)continue;
  int sock=accept4(listener,NULL,NULL,SOCK_CLOEXEC);
  if(sock<0){if(errno==EINTR||errno==EAGAIN)continue;result=2;break;}
  struct ucred peer;socklen_t size=sizeof(peer);
  if(getsockopt(sock,SOL_SOCKET,SO_PEERCRED,&peer,&size)||size!=sizeof(peer)||peer.uid!=b.control){
   reply(sock,"ERROR",EPERM);close(sock);continue;
  }
  unsigned slot=0;while(slot<MAX_CHILDREN&&children[slot])slot++;
  if(slot==MAX_CHILDREN){reply(sock,"ERROR",EBUSY);close(sock);continue;}
  pid_t parent=getpid(),child=fork();
  if(child==0){
   close(listener);
   if(parent_guard(parent)||fcntl(lock,F_SETFD,0)||fcntl(state_lock,F_SETFD,0)||setpgid(0,0))_exit(125);
   struct sigaction d={0};d.sa_handler=SIG_DFL;sigemptyset(&d.sa_mask);
   sigaction(SIGTERM,&d,NULL);sigaction(SIGINT,&d,NULL);
   serve(&b,sock);close(sock);_exit(0);
  }
  if(child<0)reply(sock,"ERROR",EAGAIN);
  else{children[slot]=child;(void)setpgid(child,child);}
  close(sock);
 }
 close(listener);
 for(unsigned i=0;i<MAX_CHILDREN;i++)if(children[i])kill(-children[i],SIGTERM);
 const struct timespec pause={.tv_nsec=100000000};
 for(unsigned k=0;k<50;k++){
  reap(children);int active=0;for(unsigned i=0;i<MAX_CHILDREN;i++)if(children[i])active=1;
  if(!active)break;
  nanosleep(&pause,NULL);
 }
 for(unsigned i=0;i<MAX_CHILDREN;i++)if(children[i]){
  kill(-children[i],SIGKILL);while(waitpid(children[i],NULL,0)<0&&errno==EINTR){}
 }
 // Safety drain also covers a request process that died before cleanup.
 if(controller(&b,"drain",NULL,NULL,-1))result=2;
 if(!lstat(addr.sun_path,&existing)&&existing.st_dev==own.st_dev&&existing.st_ino==own.st_ino){
  if(unlink(addr.sun_path))result=2;
 }else result=2;
 close(state_lock);close(lock);
 return result;
}
