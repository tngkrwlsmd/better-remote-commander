/* Read-only policy audit consumer. Build/test in the isolated guest.
 * The trusted supervisor must pin the two audit maps and own the state
 * directory. The consumer never attaches hooks, changes policy, or admits tasks.
 */
#define _GNU_SOURCE
#include <linux/bpf.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <limits.h>

extern int bpf_obj_get(const char *);
extern int bpf_obj_get_info_by_fd(int,void *,uint32_t *);
extern int bpf_map_lookup_elem(int,const void *,void *);
struct ring_buffer;
extern struct ring_buffer *ring_buffer__new(int,int (*)(void *,void *,size_t),void *,const void *);
extern int ring_buffer__consume(struct ring_buffer *);
extern int ring_buffer__poll(struct ring_buffer *,int);
extern void ring_buffer__free(struct ring_buffer *);
#define MAGIC 0x4252434155443032ull
#define RETAIN 100
#define JS_MAX 9007199254740991ull
struct audit_event {uint64_t generation,ino;uint32_t dev,rights,verdict,level;};
struct checkpoint {
 uint64_t magic,received,counts[7];
 uint32_t counter_id,ring_id;
 char boot[37];
 struct audit_event records[RETAIN];
};
static volatile sig_atomic_t stopping=0;
static void stop(int sig){(void)sig;stopping=1;}
static void die(const char *msg){fprintf(stderr,"audit collector: %s (%s)\n",msg,strerror(errno));exit(1);}
static int valid_event(const struct audit_event *e){
 return e->generation&&e->rights<=15&&e->verdict>=1&&e->verdict<=3&&
  e->level==(e->verdict==1?4u:e->verdict==2?3u:5u);
}
static int on_event(void *ctx,void *data,size_t len){
 struct checkpoint *p=ctx;struct audit_event e;
 if(len!=sizeof(e)||p->received>=JS_MAX)return -EINVAL;
 memcpy(&e,data,sizeof(e));if(!valid_event(&e))return -EINVAL;
 p->records[p->received%RETAIN]=e;p->received++;
 return 0;
}
static int trusted_dir(const char *p){
 int d=open(p,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 struct stat st;
 if(d<0||fstat(d,&st)||st.st_uid!=0||(st.st_mode&077)){errno=EPERM;die("private directory");}
 return d;
}
static int state_file(int dir,const char *name,int flags){
 int fd=openat(dir,name,flags|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600);
 if(fd<0)return -1;
 struct stat s;
 if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=0||s.st_nlink!=1||(s.st_mode&077)){
  close(fd);errno=EPERM;return -1;
 }
 return fd;
}
static uint32_t map_id(int fd,const char *name,uint32_t type,uint32_t key,uint32_t value,uint32_t max){
 struct bpf_map_info info={0};uint32_t len=sizeof(info);
 if(fd<0||bpf_obj_get_info_by_fd(fd,&info,&len)||strncmp((const char *)info.name,name,sizeof(info.name))||
    info.type!=type||info.key_size!=key||info.value_size!=value||info.max_entries!=max||!info.id)die("map contract");
 return info.id;
}
static void boot_id(char out[37]){
 int fd=open("/proc/sys/kernel/random/boot_id",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
 if(fd<0||read(fd,out,36)!=36)die("boot identity");
 close(fd);out[36]=0;
 for(unsigned i=0;i<36;i++){char c=out[i];if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||c=='-'))die("boot identity format");}
}
static uint64_t denied(const uint64_t *v){return v[3]+v[4]+v[5];}
static int counters(int fd,uint64_t *v){
 for(uint32_t i=0;i<7;i++)if(bpf_map_lookup_elem(fd,&i,&v[i])||v[i]>JS_MAX)return -1;
 if(denied(v)>JS_MAX||v[6]>denied(v))return -1;
 return 0;
}
static void load(int dir,struct checkpoint *p){
 int fd=state_file(dir,"checkpoint",O_RDONLY);
 if(fd<0){if(errno==ENOENT)return;die("open checkpoint");}
 struct checkpoint old;struct stat st;
 if(fstat(fd,&st)||st.st_size!=(off_t)sizeof(old)||read(fd,&old,sizeof(old))!=(ssize_t)sizeof(old))die("checkpoint read");
 close(fd);
 if(old.magic!=MAGIC||old.counter_id!=p->counter_id||old.ring_id!=p->ring_id||
    memcmp(old.boot,p->boot,sizeof(old.boot))||old.received>JS_MAX)die("checkpoint identity mismatch");
 for(unsigned i=0;i<7;i++)if(old.counts[i]>JS_MAX)die("checkpoint counters");
 if(denied(old.counts)>JS_MAX||old.counts[6]>denied(old.counts)||old.received>denied(old.counts)-old.counts[6])die("checkpoint accounting");
 uint64_t start=old.received>RETAIN?old.received-RETAIN:0;
 for(uint64_t i=start;i<old.received;i++)if(!valid_event(&old.records[i%RETAIN]))die("checkpoint event");
 *p=old;
}
static int temp_file(int dir,const char *name){
 if(unlinkat(dir,name,0)&&errno!=ENOENT)die("remove interrupted temp");
 int fd=state_file(dir,name,O_WRONLY|O_CREAT|O_EXCL);
 if(fd<0)die("create temp");
 return fd;
}
static void commit(int dir,const char *tmp,const char *name,int fd){
 if(fsync(fd)||close(fd)||renameat(dir,tmp,dir,name)||fsync(dir))die("commit state");
}
static void publish(int dir,const struct checkpoint *p){
 int fd=temp_file(dir,"checkpoint.new");
 if(write(fd,p,sizeof(*p))!=(ssize_t)sizeof(*p))die("checkpoint write");
 commit(dir,"checkpoint.new","checkpoint",fd);
 fd=temp_file(dir,"status.new");
 FILE *f=fdopen(fd,"w");if(!f)die("snapshot stream");
 fprintf(f,"{\"schema\":2,\"mode\":\"fixture\",\"time\":%lld,\"counts\":[",(long long)time(NULL));
 for(unsigned i=1;i<=5;i++)fprintf(f,"%s%llu",i==1?"":",",(unsigned long long)p->counts[i]);
 fprintf(f,"],\"received\":%llu,\"lost\":%llu,\"unaccounted\":%llu,\"records\":[",
 (unsigned long long)p->received,(unsigned long long)p->counts[6],
 (unsigned long long)(denied(p->counts)-p->counts[6]-p->received));
 uint64_t start=p->received>RETAIN?p->received-RETAIN:0;
 for(uint64_t i=start;i<p->received;i++){
  const struct audit_event *e=&p->records[i%RETAIN];
  fprintf(f,"%s{\"generation\":\"%llu\",\"ino\":\"%llu\",\"dev\":%u,\"rights\":%u,\"verdict\":%u,\"level\":%u}",i==start?"":",",
   (unsigned long long)e->generation,(unsigned long long)e->ino,e->dev,e->rights,e->verdict,e->level);
 }
 fputs("]}\n",f);
 if(fflush(f)||ferror(f)||fsync(fd)||fclose(f)||renameat(dir,"status.new",dir,"status.json")||fsync(dir))die("snapshot commit");
}
static int sample(int dir,int countfd,struct ring_buffer *ring,struct checkpoint *p){
 uint64_t a[7],b[7];
 for(int i=0;i<5;i++){
  if(counters(countfd,a)||ring_buffer__consume(ring)<0||counters(countfd,b))die("read audit maps");
  for(unsigned k=0;k<7;k++)if(b[k]<p->counts[k])die("counter reset");
  if(memcmp(a,b,sizeof(a)))continue;
  if(p->received>denied(b)-b[6])continue;
  memcpy(p->counts,b,sizeof(b));publish(dir,p);return 0;
 }
 return 1; /* No coherent sample: never publish a fresh-looking snapshot. */
}
int main(int argc,char **argv){
 if(argc!=4||geteuid()!=0||(strcmp(argv[3],"--once")&&strcmp(argv[3],"--follow"))){
  fputs("usage: audit-collector PRIVATE_PIN_DIR PRIVATE_STATE_DIR --once|--follow\n",stderr);return 2;
 }
 umask(0077);
 int pins=trusted_dir(argv[1]),dir=trusted_dir(argv[2]);
 int lock=state_file(dir,"lock",O_RDWR|O_CREAT);
 if(lock<0||flock(lock,LOCK_EX|LOCK_NB))die("collector already active or lock invalid");
 char path[PATH_MAX];
 if(snprintf(path,sizeof(path),"%s/audit_counts",argv[1])>=(int)sizeof(path))die("pin path");
 int countfd=bpf_obj_get(path);
 if(snprintf(path,sizeof(path),"%s/audit_events",argv[1])>=(int)sizeof(path))die("pin path");
 int ringfd=bpf_obj_get(path);
 struct checkpoint p={.magic=MAGIC,
  .counter_id=map_id(countfd,"audit_counts",BPF_MAP_TYPE_ARRAY,4,8,7),
  .ring_id=map_id(ringfd,"audit_events",BPF_MAP_TYPE_RINGBUF,0,0,65536)};
 boot_id(p.boot);load(dir,&p);
 struct ring_buffer *ring=ring_buffer__new(ringfd,on_event,&p,NULL);
 if(!ring)die("audit ring");
 struct sigaction sa={.sa_handler=stop};sigemptyset(&sa.sa_mask);
 if(sigaction(SIGTERM,&sa,NULL)||sigaction(SIGINT,&sa,NULL))die("signal");
 int once=!strcmp(argv[3],"--once"),rc=sample(dir,countfd,ring,&p);
 if(!once){
  while(!stopping){
   int n=ring_buffer__poll(ring,1000);
   if(n<0&&n!=-EINTR)die("poll ring");
   if(stopping)break;
   rc=sample(dir,countfd,ring,&p);
   /* Fixed publication cadence and bounded resource use even during bursts. */
   const struct timespec delay={.tv_sec=1};nanosleep(&delay,NULL);
  }
  rc=sample(dir,countfd,ring,&p);
 }
 ring_buffer__free(ring);close(countfd);close(ringfd);close(lock);close(dir);close(pins);
 return rc?1:0;
}
