/* Root-local bounded binary access journal; one consumer per engine.
 * The event stream is not a lossless audit guarantee. Ring overflow and
 * retained-file rotation are explicit limits; no path or content is stored. */
#ifndef BRC_ACCESS_AUDIT_H
#define BRC_ACCESS_AUDIT_H
#include "audit-journal.h"
#include "access-event.h"
struct ring_buffer;
extern struct ring_buffer *ring_buffer__new(int,int (*)(void *,void *,size_t),void *,const void *);
extern int ring_buffer__consume(struct ring_buffer *);
extern void ring_buffer__free(struct ring_buffer *);
struct access_collector {
 int dir,lock,losses,failed;
 struct ring_buffer *ring;
 struct brc_access_event batch[256];
 size_t count;
 uint64_t lost;
};
static int access_flush(struct access_collector *c){
 if(c->failed)return audit_error(EIO);
 if(!c->count)return 0;
 if(audit_validate(c->dir,"access.old",1))return -1;
 int fd=audit_open(c->dir,"access.log");if(fd<0)return -1;
 struct stat s;int rc=-1;
 size_t bytes=c->count*sizeof(c->batch[0]);
 if(fstat(fd,&s)||s.st_size%(off_t)sizeof(c->batch[0]))goto done;
 if((uint64_t)s.st_size+bytes>BRC_AUDIT_LIMIT){
  if(close(fd)){fd=-1;goto done;}fd=-1;
  if(renameat(c->dir,"access.log",c->dir,"access.old")||fsync(c->dir))goto done;
  fd=audit_open(c->dir,"access.log");if(fd<0)goto done;
 }
 const unsigned char *p=(const unsigned char *)c->batch;
 while(bytes){
  ssize_t n=write(fd,p,bytes);
  if(n<0&&errno==EINTR)continue;
  if(n<=0){if(!n)errno=EIO;goto done;}
  p+=n;bytes-=(size_t)n;
 }
 if(fdatasync(fd)||fsync(c->dir))goto done;
 c->count=0;rc=0;
done:{int e=errno;if(fd>=0)close(fd);errno=e;return rc;}
}
static int access_sample(void *opaque,void *data,size_t size){
 struct access_collector *c=opaque;struct brc_access_event e;
 if(c->failed||c->count>=sizeof(c->batch)/sizeof(c->batch[0]))return -EIO;
 if(size!=sizeof(e))return -EINVAL;
 memcpy(&e,data,sizeof(e));
 if(!e.generation||!e.scope||!e.operation||e.operation>BRC_AUDIT_MPROTECT||
    !e.bits||e.bits>15||(e.decision!=0&&e.decision!=-EACCES))return -EINVAL;
 c->batch[c->count++]=e;
 if(c->count==sizeof(c->batch)/sizeof(c->batch[0])&&access_flush(c)){c->failed=1;return -EIO;}
 return 0;
}
static int access_collect(struct access_collector *c){
 if(c->failed)return audit_error(EIO);
 int rc=ring_buffer__consume(c->ring);
 if(rc<0){c->failed=1;return audit_error(-rc);}
 uint32_t key=0;uint64_t lost=0;
 if(bpf_map_lookup_elem(c->losses,&key,&lost))return -1;
 if(lost!=c->lost){
  // Operation 0 records the cumulative kernel loss count in the ino field.
  struct timespec ts;if(clock_gettime(CLOCK_MONOTONIC,&ts))return -1;
  c->batch[c->count++]=(struct brc_access_event){.time_ns=(uint64_t)ts.tv_sec*1000000000ull+ts.tv_nsec,.ino=lost};
  c->lost=lost;
 }
 if(access_flush(c)){c->failed=1;return -1;}
 return 0;
}
static void access_close(struct access_collector *c){
 if(c->ring)ring_buffer__free(c->ring);
 if(c->lock>=0)close(c->lock);
 c->ring=NULL;c->lock=-1;
}
static int access_init(struct access_collector *c,int dir,int events,int losses){
 memset(c,0,sizeof(*c));c->dir=dir;c->losses=losses;c->lock=-1;
 if(audit_validate(dir,"access.log",1)||audit_validate(dir,"access.old",1))return -1;
 c->lock=audit_open(dir,"access.lock");
 if(c->lock<0)return -1;
 if(flock(c->lock,LOCK_EX|LOCK_NB))goto fail;
 c->ring=ring_buffer__new(events,access_sample,c,NULL);
 if(!c->ring){errno=EIO;goto fail;}
 if(access_collect(c))goto fail;
 return 0;
fail:{int e=errno;access_close(c);errno=e;return -1;}
}
#endif
