/* Bounded, root-local control-plane security audit. No filenames, command
 * strings, worker output, credentials or user content are recorded. */
#ifndef BRC_AUDIT_JOURNAL_H
#define BRC_AUDIT_JOURNAL_H
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#define BRC_AUDIT_LIMIT (1024*1024)
#define BRC_AUDIT_ARCHIVES 16
static inline int audit_error(int e){errno=e;return -1;}
static inline int audit_name(const char *name){
 return !strcmp(name,"audit.log")||!strcmp(name,"audit.old")||!strcmp(name,"audit.lock")||
        !strcmp(name,"access.log")||!strcmp(name,"access.old")||!strcmp(name,"access.lock");
}
static inline int audit_stat_valid(const struct stat *s){
 return S_ISREG(s->st_mode)&&s->st_uid==0&&s->st_nlink==1&&(s->st_mode&077)==0;
}
static inline int audit_validate(int dir,const char *name,int absent_ok){
 struct stat s;
 if(fstatat(dir,name,&s,AT_SYMLINK_NOFOLLOW))return absent_ok&&errno==ENOENT?0:-1;
 if(!audit_stat_valid(&s))return audit_error(EPERM);
 if(strcmp(name,"audit.lock")&&s.st_size>BRC_AUDIT_LIMIT)return audit_error(EFBIG);
 return 0;
}
static inline int audit_open(int dir,const char *name){
 if(audit_validate(dir,name,1))return -1;
 int fd=openat(dir,name,O_WRONLY|O_APPEND|O_CREAT|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600);
 if(fd<0)return -1;
 struct stat s;
 if(fstat(fd,&s)||!audit_stat_valid(&s)){close(fd);return audit_error(EPERM);}
 return fd;
}
/* For the dedicated persistent audit directory only, retain 16 more
 * bounded segments per stream. The newest old segment remains in the
 * existing snapshot protocol. Unknown files are never touched.
 * Every retained file is validated before any rename. Rotation is bounded,
 * not a promise of lossless logging after crashes or capacity exhaustion. */
static inline int audit_rotate(int dir,const char *current,const char *old,const char *prefix){
 if(audit_validate(dir,current,0)||audit_validate(dir,old,1))return -1;
 if(getenv("BRC_NATIVE_AUDIT_DIR")){
  char names[BRC_AUDIT_ARCHIVES][32];
  for(unsigned i=0;i<BRC_AUDIT_ARCHIVES;i++){
   int n=snprintf(names[i],sizeof(names[i]),"%s.%02u",prefix,i+1);
   if(n<0||(size_t)n>=sizeof(names[i])||audit_validate(dir,names[i],1))return -1;
  }
  struct stat s;
  if(!fstatat(dir,old,&s,AT_SYMLINK_NOFOLLOW)){
   for(unsigned i=BRC_AUDIT_ARCHIVES-1;i>0;i--){
    if(renameat(dir,names[i-1],dir,names[i])&&errno!=ENOENT)return -1;
   }
   if(renameat(dir,old,dir,names[0])||fsync(dir))return -1;
  }else if(errno!=ENOENT)return -1;
 }
 if(renameat(dir,current,dir,old)||fsync(dir))return -1;
 return 0;
}
static inline int audit_op(const char *op){
 return !strcmp(op,"provision")||!strcmp(op,"retire")||!strcmp(op,"apply")||
  !strcmp(op,"remove")||!strcmp(op,"recover")||!strcmp(op,"run")||
  !strcmp(op,"status")||!strcmp(op,"drain");
}
static inline int audit_append(int dir,const char *op,const char *phase,uint64_t generation,int result,int error){
 if(!audit_op(op)||(strcmp(phase,"start")&&strcmp(phase,"end")&&strcmp(phase,"admitted")&&strcmp(phase,"health-failure")))return audit_error(EINVAL);
 struct stat ds;
 if(fstat(dir,&ds)||!S_ISDIR(ds.st_mode)||ds.st_uid!=0||(ds.st_mode&077))return audit_error(EPERM);
 int lock=audit_open(dir,"audit.lock");if(lock<0)return -1;
 int fd=-1,rc=-1;
 const struct timespec pause={.tv_nsec=10000000};
 unsigned attempts=0;
 while(flock(lock,LOCK_EX|LOCK_NB)){
  if(errno!=EWOULDBLOCK||++attempts>=100)goto done;
  nanosleep(&pause,NULL);
 }
 if(audit_validate(dir,"audit.old",1))goto done;
 struct timespec ts;if(clock_gettime(CLOCK_REALTIME,&ts))goto done;
 char line[256];
 int n=snprintf(line,sizeof(line),"%" PRId64 ".%09ld %s %s generation=%" PRIu64 " result=%d errno=%d\n",
  (int64_t)ts.tv_sec,ts.tv_nsec,op,phase,generation,result,error);
 if(n<0||(size_t)n>=sizeof(line)){errno=EOVERFLOW;goto done;}
 fd=audit_open(dir,"audit.log");if(fd<0)goto done;
 struct stat s;if(fstat(fd,&s))goto done;
 if(s.st_size+n>BRC_AUDIT_LIMIT){
  if(close(fd)){fd=-1;goto done;}fd=-1;
  if(audit_rotate(dir,"audit.log","audit.old","audit"))goto done;
  fd=audit_open(dir,"audit.log");if(fd<0)goto done;
 }
 ssize_t written;
 do{written=write(fd,line,(size_t)n);}while(written<0&&errno==EINTR);
 if(written!=n){if(written>=0)errno=EIO;goto done;}
 if(fdatasync(fd)||fsync(dir))goto done;
 rc=0;
done:{
 int e=errno;if(fd>=0)close(fd);close(lock);errno=e;return rc;
 }
}
#endif
