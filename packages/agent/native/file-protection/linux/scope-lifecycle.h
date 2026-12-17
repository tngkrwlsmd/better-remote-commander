/* Isolated controller lifecycle primitives for cgroup v2.
 * A policy generation is never changed under a live worker. The trusted
 * caller must serialize admission and own this cgroup exclusively. */
#ifndef BRC_SCOPE_LIFECYCLE_H
#define BRC_SCOPE_LIFECYCLE_H
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

static int scope_file(int dir,const char *name,int flags){
 return openat(dir,name,flags|O_CLOEXEC|O_NOFOLLOW);
}
static int scope_write(int dir,const char *name,const char *value){
 int fd=scope_file(dir,name,O_WRONLY);if(fd<0)return -1;
 size_t len=strlen(value);ssize_t n=write(fd,value,len);int e=errno;
 close(fd);if(n!=(ssize_t)len){errno=n<0?e:EIO;return -1;}return 0;
}
static int scope_populated(int dir){
 int fd=scope_file(dir,"cgroup.events",O_RDONLY);if(fd<0)return -1;
 char buf[512];ssize_t n=read(fd,buf,sizeof(buf)-1);int e=errno;close(fd);
 if(n<=0){errno=n<0?e:EIO;return -1;}
 buf[n]=0;
 char *p=buf;
 while(p&&*p){
  if(!strncmp(p,"populated ",10)&&(p[10]=='0'||p[10]=='1')&&(p[11]=='\n'||p[11]==0))return p[10]-'0';
  p=strchr(p,'\n');if(p)p++;
 }
 errno=EIO;return -1;
}
static int scope_admit(int dir,pid_t child){
 // Only an already gated, trusted child may be admitted here.
 char pid[32];int n=snprintf(pid,sizeof(pid),"%ld",(long)child);
 if(child<=1||n<=0||n>=(int)sizeof(pid)){errno=EINVAL;return -1;}
 return scope_write(dir,"cgroup.procs",pid);
}
static int scope_drain(int dir){
 // cgroup.kill kills the entire subtree, not merely the direct child.
 // No further admission is allowed until the caller commits a new policy.
 if(scope_write(dir,"cgroup.kill","1"))return -1;
 const struct timespec delay={.tv_nsec=10000000};
 for(int i=0;i<500;i++){
  int populated=scope_populated(dir);if(populated==0)return 0;
  if(populated<0)return -1;
  nanosleep(&delay,NULL);
 }
 errno=ETIMEDOUT;return -1;
}
#endif
