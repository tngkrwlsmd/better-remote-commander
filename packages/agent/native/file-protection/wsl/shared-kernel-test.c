/* Disposable WSL2 distribution only. Actual cgroup-scoped kernel checks on
 * synthetic Windows-backed and Linux-native files. No host service, no
 * Windows-to-WSL scope propagation, no production installation. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <grp.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "../linux/scope-lifecycle.h"
struct object_key {uint64_t scope;uint32_t dev,reserved;uint64_t ino;};
#define FIXTURE_MAX 8
static int denied_error(int error){return error==EACCES||error==EPERM;}
static int check_io(int fd,int write_io,int denied,char expected){
 char value=expected;
 ssize_t n=write_io?pwrite(fd,&value,1,0):pread(fd,&value,1,0);
 int e=errno;
 return denied?(n<0&&denied_error(e)):(n==1&&value==expected);
}
static int check_file(const char *p,int flag,int denied,char expected){
 int fd=open(p,flag|O_CLOEXEC);
 int e=errno;
 if(denied){if(fd>=0)close(fd);return fd<0&&denied_error(e);}
 if(fd<0)return 0;
 int ok=check_io(fd,flag==O_WRONLY,0,expected);
 close(fd);return ok;
}
static int fixture_path(const char *p,int windows){
 if(!p||p[0]!='/'||!strstr(p,"/brc-wsl-fixture-")||strstr(p,"/../"))return 0;
 if(windows){if(strncmp(p,"/mnt/",5))return 0;}
 else if(strncmp(p,"/tmp/brc-wsl-fixture-",21))return 0;
 char *r=realpath(p,NULL);if(!r)return 0;
 int ok=!strcmp(r,p);free(r);
 struct stat s;return ok&&!lstat(p,&s)&&S_ISREG(s.st_mode);
}
static int worker(int gate,char **paths,const int *handles,int count,int deny){
 char c;if(read(gate,&c,1)!=1)return 2;close(gate);
 if(setgroups(0,NULL)||setgid(10001)||setuid(10001)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return 3;
 for(int i=0;i<count;i++){
  int blocked=deny&&(i%2==1);
  char expected=(i%4)<2?'w':'l';
  if(!check_file(paths[i],O_RDONLY,blocked,expected)||!check_file(paths[i],O_WRONLY,blocked,expected)){
   fprintf(stderr,"WSL opened I/O failed index=%d expected_denied=%d\n",i,blocked);return 4;
  }
  if(!check_io(handles[i],0,blocked,expected)||!check_io(handles[i],1,blocked,expected)){
   fprintf(stderr,"WSL inherited I/O failed index=%d expected_denied=%d\n",i,blocked);return 5;
  }
 }
 return 0;
}
static int run_worker(int dir,int scoped,char **paths,int count){
 if(count<1||count>FIXTURE_MAX)return -1;
 int gate[2]={-1,-1},handles[FIXTURE_MAX],opened=0,result=-1;
 for(;opened<count;opened++){
  handles[opened]=open(paths[opened],O_RDWR|O_CLOEXEC);
  if(handles[opened]<0)goto done;
 }
 if(pipe(gate))goto done;
 pid_t p=fork();if(p<0)goto done;
 if(!p){close(gate[1]);_exit(worker(gate[0],paths,handles,count,scoped));}
 close(gate[0]);gate[0]=-1;
 result=0;
 if(scoped&&scope_admit(dir,p))result=-1;
 if(!result&&write(gate[1],"1",1)!=1)result=-1;
 close(gate[1]);gate[1]=-1;
 int s;pid_t w;do{w=waitpid(p,&s,0);}while(w<0&&errno==EINTR);
 if(w!=p||!WIFEXITED(s)||WEXITSTATUS(s))result=-1;
done:
 for(int i=0;i<opened;i++)close(handles[i]);
 for(int i=0;i<2;i++)if(gate[i]>=0)close(gate[i]);
 return result;
}
static int add_rule(int fd,uint64_t gen,const char *p){
 struct stat s;if(stat(p,&s))return -1;
 struct object_key k={.scope=gen,.dev=(uint32_t)((major(s.st_dev)<<20)|minor(s.st_dev)),.ino=s.st_ino};
 uint32_t mask=11;return bpf_map_update_elem(fd,&k,&mask,BPF_NOEXIST);
}
int main(int argc,char **argv){
 struct utsname u;if(argc!=6||geteuid()!=0||uname(&u)||!strstr(u.release,"WSL2"))return 2;
 for(int i=0;i<4;i++)if(!fixture_path(argv[i+2],i<2)){fprintf(stderr,"Invalid synthetic fixture path %d\n",i);return 2;}
 const char *cg="/sys/fs/cgroup/brc-wsl-fixture";
 struct statfs fs;if(statfs("/sys/fs/cgroup",&fs)||fs.f_type!=CGROUP2_SUPER_MAGIC){fprintf(stderr,"WSL cgroup v2 unavailable\n");return 2;}
 if(mkdir(cg,0700)){perror("create fixture cgroup");return 2;}
 int dir=open(cg,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 char *paths[FIXTURE_MAX]={argv[2],argv[3],argv[4],argv[5],NULL,NULL,NULL,NULL};
 int aliases=0;
 struct bpf_object *obj=NULL;struct bpf_link *links[32]={0};unsigned n=0;int result=1;
 if(dir<0)goto done;
 if(run_worker(dir,0,paths,4)){fprintf(stderr,"Unscoped non-root baseline failed\n");goto done;}
 printf("BRC_WSL2_UNSCOPED_BASELINE_PASS\n");
 struct stat s;if(fstat(dir,&s))goto done;
 uint64_t gen=s.st_ino;
 obj=bpf_object__open_file(argv[1],NULL);
 if(!obj||libbpf_get_error(obj)){obj=NULL;goto done;}
 if(bpf_object__load(obj))goto done;
 struct bpf_program *p;
 bpf_object__for_each_program(p,obj){
  if(n>=32)goto done;
  struct bpf_link *l=bpf_program__attach_lsm(p);
  if(!l||libbpf_get_error(l))goto done;
  links[n++]=l;
 }
 if(n!=15)goto done;
 int scopes=bpf_object__find_map_fd_by_name(obj,"scopes"),rules=bpf_object__find_map_fd_by_name(obj,"rules");
 struct object_key health={.scope=gen,.reserved=2};uint32_t healthy=0;
 if(scopes<0||rules<0||bpf_map_update_elem(rules,&health,&healthy,BPF_NOEXIST)||add_rule(rules,gen,argv[3])||add_rule(rules,gen,argv[5])||
    bpf_map_update_elem(scopes,&gen,&gen,BPF_NOEXIST))goto done;
 // Create aliases after the generation is active. The actual inode rule,
 // not the original spelling, must prevent access through every hardlink.
 for(int i=0;i<4;i++){
  if(asprintf(&paths[i+4],"%s.alias",paths[i])<0){paths[i+4]=NULL;goto done;}
  if(link(paths[i],paths[i+4])){perror("WSL fixture hardlink");goto done;}
  aliases++;
  struct stat original,alias;
  if(!fixture_path(paths[i+4],i<2)||stat(paths[i],&original)||stat(paths[i+4],&alias)||
     original.st_dev!=alias.st_dev||original.st_ino!=alias.st_ino)goto done;
 }
 if(run_worker(dir,0,paths,FIXTURE_MAX)){fprintf(stderr,"Unscoped alias baseline failed\n");goto done;}
 if(run_worker(dir,1,paths,FIXTURE_MAX)){fprintf(stderr,"Actual scoped WSL2 file I/O failed\n");goto done;}
 printf("BRC_WSL2_DRVFS_AND_NATIVE_KERNEL_PASS\n");
 printf("BRC_WSL2_ACTUAL_INHERITED_AND_ALIAS_IO_PASS\n");
 if(run_worker(dir,0,paths,FIXTURE_MAX))goto done;
 printf("BRC_WSL2_UNSCOPED_OWNER_UNAFFECTED\n");
 result=0;
done:
 if(dir>=0){
  if(scope_drain(dir))result=1;
  close(dir);
 }
 for(unsigned i=n;i>0;i--)bpf_link__destroy(links[i-1]);
 if(obj)bpf_object__close(obj);
 for(int i=0;i<aliases;i++)if(unlink(paths[i+4]))result=1;
 for(int i=4;i<FIXTURE_MAX;i++)free(paths[i]);
 if(rmdir(cg))result=1;
 if(!result)printf("BRC_WSL2_SHARED_KERNEL_CLEANUP_PASS\n");
 return result;
}
