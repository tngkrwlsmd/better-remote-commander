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
static int check_file(const char *p,int flag,int denied){
 int fd=open(p,flag|O_CLOEXEC);
 int e=errno;
 if(fd>=0)close(fd);
 return denied?(fd<0&&(e==EACCES||e==EPERM)):fd>=0;
}
static int fixture_path(const char *p,int windows){
 if(!p||p[0]!='/'||!strstr(p,"/brc-wsl-fixture-")||strstr(p,"/../"))return 0;
 if(windows){if(strncmp(p,"/mnt/",5))return 0;}
 else if(strncmp(p,"/tmp/brc-wsl-fixture-",21))return 0;
 char *r=realpath(p,NULL);if(!r)return 0;
 int ok=!strcmp(r,p);free(r);
 struct stat s;return ok&&!lstat(p,&s)&&S_ISREG(s.st_mode);
}
static int worker(int gate,char **paths,int deny){
 char c;if(read(gate,&c,1)!=1)return 2;close(gate);
 if(setgroups(0,NULL)||setgid(10001)||setuid(10001)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return 3;
 for(int i=0;i<4;i++){
  int blocked=deny&&(i%2==1);
  if(!check_file(paths[i],O_RDONLY,blocked)||!check_file(paths[i],O_WRONLY,blocked)){
   fprintf(stderr,"WSL scoped test failed index=%d expected_denied=%d\n",i,blocked);return 4;
  }
 }
 return 0;
}
static int run_worker(int dir,int scoped,char **paths){
 int gate[2];if(pipe(gate))return -1;
 pid_t p=fork();if(p<0){close(gate[0]);close(gate[1]);return -1;}
 if(!p){close(gate[1]);_exit(worker(gate[0],paths,scoped));}
 close(gate[0]);
 int result=0;
 if(scoped&&scope_admit(dir,p))result=-1;
 if(!result&&write(gate[1],"1",1)!=1)result=-1;
 close(gate[1]);
 int s;if(waitpid(p,&s,0)<0||!WIFEXITED(s)||WEXITSTATUS(s))result=-1;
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
 struct bpf_object *obj=NULL;struct bpf_link *links[32]={0};unsigned n=0;int result=1;
 if(dir<0)goto done;
 if(run_worker(dir,0,argv+2)){fprintf(stderr,"Unscoped non-root baseline failed\n");goto done;}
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
 if(run_worker(dir,1,argv+2)){fprintf(stderr,"Actual scoped WSL2 file I/O failed\n");goto done;}
 printf("BRC_WSL2_DRVFS_AND_NATIVE_KERNEL_PASS\n");
 if(run_worker(dir,0,argv+2))goto done;
 printf("BRC_WSL2_UNSCOPED_OWNER_UNAFFECTED\n");
 result=0;
done:
 if(dir>=0){
  if(scope_drain(dir))result=1;
  close(dir);
 }
 for(unsigned i=n;i>0;i--)bpf_link__destroy(links[i-1]);
 if(obj)bpf_object__close(obj);
 if(rmdir(cg))result=1;
 if(!result)printf("BRC_WSL2_SHARED_KERNEL_CLEANUP_PASS\n");
 return result;
}
