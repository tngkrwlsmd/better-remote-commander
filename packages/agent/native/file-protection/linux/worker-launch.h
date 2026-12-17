/* SPDX-License-Identifier: MIT
 * Trusted Linux supervisor's worker launch boundary.
 * Caller must own the controller lock and choose immutable executable,
 * argv, environment, working directory, dedicated UID/GID and stdio.
 * No remote-supplied privileged executable or environment is accepted by
 * this component itself. It does not expose a service or install policy.
 */
#ifndef BRC_WORKER_LAUNCH_H
#define BRC_WORKER_LAUNCH_H
#include <grp.h>
#include <linux/capability.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <sys/mount.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <limits.h>
#include "policy-controller.h"

struct brc_worker_spec {
 const char *executable,*cwd;
 char *const *argv;
 char *const *env;
 uid_t uid;gid_t gid;
 int in,out,err;
};
static int worker_drop_identity(uid_t uid,gid_t gid){
 if(!uid||!gid){errno=EINVAL;return -1;}
 if(prctl(PR_SET_KEEPCAPS,0,0,0,0)||prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_CLEAR_ALL,0,0,0)||
    setgroups(0,NULL)||setresgid(gid,gid,gid)||setresuid(uid,uid,uid)||
    prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))return -1;
 uid_t r,e,s;gid_t gr,ge,gs;
 if(getresuid(&r,&e,&s)||getresgid(&gr,&ge,&gs)||r!=uid||e!=uid||s!=uid||gr!=gid||ge!=gid||gs!=gid||
    getgroups(0,NULL)!=0||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1){errno=EPERM;return -1;}
 struct __user_cap_header_struct header={.version=_LINUX_CAPABILITY_VERSION_3,.pid=0};
 struct __user_cap_data_struct data[2]={{0}};
 if(syscall(SYS_capset,&header,data)||syscall(SYS_capget,&header,data))return -1;
 for(unsigned i=0;i<2;i++)if(data[i].effective||data[i].permitted||data[i].inheritable){errno=EPERM;return -1;}
 return 0;
}
/* The policy backend attributes file operations to a managed cgroup.
 * Do not allow asynchronous kernel submission mechanisms whose attribution
 * is not verified, or changes to the worker's private mount namespace.
 * This filter is inherited by children, independent of command names. Ordinary
 * threads and synchronous file access remain available. clone3 gets ENOSYS
 * so glibc can use clone for regular threads/processes. */
static int worker_syscall_boundary(void){
#if !defined(__x86_64__)
 errno=ENOTSUP;return -1;
#else
 const uint32_t unsupported=SECCOMP_RET_ERRNO|ENOSYS;
 const uint32_t forbidden=SECCOMP_RET_ERRNO|EPERM;
 const uint32_t ns=CLONE_NEWNS|CLONE_NEWCGROUP|CLONE_NEWUTS|CLONE_NEWIPC|
  CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET;
 struct sock_filter code[]={
  BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
  BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0),
  BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
  BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
  BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K,0x40000000u,0,1),
  BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
#define BRC_SYSCALL(n,r) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(n),0,1),BPF_STMT(BPF_RET|BPF_K,(r))
  BRC_SYSCALL(SYS_io_uring_setup,unsupported),
  BRC_SYSCALL(SYS_io_uring_enter,unsupported),
  BRC_SYSCALL(SYS_io_uring_register,unsupported),
  BRC_SYSCALL(SYS_io_setup,unsupported),
  BRC_SYSCALL(SYS_io_submit,unsupported),
  BRC_SYSCALL(SYS_unshare,forbidden),
  BRC_SYSCALL(SYS_setns,forbidden),
  BRC_SYSCALL(SYS_clone3,unsupported),
#undef BRC_SYSCALL
  BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone,0,3),
  BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
  BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,ns,0,1),
  BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
  BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
 };
 struct sock_fprog prog={.len=(unsigned short)(sizeof(code)/sizeof(code[0])),.filter=code};
 return prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&prog);
#endif
}
/* Parent retains the unreaped child PID until admission/exec result; this
 * avoids PID reuse between fork and cgroup admission. Child executes no
 * untrusted code before admission, drops identity, closes every inherited
 * descriptor except explicit stdio, and reports pre-exec failure.
 */
static int worker_launch(struct brc_controller *c,uint64_t generation,const struct brc_worker_spec *s,pid_t *pid){
 if(!s||!pid||!s->executable||s->executable[0]!='/'||!s->cwd||s->cwd[0]!='/'||
    !s->argv||!s->argv[0]||!s->env||!s->uid||!s->gid||geteuid()!=0){errno=EINVAL;return -1;}
 int std[3]={-1,-1,-1},gate[2]={-1,-1},status[2]={-1,-1},input[3]={s->in,s->out,s->err};
 pid_t p=-1;int saved=0;
 for(int i=0;i<3;i++)if((std[i]=fcntl(input[i],F_DUPFD_CLOEXEC,5))<0)goto failed;
 if(pipe2(gate,O_CLOEXEC)||pipe2(status,O_CLOEXEC))goto failed;
 /* Avoid fd aliasing even if the supervisor has closed low descriptors. */
 int g=fcntl(gate[0],F_DUPFD_CLOEXEC,5);
 if(g<0)goto failed;
 close(gate[0]);gate[0]=g;
 int t=fcntl(status[1],F_DUPFD_CLOEXEC,5);
 if(t<0)goto failed;
 close(status[1]);status[1]=t;
 pid_t supervisor=getpid();
 p=fork();if(p<0)goto failed;
 if(!p){
  close(gate[1]);close(status[0]);
  int err=0;
  for(int i=0;i<3;i++)if(dup2(std[i],i)<0){err=errno;goto report_original;}
  if(dup3(gate[0],3,O_CLOEXEC)<0||dup3(status[1],4,O_CLOEXEC)<0){err=errno;goto report_original;}
  if(syscall(SYS_close_range,5u,UINT_MAX,0u)){err=errno;goto report;}
  char signal=0;
  if(read(3,&signal,1)!=1||signal!='1'){err=ECANCELED;goto report;}
  close(3);
  // Snapshot the trusted mount topology and stop subsequent propagation.
  // Do this before dropping privilege, but only after admission to the scope.
  if(unshare(CLONE_NEWNS)||mount(NULL,"/",NULL,MS_REC|MS_PRIVATE,NULL)||
     worker_drop_identity(s->uid,s->gid)||worker_syscall_boundary()||chdir(s->cwd)){err=errno;goto report;}
  if(prctl(PR_SET_PDEATHSIG,SIGKILL)){err=errno;goto report;}
  if(getppid()!=supervisor){err=ECANCELED;goto report;}
  execve(s->executable,s->argv,s->env);err=errno;
report:
  if(write(4,&err,sizeof(err))!=(ssize_t)sizeof(err))_exit(125);
  _exit(126);
report_original:
  if(write(status[1],&err,sizeof(err))!=(ssize_t)sizeof(err))_exit(125);
  _exit(126);
 }
 close(gate[0]);gate[0]=-1;close(status[1]);status[1]=-1;
 for(int i=0;i<3;i++){close(std[i]);std[i]=-1;}
 if(controller_admit(c,generation,p))goto failed;
 /* SIGPIPE is blocked in this thread while signalling the child. */
 sigset_t set,old;sigemptyset(&set);sigaddset(&set,SIGPIPE);
 if(sigprocmask(SIG_BLOCK,&set,&old))goto failed;
 sigset_t pending;if(sigpending(&pending)){saved=errno;sigprocmask(SIG_SETMASK,&old,NULL);errno=saved;goto failed;}
 ssize_t sent=write(gate[1],"1",1);saved=errno;
 if(sent<0&&saved==EPIPE&&!sigismember(&pending,SIGPIPE)){
  struct timespec zero={0};(void)sigtimedwait(&set,NULL,&zero);
 }
 sigprocmask(SIG_SETMASK,&old,NULL);
 if(sent!=1){errno=sent<0?saved:EIO;goto failed;}
 close(gate[1]);gate[1]=-1;
 int child_error=0;ssize_t n;
 do{n=read(status[0],&child_error,sizeof(child_error));}while(n<0&&errno==EINTR);
 if(n!=0){if(n>0)errno=n==(ssize_t)sizeof(child_error)&&child_error?child_error:EIO;goto failed;}
 close(status[0]);*pid=p;return 0;
failed:
 saved=errno;
 for(int i=0;i<3;i++)if(std[i]>=0)close(std[i]);
 for(int i=0;i<2;i++){if(gate[i]>=0)close(gate[i]);if(status[i]>=0)close(status[i]);}
 if(p>0){kill(p,SIGKILL);while(waitpid(p,NULL,0)<0&&errno==EINTR){}}
 errno=saved;return -1;
}
#endif
