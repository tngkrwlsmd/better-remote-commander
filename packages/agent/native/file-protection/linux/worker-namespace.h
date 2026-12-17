/* A worker keeps the controller-created private mount namespace. A
 * capability-free UID alone is not sufficient on kernels that permit
 * unprivileged user namespaces, because that can restore namespaced
 * capabilities. This filter constrains namespace/mount mutation, not
 * commands or ordinary file paths. It is inherited across fork and exec.
 * Native 64-bit x86 and arm only; an unsupported ABI is not admitted. */
#ifndef BRC_WORKER_NAMESPACE_H
#define BRC_WORKER_NAMESPACE_H
#include <errno.h>
#include <stddef.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#if defined(__x86_64__) && !defined(__ILP32__)
#define BRC_WORKER_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define BRC_WORKER_AUDIT_ARCH AUDIT_ARCH_AARCH64
#endif

#ifdef BRC_WORKER_AUDIT_ARCH
#define BRC_NS_FLAGS (CLONE_NEWNS|CLONE_NEWCGROUP|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET)
#define BRC_NS_TIME 0x80u /* CLONE_NEWTIME is valid for unshare/clone3, not legacy clone. */
#define BRC_RET_ERROR(e) BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|(e))
#define BRC_DENY_SYSCALL(n,e) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(n),0,1),BRC_RET_ERROR(e)
#define BRC_DENY_FLAGS(n,flags) \
 BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(n),0,3), \
 BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])), \
 BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,(flags),0,1),BRC_RET_ERROR(EPERM), \
 BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr))

static int worker_lock_namespace(void){
 struct sock_filter code[]={
  BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
  BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,BRC_WORKER_AUDIT_ARCH,1,0),
  BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
  BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
#if defined(__x86_64__)
  /* The x32 ABI shares AUDIT_ARCH_X86_64 but has different syscall IDs. */
  BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,0x40000000u,0,1),
  BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
#endif
  BRC_DENY_FLAGS(SYS_clone,BRC_NS_FLAGS),
  BRC_DENY_FLAGS(SYS_unshare,BRC_NS_FLAGS|BRC_NS_TIME),
#ifdef SYS_clone3
  /* seccomp cannot safely dereference the clone_args pointer. Return
   * ENOSYS so the libc fork/thread implementation may use legacy clone. */
  BRC_DENY_SYSCALL(SYS_clone3,ENOSYS),
#endif
  BRC_DENY_SYSCALL(SYS_setns,EPERM),
  BRC_DENY_SYSCALL(SYS_mount,EPERM),
  BRC_DENY_SYSCALL(SYS_umount2,EPERM),
  BRC_DENY_SYSCALL(SYS_pivot_root,EPERM),
  BRC_DENY_SYSCALL(SYS_chroot,EPERM),
#ifdef SYS_open_tree
  BRC_DENY_SYSCALL(SYS_open_tree,EPERM),
#endif
#ifdef SYS_move_mount
  BRC_DENY_SYSCALL(SYS_move_mount,EPERM),
#endif
#ifdef SYS_fsopen
  BRC_DENY_SYSCALL(SYS_fsopen,EPERM),
#endif
#ifdef SYS_fsconfig
  BRC_DENY_SYSCALL(SYS_fsconfig,EPERM),
#endif
#ifdef SYS_fsmount
  BRC_DENY_SYSCALL(SYS_fsmount,EPERM),
#endif
#ifdef SYS_fspick
  BRC_DENY_SYSCALL(SYS_fspick,EPERM),
#endif
#ifdef SYS_mount_setattr
  BRC_DENY_SYSCALL(SYS_mount_setattr,EPERM),
#endif
  BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
 };
 struct sock_fprog program={.len=(unsigned short)(sizeof(code)/sizeof(code[0])),.filter=code};
 if(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1){errno=EPERM;return -1;}
 if(prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program)||prctl(PR_GET_SECCOMP,0,0,0,0)!=SECCOMP_MODE_FILTER)return -1;
 return 0;
}
#undef BRC_DENY_FLAGS
#undef BRC_DENY_SYSCALL
#undef BRC_RET_ERROR
#undef BRC_NS_FLAGS
#undef BRC_NS_TIME
#undef BRC_WORKER_AUDIT_ARCH
#else
static int worker_lock_namespace(void){errno=ENOTSUP;return -1;}
#endif
#endif
