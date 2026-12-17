/* SPDX-License-Identifier: GPL-2.0
 * Experimental BRC file access backend. Only the isolated guest harness loads it.
 * No production loader. Inode rules and cgroup attribution are not a complete sandbox.
 */
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
#define SEC(name) __attribute__((section(name),used))
#define UINT(n,v) int (*n)[v]
#define TYPE(n,v) v *n
#define AI __attribute__((always_inline)) inline
#define CORE __attribute__((preserve_access_index))
#define R 1u
#define W 2u
#define C 4u
#define D 8u
#define FOLDER 16u
#define ANCESTOR 32u
#define EACCES 13
#define FMODE_READ 1u
#define FMODE_WRITE 2u
#define FMODE_CREATED (1u<<20)
#define MAY_WRITE 2u
#define MAY_READ 4u
#define MAY_APPEND 8u
#include "access-event.h"

struct super_block {u32 s_dev;} CORE;
struct inode {unsigned long i_ino;struct super_block *i_sb;} CORE;
struct qstr {const unsigned char *name;u32 len;} CORE;
struct dentry {struct inode *d_inode;struct dentry *d_parent;struct qstr d_name;} CORE;
struct path {struct dentry *dentry;} CORE;
struct file {struct path f_path;u32 f_mode;} CORE;
struct vm_area_struct {struct file *vm_file;unsigned long vm_flags;} CORE;
struct object_key {u64 scope;u32 dev;u32 reserved;u64 ino;};
struct {UINT(type,1);UINT(max_entries,32);TYPE(key,u64);TYPE(value,u64);} scopes SEC(".maps");
/* Reserve room for two complete bounded inode generations. Lazy allocation
 * avoids reserving a large per-entry pool for small policies. */
struct {UINT(type,1);UINT(max_entries,262144);UINT(map_flags,1);TYPE(key,struct object_key);TYPE(value,u32);} rules SEC(".maps");
struct name_key {struct object_key parent;char name[256];};
struct {UINT(type,1);UINT(max_entries,8192);TYPE(key,struct name_key);TYPE(value,u32);} names SEC(".maps");
/* Fixed counters cannot fill. Ring records are bounded and contain only
 * kernel identity metadata, never command text, paths or file contents.
 * A ring overflow increments the loss counter and never changes enforcement. */
struct audit_event {u64 generation;u64 ino;u32 dev;u32 rights;u32 verdict;u32 level;};
struct {UINT(type,2);UINT(max_entries,7);TYPE(key,u32);TYPE(value,u64);} audit_counts SEC(".maps");
struct {UINT(type,27);UINT(max_entries,65536);} audit_events SEC(".maps");
struct {UINT(type,27);UINT(max_entries,BRC_ACCESS_RING_SIZE);} events SEC(".maps");
struct {UINT(type,2);UINT(max_entries,1);TYPE(key,u32);TYPE(value,u64);} losses SEC(".maps");
static u64 (*ktime)(void)=(void *)5;
static long (*emit_event)(void *,const void *,u64,u64)=(void *)130;
static void *(*lookup)(void *,const void *)=(void *)1;
static u64 (*current_scope)(void)=(void *)80;
static long (*read_kernel)(void *,u32,const void *)=(void *)113;
static long (*read_kernel_str)(void *,u32,const void *)=(void *)115;
#define GET(dst,p,member) read_kernel(&(dst),sizeof(dst),__builtin_preserve_access_index(&(p)->member))

static AI u64 scope_id(void){
 u64 id=current_scope();u64 *generation=lookup(&scopes,&id);
 return generation?(*generation?*generation:~0ull):0;
}
static AI int object_flags(u64 scope,struct inode *inode,u32 *flags){
 struct object_key key={.scope=scope};struct super_block *sb=0;
 unsigned long ino=0;
 if(!inode||GET(sb,inode,i_sb)||!sb||GET(key.dev,sb,s_dev)||GET(ino,inode,i_ino))return -EACCES;
 key.ino=ino;
 u32 *v=lookup(&rules,&key);*flags=v?*v:0;return 0;
}
static __attribute__((noinline)) int name_flags(u64 scope,struct dentry *d,struct dentry *parent,u32 *flags){
 struct name_key key={.parent.scope=scope};struct inode *inode=0;struct super_block *sb=0;unsigned long ino=0;const unsigned char *name=0;u32 len=0;
 *flags=0;if(d==parent)return 0;
 if(GET(inode,parent,d_inode)||!inode||GET(sb,inode,i_sb)||!sb||GET(key.parent.dev,sb,s_dev)||GET(ino,inode,i_ino))return -EACCES;
 key.parent.ino=ino;
 if(GET(name,d,d_name.name)||GET(len,d,d_name.len)||!name||len>255||read_kernel_str(key.name,sizeof(key.name),name)!=(long)len+1)return -EACCES;
 u32 *v=lookup(&names,&key);*flags=v?*v:0;return 0;
}
/* Same-filesystem ancestry. Exact file IDs cover ordinary hard-link aliases.
 * Cross-mount ancestry, alias indexing and namespace mutations need further work. */
static AI void count_audit(u32 index){
 u64 *v=lookup(&audit_counts,&index);
 if(v)__sync_fetch_and_add(v,1);
}
/* Verdict 0=policy allows, 1=explicit denial, 2=unverified, 3=ancestor denial.
 * Allow here means only that BRC did not deny; another kernel check may fail.
 * Each hook is a decision, not a distinct filesystem operation. */
static __attribute__((noinline)) int finish(u64 scope,struct dentry *d,u32 bits,int verdict,u32 op){
 if(!scope||(!bits&&!verdict))return verdict?-EACCES:0;
 u32 level=verdict==3?5:verdict==1?4:verdict==2?3:(bits&(W|C|D))?2:1;
 count_audit(level);
 // Dashboard counters/denials retain their original contract. The
 // independent journal ring records both allowed and denied decisions.
 struct inode *inode=0;struct super_block *sb=0;unsigned long ino=0;u32 dev=0;
 if(!(d&&!GET(inode,d,d_inode)&&inode&&!GET(sb,inode,i_sb)&&sb&&!GET(dev,sb,s_dev)&&!GET(ino,inode,i_ino))){dev=0;ino=0;}
 if(verdict){
  struct audit_event e={.generation=scope,.ino=ino,.dev=dev,.rights=bits,.verdict=(u32)verdict,.level=level};
  if(emit_event(&audit_events,&e,sizeof(e),0))count_audit(6);
 }
 if(bits){
  struct brc_access_event e={.time_ns=ktime(),.generation=scope,.scope=current_scope(),
   .ino=ino,.dev=dev,.operation=op,.bits=bits,.decision=verdict?-EACCES:0};
  if(emit_event(&events,&e,sizeof(e),0)){u32 key=0;u64 *lost=lookup(&losses,&key);if(lost)__sync_fetch_and_add(lost,1);}
 }
 return verdict?-EACCES:0;
}
static AI int evaluate(u64 scope,struct dentry *d,u32 bits,int mutation,int missing_ok){
 if(!scope||!bits)return 0;
 if(scope==~0ull)return 2;
 for(int i=0;i<64;i++){
  struct inode *inode=0;struct dentry *parent=0;u32 flags=0;
  if(!d||GET(inode,d,d_inode)||GET(parent,d,d_parent)||!parent)return 2;
  u32 by_name=0;
  if(name_flags(scope,d,parent,&by_name))return 2;
  if((i==0||(by_name&FOLDER))&&(by_name&bits))return 1;
  if(i==0&&mutation&&(by_name&ANCESTOR))return 3;
  if(!inode){if(i!=0||!missing_ok)return 2;}
  else {
   if(object_flags(scope,inode,&flags))return 2;
   if((i==0||(flags&FOLDER))&&(flags&bits))return 1;
   if(i==0&&mutation&&(flags&ANCESTOR))return 3;
  }
  if(parent==d)return 0;
  d=parent;
 }
 return 2;
}
static AI int check(u64 scope,struct dentry *d,u32 bits,int mutation,int missing_ok,u32 op){
 if(!scope||!bits)return 0;
 return finish(scope,d,bits,evaluate(scope,d,bits,mutation,missing_ok),op);
}
static AI int file_check(struct file *f,u32 bits,int creation_write,u32 op){
 u64 scope=scope_id();struct dentry *d=0;u32 mode=0;
 if(!scope||!bits)return 0;
 if(!f||GET(d,f,f_path.dentry))return finish(scope,0,bits,2,op);
 /* Initial write through a newly created handle is governed by create;
  * after reopening an existing file, normal write rules apply. */
 if(creation_write&&(bits&W)){
  if(GET(mode,f,f_mode))return finish(scope,0,bits,2,op);
  if(mode&FMODE_CREATED)bits=(bits&~W)|C;
 }
 return check(scope,d,bits,0,0,op);
}
SEC("lsm/file_open") int brc_file_open(u64 *ctx){
 int ret=(int)ctx[1];if(ret)return ret;if(!scope_id())return 0;
 struct file *f=(void *)ctx[0];u32 mode=0;
 if(GET(mode,f,f_mode))return finish(scope_id(),0,0,2,BRC_AUDIT_OPEN);
 return file_check(f,((mode&FMODE_READ)?R:0)|((mode&FMODE_WRITE)?W:0),1,BRC_AUDIT_OPEN);
}
/* A received descriptor must not inherit a different principal's access.
 * Initial-create write privileges do not transfer with the descriptor. */
SEC("lsm/file_receive") int brc_file_receive(u64 *ctx){
 int ret=(int)ctx[1];if(ret)return ret;if(!scope_id())return 0;
 struct file *f=(void *)ctx[0];u32 mode=0;
 if(!f||GET(mode,f,f_mode))return -EACCES;
 return file_check(f,((mode&FMODE_READ)?R:0)|((mode&FMODE_WRITE)?W:0),0,BRC_AUDIT_RECEIVE);
}
SEC("lsm/file_permission") int brc_file_permission(u64 *ctx){
 int ret=(int)ctx[2];if(ret)return ret;int mask=(int)ctx[1];
 return file_check((void *)ctx[0],((mask&MAY_READ)?R:0)|((mask&(MAY_WRITE|MAY_APPEND))?W:0),1,BRC_AUDIT_PERMISSION);
}
SEC("lsm/file_truncate") int brc_file_truncate(u64 *ctx){
 int ret=(int)ctx[1];return ret?ret:file_check((void *)ctx[0],W,0,BRC_AUDIT_TRUNCATE);
}
SEC("lsm/inode_create") int brc_inode_create(u64 *ctx){
 int ret=(int)ctx[3];return ret?ret:check(scope_id(),(void *)ctx[1],C,0,1,BRC_AUDIT_CREATE);
}
SEC("lsm/inode_mkdir") int brc_inode_mkdir(u64 *ctx){
 int ret=(int)ctx[3];return ret?ret:check(scope_id(),(void *)ctx[1],C,0,1,BRC_AUDIT_MKDIR);
}
SEC("lsm/inode_mknod") int brc_inode_mknod(u64 *ctx){
 int ret=(int)ctx[4];return ret?ret:check(scope_id(),(void *)ctx[1],C,0,1,BRC_AUDIT_MKNOD);
}
SEC("lsm/inode_symlink") int brc_inode_symlink(u64 *ctx){
 int ret=(int)ctx[3];return ret?ret:check(scope_id(),(void *)ctx[1],C,0,1,BRC_AUDIT_SYMLINK);
}
SEC("lsm/inode_unlink") int brc_inode_unlink(u64 *ctx){
 int ret=(int)ctx[2];return ret?ret:check(scope_id(),(void *)ctx[1],D,1,0,BRC_AUDIT_UNLINK);
}
SEC("lsm/inode_rmdir") int brc_inode_rmdir(u64 *ctx){
 int ret=(int)ctx[2];return ret?ret:check(scope_id(),(void *)ctx[1],D,1,0,BRC_AUDIT_RMDIR);
}
SEC("lsm/inode_rename") int brc_inode_rename(u64 *ctx){
 int ret=(int)ctx[4];if(ret)return ret;
 u64 scope=scope_id();if(!scope)return 0;
 struct dentry *src=(void *)ctx[1],*dst=(void *)ctx[3];struct inode *existing=0;
 if(check(scope,src,R|W|D,1,0,BRC_AUDIT_RENAME_SOURCE))return -EACCES;
 if(GET(existing,dst,d_inode))return finish(scope,dst,C|W|D,2,BRC_AUDIT_RENAME_TARGET);
 // security_inode_rename invokes this hook in both directions for
 // RENAME_EXCHANGE. An ordinary overwrite needs destination write/delete,
 // not destination read. Keep these independent and test both cases.
 return check(scope,dst,existing?(W|D):C,1,!existing,BRC_AUDIT_RENAME_TARGET);
}
SEC("lsm/inode_link") int brc_inode_link(u64 *ctx){
 int ret=(int)ctx[3];if(ret)return ret;u64 scope=scope_id();
 if(check(scope,(void *)ctx[0],R|W|D,0,0,BRC_AUDIT_LINK_SOURCE))return -EACCES;
 return check(scope,(void *)ctx[2],C,0,1,BRC_AUDIT_LINK_TARGET);
}
SEC("lsm/inode_setattr") int brc_inode_setattr(u64 *ctx){
 int ret=(int)ctx[3];return ret?ret:check(scope_id(),(void *)ctx[1],W,0,0,BRC_AUDIT_SETATTR);
}
SEC("lsm/mmap_file") int brc_mmap_file(u64 *ctx){
 int ret=(int)ctx[4];if(ret)return ret;
 struct file *f=(void *)ctx[0];if(!f)return 0;
 u64 prot=ctx[2],flags=ctx[3];
 return file_check(f,((prot&5)?R:0)|(((prot&2)&&(flags&1))?W:0),0,BRC_AUDIT_MMAP);
}
SEC("lsm/file_mprotect") int brc_file_mprotect(u64 *ctx){
 int ret=(int)ctx[3];if(ret)return ret;if(!scope_id())return 0;
 struct vm_area_struct *v=(void *)ctx[0];struct file *f=0;unsigned long flags=0;
 if(GET(f,v,vm_file)||GET(flags,v,vm_flags))return finish(scope_id(),0,0,2,BRC_AUDIT_MPROTECT);
 if(!f)return 0;u64 prot=ctx[2];
 return file_check(f,((prot&5)?R:0)|(((prot&2)&&(flags&8))?W:0),0,BRC_AUDIT_MPROTECT);
}
char brc_license[] SEC("license")="GPL";
