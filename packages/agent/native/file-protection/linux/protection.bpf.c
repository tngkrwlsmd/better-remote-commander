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
struct inode {unsigned long i_ino;struct super_block *i_sb;u16 i_mode;u32 i_nlink;} CORE;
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
/* Non-sleepable BPF execution stays on one CPU. The atomic owner guard
 * prevents any nested invocation from reusing another invocation's key.
 * A busy slot is an unresolved name, never an unrestricted name. */
struct name_workspace {u64 busy;struct name_key key;};
struct {UINT(type,6);UINT(max_entries,1);TYPE(key,u32);TYPE(value,struct name_workspace);} name_scratch SEC(".maps");
struct {UINT(type,27);UINT(max_entries,BRC_ACCESS_RING_SIZE);} events SEC(".maps");
struct {UINT(type,2);UINT(max_entries,1);TYPE(key,u32);TYPE(value,u64);} losses SEC(".maps");
static long (*ring_output)(void *,const void *,u64,u64)=(void *)130;
static u64 (*ktime)(void)=(void *)5;
static void *(*lookup)(void *,const void *)=(void *)1;
static long (*update)(void *,const void *,const void *,u64)=(void *)2;
static long (*for_each)(void *,void *,void *,u64)=(void *)164;
static u64 (*current_scope)(void)=(void *)80;
static long (*read_kernel)(void *,u32,const void *)=(void *)113;
static long (*read_kernel_str)(void *,u32,const void *)=(void *)115;
#define GET(dst,p,member) read_kernel(&(dst),sizeof(dst),__builtin_preserve_access_index(&(p)->member))

static AI u64 scope_id(void){
 u64 id=current_scope();u64 *generation=lookup(&scopes,&id);
 if(!generation)return 0;
 u64 gen=*generation;if(!gen||gen==~0ull)return ~0ull;
 struct object_key health={.scope=gen,.reserved=2};
 u32 *valid=lookup(&rules,&health);
 return valid&&!*valid?gen:~0ull;
}
static AI int object_flags(u64 scope,struct inode *inode,u32 *flags){
 struct object_key key={.scope=scope};struct super_block *sb=0;
 unsigned long ino=0;
 if(!inode||GET(sb,inode,i_sb)||!sb||GET(key.dev,sb,s_dev)||GET(ino,inode,i_ino))return -EACCES;
 key.ino=ino;
 u32 *v=lookup(&rules,&key);*flags=v?*v:0;
 // Independent sticky keys make concurrent rights additions monotonic
 // without relying on optional 32-bit BPF atomic instructions.
 key.reserved=0x100|R;v=lookup(&rules,&key);if(v)*flags|=R;
 key.reserved=0x100|W;v=lookup(&rules,&key);if(v)*flags|=W;
 key.reserved=0x100|D;v=lookup(&rules,&key);if(v)*flags|=D;
 return 0;
}
static __attribute__((noinline)) int name_flags(u64 scope,struct dentry *d,struct dentry *parent,u32 *flags){
 struct inode *inode=0;struct super_block *sb=0;unsigned long ino=0;const unsigned char *name=0;u32 len=0,index=0;
 *flags=0;if(d==parent)return 0;
 struct name_workspace *ws=lookup(&name_scratch,&index);
 if(!ws||__sync_val_compare_and_swap(&ws->busy,0ull,1ull)!=0)return -EACCES;
 int rc=-EACCES;
 struct name_key *key=&ws->key;
 __builtin_memset(key,0,sizeof(*key));key->parent.scope=scope;
 if(GET(inode,parent,d_inode)||!inode||GET(sb,inode,i_sb)||!sb||GET(key->parent.dev,sb,s_dev)||GET(ino,inode,i_ino))goto done;
 key->parent.ino=ino;
 if(GET(name,d,d_name.name)||GET(len,d,d_name.len)||!name||len>255||read_kernel_str(key->name,sizeof(key->name),name)!=(long)len+1)goto done;
 u32 *v=lookup(&names,key);*flags=v?*v:0;rc=0;
done:
 (void)__sync_val_compare_and_swap(&ws->busy,1ull,0ull);
 return rc;
}
/* bpf_loop bounds verifier exploration independently of the directory depth.
 * Stop early at the root or an unresolved dentry. No unbounded traversal. */
struct ancestry_context {u64 gen;struct dentry *d;u32 result;int missing_ok,complete,failed;};
static long (*bounded_loop)(u32,void *,void *,u64)=(void *)181;
static __attribute__((noinline)) long ancestry_step(u32 i,void *opaque){
 struct ancestry_context *c=opaque;
 struct dentry *d=c->d,*parent=0;struct inode *inode=0;u32 flags=0,by_name=0;
 if(!d||GET(inode,d,d_inode)||GET(parent,d,d_parent)||!parent||name_flags(c->gen,d,parent,&by_name))goto invalid;
 if(i==0)c->result|=by_name;else if(by_name&FOLDER)c->result|=by_name&15;
 if(!inode){if(i!=0||!c->missing_ok)goto invalid;}
 else{
  if(object_flags(c->gen,inode,&flags))goto invalid;
  if(i==0)c->result|=flags;else if(flags&FOLDER)c->result|=flags&15;
 }
 if(parent==d){c->complete=1;return 1;}
 c->d=parent;return 0;
invalid:c->failed=1;return 1;
}
static __attribute__((noinline)) int effective_flags(u64 gen,struct dentry *d,int missing_ok){
 struct ancestry_context c={.gen=gen,.d=d,.missing_ok=missing_ok};
 long rc=bounded_loop(64,ancestry_step,&c,0);
 return rc<0||c.failed||!c.complete?-EACCES:(int)c.result;
}
/* Shared bounded path classification for both enforcement and tracking. */
static AI int check(u64 scope,struct dentry *d,u32 bits,int mutation,int missing_ok){
 if(!scope||!bits)return 0;
 if(scope==~0ull)return -EACCES;
 int flags=effective_flags(scope,d,missing_ok);
 return flags<0||((u32)flags&bits)||(mutation&&((u32)flags&ANCESTOR))?-EACCES:0;
}
/* Record the decisions actually made by this engine, not syscall names.
 * Unscoped owner requests never enter the audit stream. Loss is monotonic
 * and explicitly reported by the collector rather than silently hidden. */
static __attribute__((noinline)) int record(u64 scope,struct dentry *d,u32 op,u32 bits,int rc){
 if(!scope||!bits)return rc;
 struct brc_access_event e={.time_ns=ktime(),.generation=scope,.scope=current_scope(),
  .operation=op,.bits=bits,.decision=rc};
 struct inode *inode=0;struct super_block *sb=0;unsigned long ino=0;
 if(d&&!GET(inode,d,d_inode)&&inode&&!GET(sb,inode,i_sb)&&sb&&
    !GET(e.dev,sb,s_dev)&&!GET(ino,inode,i_ino))e.ino=ino;
 if(ring_output(&events,&e,sizeof(e),0)){
  u32 key=0;u64 *lost=lookup(&losses,&key);
  if(lost)__sync_fetch_and_add(lost,1);
 }
 return rc;
}
static AI int checked(u64 scope,struct dentry *d,u32 bits,int mutation,int missing_ok,u32 op){
 return record(scope,d,op,bits,check(scope,d,bits,mutation,missing_ok));
}
/* Sticky identities for regular files crossing a namespace boundary.
 * This runs under the real VFS link/rename hook, before the name change,
 * including owner operations outside managed cgroups. It never denies an
 * ordinary owner operation. Directory moves or uncertain classification
 * suspend the affected generation instead of guessing descendant aliases.
 * Static rules stay immutable; reserved keys are kernel-maintained state. */
struct move_context {struct dentry *source,*target;};
static __attribute__((noinline)) long track_one(void *map,u64 *scope,u64 *generation,struct move_context *ctx){
 (void)map;(void)scope;
 u64 gen=*generation;if(!gen||gen==~0ull)return 0;
 struct object_key health={.scope=gen,.reserved=2};
 u32 *valid=lookup(&rules,&health);
 if(!valid||*valid)return 0; // missing/invalid already refuses managed access
 int source=effective_flags(gen,ctx->source,0),target=effective_flags(gen,ctx->target,1);
 if(source<0||target<0)goto uncertain;
 u32 mask=((u32)source|(u32)target)&(R|W|D);
 if(!mask&&!(((u32)source|(u32)target)&ANCESTOR))return 0;
 struct inode *inode=0;struct super_block *sb=0;unsigned long ino=0;u16 mode=0;
 struct dentry *source_dentry=ctx->source;
 if(GET(inode,source_dentry,d_inode)||!inode||GET(mode,inode,i_mode))goto uncertain;
 if((mode&0170000)!=0100000)goto uncertain;
 if(!mask)return 0;
 struct object_key key={.scope=gen};
 if(GET(sb,inode,i_sb)||!sb||GET(key.dev,sb,s_dev)||GET(ino,inode,i_ino)||!ino)goto uncertain;
 key.ino=ino;
 u32 *static_rule=lookup(&rules,&key);
 if(static_rule)mask&=~*static_rule;
 if(!mask)return 0;
 u32 bit;
 if(mask&R){
  bit=R;key.reserved=0x100|R;
  if(!lookup(&rules,&key)&&update(&rules,&key,&bit,1)&&!lookup(&rules,&key))goto uncertain;
 }
 if(mask&W){
  bit=W;key.reserved=0x100|W;
  if(!lookup(&rules,&key)&&update(&rules,&key,&bit,1)&&!lookup(&rules,&key))goto uncertain;
 }
 if(mask&D){
  bit=D;key.reserved=0x100|D;
  if(!lookup(&rules,&key)&&update(&rules,&key,&bit,1)&&!lookup(&rules,&key))goto uncertain;
 }
 return 0;
uncertain:{
 // All writers store the same value; no lost read-modify-write updates.
 u32 failed=1;(void)update(&rules,&health,&failed,2);
 return 0;
 }
}
static AI void track_move(struct dentry *source,struct dentry *target){
 struct move_context ctx={.source=source,.target=target};
 (void)for_each(&scopes,track_one,&ctx,0);
}
/* Final owner unlink of a known protected identity can permit inode
 * reuse. Do not allow stale inode rights to masquerade as verified identity.
 * The VFS callback precedes the mutation; even a later failed mutation may
 * conservatively suspend the generation. The ordinary owner's operation
 * is never refused. Existing mapped pages are not revoked in-place. */
struct retire_context {struct dentry *d;};
static __attribute__((noinline)) long track_retire(void *map,u64 *scope,u64 *generation,struct retire_context *ctx){
 (void)map;(void)scope;struct dentry *d=ctx->d;
 u64 gen=*generation;if(!gen||gen==~0ull||!d)return 0;
 struct object_key health={.scope=gen,.reserved=2};
 u32 *valid=lookup(&rules,&health);
 if(!valid||*valid)return 0;
 struct inode *inode=0;u32 nlink=0,mask=0;u16 mode=0;
 if(GET(inode,d,d_inode)||!inode||GET(mode,inode,i_mode)||GET(nlink,inode,i_nlink)||
    object_flags(gen,inode,&mask))goto uncertain;
 if(!mask)return 0;
 if((mode&0170000)==0040000||(nlink<=1&&(mask&(R|W|D|FOLDER|ANCESTOR))))goto uncertain;
 return 0;
uncertain:{
 u32 failed=1;(void)update(&rules,&health,&failed,2);return 0;
 }
}
static AI void owner_retire(struct dentry *d){
 if(!scope_id()){struct retire_context ctx={.d=d};(void)for_each(&scopes,track_retire,&ctx,0);}
}
static AI int file_check(struct file *f,u32 bits,int creation_write,u32 op){
 u64 scope=scope_id();struct dentry *d=0;u32 mode=0;
 if(!scope||!bits)return 0;
 if(!f||GET(d,f,f_path.dentry))return record(scope,0,op,bits,-EACCES);
 /* Initial write through a newly created handle is governed by create;
  * after reopening an existing file, normal write rules apply. */
 if(creation_write&&(bits&W)){
  if(GET(mode,f,f_mode))return record(scope,d,op,bits,-EACCES);
  if(mode&FMODE_CREATED)bits=(bits&~W)|C;
 }
 return checked(scope,d,bits,0,0,op);
}
SEC("lsm/file_open") int brc_file_open(u64 *ctx){
 int ret=(int)ctx[1];if(ret)return ret;if(!scope_id())return 0;
 struct file *f=(void *)ctx[0];u32 mode=0;
 if(GET(mode,f,f_mode))return -EACCES;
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
 int ret=(int)ctx[3];return ret?ret:checked(scope_id(),(void *)ctx[1],C,0,1,BRC_AUDIT_CREATE);
}
SEC("lsm/inode_mkdir") int brc_inode_mkdir(u64 *ctx){
 int ret=(int)ctx[3];return ret?ret:checked(scope_id(),(void *)ctx[1],C,0,1,BRC_AUDIT_MKDIR);
}
SEC("lsm/inode_mknod") int brc_inode_mknod(u64 *ctx){
 int ret=(int)ctx[4];return ret?ret:checked(scope_id(),(void *)ctx[1],C,0,1,BRC_AUDIT_MKNOD);
}
SEC("lsm/inode_symlink") int brc_inode_symlink(u64 *ctx){
 int ret=(int)ctx[3];return ret?ret:checked(scope_id(),(void *)ctx[1],C,0,1,BRC_AUDIT_SYMLINK);
}
SEC("lsm/inode_unlink") int brc_inode_unlink(u64 *ctx){
 int ret=(int)ctx[2];if(ret)return ret;
 ret=checked(scope_id(),(void *)ctx[1],D,1,0,BRC_AUDIT_UNLINK);
 if(!ret)owner_retire((void *)ctx[1]);return ret;
}
SEC("lsm/inode_rmdir") int brc_inode_rmdir(u64 *ctx){
 int ret=(int)ctx[2];if(ret)return ret;
 ret=checked(scope_id(),(void *)ctx[1],D,1,0,BRC_AUDIT_RMDIR);
 if(!ret)owner_retire((void *)ctx[1]);return ret;
}
SEC("lsm/inode_rename") int brc_inode_rename(u64 *ctx){
 int ret=(int)ctx[4];if(ret)return ret;
 u64 scope=scope_id();
 struct dentry *src=(void *)ctx[1],*dst=(void *)ctx[3];struct inode *existing=0;
 if(scope){
  if(checked(scope,src,R|W|D,1,0,BRC_AUDIT_RENAME_SOURCE))return -EACCES;
  if(GET(existing,dst,d_inode))return -EACCES;
  // security_inode_rename invokes this hook in both directions for exchange.
  if(checked(scope,dst,existing?(W|D):C,1,!existing,BRC_AUDIT_RENAME_TARGET))return -EACCES;
 }
 if(!scope&&!GET(existing,dst,d_inode)&&existing)owner_retire(dst);
 track_move(src,dst);return 0;
}
SEC("lsm/inode_link") int brc_inode_link(u64 *ctx){
 int ret=(int)ctx[3];if(ret)return ret;u64 scope=scope_id();
 if(scope&&(checked(scope,(void *)ctx[0],R|W|D,0,0,BRC_AUDIT_LINK_SOURCE)||
    checked(scope,(void *)ctx[2],C,0,1,BRC_AUDIT_LINK_TARGET)))return -EACCES;
 track_move((void *)ctx[0],(void *)ctx[2]);return 0;
}
SEC("lsm/inode_setattr") int brc_inode_setattr(u64 *ctx){
 int ret=(int)ctx[3];return ret?ret:checked(scope_id(),(void *)ctx[1],W,0,0,BRC_AUDIT_SETATTR);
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
 if(GET(f,v,vm_file)||GET(flags,v,vm_flags))return -EACCES;
 if(!f)return 0;u64 prot=ctx[2];
 return file_check(f,((prot&5)?R:0)|(((prot&2)&&(flags&8))?W:0),0,BRC_AUDIT_MPROTECT);
}
char brc_license[] SEC("license")="GPL";
