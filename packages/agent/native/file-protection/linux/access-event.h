/* Fixed kernel/collector ABI: no path, payload or command strings. */
#ifndef BRC_ACCESS_EVENT_H
#define BRC_ACCESS_EVENT_H
struct brc_access_event {
 unsigned long long time_ns,generation,scope,ino;
 unsigned int dev,operation,bits;
 int decision;
};
_Static_assert(sizeof(struct brc_access_event)==48,"audit event layout");
#define BRC_ACCESS_RING_SIZE (4u*1024u*1024u)
enum brc_access_operation {
 BRC_AUDIT_LOSS=0,BRC_AUDIT_OPEN,BRC_AUDIT_RECEIVE,BRC_AUDIT_PERMISSION,
 BRC_AUDIT_TRUNCATE,BRC_AUDIT_CREATE,BRC_AUDIT_MKDIR,BRC_AUDIT_MKNOD,
 BRC_AUDIT_SYMLINK,BRC_AUDIT_UNLINK,BRC_AUDIT_RMDIR,BRC_AUDIT_RENAME_SOURCE,
 BRC_AUDIT_RENAME_TARGET,BRC_AUDIT_LINK_SOURCE,BRC_AUDIT_LINK_TARGET,
 BRC_AUDIT_SETATTR,BRC_AUDIT_MMAP,BRC_AUDIT_MPROTECT
};
#endif
