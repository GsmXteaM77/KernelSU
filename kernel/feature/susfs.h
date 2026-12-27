#ifndef __KSU_H_SUSFS
#define __KSU_H_SUSFS

#include <linux/types.h>

struct dentry;
struct pt_regs;

// SusFS (Batch B): sus_path + sus_mount hiding, default OFF. Access is
// hidden via the inode_permission LSM slot owned here; directory listings
// are filtered in the getdents64 syscall hook. The inode_setxattr dispatch
// point lives in selinux_hide.c my_inode_setxattr(), the single owner of
// that LSM slot, so SusFS never takes the slot itself.
bool ksu_susfs_enabled(void);

// Called from my_inode_setxattr() before the original handler. Returns 0 to
// continue with the original call, or a negative errno to deny. Always 0
// while the feature is OFF; Batch B adds no setxattr rules yet.
int ksu_susfs_inode_setxattr(struct dentry *dentry, const char *name);

// getdents64 handler for the syscall dispatcher (hook/syscall_hook.h).
// Filters hidden entries out of directory listings for uid >= 10000 while
// the feature is ON; exact pass-through otherwise.
long ksu_susfs_handle_getdents64(int orig_nr, const struct pt_regs *regs);

void ksu_susfs_init(void);
void ksu_susfs_exit(void);

#endif
