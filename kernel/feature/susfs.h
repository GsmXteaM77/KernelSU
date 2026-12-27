#ifndef __KSU_H_SUSFS
#define __KSU_H_SUSFS

#include <linux/types.h>

struct dentry;

// SusFS skeleton (Batch A): feature toggle only, default OFF. No hiding
// behavior yet; sus_path/sus_mount land in Batch B. The inode_setxattr
// dispatch point lives in selinux_hide.c my_inode_setxattr(), the single
// owner of that LSM slot, so SusFS never takes the slot itself.
bool ksu_susfs_enabled(void);

// Called from my_inode_setxattr() before the original handler. Returns 0 to
// continue with the original call, or a negative errno to deny. Always 0
// while the feature is OFF (Batch A) and until Batch B adds rules.
int ksu_susfs_inode_setxattr(struct dentry *dentry, const char *name);

void ksu_susfs_init(void);
void ksu_susfs_exit(void);

#endif
