#ifndef __KSU_H_SUSFS
#define __KSU_H_SUSFS

#include <linux/types.h>

struct dentry;
struct pt_regs;

// SusFS (Batch B+C): sus_path + sus_mount hiding and sus_kstat metadata
// spoofing, default OFF. Access is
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

// sus_kstat (Batch C): fake stat metadata for registered paths, app uids
// only, sub-toggle kstat=1 via /proc/susfs_kstat (default OFF, requires
// the main SusFS toggle ON). newfstatat is already owned by sucompat in
// the dispatcher, so it is chained: prepare() decides the match before
// the original syscall runs, finish() rewrites the user buffer after a
// successful result. statx and fstat are registered directly.
bool ksu_susfs_kstat_prepare_newfstatat(const struct pt_regs *regs);
void ksu_susfs_kstat_finish_newfstatat(const struct pt_regs *regs, long ret, bool match);
long ksu_susfs_handle_statx(int orig_nr, const struct pt_regs *regs);
long ksu_susfs_handle_fstat(int orig_nr, const struct pt_regs *regs);

// open_redirect (Batch C): opening a registered source path as an app
// uid opens the registered target instead; root opens the source.
// Sub-toggle open_redirect=1 via /proc/susfs_open_redirect (default
// OFF, requires the main SusFS toggle ON), rules are
// "<source> <target>" absolute paths, one per line.
long ksu_susfs_handle_openat(int orig_nr, const struct pt_regs *regs);
long ksu_susfs_handle_openat2(int orig_nr, const struct pt_regs *regs);

// spoof uname/cmdline + avc_spoof (Batch C): uname release/version
// rewritten for app uids when configured via /proc/susfs_spoof_uname;
// /proc/cmdline, /proc/bootconfig, /proc/version and kmsg opens by
// apps are snapshot-filtered in the openat handlers above. All
// sub-toggles default OFF, require main SusFS ON, uid >= 10000 only.
long ksu_susfs_handle_uname(int orig_nr, const struct pt_regs *regs);

void ksu_susfs_init(void);
void ksu_susfs_exit(void);

#endif
