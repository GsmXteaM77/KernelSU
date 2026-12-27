// SPDX-License-Identifier: GPL-2.0
/*
 * SusFS Batch B: sus_path + sus_mount, default OFF.
 *
 * Design notes (see SUSFS-PLAN.md):
 * - Upstream susfs4ksu v2.4.0 (gki-android16-6.12) is a permanent kernel
 *   patch set; SM-X115 has a locked bootloader and late-load root, so this
 *   is an in-LKM adaptation, not a verbatim port. Concepts and naming follow
 *   upstream (simonpunk) and the LKM model (inforcqb susfs4ksu-for-lkm).
 * - Single slot owner: inode_setxattr stays owned by selinux_hide.c and
 *   dispatches here; inode_permission is taken once here and always calls
 *   through to the original SELinux handler, via an RKP stub when RKP is
 *   active. If no call-through is available the hook is not installed and
 *   the feature cannot be enabled (fail safe, behaviour = v2.12).
 * - No inline trampolines: LSM slot patching only, avoiding the Samsung
 *   PXN/va_bits trampoline hazards noted in KernelSU-Next PR #1738.
 * - Rules are added at runtime via /proc/susfs_path and /proc/susfs_mount
 *   (root only). Nothing is hidden until the feature toggle is turned ON
 *   and rules exist.
 * - Batch C sus_kstat: stat/statx/fstat results for registered paths are
 *   rewritten in the user buffer after the original syscall, from the
 *   same dispatcher (newfstatat is chained after sucompat in
 *   hook/syscall_event_bridge.c). No kernel text patching. Sub-toggle
 *   kstat=1 via /proc/susfs_kstat, default OFF, only while the main
 *   SusFS toggle is ON and only for uid >= 10000; root sees real values.
 * - Directory listings are filtered in the getdents64 syscall hook
 *   (dispatcher in hook/syscall_hook_manager.c): LSM has no readdir hook,
 *   and filtering the linux_dirent64 records the original syscall already
 *   produced needs no kernel text patching, so it stays clear of the
 *   Samsung RKP/PXN hazards. The dispatcher only reaches marked tasks, so
 *   enabling the feature also marks app processes (uid >= 10000); see
 *   hook/tp_marker.c and hook/setuid_hook.c. Compat (32-bit) tasks are
 *   skipped by the sys_enter redirect and are not filtered.
 */
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fcntl.h>
#include <linux/kdev_t.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/stddef.h>
#include <linux/spinlock.h>
#include <linux/namei.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <uapi/linux/stat.h> /* struct statx + S_ISDIR on older KMIs (5.10) */
#include <linux/static_key.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "arch.h"
#include "compat/jailbreak.h"
#include "feature/susfs.h"
#include "hook/lsm_hook.h"
#include "hook/syscall_hook.h"
#include "hook/tp_marker.h"
#include "policy/feature.h"

#include "klog.h" // IWYU pragma: keep

#define SUSFS_MAX_PATH 256
#define SUSFS_MAX_RULES 64

static DEFINE_STATIC_KEY_FALSE(ksu_susfs_key);
static bool susfs_hook_installed;
static bool susfs_hide_mounts;
static bool susfs_kstat_enabled;

struct susfs_rule {
    struct list_head list;
    char path[SUSFS_MAX_PATH];
};

static LIST_HEAD(susfs_path_rules);
static LIST_HEAD(susfs_mount_rules);
static LIST_HEAD(susfs_kstat_rules);
static DEFINE_SPINLOCK(susfs_rules_lock);
static unsigned int susfs_path_count;
static unsigned int susfs_mount_count;
static unsigned int susfs_kstat_count;

bool ksu_susfs_enabled(void)
{
    return static_branch_unlikely(&ksu_susfs_key);
}

int ksu_susfs_inode_setxattr(struct dentry *dentry, const char *name)
{
    /* Batch B: no setxattr hiding rules yet; dispatch point kept so the
     * single-owner invariant from Batch A is preserved. */
    (void)dentry;
    (void)name;
    return 0;
}

static bool susfs_path_matches(const char *path, struct list_head *rules)
{
    struct susfs_rule *rule;
    size_t len;

    list_for_each_entry (rule, rules, list) {
        size_t plen = strlen(path);
        const char *tail;

        len = strlen(rule->path);
        if (!strncmp(path, rule->path, len) && (path[len] == '\0' || path[len] == '/'))
            return true;
        /* dentry_path_raw is mount-relative (e.g. /local/tmp/... for
         * /data/local/tmp/...), so also match when the rule ends with
         * the observed path at a '/' boundary. */
        if (plen > 1 && len > plen) {
            tail = rule->path + (len - plen);
            if (!strcmp(tail, path))
                return true;
        }
    }
    return false;
}

/* Single matching entry point shared by inode_permission and the
 * getdents64 listing filter, so access hiding and listing hiding can
 * never diverge. Caller must not hold susfs_rules_lock. */
static bool susfs_path_hidden(const char *path)
{
    bool hide;

    spin_lock(&susfs_rules_lock);
    hide = susfs_path_matches(path, &susfs_path_rules) ||
           (susfs_hide_mounts && susfs_path_matches(path, &susfs_mount_rules));
    spin_unlock(&susfs_rules_lock);
    return hide;
}

typedef int (*inode_permission_fn)(struct inode *inode, int mask);
static inode_permission_fn callthru_inode_permission;

static int __nocfi my_inode_permission(struct inode *inode, int mask)
{
    char *buf, *path;
    bool hide = false;

    if (ksu_susfs_enabled() && current_uid().val >= 10000 && inode) {
        buf = kmalloc(PATH_MAX, GFP_ATOMIC);
        if (buf) {
            /* dentry path of the inode's first alias; best-effort. */
            struct dentry *dentry = d_find_any_alias(inode);

            if (dentry) {
                path = dentry_path_raw(dentry, buf, PATH_MAX);
                if (!IS_ERR(path))
                    hide = susfs_path_hidden(path);
                dput(dentry);
            }
            kfree(buf);
        }
        if (hide)
            return -ENOENT;
    }

    if (callthru_inode_permission)
        return callthru_inode_permission(inode, mask);
    return 0;
}

static struct ksu_lsm_hook susfs_inode_permission_hook =
    KSU_LSM_HOOK_INIT(inode_permission, "selinux_inode_permission", my_inode_permission, 0);

/* UAPI layout of getdents64 records (identical on arm64/x86_64/riscv64);
 * defined locally so the filter does not depend on <linux/dirent.h>
 * availability across KMIs. */
struct susfs_dirent64 {
    u64 d_ino;
    s64 d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[];
};

/* Bound the per-call kernel buffers regardless of the user count; the
 * original syscall is invoked with at most this many bytes at a time,
 * which is always legal (userspace must handle short reads). */
#define SUSFS_DIRENT_CHUNK (128 * 1024)

/*
 * Compact the records in @in[0..@len) into @out, dropping entries whose
 * full path (@parent + "/" + d_name) matches a hiding rule. The tail of
 * @out past the visible length is zeroed so hidden names never leak in
 * leftover bytes. Returns the visible length, or -EINVAL if a record is
 * malformed (caller then fails open with the original result untouched).
 * @full is a PATH_MAX scratch buffer. Entries whose full path does not
 * fit are kept (fail open; rules are at most SUSFS_MAX_PATH long, and a
 * direct child of an over-long parent can only match via a rule prefix
 * shorter than the parent, which inode_permission still enforces).
 */
static long susfs_filter_dirents(const char *in, long len, const char *parent, char *out, char *full)
{
    const size_t name_off = offsetof(struct susfs_dirent64, d_name);
    const size_t parent_len = strlen(parent);
    const bool parent_is_root = parent_len == 1 && parent[0] == '/';
    long off = 0, out_off = 0;

    while (off < len) {
        const struct susfs_dirent64 *d = (const void *)(in + off);
        size_t name_len, full_len;
        bool hide = false;

        if (len - off < (long)name_off + 1)
            return -EINVAL;
        if (d->d_reclen < name_off + 1 || d->d_reclen > len - off)
            return -EINVAL;
        name_len = strnlen(d->d_name, d->d_reclen - name_off);
        if (name_len == d->d_reclen - name_off)
            return -EINVAL; /* no NUL inside the record */

        full_len = (parent_is_root ? 0 : parent_len) + 1 + name_len;
        if (full_len < PATH_MAX) {
            char *p = full;

            if (!parent_is_root) {
                memcpy(p, parent, parent_len);
                p += parent_len;
            }
            *p++ = '/';
            memcpy(p, d->d_name, name_len + 1);
            hide = susfs_path_hidden(full);
        }

        if (!hide) {
            memcpy(out + out_off, d, d->d_reclen);
            out_off += d->d_reclen;
        }
        off += d->d_reclen;
    }

    if (out_off < len)
        memset(out + out_off, 0, len - out_off);
    return out_off;
}

long __nocfi ksu_susfs_handle_getdents64(int orig_nr, const struct pt_regs *regs)
{
    struct file *file;
    char *parent_buf, *parent, *in = NULL, *out = NULL, *full = NULL;
    void __user *dirp;
    unsigned long orig_count;
    long ret;
    int fd;

    if (!ksu_susfs_enabled() || current_uid().val < 10000)
        return ksu_syscall_table[orig_nr](regs);

    fd = (int)PT_REGS_SYSCALL_PARM1(regs);
    dirp = (void __user *)PT_REGS_PARM2(regs);
    orig_count = PT_REGS_PARM3(regs);
    if (!orig_count || !dirp)
        return ksu_syscall_table[orig_nr](regs);

    /* No rules, nothing can be hidden: keep the fast path exact. */
    spin_lock(&susfs_rules_lock);
    ret = susfs_path_count + (susfs_hide_mounts ? susfs_mount_count : 0);
    spin_unlock(&susfs_rules_lock);
    if (!ret)
        return ksu_syscall_table[orig_nr](regs);

    /* Parent path from the fd, before consuming any entries. If it
     * cannot be derived, fail open with the unfiltered syscall. */
    parent_buf = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!parent_buf)
        return ksu_syscall_table[orig_nr](regs);
    file = fget(fd);
    if (!file) {
        kfree(parent_buf);
        return ksu_syscall_table[orig_nr](regs);
    }
    parent = d_path(&file->f_path, parent_buf, PATH_MAX);
    fput(file);
    if (IS_ERR(parent)) {
        kfree(parent_buf);
        return ksu_syscall_table[orig_nr](regs);
    }
    /* d_path appends " (deleted)" for unlinked directories; strip it so
     * matching still works for a deleted-but-open directory. */
    {
        size_t plen = strlen(parent);

        if (plen > 10 && !strcmp(parent + plen - 10, " (deleted)"))
            parent[plen - 10] = '\0';
    }

    in = kvmalloc(SUSFS_DIRENT_CHUNK, GFP_KERNEL);
    out = kvmalloc(SUSFS_DIRENT_CHUNK, GFP_KERNEL);
    full = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!in || !out || !full) {
        ret = ksu_syscall_table[orig_nr](regs);
        goto out_free;
    }

    if (orig_count > SUSFS_DIRENT_CHUNK)
        PT_REGS_PARM3((struct pt_regs *)regs) = SUSFS_DIRENT_CHUNK;

    for (;;) {
        long visible;

        ret = ksu_syscall_table[orig_nr](regs);
        if (ret <= 0)
            break; /* EOF (0) or error: nothing visible was consumed */
        if (copy_from_user(in, dirp, ret)) {
            /* Buffer became unreadable after the original syscall
             * wrote it (racing unmap); the entries are consumed and
             * cannot be replayed, so report the fault honestly. */
            ret = -EFAULT;
            break;
        }
        visible = susfs_filter_dirents(in, ret, parent, out, full);
        if (visible < 0)
            break; /* malformed records: fail open, original untouched */
        if (visible == 0)
            continue; /* whole chunk hidden: fetch the next one rather
                       * than faking EOF in the middle of the directory */
        if (copy_to_user(dirp, out, ret)) {
            /* Partial copy may have corrupted the user buffer; restore
             * the pristine records, then report the fault. */
            if (copy_to_user(dirp, in, ret)) {
                /* Best effort restore; the fault is reported below. */
            }
            ret = -EFAULT;
            break;
        }
        ret = visible;
        break;
    }

    PT_REGS_PARM3((struct pt_regs *)regs) = orig_count;
out_free:
    kvfree(in);
    kvfree(out);
    kfree(full);
    kfree(parent_buf);
    return ret;
}

/*
 * sus_kstat (Batch C, first feature).
 *
 * Registered paths (exact path or a parent directory of the target, same
 * matching helper as sus_path) report consistent fake metadata to app
 * uids: ino/dev/nlink/size/blocks/blksize and atime/mtime/ctime (plus
 * statx btime) are replaced with the constants below, identical for
 * newfstatat, statx and fstat so cross-checks agree. Mode type/permissions
 * and uid/gid are kept from the real result to stay plausible for the
 * file type. Root (uid < 10000) and feature/sub-toggle OFF always get
 * the untouched original result.
 *
 * Mechanism: resolve the target path first (kern_path on dirfd +
 * pathname, honouring AT_SYMLINK_NOFOLLOW; AT_EMPTY_PATH resolves the
 * dirfd itself), run the original syscall, then rewrite the struct in
 * the user buffer. Any resolution or copy failure fails open with the
 * original result. No kernel text is patched, so the Samsung RKP/PXN
 * hazards do not apply; the only cost is the dispatcher marking app
 * processes already paid for by the getdents64 filter.
 */
#define SUSFS_KSTAT_FAKE_INO 40961ULL
#define SUSFS_KSTAT_FAKE_DEV_MAJOR 253U
#define SUSFS_KSTAT_FAKE_DEV_MINOR 0U
#define SUSFS_KSTAT_FAKE_SIZE 4096LL
#define SUSFS_KSTAT_FAKE_BLOCKS 8LL
#define SUSFS_KSTAT_FAKE_BLKSIZE 4096
#define SUSFS_KSTAT_FAKE_TIME 1700000000LL /* 2023-11-14 22:13:20 UTC */

static bool susfs_kstat_active(void)
{
    bool active;

    if (!ksu_susfs_enabled() || !susfs_kstat_enabled || current_uid().val < 10000)
        return false;
    spin_lock(&susfs_rules_lock);
    active = susfs_kstat_count > 0;
    spin_unlock(&susfs_rules_lock);
    return active;
}

static bool susfs_kstat_path_match(const char *path)
{
    bool match;

    spin_lock(&susfs_rules_lock);
    match = susfs_path_matches(path, &susfs_kstat_rules);
    spin_unlock(&susfs_rules_lock);
    return match;
}

/* Canonical absolute path of dirfd+pathname, or NULL (fail open).
 * Caller kfrees. Handles AT_EMPTY_PATH with an empty/NULL pathname.
 * Uses kern_path (exported, already used elsewhere in this module)
 * rather than user_path_at, which is not available to LKM builds on
 * every KMI; relative paths are joined onto the dirfd's own path. */
static char *susfs_resolve_stat_path(int dirfd, const char __user *pathname, int flags)
{
    struct path path;
    char *buf, *name, *joined, *resolved;
    unsigned int lookup = (flags & AT_SYMLINK_NOFOLLOW) ? 0 : LOOKUP_FOLLOW;
    long nlen;
    int ret;

    buf = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!buf)
        return NULL;

    if (flags & AT_EMPTY_PATH) {
        char first = 0;

        if (!pathname || copy_from_user(&first, pathname, 1) || first == '\0') {
            struct file *file = fget(dirfd);

            if (!file) {
                kfree(buf);
                return NULL;
            }
            resolved = d_path(&file->f_path, buf, PATH_MAX);
            fput(file);
            if (IS_ERR(resolved)) {
                kfree(buf);
                return NULL;
            }
            memmove(buf, resolved, strlen(resolved) + 1);
            goto strip_deleted;
        }
    }

    if (!pathname) {
        kfree(buf);
        return NULL;
    }
    name = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!name) {
        kfree(buf);
        return NULL;
    }
    nlen = strncpy_from_user(name, pathname, PATH_MAX);
    if (nlen <= 0 || nlen >= PATH_MAX) {
        kfree(name);
        kfree(buf);
        return NULL;
    }

    joined = name;
    if (name[0] != '/') {
        struct file *file = NULL;
        char *dir;

        if (dirfd == AT_FDCWD) {
            /* kern_path resolves relative to cwd itself. */
            goto lookup;
        }
        file = fget(dirfd);
        if (!file) {
            kfree(name);
            kfree(buf);
            return NULL;
        }
        dir = d_path(&file->f_path, buf, PATH_MAX);
        fput(file);
        if (IS_ERR(dir)) {
            kfree(name);
            kfree(buf);
            return NULL;
        }
        joined = kmalloc(PATH_MAX, GFP_KERNEL);
        if (!joined || snprintf(joined, PATH_MAX, "%s/%s", dir, name) >= PATH_MAX) {
            kfree(joined);
            kfree(name);
            kfree(buf);
            return NULL;
        }
    }

lookup:
    ret = kern_path(joined, lookup, &path);
    if (joined != name)
        kfree(joined);
    kfree(name);
    if (ret) {
        kfree(buf);
        return NULL;
    }
    resolved = d_path(&path, buf, PATH_MAX);
    path_put(&path);
    if (IS_ERR(resolved)) {
        kfree(buf);
        return NULL;
    }
    memmove(buf, resolved, strlen(resolved) + 1);
strip_deleted:
    /* Strip the " (deleted)" suffix d_path appends, as in getdents64. */
    {
        size_t len = strlen(buf);

        if (len > 10 && !strcmp(buf + len - 10, " (deleted)"))
            buf[len - 10] = '\0';
    }
    return buf;
}

static void susfs_fake_stat(struct stat *st)
{
    st->st_dev = new_encode_dev(MKDEV(SUSFS_KSTAT_FAKE_DEV_MAJOR, SUSFS_KSTAT_FAKE_DEV_MINOR));
    st->st_ino = SUSFS_KSTAT_FAKE_INO;
    st->st_nlink = S_ISDIR(st->st_mode) ? 2 : 1;
    st->st_rdev = 0;
    st->st_size = SUSFS_KSTAT_FAKE_SIZE;
    st->st_blksize = SUSFS_KSTAT_FAKE_BLKSIZE;
    st->st_blocks = SUSFS_KSTAT_FAKE_BLOCKS;
    st->st_atime = SUSFS_KSTAT_FAKE_TIME;
    st->st_atime_nsec = 0;
    st->st_mtime = SUSFS_KSTAT_FAKE_TIME;
    st->st_mtime_nsec = 0;
    st->st_ctime = SUSFS_KSTAT_FAKE_TIME;
    st->st_ctime_nsec = 0;
}

static void susfs_fake_statx(struct statx *stx)
{
    stx->stx_blksize = SUSFS_KSTAT_FAKE_BLKSIZE;
    stx->stx_nlink = S_ISDIR(stx->stx_mode) ? 2 : 1;
    stx->stx_ino = SUSFS_KSTAT_FAKE_INO;
    stx->stx_size = SUSFS_KSTAT_FAKE_SIZE;
    stx->stx_blocks = SUSFS_KSTAT_FAKE_BLOCKS;
    stx->stx_atime.tv_sec = SUSFS_KSTAT_FAKE_TIME;
    stx->stx_atime.tv_nsec = 0;
    stx->stx_btime.tv_sec = SUSFS_KSTAT_FAKE_TIME;
    stx->stx_btime.tv_nsec = 0;
    stx->stx_ctime.tv_sec = SUSFS_KSTAT_FAKE_TIME;
    stx->stx_ctime.tv_nsec = 0;
    stx->stx_mtime.tv_sec = SUSFS_KSTAT_FAKE_TIME;
    stx->stx_mtime.tv_nsec = 0;
    stx->stx_rdev_major = 0;
    stx->stx_rdev_minor = 0;
    stx->stx_dev_major = SUSFS_KSTAT_FAKE_DEV_MAJOR;
    stx->stx_dev_minor = SUSFS_KSTAT_FAKE_DEV_MINOR;
}

/* Rewrite a struct stat user buffer in place; fail open on copy errors
 * (best-effort restore of the pristine copy, original ret kept). */
static void susfs_rewrite_stat_buf(void __user *buf)
{
    struct stat st, orig;

    if (!buf || copy_from_user(&st, buf, sizeof(st)))
        return;
    orig = st;
    susfs_fake_stat(&st);
    if (copy_to_user(buf, &st, sizeof(st))) {
        if (copy_to_user(buf, &orig, sizeof(orig))) {
            /* Best effort restore; original result stands. */
        }
    }
}

static void susfs_rewrite_statx_buf(void __user *buf)
{
    struct statx stx, orig;

    if (!buf || copy_from_user(&stx, buf, sizeof(stx)))
        return;
    orig = stx;
    susfs_fake_statx(&stx);
    if (copy_to_user(buf, &stx, sizeof(stx))) {
        if (copy_to_user(buf, &orig, sizeof(orig))) {
            /* Best effort restore; original result stands. */
        }
    }
}

/*
 * newfstatat(dirfd, pathname, statbuf, flags): chained after sucompat in
 * syscall_event_bridge.c, which has already run the original (or the
 * sucompat-redirected) syscall. @match was decided before the syscall by
 * ksu_susfs_kstat_prepare_newfstatat() so a path swapped mid-call cannot
 * change the verdict; here we only rewrite on success.
 */
bool ksu_susfs_kstat_prepare_newfstatat(const struct pt_regs *regs)
{
    char *path;
    bool match;

    if (!susfs_kstat_active())
        return false;
    path = susfs_resolve_stat_path((int)PT_REGS_SYSCALL_PARM1(regs), (const char __user *)PT_REGS_PARM2(regs),
                                   (int)PT_REGS_SYSCALL_PARM4(regs));
    if (!path)
        return false;
    match = susfs_kstat_path_match(path);
    kfree(path);
    return match;
}

void ksu_susfs_kstat_finish_newfstatat(const struct pt_regs *regs, long ret, bool match)
{
    if (match && ret == 0)
        susfs_rewrite_stat_buf((void __user *)PT_REGS_PARM3(regs));
}

/* statx(dirfd, pathname, flags, mask, statxbuf) */
long __nocfi ksu_susfs_handle_statx(int orig_nr, const struct pt_regs *regs)
{
    char *path = NULL;
    bool match = false;
    long ret;

    if (susfs_kstat_active()) {
        path = susfs_resolve_stat_path((int)PT_REGS_SYSCALL_PARM1(regs), (const char __user *)PT_REGS_PARM2(regs),
                                       (int)PT_REGS_PARM3(regs));
        if (path) {
            match = susfs_kstat_path_match(path);
            kfree(path);
        }
    }
    ret = ksu_syscall_table[orig_nr](regs);
    if (match && ret == 0)
        susfs_rewrite_statx_buf((void __user *)PT_REGS_PARM5(regs));
    return ret;
}

/* fstat(fd, statbuf): target is the open file itself. */
long __nocfi ksu_susfs_handle_fstat(int orig_nr, const struct pt_regs *regs)
{
    bool match = false;
    long ret;

    if (susfs_kstat_active()) {
        struct file *file = fget((int)PT_REGS_SYSCALL_PARM1(regs));

        if (file) {
            char *buf = kmalloc(PATH_MAX, GFP_KERNEL);

            if (buf) {
                char *path = d_path(&file->f_path, buf, PATH_MAX);

                if (!IS_ERR(path)) {
                    size_t len = strlen(path);

                    if (len > 10 && !strcmp(path + len - 10, " (deleted)"))
                        path[len - 10] = '\0';
                    match = susfs_kstat_path_match(path);
                }
                kfree(buf);
            }
            fput(file);
        }
    }
    ret = ksu_syscall_table[orig_nr](regs);
    if (match && ret == 0)
        susfs_rewrite_stat_buf((void __user *)PT_REGS_PARM2(regs));
    return ret;
}

static int susfs_add_rule(struct list_head *rules, unsigned int *count, const char *path)
{
    struct susfs_rule *rule;
    size_t len = strlen(path);

    if (len == 0 || len >= SUSFS_MAX_PATH || path[0] != '/')
        return -EINVAL;

    spin_lock(&susfs_rules_lock);
    if (*count >= SUSFS_MAX_RULES) {
        spin_unlock(&susfs_rules_lock);
        return -ENOSPC;
    }
    list_for_each_entry (rule, rules, list) {
        if (!strcmp(rule->path, path)) {
            spin_unlock(&susfs_rules_lock);
            return 0;
        }
    }
    rule = kzalloc(sizeof(*rule), GFP_ATOMIC);
    if (!rule) {
        spin_unlock(&susfs_rules_lock);
        return -ENOMEM;
    }
    memcpy(rule->path, path, len + 1);
    list_add_tail(&rule->list, rules);
    (*count)++;
    spin_unlock(&susfs_rules_lock);
    return 0;
}

static ssize_t susfs_proc_write(struct file *file, const char __user *buffer, size_t count, loff_t *ppos)
{
    char buf[SUSFS_MAX_PATH];
    size_t len = min(count, sizeof(buf) - 1);
    unsigned long kind = (unsigned long)file_inode(file)->i_private;
    int ret;

    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;
    if (copy_from_user(buf, buffer, len))
        return -EFAULT;
    buf[len] = '\0';
    while (len && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
        buf[--len] = '\0';

    if (!strcmp(buf, "hide_mounts=1") || !strcmp(buf, "hide_mounts=0")) {
        susfs_hide_mounts = buf[12] == '1';
        return count;
    }
    if (!strcmp(buf, "kstat=1") || !strcmp(buf, "kstat=0")) {
        susfs_kstat_enabled = buf[6] == '1';
        pr_info("susfs: sus_kstat sub-toggle %d\n", susfs_kstat_enabled);
        return count;
    }

    if (kind == 1)
        ret = susfs_add_rule(&susfs_mount_rules, &susfs_mount_count, buf);
    else if (kind == 2)
        ret = susfs_add_rule(&susfs_kstat_rules, &susfs_kstat_count, buf);
    else
        ret = susfs_add_rule(&susfs_path_rules, &susfs_path_count, buf);
    return ret ? ret : (ssize_t)count;
}

static int susfs_proc_show(struct seq_file *m, void *v)
{
    struct susfs_rule *rule;
    unsigned long kind = (unsigned long)m->private;
    struct list_head *rules = kind == 1 ? &susfs_mount_rules : kind == 2 ? &susfs_kstat_rules : &susfs_path_rules;

    seq_printf(m, "susfs v2.4.0-batchc enabled=%d hide_mounts=%d kstat=%d\n", ksu_susfs_enabled(), susfs_hide_mounts,
               susfs_kstat_enabled);
    spin_lock(&susfs_rules_lock);
    list_for_each_entry (rule, rules, list)
        seq_printf(m, "%s\n", rule->path);
    spin_unlock(&susfs_rules_lock);
    return 0;
}

static int susfs_proc_open(struct inode *inode, struct file *file)
{
    return single_open(file, susfs_proc_show, inode->i_private);
}

static const struct proc_ops susfs_proc_ops = {
    .proc_open = susfs_proc_open,
    .proc_read = seq_read,
    .proc_write = susfs_proc_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};

static int susfs_feature_get(u64 *value)
{
    *value = ksu_susfs_enabled() ? 1 : 0;
    return 0;
}

static int susfs_feature_set(u64 value)
{
    bool enable = value != 0;

    if (enable && !susfs_hook_installed) {
        pr_err("susfs: hook not installed, cannot enable\n");
        return -ENOSYS;
    }
    if (enable)
        static_key_enable(&ksu_susfs_key.key);
    else
        static_key_disable(&ksu_susfs_key.key);
    /* The getdents64 filter rides the syscall dispatcher, which only
     * reaches marked tasks. Refresh marks so app processes (uid >=
     * 10000) are marked while ON and restored to the standard set
     * (root/zygote/shell/init/allowlist) when turned OFF. New app
     * processes are handled in ksu_handle_setresuid(). */
    ksu_mark_running_process();
    pr_info("susfs: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler susfs_handler = {
    .feature_id = KSU_FEATURE_SUSFS,
    .name = "susfs",
    .get_handler = susfs_feature_get,
    .set_handler = susfs_feature_set,
};

void __init ksu_susfs_init(void)
{
    int ret;

    if (ksu_register_feature_handler(&susfs_handler)) {
        pr_err("Failed to register susfs feature handler\n");
        return;
    }

    ret = ksu_lsm_hook(&susfs_inode_permission_hook);
    if (ret) {
        pr_err("susfs: inode_permission hook err %d, feature unavailable\n", ret);
        return;
    }
    callthru_inode_permission = static_branch_unlikely(&ksu_rkp_key) ?
                                    (inode_permission_fn)ksu_rkp_get_stub(susfs_inode_permission_hook.original) :
                                    (inode_permission_fn)susfs_inode_permission_hook.original;
    if (!callthru_inode_permission) {
        pr_err("susfs: no RKP call-through, unhooking\n");
        ksu_lsm_unhook(&susfs_inode_permission_hook);
        return;
    }
    susfs_hook_installed = true;

    proc_create_data("susfs_path", 0600, NULL, &susfs_proc_ops, NULL);
    proc_create_data("susfs_mount", 0600, NULL, &susfs_proc_ops, (void *)1);
    proc_create_data("susfs_kstat", 0600, NULL, &susfs_proc_ops, (void *)2);
    pr_info("susfs: Batch B+C ready (sus_path/sus_mount + listing filter + sus_kstat), default OFF\n");
}

void __exit ksu_susfs_exit(void)
{
    struct susfs_rule *rule, *tmp;

    remove_proc_entry("susfs_path", NULL);
    remove_proc_entry("susfs_mount", NULL);
    remove_proc_entry("susfs_kstat", NULL);
    if (susfs_hook_installed)
        ksu_lsm_unhook(&susfs_inode_permission_hook);
    spin_lock(&susfs_rules_lock);
    list_for_each_entry_safe (rule, tmp, &susfs_path_rules, list) {
        list_del(&rule->list);
        kfree(rule);
    }
    list_for_each_entry_safe (rule, tmp, &susfs_mount_rules, list) {
        list_del(&rule->list);
        kfree(rule);
    }
    list_for_each_entry_safe (rule, tmp, &susfs_kstat_rules, list) {
        list_del(&rule->list);
        kfree(rule);
    }
    spin_unlock(&susfs_rules_lock);
    ksu_unregister_feature_handler(KSU_FEATURE_SUSFS);
}
