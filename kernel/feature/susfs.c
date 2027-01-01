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
 * - Batch C open_redirect: openat/openat2 of a registered source path
 *   by an app uid opens the registered target instead (filp_open with
 *   the caller's own credentials + fd_install; no kernel text patched).
 *   Sub-toggle open_redirect=1 via /proc/susfs_open_redirect, default
 *   OFF, only while the main SusFS toggle is ON; root opens the source.
 * - Batch C sus_kstat: stat/statx/fstat results for registered paths are
 *   rewritten in the user buffer after the original syscall, from the
 *   same dispatcher (newfstatat is chained after sucompat in
 *   hook/syscall_event_bridge.c). No kernel text patching. Sub-toggle
 *   kstat=1 via /proc/susfs_kstat, default OFF, only while the main
 *   SusFS toggle is ON and only for uid >= 10000; root sees real values.
 * - verify2 identity/proc fixes: rules capture dev+ino (and covered
 *   dentry) identity at registration, so bind-mount parent listings,
 *   hardlinks and the sus_mount directory itself are denied by inode
 *   identity, not only textual path; /proc/{self,<pid>}/mounts and
 *   mountinfo opens by apps return a filtered anon-inode snapshot so
 *   hidden mounts do not leak as proc lines.
 * - Batch C spoof uname/cmdline + avc_spoof: uname(2) release/version
 *   are rewritten in the user buffer for app uids (configured via
 *   /proc/susfs_spoof_uname), /proc/cmdline and /proc/bootconfig opens
 *   by apps return a snapshot with verified-boot tokens normalised
 *   (androidboot.verifiedbootstate=green,
 *   androidboot.vbmeta.device_state=locked), /proc/version follows the
 *   spoofed uname values, and /proc/kmsg + /dev/kmsg opens by apps
 *   return a snapshot with root SELinux contexts in AVC lines spoofed
 *   to shell contexts. All sub-toggles default OFF, require the main
 *   toggle ON, and apply only to uid >= 10000; root sees real values.
 *   Honest limit: upstream avc_spoof rewrites the tcontext inside
 *   avc_audit() at log-generation time, which needs a permanent kernel
 *   patch; in this LKM model that would mean patching kernel text,
 *   excluded by the RKP/PXN design rules. The feasible subset here is
 *   filtering the kmsg read path for app uids (plus the pre-existing
 *   inode_permission pre-denial, which already keeps hidden-path
 *   probes from generating AVC denials at all). AVC lines already
 *   consumed by logd/audit netlink are not rewritten.
 * - Directory listings are filtered in the getdents64 syscall hook
 *   (dispatcher in hook/syscall_hook_manager.c): LSM has no readdir hook,
 *   and filtering the linux_dirent64 records the original syscall already
 *   produced needs no kernel text patching, so it stays clear of the
 *   Samsung RKP/PXN hazards. The dispatcher only reaches marked tasks, so
 *   enabling the feature also marks app processes (uid >= 10000); see
 *   hook/tp_marker.c and hook/setuid_hook.c. Compat (32-bit) tasks are
 *   skipped by the sys_enter redirect and are not filtered.
 */
#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fcntl.h>
#include <linux/fs_struct.h>
#include <linux/kernel.h>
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
#include <linux/utsname.h>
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
static bool susfs_open_redirect_enabled;
static bool susfs_spoof_uname_enabled;
static bool susfs_spoof_cmdline_enabled;
static bool susfs_avc_spoof_enabled;
/* Proof counters: spoof applications actually served to app uids.
 * cmdline_hits counts filtered cmdline/bootconfig snapshots handed
 * to uid >= 10000; avc_hits counts root contexts actually rewritten
 * in kmsg snapshots. Shown on the proc status line so the feature
 * can be verified even where SELinux denies app reads. */
static atomic_long_t susfs_spoof_cmdline_hits;
static atomic_long_t susfs_avc_spoof_hits;
/* Last root-triggered spoof selftest result: none|ok|off|fail.
 * Guarded by susfs_rules_lock. */
static char susfs_selftest_result[8] = "none";
/* Configured spoof values; empty = leave that field untouched. */
#define SUSFS_UTS_FIELD 65
static char susfs_spoof_release[SUSFS_UTS_FIELD];
static char susfs_spoof_version[SUSFS_UTS_FIELD];

struct susfs_rule {
    struct list_head list;
    char path[SUSFS_MAX_PATH];
    /* Identity captured at registration (verify2): dev+ino of the
     * resolved target, plus the covered dentry identity (the inode
     * named by the parent directory entry). For a mountpoint the two
     * differ: dev/ino is the mounted root, covered_* is the underlying
     * directory a parent listing actually names. Identity matching is
     * what closes bind-mount/hardlink alias listings, where the textual
     * path differs but the inode is the same. has_id is false when the
     * target did not exist at registration; such rules match textually
     * only until a later sleepable context refreshes them or the rule
     * is re-registered (which also refreshes a replaced target). */
    dev_t dev;
    unsigned long ino;
    dev_t covered_dev;
    unsigned long covered_ino;
    bool has_id;
    bool has_covered;
};

static LIST_HEAD(susfs_path_rules);
static LIST_HEAD(susfs_mount_rules);
static LIST_HEAD(susfs_kstat_rules);

struct susfs_redirect_rule {
    struct list_head list;
    char source[SUSFS_MAX_PATH];
    char target[SUSFS_MAX_PATH];
};

static LIST_HEAD(susfs_redirect_rules);
static DEFINE_SPINLOCK(susfs_rules_lock);
static unsigned int susfs_path_count;
static unsigned int susfs_mount_count;
static unsigned int susfs_kstat_count;
static unsigned int susfs_redirect_count;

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

/* Identity match against sus_path rules and, when hide_mounts is on,
 * sus_mount rules. Safe in atomic context (spinlock only), so
 * inode_permission can use it: this is what denies opening/listing a
 * registered mountpoint directory itself (its root inode identity),
 * hardlinks, and bind-mounted aliases, none of which the textual
 * dentry path reliably names. */
static bool susfs_identity_hidden(dev_t dev, unsigned long ino)
{
    struct susfs_rule *rule;
    bool hide = false;

    spin_lock(&susfs_rules_lock);
    list_for_each_entry (rule, &susfs_path_rules, list) {
        if ((rule->has_id && rule->dev == dev && rule->ino == ino) ||
            (rule->has_covered && rule->covered_dev == dev && rule->covered_ino == ino)) {
            hide = true;
            goto out;
        }
    }
    if (susfs_hide_mounts) {
        list_for_each_entry (rule, &susfs_mount_rules, list) {
            if ((rule->has_id && rule->dev == dev && rule->ino == ino) ||
                (rule->has_covered && rule->covered_dev == dev && rule->covered_ino == ino)) {
                hide = true;
                goto out;
            }
        }
    }
out:
    spin_unlock(&susfs_rules_lock);
    return hide;
}

/* Capture target + covered identities for @path into @rule fields.
 * Sleepable context only (kern_path). Root registering a rule bypasses
 * the app-only hiding, so resolution is not blocked by our own hook.
 * Failure leaves has_id/has_covered false: textual matching still
 * applies, exactly as before verify2. */
static void susfs_capture_identity(const char *path, struct susfs_rule *rule)
{
    struct path resolved;
    const char *slash;
    char parent[SUSFS_MAX_PATH];
    size_t plen;

    rule->has_id = false;
    rule->has_covered = false;
    if (!kern_path(path, LOOKUP_FOLLOW, &resolved)) {
        struct inode *inode = d_inode(resolved.dentry);

        if (inode) {
            rule->dev = inode->i_sb->s_dev;
            rule->ino = inode->i_ino;
            rule->has_id = true;
        }
        path_put(&resolved);
    }
    slash = strrchr(path, '/');
    if (!slash || slash == path)
        return;
    plen = slash - path;
    if (plen >= sizeof(parent))
        return;
    memcpy(parent, path, plen);
    parent[plen] = '\0';
    if (!kern_path(parent, LOOKUP_FOLLOW, &resolved)) {
        struct qstr q = { .name = slash + 1, .len = strlen(slash + 1) };
        struct dentry *child;

        q.hash = full_name_hash(resolved.dentry, q.name, q.len);
        child = d_lookup(resolved.dentry, &q);
        if (child) {
            struct inode *inode = d_inode(child);

            if (inode) {
                rule->covered_dev = inode->i_sb->s_dev;
                rule->covered_ino = inode->i_ino;
                rule->has_covered = true;
            }
            dput(child);
        }
        path_put(&resolved);
    }
}

/* Refresh identities for rules registered before their target existed.
 * Sleepable contexts only (getdents64/openat handlers); bounded by the
 * rule cap. A replaced target keeps its old identity until the rule is
 * re-registered, which refreshes it in susfs_add_rule(). */
static void susfs_refresh_missing_identities(void)
{
    char (*paths)[SUSFS_MAX_PATH];
    struct susfs_rule *rule;
    unsigned int i, n = 0;

    paths = kvmalloc_array(SUSFS_MAX_RULES * 2, SUSFS_MAX_PATH, GFP_KERNEL);
    if (!paths)
        return;
    spin_lock(&susfs_rules_lock);
    list_for_each_entry (rule, &susfs_path_rules, list)
        if (!rule->has_id && n < SUSFS_MAX_RULES * 2)
            memcpy(paths[n++], rule->path, SUSFS_MAX_PATH);
    list_for_each_entry (rule, &susfs_mount_rules, list)
        if (!rule->has_id && n < SUSFS_MAX_RULES * 2)
            memcpy(paths[n++], rule->path, SUSFS_MAX_PATH);
    spin_unlock(&susfs_rules_lock);

    for (i = 0; i < n; i++) {
        struct susfs_rule tmp = { 0 };

        susfs_capture_identity(paths[i], &tmp);
        if (!tmp.has_id && !tmp.has_covered)
            continue;
        spin_lock(&susfs_rules_lock);
        list_for_each_entry (rule, &susfs_path_rules, list)
            if (!strcmp(rule->path, paths[i]) && !rule->has_id) {
                rule->dev = tmp.dev;
                rule->ino = tmp.ino;
                rule->covered_dev = tmp.covered_dev;
                rule->covered_ino = tmp.covered_ino;
                rule->has_id = tmp.has_id;
                rule->has_covered = tmp.has_covered;
            }
        list_for_each_entry (rule, &susfs_mount_rules, list)
            if (!strcmp(rule->path, paths[i]) && !rule->has_id) {
                rule->dev = tmp.dev;
                rule->ino = tmp.ino;
                rule->covered_dev = tmp.covered_dev;
                rule->covered_ino = tmp.covered_ino;
                rule->has_id = tmp.has_id;
                rule->has_covered = tmp.has_covered;
            }
        spin_unlock(&susfs_rules_lock);
    }
    kvfree(paths);
}

typedef int (*inode_permission_fn)(struct inode *inode, int mask);
static inode_permission_fn callthru_inode_permission;

static int __nocfi my_inode_permission(struct inode *inode, int mask)
{
    char *buf, *path;
    bool hide = false;

    if (ksu_susfs_enabled() && current_uid().val >= 10000 && inode) {
        /* Identity first: mountpoint root, hardlink and bind aliases
         * share the registered inode even when no alias path matches
         * textually. This also denies opening a sus_mount directory
         * itself, so its contents cannot be listed. */
        if (susfs_identity_hidden(inode->i_sb->s_dev, inode->i_ino))
            return -ENOENT;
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

    if (likely(callthru_inode_permission))
        return callthru_inode_permission(inode, mask);
    /* Fail closed until the original SELinux hook is resolved. */
    return -EAGAIN;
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

/* True when a listing entry is a registered target under an alias
 * name/path. Primary check is the cached child dentry's inode identity
 * (hardlink, bind-mounted parent, covered mountpoint directory). The
 * kern_path fallback covers a bind-mounted file, whose parent entry
 * names the covered file while resolution reaches the target inode;
 * it only runs on an ino/basename collision so ordinary listings do
 * no extra path walks. Sleepable context (getdents64 handler). */
static bool susfs_entry_identity_hidden(struct dentry *parent_dentry, const char *name, size_t name_len, u64 d_ino,
                                        const char *full)
{
    struct susfs_rule *rule;
    struct qstr q = { .name = name, .len = name_len };
    struct dentry *child;
    bool trigger = false;

    if ((name_len == 1 && name[0] == '.') || (name_len == 2 && name[0] == '.' && name[1] == '.'))
        return false;
    if (parent_dentry) {
        q.hash = full_name_hash(parent_dentry, name, name_len);
        child = d_lookup(parent_dentry, &q);
        if (child) {
            struct inode *inode = d_inode(child);
            bool hide = inode && susfs_identity_hidden(inode->i_sb->s_dev, inode->i_ino);

            dput(child);
            if (hide)
                return true;
        }
    }
    spin_lock(&susfs_rules_lock);
    list_for_each_entry (rule, &susfs_path_rules, list) {
        const char *base = strrchr(rule->path, '/');

        if ((rule->has_id && rule->ino == d_ino) ||
            (base && strlen(base + 1) == name_len && !memcmp(base + 1, name, name_len)))
            trigger = true;
    }
    if (susfs_hide_mounts) {
        list_for_each_entry (rule, &susfs_mount_rules, list) {
            const char *base = strrchr(rule->path, '/');

            if ((rule->has_id && rule->ino == d_ino) ||
                (base && strlen(base + 1) == name_len && !memcmp(base + 1, name, name_len)))
                trigger = true;
        }
    }
    spin_unlock(&susfs_rules_lock);
    if (!trigger || !full)
        return false;
    {
        struct path resolved;
        bool hide = false;

        if (!kern_path(full, LOOKUP_FOLLOW, &resolved)) {
            struct inode *inode = d_inode(resolved.dentry);

            hide = inode && susfs_identity_hidden(inode->i_sb->s_dev, inode->i_ino);
            path_put(&resolved);
        }
        return hide;
    }
}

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
static long susfs_filter_dirents(const char *in, long len, const char *parent, struct dentry *parent_dentry, char *out,
                                 char *full)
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
            hide = susfs_path_hidden(full) ||
                   susfs_entry_identity_hidden(parent_dentry, d->d_name, name_len, d->d_ino, full);
        } else {
            hide = susfs_entry_identity_hidden(parent_dentry, d->d_name, name_len, d->d_ino, NULL);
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
    struct file *file = NULL;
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
    susfs_refresh_missing_identities();
    file = fget(fd);
    if (!file) {
        kfree(parent_buf);
        return ksu_syscall_table[orig_nr](regs);
    }
    /* Listing a registered mountpoint (or hidden directory) itself:
     * deny even when the fd was opened before the rule existed.
     * inode_permission already denies a fresh open by identity. */
    if (susfs_identity_hidden(file_inode(file)->i_sb->s_dev, file_inode(file)->i_ino)) {
        ret = -ENOENT;
        goto out_free;
    }
    parent = d_path(&file->f_path, parent_buf, PATH_MAX);
    if (IS_ERR(parent)) {
        fput(file);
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
        visible = susfs_filter_dirents(in, ret, parent, file->f_path.dentry, out, full);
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
    if (file)
        fput(file);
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

/*
 * open_redirect (Batch C, second feature).
 *
 * An app uid (>= 10000) opening a registered source path with
 * openat/openat2 instead receives an fd for the registered target,
 * opened with the caller's own credentials, so target permission and
 * SELinux checks are exactly those of opening the target directly.
 * Root (uid < 10000), main toggle OFF, sub-toggle OFF, or no matching
 * rule: the original syscall runs untouched.
 *
 * Matching is exact-path only (no parent-directory prefix): first the
 * textual absolute path (dirfd/cwd joined, "." and ".." collapsed),
 * which also redirects a not-yet-existing source (e.g. with O_CREAT);
 * if that does not match, the canonical path via kern_path (symlinks
 * followed unless O_NOFOLLOW), so opening a symlink to the source is
 * redirected too. Once a rule matches, errors from opening the target
 * are returned honestly (never fail-open to the source, which would
 * leak the very file being redirected). Internal allocation failures
 * before a match fail open to the original syscall.
 *
 * Mechanism: filp_open + get_unused_fd_flags + fd_install, all already
 * used elsewhere in this module (sucompat, supercall), so they are
 * available to LKM builds on the CI KMIs. No kernel text is patched,
 * so the Samsung RKP/PXN hazards do not apply. Flags are validated
 * before redirecting; anything unrecognised, O_TMPFILE, an invalid
 * access mode, or openat2 resolve restrictions run the original
 * syscall so the kernel produces its usual error/semantics.
 */
static bool susfs_open_redirect_active(void)
{
    bool active;

    if (!ksu_susfs_enabled() || !susfs_open_redirect_enabled || current_uid().val < 10000)
        return false;
    spin_lock(&susfs_rules_lock);
    active = susfs_redirect_count > 0;
    spin_unlock(&susfs_rules_lock);
    return active;
}

/* Copy the target for an exact source match into @target. */
static bool susfs_redirect_lookup(const char *source, char *target)
{
    struct susfs_redirect_rule *rule;
    bool found = false;

    spin_lock(&susfs_rules_lock);
    list_for_each_entry (rule, &susfs_redirect_rules, list) {
        if (!strcmp(rule->source, source)) {
            memcpy(target, rule->target, SUSFS_MAX_PATH);
            found = true;
            break;
        }
    }
    spin_unlock(&susfs_rules_lock);
    return found;
}

/* Collapse "//", "." and ".." components of an absolute path in place.
 * ".." at the root stays at the root, as in pathname resolution. */
static void susfs_normalize_path(char *path)
{
    char *read = path, *write = path;

    while (*read) {
        char *comp;
        size_t len;

        while (*read == '/')
            read++;
        if (!*read)
            break;
        comp = read;
        while (*read && *read != '/')
            read++;
        len = read - comp;
        if (len == 1 && comp[0] == '.')
            continue;
        if (len == 2 && comp[0] == '.' && comp[1] == '.') {
            /* Pop the last written component, if any. */
            while (write > path && write[-1] != '/')
                write--;
            if (write > path)
                write--; /* drop the '/' before it */
            continue;
        }
        *write++ = '/';
        memmove(write, comp, len);
        write += len;
    }
    if (write == path)
        *write++ = '/';
    *write = '\0';
}

/* Textual absolute path of dirfd+pathname (no existence requirement),
 * or NULL (fail open). Caller kfrees. */
static char *susfs_textual_abs_path(int dirfd, const char __user *pathname)
{
    char *buf, *name, *joined;
    long nlen;

    if (!pathname)
        return NULL;
    name = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!name)
        return NULL;
    nlen = strncpy_from_user(name, pathname, PATH_MAX);
    if (nlen <= 0 || nlen >= PATH_MAX) {
        kfree(name);
        return NULL;
    }
    if (name[0] == '/') {
        susfs_normalize_path(name);
        return name;
    }

    buf = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!buf) {
        kfree(name);
        return NULL;
    }
    if (dirfd == AT_FDCWD) {
        struct path pwd;
        char *dir;

        get_fs_pwd(current->fs, &pwd);
        dir = d_path(&pwd, buf, PATH_MAX);
        path_put(&pwd);
        if (IS_ERR(dir)) {
            kfree(buf);
            kfree(name);
            return NULL;
        }
        memmove(buf, dir, strlen(dir) + 1);
    } else {
        struct file *file = fget(dirfd);
        char *dir;

        if (!file) {
            kfree(buf);
            kfree(name);
            return NULL;
        }
        dir = d_path(&file->f_path, buf, PATH_MAX);
        fput(file);
        if (IS_ERR(dir)) {
            kfree(buf);
            kfree(name);
            return NULL;
        }
        memmove(buf, dir, strlen(dir) + 1);
    }
    {
        size_t len = strlen(buf);

        if (len > 10 && !strcmp(buf + len - 10, " (deleted)"))
            buf[len - 10] = '\0';
    }
    joined = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!joined || snprintf(joined, PATH_MAX, "%s/%s", buf, name) >= PATH_MAX) {
        kfree(joined);
        kfree(buf);
        kfree(name);
        return NULL;
    }
    kfree(buf);
    kfree(name);
    susfs_normalize_path(joined);
    return joined;
}

#ifndef O_FASYNC
#define O_FASYNC 00020000 /* asm-generic value; not declared in 5.10 headers */
#endif
#define SUSFS_OPEN_ALLOWED_FLAGS                                                                                       \
    (O_ACCMODE | O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_APPEND | O_NONBLOCK | O_DSYNC | O_FASYNC | O_DIRECT |       \
     O_LARGEFILE | O_DIRECTORY | O_NOFOLLOW | O_NOATIME | O_CLOEXEC | O_SYNC | O_PATH)

/* Returns true when @ret holds the final result (redirected fd or an
 * honest target-open error); false means run the original syscall. */
static bool susfs_try_open_redirect(int dirfd, const char __user *pathname, int flags, umode_t mode, long *ret)
{
    char target[SUSFS_MAX_PATH];
    char *source;
    struct file *file;
    int fd;

    if (!susfs_open_redirect_active())
        return false;
    if ((flags & O_ACCMODE) == 3 || (flags & ~SUSFS_OPEN_ALLOWED_FLAGS))
        return false; /* let the kernel report its usual error; this
                       * also excludes O_TMPFILE (needs a directory) */

    source = susfs_textual_abs_path(dirfd, pathname);
    if (!source)
        return false;
    if (!susfs_redirect_lookup(source, target)) {
        /* No textual match: try the canonical path so a symlink (or a
         * symlinked parent) pointing at the source still redirects. */
        struct path path;
        char *buf = kmalloc(PATH_MAX, GFP_KERNEL);
        bool match = false;

        if (buf && !kern_path(source, (flags & O_NOFOLLOW) ? 0 : LOOKUP_FOLLOW, &path)) {
            char *resolved = d_path(&path, buf, PATH_MAX);

            if (!IS_ERR(resolved)) {
                size_t len = strlen(resolved);

                if (len > 10 && !strcmp(resolved + len - 10, " (deleted)"))
                    resolved[len - 10] = '\0';
                match = susfs_redirect_lookup(resolved, target);
            }
            path_put(&path);
        }
        kfree(buf);
        if (!match) {
            kfree(source);
            return false;
        }
    }
    kfree(source);

    /* Matched: open the target with the caller's credentials. Errors
     * are returned as-is; never fall back to the source. */
    fd = get_unused_fd_flags(flags & O_CLOEXEC);
    if (fd < 0) {
        *ret = fd;
        return true;
    }
    file = filp_open(target, flags & ~O_CLOEXEC, mode);
    if (IS_ERR(file)) {
        put_unused_fd(fd);
        *ret = PTR_ERR(file);
        return true;
    }
    fd_install(fd, file);
    *ret = fd;
    return true;
}

/*
 * /proc mounts/mountinfo filtering (verify2).
 *
 * verify1 proved a sus_mount mountpoint hidden from listings still
 * leaked to apps as a line in /proc/self/mounts and
 * /proc/self/mountinfo. For app uids with hide_mounts on, an open of
 * /proc/{self,thread-self,<pid>}/mounts|mountinfo (or the /proc/mounts
 * symlink) instead returns an anon-inode snapshot: the original file
 * is read with the caller's credentials at open time, lines whose
 * mountpoint matches a sus_mount rule (textually, by identity on a
 * basename collision, or containing the rule path in a field) are
 * dropped, and the rest is served through read/llseek fops. Snapshot
 * semantics differ from procfs only in that mounts changed after open
 * are not reflected, which matches how most readers consume the file.
 * Root, feature OFF, hide_mounts OFF, no mount rules, write opens and
 * O_PATH all run the original syscall untouched. Errors after a match
 * are honest errors, never a fall-back to the unfiltered file.
 * /proc/self/mountstats is not filtered (documented limitation).
 */
#define SUSFS_PROC_MOUNTS_CAP (2 * 1024 * 1024)

struct susfs_mounts_snapshot {
    char *buf;
    size_t len;
};

static ssize_t susfs_mounts_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
    struct susfs_mounts_snapshot *snap = file->private_data;
    size_t avail;

    if (*ppos < 0)
        return -EINVAL;
    if ((size_t)*ppos >= snap->len)
        return 0;
    avail = snap->len - (size_t)*ppos;
    if (count > avail)
        count = avail;
    if (copy_to_user(buf, snap->buf + *ppos, count))
        return -EFAULT;
    *ppos += count;
    return count;
}

static loff_t susfs_mounts_llseek(struct file *file, loff_t offset, int whence)
{
    struct susfs_mounts_snapshot *snap = file->private_data;
    loff_t pos;

    switch (whence) {
    case SEEK_SET:
        pos = offset;
        break;
    case SEEK_CUR:
        pos = file->f_pos + offset;
        break;
    case SEEK_END:
        pos = (loff_t)snap->len + offset;
        break;
    default:
        return -EINVAL;
    }
    if (pos < 0)
        return -EINVAL;
    file->f_pos = pos;
    return pos;
}

static int susfs_mounts_release(struct inode *inode, struct file *file)
{
    struct susfs_mounts_snapshot *snap = file->private_data;

    (void)inode;
    kvfree(snap->buf);
    kfree(snap);
    return 0;
}

static const struct file_operations susfs_mounts_fops = {
    .owner = THIS_MODULE,
    .read = susfs_mounts_read,
    .llseek = susfs_mounts_llseek,
    .release = susfs_mounts_release,
};

/* Extract space-separated field @idx of a proc mounts line into @out,
 * decoding octal escapes (\040 space, \011 tab, \012 newline, \134
 * backslash) procfs uses. Returns false when the field is absent. */
static bool susfs_mounts_field(const char *line, size_t len, int idx, char *out, size_t out_size)
{
    size_t i = 0, o = 0;
    int field = 0;

    while (i < len && field < idx) {
        if (line[i++] == ' ')
            field++;
    }
    if (field != idx)
        return false;
    while (i < len && line[i] != ' ' && line[i] != '\n') {
        char c = line[i];

        if (c == '\\' && i + 3 < len && line[i + 1] >= '0' && line[i + 1] <= '7' && line[i + 2] >= '0' &&
            line[i + 2] <= '7' && line[i + 3] >= '0' && line[i + 3] <= '7') {
            c = (char)(((line[i + 1] - '0') << 6) | ((line[i + 2] - '0') << 3) | (line[i + 3] - '0'));
            i += 4;
        } else {
            i++;
        }
        if (o + 1 < out_size)
            out[o++] = c;
    }
    out[o] = '\0';
    return o > 0;
}

struct susfs_mount_rule_copy {
    char path[SUSFS_MAX_PATH];
    dev_t dev;
    unsigned long ino;
    bool has_id;
};

static bool susfs_mounts_line_hidden(const char *line, size_t len, bool mountinfo,
                                     const struct susfs_mount_rule_copy *rules, unsigned int nrules)
{
    char field[SUSFS_MAX_PATH];
    unsigned int i;
    int f;

    /* Mountpoint is field 2 in mounts, field 5 in mountinfo. */
    if (!susfs_mounts_field(line, len, mountinfo ? 4 : 1, field, sizeof(field)))
        return false;
    for (i = 0; i < nrules; i++) {
        size_t rlen = strlen(rules[i].path);
        const char *base = strrchr(rules[i].path, '/');

        if (!strncmp(field, rules[i].path, rlen) && (field[rlen] == '\0' || field[rlen] == '/'))
            return true;
        /* Rule registered through an alias path: the proc line names
         * the canonical mountpoint, so compare identity when the
         * basename collides. Resolution failure (our own identity
         * denial on the mount root) with a basename collision is
         * treated as hidden rather than leaking the line. */
        if (rules[i].has_id && base) {
            const char *fbase = strrchr(field, '/');

            if (fbase && !strcmp(fbase + 1, base + 1)) {
                struct path resolved;

                if (kern_path(field, LOOKUP_FOLLOW, &resolved))
                    return true;
                {
                    struct inode *inode = d_inode(resolved.dentry);
                    bool match = inode && inode->i_sb->s_dev == rules[i].dev && inode->i_ino == rules[i].ino;

                    path_put(&resolved);
                    if (match)
                        return true;
                }
            }
        }
    }
    /* Any early field naming the rule path (source/root of an overlay
     * or bind) would leak it even when the mountpoint itself differs. */
    for (f = 0; f < 6; f++) {
        if (!susfs_mounts_field(line, len, f, field, sizeof(field)))
            break;
        for (i = 0; i < nrules; i++)
            if (strstr(field, rules[i].path))
                return true;
    }
    return false;
}

/* Compact @buf in place, dropping hidden mount lines. Returns the new
 * length. Lines without a trailing newline at EOF are kept/dropped by
 * the same rule. */
static size_t susfs_filter_mounts_buf(char *buf, size_t len, bool mountinfo, const struct susfs_mount_rule_copy *rules,
                                      unsigned int nrules)
{
    size_t off = 0, out = 0;

    while (off < len) {
        size_t end = off;

        while (end < len && buf[end] != '\n')
            end++;
        if (end < len)
            end++; /* include newline */
        if (!susfs_mounts_line_hidden(buf + off, end - off, mountinfo, rules, nrules)) {
            if (out != off)
                memmove(buf + out, buf + off, end - off);
            out += end - off;
        }
        off = end;
    }
    return out;
}

/* 1 = mounts, 2 = mountinfo, 0 = not a proc mounts file. */
static int susfs_proc_mounts_kind(const char *path)
{
    const char *p;
    bool mountinfo;

    if (!strcmp(path, "/proc/mounts"))
        return 1;
    if (!strcmp(path, "/proc/mountinfo"))
        return 2;
    if (strncmp(path, "/proc/", 6))
        return 0;
    p = path + 6;
    if (!strncmp(p, "self/", 5))
        p += 5;
    else if (!strncmp(p, "thread-self/", 12))
        p += 12;
    else {
        if (*p < '0' || *p > '9')
            return 0;
        while (*p >= '0' && *p <= '9')
            p++;
        if (*p != '/')
            return 0;
        p++;
    }
    mountinfo = !strcmp(p, "mountinfo");
    if (mountinfo)
        return 2;
    return !strcmp(p, "mounts") ? 1 : 0;
}

/* Returns true when @ret holds the final result (snapshot fd or an
 * honest error); false means run the original syscall. */
static bool susfs_try_proc_mounts_filter(int dirfd, const char __user *pathname, int flags, long *ret)
{
    struct susfs_mount_rule_copy *rules;
    struct susfs_mounts_snapshot *snap;
    struct susfs_rule *rule;
    struct file *orig, *file;
    char *source;
    unsigned int nrules = 0;
    size_t cap = 64 * 1024, len = 0;
    int kind, fd;

    if (!ksu_susfs_enabled() || !susfs_hide_mounts || current_uid().val < 10000)
        return false;
    if ((flags & O_ACCMODE) != O_RDONLY || (flags & O_PATH))
        return false;
    spin_lock(&susfs_rules_lock);
    nrules = susfs_mount_count;
    spin_unlock(&susfs_rules_lock);
    if (!nrules)
        return false;

    source = susfs_textual_abs_path(dirfd, pathname);
    if (!source)
        return false;
    kind = susfs_proc_mounts_kind(source);
    if (!kind) {
        /* Symlink to a mounts file under another name: only pay for
         * canonicalisation when the basename looks relevant. */
        const char *base = strrchr(source, '/');

        if (base && (!strcmp(base + 1, "mounts") || !strcmp(base + 1, "mountinfo"))) {
            struct path resolved;
            char *buf = kmalloc(PATH_MAX, GFP_KERNEL);

            if (buf && !kern_path(source, LOOKUP_FOLLOW, &resolved)) {
                char *canon = d_path(&resolved, buf, PATH_MAX);

                if (!IS_ERR(canon))
                    kind = susfs_proc_mounts_kind(canon);
                path_put(&resolved);
            }
            kfree(buf);
        }
    }
    if (!kind) {
        kfree(source);
        return false;
    }

    susfs_refresh_missing_identities();
    rules = kvmalloc_array(SUSFS_MAX_RULES, sizeof(*rules), GFP_KERNEL);
    snap = kzalloc(sizeof(*snap), GFP_KERNEL);
    if (!rules || !snap) {
        kvfree(rules);
        kfree(snap);
        kfree(source);
        return false; /* allocation failure before match: fail open */
    }
    spin_lock(&susfs_rules_lock);
    nrules = 0;
    list_for_each_entry (rule, &susfs_mount_rules, list) {
        if (nrules >= SUSFS_MAX_RULES)
            break;
        memcpy(rules[nrules].path, rule->path, SUSFS_MAX_PATH);
        rules[nrules].dev = rule->dev;
        rules[nrules].ino = rule->ino;
        rules[nrules].has_id = rule->has_id;
        nrules++;
    }
    spin_unlock(&susfs_rules_lock);

    /* Matched: from here errors are honest, never unfiltered. */
    orig = filp_open(source, O_RDONLY, 0);
    kfree(source);
    if (IS_ERR(orig)) {
        *ret = PTR_ERR(orig);
        goto out_free;
    }
    snap->buf = kvmalloc(cap, GFP_KERNEL);
    if (!snap->buf) {
        filp_close(orig, NULL);
        *ret = -ENOMEM;
        goto out_free;
    }
    for (;;) {
        loff_t pos = len;
        ssize_t n;

        if (len == cap) {
            char *bigger;

            if (cap >= SUSFS_PROC_MOUNTS_CAP) {
                filp_close(orig, NULL);
                *ret = -EFBIG;
                goto out_free;
            }
            cap = min(cap * 2, (size_t)SUSFS_PROC_MOUNTS_CAP);
            /* kvrealloc() lost its oldsize argument in 6.12 and is not
             * exported by every 5.10 GKI; grow by hand instead. Here
             * len == old cap, so copying len bytes is exact. */
            bigger = kvmalloc(cap, GFP_KERNEL);
            if (!bigger) {
                filp_close(orig, NULL);
                *ret = -ENOMEM;
                goto out_free;
            }
            memcpy(bigger, snap->buf, len);
            kvfree(snap->buf);
            snap->buf = bigger;
        }
        n = kernel_read(orig, snap->buf + len, cap - len, &pos);
        if (n < 0) {
            filp_close(orig, NULL);
            *ret = n;
            goto out_free;
        }
        if (!n)
            break;
        len += n;
    }
    filp_close(orig, NULL);
    snap->len = susfs_filter_mounts_buf(snap->buf, len, kind == 2, rules, nrules);
    kvfree(rules);

    fd = get_unused_fd_flags(flags & O_CLOEXEC);
    if (fd < 0) {
        *ret = fd;
        kvfree(snap->buf);
        kfree(snap);
        return true;
    }
    file = anon_inode_getfile(kind == 2 ? "[susfs_mountinfo]" : "[susfs_mounts]", &susfs_mounts_fops, snap,
                              O_RDONLY | (flags & O_CLOEXEC));
    if (IS_ERR(file)) {
        put_unused_fd(fd);
        *ret = PTR_ERR(file);
        kvfree(snap->buf);
        kfree(snap);
        return true;
    }
    fd_install(fd, file);
    *ret = fd;
    return true;

out_free:
    kvfree(rules);
    if (snap) {
        kvfree(snap->buf);
        kfree(snap);
    }
    return true;
}

/*
 * Batch C spoof uname/cmdline + avc_spoof (see header notes).
 * Snapshot serving reuses the mounts snapshot fops above.
 */
static bool susfs_spoof_active(bool sub_toggle)
{
    return ksu_susfs_enabled() && sub_toggle && current_uid().val >= 10000;
}

/* uname(2): run the original syscall, then rewrite release/version in
 * the user buffer. struct new_utsname is six 65-byte fields on every
 * KMI/arch this module builds for; defined locally like other UAPI
 * layouts in this file. */
long __nocfi ksu_susfs_handle_uname(int orig_nr, const struct pt_regs *regs)
{
    char __user *buf = (char __user *)PT_REGS_SYSCALL_PARM1(regs);
    long ret = ksu_syscall_table[orig_nr](regs);

    if (ret || !susfs_spoof_active(susfs_spoof_uname_enabled))
        return ret;
    spin_lock(&susfs_rules_lock);
    if (susfs_spoof_release[0]) {
        char field[SUSFS_UTS_FIELD] = { 0 };

        memcpy(field, susfs_spoof_release, strlen(susfs_spoof_release));
        spin_unlock(&susfs_rules_lock);
        if (copy_to_user(buf + 2 * SUSFS_UTS_FIELD, field, sizeof(field)))
            return -EFAULT;
        spin_lock(&susfs_rules_lock);
    }
    if (susfs_spoof_version[0]) {
        char field[SUSFS_UTS_FIELD] = { 0 };

        memcpy(field, susfs_spoof_version, strlen(susfs_spoof_version));
        spin_unlock(&susfs_rules_lock);
        if (copy_to_user(buf + 3 * SUSFS_UTS_FIELD, field, sizeof(field)))
            return -EFAULT;
        return ret;
    }
    spin_unlock(&susfs_rules_lock);
    return ret;
}

/* Replace every occurrence of @from with @to in a fresh buffer.
 * Returns the new buffer (caller kvfree()s) or NULL on OOM; @len_out
 * receives the new length. Input is not freed. */
static char *susfs_replace_all(const char *buf, size_t len, const char *from, const char *to, size_t *len_out,
                               size_t *count_out)
{
    size_t flen = strlen(from), tlen = strlen(to), count = 0, i, out_len, o = 0;
    char *out;

    if (!flen)
        return NULL;
    for (i = 0; i + flen <= len; i++)
        if (!memcmp(buf + i, from, flen)) {
            count++;
            i += flen - 1;
        }
    out_len = len + count * tlen - count * flen;
    out = kvmalloc(out_len + 1, GFP_KERNEL);
    if (!out)
        return NULL;
    for (i = 0; i < len;) {
        if (i + flen <= len && !memcmp(buf + i, from, flen)) {
            memcpy(out + o, to, tlen);
            o += tlen;
            i += flen;
        } else {
            out[o++] = buf[i++];
        }
    }
    out[o] = '\0';
    *len_out = o;
    if (count_out)
        *count_out = count;
    return out;
}

/* Apply a chain of replacements; on OOM keep the previous buffer and
 * stop (partial spoof beats failing the open after a match... except
 * the caller treats NULL initial input as an honest error). */
static char *susfs_apply_replacements(char *buf, size_t *len, const char *const pairs[][2], size_t npairs, size_t *hits)
{
    size_t i;

    for (i = 0; i < npairs; i++) {
        size_t new_len, count = 0;
        char *next = susfs_replace_all(buf, *len, pairs[i][0], pairs[i][1], &new_len, &count);

        if (!next)
            break;
        if (hits)
            *hits += count;
        kvfree(buf);
        buf = next;
        *len = new_len;
    }
    return buf;
}

static char *susfs_spoof_cmdline_buf(char *buf, size_t *len)
{
    static const char *const pairs[][2] = {
        { "androidboot.verifiedbootstate=orange", "androidboot.verifiedbootstate=green" },
        { "androidboot.verifiedbootstate=yellow", "androidboot.verifiedbootstate=green" },
        { "androidboot.vbmeta.device_state=unlocked", "androidboot.vbmeta.device_state=locked" },
        { "androidboot.warranty_bit=1", "androidboot.warranty_bit=0" },
        /* bootconfig form: androidboot.verifiedbootstate = "orange" */
        { "verifiedbootstate = \"orange\"", "verifiedbootstate = \"green\"" },
        { "verifiedbootstate = \"yellow\"", "verifiedbootstate = \"green\"" },
        { "device_state = \"unlocked\"", "device_state = \"locked\"" },
    };

    return susfs_apply_replacements(buf, len, pairs, ARRAY_SIZE(pairs), NULL);
}

static char *susfs_spoof_avc_buf(char *buf, size_t *len, size_t *hits)
{
    /* Root contexts in AVC lines -> shell contexts, same shape as
     * upstream avc_spoof's su tcontext spoof. */
    static const char *const pairs[][2] = {
        { "u:r:su:s0", "u:r:shell:s0" },
        { "u:object_r:su_data_file:s0", "u:object_r:shell_data_file:s0" },
        { "u:object_r:adb_data_file:s0", "u:object_r:shell_data_file:s0" },
        { "tcontext=u:r:magisk:s0", "tcontext=u:r:shell:s0" },
        { "scontext=u:r:magisk:s0", "scontext=u:r:shell:s0" },
    };

    return susfs_apply_replacements(buf, len, pairs, ARRAY_SIZE(pairs), hits);
}

/* /proc/version follows the spoofed uname release/version when set:
 * "Linux version <release> (<builder>) <version>". Only the release
 * token right after "Linux version " is replaced; the version string
 * replacement is best-effort exact match of the configured value's
 * absence, so this stays conservative. */
static char *susfs_spoof_version_buf(char *buf, size_t *len)
{
    char release[SUSFS_UTS_FIELD];

    spin_lock(&susfs_rules_lock);
    memcpy(release, susfs_spoof_release, sizeof(release));
    spin_unlock(&susfs_rules_lock);
    if (!release[0] || strncmp(buf, "Linux version ", 14))
        return buf;
    {
        size_t i = 14, tok_len;
        char *next;
        size_t new_len;

        while (i < *len && buf[i] != ' ' && buf[i] != '\n')
            i++;
        tok_len = i - 14;
        if (!tok_len)
            return buf;
        {
            char *tok = kvmalloc(tok_len + 1, GFP_KERNEL);

            if (!tok)
                return buf;
            memcpy(tok, buf + 14, tok_len);
            tok[tok_len] = '\0';
            next = susfs_replace_all(buf, *len, tok, release, &new_len, NULL);
            kvfree(tok);
        }
        if (!next)
            return buf;
        kvfree(buf);
        *len = new_len;
        return next;
    }
}

/* 1 = cmdline, 2 = bootconfig, 3 = version, 4 = kmsg, 0 = other. */
static int susfs_spoof_proc_kind(const char *path)
{
    if (!strcmp(path, "/proc/cmdline"))
        return susfs_spoof_cmdline_enabled ? 1 : 0;
    if (!strcmp(path, "/proc/bootconfig"))
        return susfs_spoof_cmdline_enabled ? 2 : 0;
    if (!strcmp(path, "/proc/version"))
        return susfs_spoof_uname_enabled ? 3 : 0;
    if (!strcmp(path, "/proc/kmsg") || !strcmp(path, "/dev/kmsg"))
        return susfs_avc_spoof_enabled ? 4 : 0;
    return 0;
}

/* Snapshot-filtered open for the spoof proc files. Same contract as
 * susfs_try_proc_mounts_filter(): true = @ret is final, false = run
 * the original syscall. kmsg is read non-blocking so the snapshot is
 * the current ring-buffer backlog instead of blocking the opener. */
static bool susfs_try_spoof_proc_filter(int dirfd, const char __user *pathname, int flags, long *ret)
{
    struct susfs_mounts_snapshot *snap;
    struct file *orig, *file;
    size_t avc_hits = 0;
    char *source;
    size_t cap = 64 * 1024, len = 0;
    int kind, fd, open_flags;

    if (!ksu_susfs_enabled() || current_uid().val < 10000)
        return false;
    if (!susfs_spoof_cmdline_enabled && !susfs_spoof_uname_enabled && !susfs_avc_spoof_enabled)
        return false;
    if ((flags & O_ACCMODE) != O_RDONLY || (flags & O_PATH))
        return false;
    source = susfs_textual_abs_path(dirfd, pathname);
    if (!source)
        return false;
    kind = susfs_spoof_proc_kind(source);
    if (!kind) {
        kfree(source);
        return false;
    }
    snap = kzalloc(sizeof(*snap), GFP_KERNEL);
    if (!snap) {
        kfree(source);
        return false; /* allocation failure before match: fail open */
    }
    open_flags = O_RDONLY | (kind == 4 ? O_NONBLOCK : 0);
    orig = filp_open(source, open_flags, 0);
    kfree(source);
    if (IS_ERR(orig)) {
        *ret = PTR_ERR(orig);
        kfree(snap);
        return true;
    }
    snap->buf = kvmalloc(cap, GFP_KERNEL);
    if (!snap->buf) {
        filp_close(orig, NULL);
        *ret = -ENOMEM;
        kfree(snap);
        return true;
    }
    for (;;) {
        loff_t pos = len;
        ssize_t n;

        if (len == cap) {
            char *bigger;

            if (cap >= SUSFS_PROC_MOUNTS_CAP) {
                filp_close(orig, NULL);
                *ret = -EFBIG;
                goto out_free;
            }
            cap = min(cap * 2, (size_t)SUSFS_PROC_MOUNTS_CAP);
            bigger = kvmalloc(cap, GFP_KERNEL);
            if (!bigger) {
                filp_close(orig, NULL);
                *ret = -ENOMEM;
                goto out_free;
            }
            memcpy(bigger, snap->buf, len);
            kvfree(snap->buf);
            snap->buf = bigger;
        }
        n = kernel_read(orig, snap->buf + len, cap - len, &pos);
        if (n == -EAGAIN && kind == 4)
            break; /* kmsg backlog drained */
        if (n < 0) {
            filp_close(orig, NULL);
            *ret = n;
            goto out_free;
        }
        if (!n)
            break;
        len += n;
        if (kind == 4 && len >= cap)
            break;
    }
    filp_close(orig, NULL);
    snap->len = len;
    if (kind == 1 || kind == 2)
        snap->buf = susfs_spoof_cmdline_buf(snap->buf, &snap->len);
    else if (kind == 3)
        snap->buf = susfs_spoof_version_buf(snap->buf, &snap->len);
    else
        snap->buf = susfs_spoof_avc_buf(snap->buf, &snap->len, &avc_hits);

    fd = get_unused_fd_flags(flags & O_CLOEXEC);
    if (fd < 0) {
        *ret = fd;
        goto out_free;
    }
    file = anon_inode_getfile(kind == 4 ? "[susfs_kmsg]" : "[susfs_spoof]", &susfs_mounts_fops, snap,
                              O_RDONLY | (flags & O_CLOEXEC));
    if (IS_ERR(file)) {
        put_unused_fd(fd);
        *ret = PTR_ERR(file);
        goto out_free;
    }
    fd_install(fd, file);
    if (kind == 1 || kind == 2)
        atomic_long_inc(&susfs_spoof_cmdline_hits);
    if (kind == 4 && avc_hits)
        atomic_long_add(avc_hits, &susfs_avc_spoof_hits);
    *ret = fd;
    return true;

out_free:
    kvfree(snap->buf);
    kfree(snap);
    return true;
}

/* Read a whole proc file into a fresh buffer (caller kvfree()s).
 * Used by the root selftest below; the app path inlines its own
 * read because it must hand the snapshot out as an fd. */
static char *susfs_read_snapshot(const char *path, int open_flags, size_t *len_out)
{
    struct file *orig;
    char *buf;
    size_t cap = 64 * 1024, len = 0;

    orig = filp_open(path, open_flags, 0);
    if (IS_ERR(orig))
        return NULL;
    buf = kvmalloc(cap, GFP_KERNEL);
    if (!buf) {
        filp_close(orig, NULL);
        return NULL;
    }
    for (;;) {
        loff_t pos = len;
        ssize_t n;

        if (len == cap) {
            char *bigger;

            if (cap >= SUSFS_PROC_MOUNTS_CAP)
                break;
            cap = min(cap * 2, (size_t)SUSFS_PROC_MOUNTS_CAP);
            bigger = kvmalloc(cap, GFP_KERNEL);
            if (!bigger) {
                kvfree(buf);
                filp_close(orig, NULL);
                return NULL;
            }
            memcpy(bigger, buf, len);
            kvfree(buf);
            buf = bigger;
        }
        n = kernel_read(orig, buf + len, cap - len, &pos);
        if (n == -EAGAIN)
            break; /* kmsg backlog drained */
        if (n < 0) {
            kvfree(buf);
            filp_close(orig, NULL);
            return NULL;
        }
        if (!n)
            break;
        len += n;
    }
    filp_close(orig, NULL);
    *len_out = len;
    return buf;
}

/* Root-triggered proof that the spoof paths work, for devices where
 * SELinux denies app/shell reads of /proc/cmdline before the spoof
 * can apply (hits stay 0 through no fault of the feature). Runs the
 * exact snapshot+spoof code an app read would, counts hits the same
 * way, and records the outcome for the status line. Only with SusFS
 * main ON and the related sub-toggle ON. */
static int susfs_spoof_selftest(void)
{
    bool did = false, failed = false;
    const char *result;

    if (!ksu_susfs_enabled() || (!susfs_spoof_cmdline_enabled && !susfs_avc_spoof_enabled)) {
        result = "off";
        goto out;
    }
    if (susfs_spoof_cmdline_enabled) {
        static const char *const paths[] = { "/proc/cmdline", "/proc/bootconfig" };
        size_t i;

        for (i = 0; i < ARRAY_SIZE(paths); i++) {
            size_t len = 0;
            char *buf = susfs_read_snapshot(paths[i], O_RDONLY, &len);

            if (!buf) {
                failed = true;
                continue;
            }
            buf = susfs_spoof_cmdline_buf(buf, &len);
            kvfree(buf);
            atomic_long_inc(&susfs_spoof_cmdline_hits);
            did = true;
        }
    }
    if (susfs_avc_spoof_enabled) {
        size_t len = 0, avc_hits = 0;
        char *buf = susfs_read_snapshot("/proc/kmsg", O_RDONLY | O_NONBLOCK, &len);

        if (!buf) {
            failed = true;
        } else {
            buf = susfs_spoof_avc_buf(buf, &len, &avc_hits);
            kvfree(buf);
            if (avc_hits)
                atomic_long_add(avc_hits, &susfs_avc_spoof_hits);
            did = true;
        }
    }
    result = did && !failed ? "ok" : "fail";
out:
    spin_lock(&susfs_rules_lock);
    strscpy(susfs_selftest_result, result, sizeof(susfs_selftest_result));
    spin_unlock(&susfs_rules_lock);
    pr_info("susfs: spoof selftest %s cmdline_hits=%ld avc_hits=%ld\n", result,
            atomic_long_read(&susfs_spoof_cmdline_hits), atomic_long_read(&susfs_avc_spoof_hits));
    return !strcmp(result, "ok") ? 0 : -EPERM;
}

/* openat(dirfd, pathname, flags, mode) */
long __nocfi ksu_susfs_handle_openat(int orig_nr, const struct pt_regs *regs)
{
    long ret;

    if (susfs_try_spoof_proc_filter((int)PT_REGS_SYSCALL_PARM1(regs), (const char __user *)PT_REGS_PARM2(regs),
                                    (int)PT_REGS_PARM3(regs), &ret))
        return ret;
    if (susfs_try_proc_mounts_filter((int)PT_REGS_SYSCALL_PARM1(regs), (const char __user *)PT_REGS_PARM2(regs),
                                     (int)PT_REGS_PARM3(regs), &ret))
        return ret;
    if (susfs_try_open_redirect((int)PT_REGS_SYSCALL_PARM1(regs), (const char __user *)PT_REGS_PARM2(regs),
                                (int)PT_REGS_PARM3(regs), (umode_t)PT_REGS_SYSCALL_PARM4(regs), &ret))
        return ret;
    return ksu_syscall_table[orig_nr](regs);
}

/* openat2(dirfd, pathname, how, size): only the plain form is
 * redirected; resolve restrictions or an unexpected size run the
 * original syscall untouched. */
long __nocfi ksu_susfs_handle_openat2(int orig_nr, const struct pt_regs *regs)
{
    /* UAPI struct open_how layout, defined locally: <linux/openat2.h>
     * is not present in every KMI's DDK headers (5.10). */
    struct {
        u64 flags;
        u64 mode;
        u64 resolve;
    } how;
    long ret;

    if (PT_REGS_SYSCALL_PARM4(regs) == sizeof(how) &&
        !copy_from_user(&how, (void __user *)PT_REGS_PARM3(regs), sizeof(how)) && how.flags <= INT_MAX &&
        how.mode <= 07777 &&
        susfs_try_spoof_proc_filter((int)PT_REGS_SYSCALL_PARM1(regs), (const char __user *)PT_REGS_PARM2(regs),
                                    (int)how.flags, &ret))
        return ret;
    if (PT_REGS_SYSCALL_PARM4(regs) == sizeof(how) &&
        !copy_from_user(&how, (void __user *)PT_REGS_PARM3(regs), sizeof(how)) && how.flags <= INT_MAX &&
        how.mode <= 07777 &&
        susfs_try_proc_mounts_filter((int)PT_REGS_SYSCALL_PARM1(regs), (const char __user *)PT_REGS_PARM2(regs),
                                     (int)how.flags, &ret))
        return ret;
    if (susfs_open_redirect_active() && PT_REGS_SYSCALL_PARM4(regs) == sizeof(how) &&
        !copy_from_user(&how, (void __user *)PT_REGS_PARM3(regs), sizeof(how)) && !how.resolve &&
        how.flags <= INT_MAX && how.mode <= 07777 &&
        susfs_try_open_redirect((int)PT_REGS_SYSCALL_PARM1(regs), (const char __user *)PT_REGS_PARM2(regs),
                                (int)how.flags, (umode_t)how.mode, &ret))
        return ret;
    return ksu_syscall_table[orig_nr](regs);
}

static int susfs_add_redirect_rule(const char *source, const char *target)
{
    struct susfs_redirect_rule *rule;
    size_t slen = strlen(source), tlen = strlen(target);

    if (!slen || slen >= SUSFS_MAX_PATH || source[0] != '/' || !tlen || tlen >= SUSFS_MAX_PATH || target[0] != '/')
        return -EINVAL;

    spin_lock(&susfs_rules_lock);
    list_for_each_entry (rule, &susfs_redirect_rules, list) {
        if (!strcmp(rule->source, source)) {
            /* Same source re-registered: retarget it. */
            memcpy(rule->target, target, tlen + 1);
            spin_unlock(&susfs_rules_lock);
            return 0;
        }
    }
    if (susfs_redirect_count >= SUSFS_MAX_RULES) {
        spin_unlock(&susfs_rules_lock);
        return -ENOSPC;
    }
    rule = kzalloc(sizeof(*rule), GFP_ATOMIC);
    if (!rule) {
        spin_unlock(&susfs_rules_lock);
        return -ENOMEM;
    }
    memcpy(rule->source, source, slen + 1);
    memcpy(rule->target, target, tlen + 1);
    list_add_tail(&rule->list, &susfs_redirect_rules);
    susfs_redirect_count++;
    spin_unlock(&susfs_rules_lock);
    return 0;
}

static int susfs_add_rule(struct list_head *rules, unsigned int *count, const char *path)
{
    struct susfs_rule *rule;
    struct susfs_rule identity = { 0 };
    size_t len = strlen(path);

    if (len == 0 || len >= SUSFS_MAX_PATH || path[0] != '/')
        return -EINVAL;

    /* Capture identity outside the spinlock (kern_path sleeps). Only
     * sus_path/sus_mount rules need it; capturing for kstat rules too
     * is harmless and keeps one code path. Re-registering an existing
     * rule refreshes its identity, e.g. after the target was replaced
     * or created after the first registration. */
    susfs_capture_identity(path, &identity);

    spin_lock(&susfs_rules_lock);
    list_for_each_entry (rule, rules, list) {
        if (!strcmp(rule->path, path)) {
            if (identity.has_id || identity.has_covered) {
                rule->dev = identity.dev;
                rule->ino = identity.ino;
                rule->covered_dev = identity.covered_dev;
                rule->covered_ino = identity.covered_ino;
                rule->has_id = identity.has_id;
                rule->has_covered = identity.has_covered;
            }
            spin_unlock(&susfs_rules_lock);
            return 0;
        }
    }
    if (*count >= SUSFS_MAX_RULES) {
        spin_unlock(&susfs_rules_lock);
        return -ENOSPC;
    }
    rule = kzalloc(sizeof(*rule), GFP_ATOMIC);
    if (!rule) {
        spin_unlock(&susfs_rules_lock);
        return -ENOMEM;
    }
    memcpy(rule->path, path, len + 1);
    rule->dev = identity.dev;
    rule->ino = identity.ino;
    rule->covered_dev = identity.covered_dev;
    rule->covered_ino = identity.covered_ino;
    rule->has_id = identity.has_id;
    rule->has_covered = identity.has_covered;
    list_add_tail(&rule->list, rules);
    (*count)++;
    spin_unlock(&susfs_rules_lock);
    return 0;
}

static ssize_t susfs_proc_write(struct file *file, const char __user *buffer, size_t count, loff_t *ppos)
{
    char buf[2 * SUSFS_MAX_PATH];
    size_t len = min(count, sizeof(buf) - 1);
    unsigned long kind = (unsigned long)file_inode(file)->i_private;
    int ret;

    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;
    if (count >= sizeof(buf))
        /* Reject instead of silently truncating: a truncated path
         * would register a rule for the wrong prefix. */
        return -EINVAL;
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
    if (!strcmp(buf, "open_redirect=1") || !strcmp(buf, "open_redirect=0")) {
        susfs_open_redirect_enabled = buf[14] == '1';
        pr_info("susfs: open_redirect sub-toggle %d\n", susfs_open_redirect_enabled);
        return count;
    }
    if (!strcmp(buf, "spoof_uname=1") || !strcmp(buf, "spoof_uname=0")) {
        susfs_spoof_uname_enabled = buf[12] == '1';
        pr_info("susfs: spoof_uname sub-toggle %d\n", susfs_spoof_uname_enabled);
        return count;
    }
    if (!strcmp(buf, "spoof_cmdline=1") || !strcmp(buf, "spoof_cmdline=0")) {
        susfs_spoof_cmdline_enabled = buf[14] == '1';
        pr_info("susfs: spoof_cmdline sub-toggle %d\n", susfs_spoof_cmdline_enabled);
        return count;
    }
    if (!strcmp(buf, "avc_spoof=1") || !strcmp(buf, "avc_spoof=0")) {
        susfs_avc_spoof_enabled = buf[10] == '1';
        pr_info("susfs: avc_spoof sub-toggle %d\n", susfs_avc_spoof_enabled);
        return count;
    }
    if (kind == 4 && !strcmp(buf, "selftest=1")) {
        ret = susfs_spoof_selftest();
        return ret ? ret : (ssize_t)count;
    }
    if (kind == 4 && (!strncmp(buf, "release=", 8) || !strncmp(buf, "version=", 8))) {
        const char *value = buf + 8;
        size_t vlen = strlen(value);

        if (vlen >= SUSFS_UTS_FIELD)
            return -EINVAL;
        spin_lock(&susfs_rules_lock);
        memset(buf[0] == 'r' ? susfs_spoof_release : susfs_spoof_version, 0, SUSFS_UTS_FIELD);
        memcpy(buf[0] == 'r' ? susfs_spoof_release : susfs_spoof_version, value, vlen);
        spin_unlock(&susfs_rules_lock);
        return count;
    }
    if (kind >= 4)
        return -EINVAL; /* spoof nodes take toggles/config only */
    if (kind == 3) {
        /* Rule format: "<source> <target>", both absolute paths, no
         * spaces inside a path. */
        char *sep = buf;

        while (*sep && *sep != ' ' && *sep != '\t')
            sep++;
        if (!*sep)
            sep = NULL;

        if (!sep)
            return -EINVAL;
        *sep = '\0';
        ret = susfs_add_redirect_rule(buf, sep + 1);
        return ret ? ret : (ssize_t)count;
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

    seq_printf(m,
               "susfs v2.4.0-batchc enabled=%d hide_mounts=%d kstat=%d open_redirect=%d spoof_uname=%d "
               "spoof_cmdline=%d avc_spoof=%d cmdline_hits=%ld avc_hits=%ld selftest=%s\n",
               ksu_susfs_enabled(), susfs_hide_mounts, susfs_kstat_enabled, susfs_open_redirect_enabled,
               susfs_spoof_uname_enabled, susfs_spoof_cmdline_enabled, susfs_avc_spoof_enabled,
               atomic_long_read(&susfs_spoof_cmdline_hits), atomic_long_read(&susfs_avc_spoof_hits),
               susfs_selftest_result);
    if (kind == 4) {
        spin_lock(&susfs_rules_lock);
        seq_printf(m, "release=%s\nversion=%s\n", susfs_spoof_release, susfs_spoof_version);
        spin_unlock(&susfs_rules_lock);
        return 0;
    }
    if (kind >= 5)
        return 0;
    spin_lock(&susfs_rules_lock);
    if (kind == 3) {
        struct susfs_redirect_rule *redir;

        list_for_each_entry (redir, &susfs_redirect_rules, list)
            seq_printf(m, "%s %s\n", redir->source, redir->target);
    } else {
        list_for_each_entry (rule, rules, list)
            seq_printf(m, "%s\n", rule->path);
    }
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
    /* static_key_enable/disable are refcounted: only transition, so a
     * repeated set of the same value cannot unbalance the count and
     * leave SusFS stuck on (or drive it below zero). */
    if (enable && !static_key_enabled(&ksu_susfs_key))
        static_key_enable(&ksu_susfs_key.key);
    else if (!enable && static_key_enabled(&ksu_susfs_key))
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

/* Sub-toggles as first-class features so the Manager can drive them
 * through the same supercall ioctl as the main SusFS toggle. The
 * /proc/susfs_* nodes stay for manual/root use and share the same
 * state variables, so both paths always agree. */
static int susfs_spoof_uname_feature_get(u64 *value)
{
    *value = susfs_spoof_uname_enabled ? 1 : 0;
    return 0;
}

static int susfs_spoof_uname_feature_set(u64 value)
{
    susfs_spoof_uname_enabled = value != 0;
    if (susfs_spoof_uname_enabled) {
        spin_lock(&susfs_rules_lock);
        if (!susfs_spoof_release[0]) {
            /* No release configured via /proc yet: derive a generic
             * GKI-style release from the real one by dropping the
             * build suffix ("...-abXXXX-4k" -> "...-perf"), so the
             * toggle alone already hides the device build id. */
            const char *real = init_uts_ns.name.release;
            const char *ab = strstr(real, "-ab");
            size_t len = ab ? (size_t)(ab - real) : strlen(real);

            if (len + 6 < SUSFS_UTS_FIELD) {
                memcpy(susfs_spoof_release, real, len);
                memcpy(susfs_spoof_release + len, "-perf", 6);
            }
        }
        spin_unlock(&susfs_rules_lock);
    }
    pr_info("susfs: spoof_uname sub-toggle %d\n", susfs_spoof_uname_enabled);
    return 0;
}

static int susfs_spoof_cmdline_feature_get(u64 *value)
{
    *value = susfs_spoof_cmdline_enabled ? 1 : 0;
    return 0;
}

static int susfs_spoof_cmdline_feature_set(u64 value)
{
    susfs_spoof_cmdline_enabled = value != 0;
    pr_info("susfs: spoof_cmdline sub-toggle %d\n", susfs_spoof_cmdline_enabled);
    return 0;
}

static int susfs_avc_spoof_feature_get(u64 *value)
{
    *value = susfs_avc_spoof_enabled ? 1 : 0;
    return 0;
}

static int susfs_avc_spoof_feature_set(u64 value)
{
    susfs_avc_spoof_enabled = value != 0;
    pr_info("susfs: avc_spoof sub-toggle %d\n", susfs_avc_spoof_enabled);
    return 0;
}

static const struct ksu_feature_handler susfs_spoof_uname_handler = {
    .feature_id = KSU_FEATURE_SUSFS_SPOOF_UNAME,
    .name = "susfs_spoof_uname",
    .get_handler = susfs_spoof_uname_feature_get,
    .set_handler = susfs_spoof_uname_feature_set,
};

static const struct ksu_feature_handler susfs_spoof_cmdline_handler = {
    .feature_id = KSU_FEATURE_SUSFS_SPOOF_CMDLINE,
    .name = "susfs_spoof_cmdline",
    .get_handler = susfs_spoof_cmdline_feature_get,
    .set_handler = susfs_spoof_cmdline_feature_set,
};

static const struct ksu_feature_handler susfs_avc_spoof_handler = {
    .feature_id = KSU_FEATURE_SUSFS_AVC_SPOOF,
    .name = "susfs_avc_spoof",
    .get_handler = susfs_avc_spoof_feature_get,
    .set_handler = susfs_avc_spoof_feature_set,
};

void __init ksu_susfs_init(void)
{
    int ret;

    if (ksu_register_feature_handler(&susfs_handler)) {
        pr_err("Failed to register susfs feature handler\n");
        return;
    }
    ksu_register_feature_handler(&susfs_spoof_uname_handler);
    ksu_register_feature_handler(&susfs_spoof_cmdline_handler);
    ksu_register_feature_handler(&susfs_avc_spoof_handler);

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
    proc_create_data("susfs_open_redirect", 0600, NULL, &susfs_proc_ops, (void *)3);
    proc_create_data("susfs_spoof_uname", 0600, NULL, &susfs_proc_ops, (void *)4);
    proc_create_data("susfs_spoof_cmdline", 0600, NULL, &susfs_proc_ops, (void *)5);
    proc_create_data("susfs_avc_spoof", 0600, NULL, &susfs_proc_ops, (void *)6);
    pr_info("susfs: Batch B+C ready (sus_path/sus_mount + listing + sus_kstat + open_redirect + spoof "
            "uname/cmdline + avc_spoof), default OFF\n");
}

void __exit ksu_susfs_exit(void)
{
    struct susfs_rule *rule, *tmp;

    remove_proc_entry("susfs_path", NULL);
    remove_proc_entry("susfs_mount", NULL);
    remove_proc_entry("susfs_kstat", NULL);
    remove_proc_entry("susfs_open_redirect", NULL);
    remove_proc_entry("susfs_spoof_uname", NULL);
    remove_proc_entry("susfs_spoof_cmdline", NULL);
    remove_proc_entry("susfs_avc_spoof", NULL);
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
    {
        struct susfs_redirect_rule *redir, *rtmp;

        list_for_each_entry_safe (redir, rtmp, &susfs_redirect_rules, list) {
            list_del(&redir->list);
            kfree(redir);
        }
    }
    spin_unlock(&susfs_rules_lock);
    ksu_unregister_feature_handler(KSU_FEATURE_SUSFS_AVC_SPOOF);
    ksu_unregister_feature_handler(KSU_FEATURE_SUSFS_SPOOF_CMDLINE);
    ksu_unregister_feature_handler(KSU_FEATURE_SUSFS_SPOOF_UNAME);
    ksu_unregister_feature_handler(KSU_FEATURE_SUSFS);
}
