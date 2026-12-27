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
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/stddef.h>
#include <linux/spinlock.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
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

struct susfs_rule {
    struct list_head list;
    char path[SUSFS_MAX_PATH];
};

static LIST_HEAD(susfs_path_rules);
static LIST_HEAD(susfs_mount_rules);
static DEFINE_SPINLOCK(susfs_rules_lock);
static unsigned int susfs_path_count;
static unsigned int susfs_mount_count;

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
    bool is_mount = file_inode(file)->i_private != NULL;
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

    ret = is_mount ? susfs_add_rule(&susfs_mount_rules, &susfs_mount_count, buf) :
                     susfs_add_rule(&susfs_path_rules, &susfs_path_count, buf);
    return ret ? ret : (ssize_t)count;
}

static int susfs_proc_show(struct seq_file *m, void *v)
{
    struct susfs_rule *rule;
    bool is_mount = m->private != NULL;

    seq_printf(m, "susfs v2.4.0-batchb enabled=%d hide_mounts=%d\n", ksu_susfs_enabled(), susfs_hide_mounts);
    spin_lock(&susfs_rules_lock);
    list_for_each_entry (rule, is_mount ? &susfs_mount_rules : &susfs_path_rules, list)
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
    pr_info("susfs: Batch B ready (sus_path/sus_mount + listing filter), default OFF\n");
}

void __exit ksu_susfs_exit(void)
{
    struct susfs_rule *rule, *tmp;

    remove_proc_entry("susfs_path", NULL);
    remove_proc_entry("susfs_mount", NULL);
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
    spin_unlock(&susfs_rules_lock);
    ksu_unregister_feature_handler(KSU_FEATURE_SUSFS);
}
