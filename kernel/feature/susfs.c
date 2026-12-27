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
 */
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/static_key.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "compat/jailbreak.h"
#include "feature/susfs.h"
#include "hook/lsm_hook.h"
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
            if (!strcmp(tail, path) && tail[-1] == '/')
                return true;
        }
    }
    return false;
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
                if (!IS_ERR(path)) {
                    spin_lock(&susfs_rules_lock);
                    hide = susfs_path_matches(path, &susfs_path_rules) ||
                           (susfs_hide_mounts && susfs_path_matches(path, &susfs_mount_rules));
                    spin_unlock(&susfs_rules_lock);
                }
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
    pr_info("susfs: Batch B ready, default OFF\n");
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
