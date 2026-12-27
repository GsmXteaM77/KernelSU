#include <linux/fs.h>
#include <linux/static_key.h>
#include <linux/types.h>

#include "feature/susfs.h"
#include "policy/feature.h"

#include "klog.h" // IWYU pragma: keep

// Batch A skeleton: toggle plumbing only, default OFF, no behavior change.
// Porting sus_path/sus_mount (Batch B) requires reading the upstream
// susfs4ksu v2.4.0 gki-android16-6.12 source first; see SUSFS-PLAN.md.
static DEFINE_STATIC_KEY_FALSE(ksu_susfs_key);

bool ksu_susfs_enabled(void)
{
    return static_branch_unlikely(&ksu_susfs_key);
}

int ksu_susfs_inode_setxattr(struct dentry *dentry, const char *name)
{
    if (!ksu_susfs_enabled())
        return 0;

    // Batch B: susfs_selinux_inode_setxattr dispatch goes here.
    (void)dentry;
    (void)name;
    return 0;
}

static int susfs_feature_get(u64 *value)
{
    *value = ksu_susfs_enabled() ? 1 : 0;
    return 0;
}

static int susfs_feature_set(u64 value)
{
    bool enable = value != 0;
    if (enable) {
        static_key_enable(&ksu_susfs_key.key);
    } else {
        static_key_disable(&ksu_susfs_key.key);
    }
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
    if (ksu_register_feature_handler(&susfs_handler)) {
        pr_err("Failed to register susfs feature handler\n");
    }
}

void __exit ksu_susfs_exit(void)
{
    ksu_unregister_feature_handler(KSU_FEATURE_SUSFS);
}
