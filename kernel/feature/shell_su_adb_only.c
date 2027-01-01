#include <linux/cred.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/static_key.h>
#include <linux/types.h>

#include "feature/shell_su_adb_only.h"
#include "policy/feature.h"
#include "selinux/selinux.h"

#include "klog.h" // IWYU pragma: keep

// Apps that manage to run code as the shell uid (e.g. through a system service
// bug) would otherwise inherit the root grant of com.android.shell. When this
// is enabled, a granted shell may only get root if it was spawned by adbd, i.e.
// it is a real `adb shell` session, or by a KernelSU root process (e.g. adb
// daemons provided by modules such as altdb). The latter is no escalation, as
// only processes already granted root by KernelSU run in the ksu domain.
static DEFINE_STATIC_KEY_FALSE(ksu_shell_su_adb_only);

// Deny instead of walking an unbounded chain of ancestors
#define MAX_ANCESTOR_DEPTH 128

static bool has_trusted_ancestor(void)
{
    struct task_struct *t;
    u32 sids[MAX_ANCESTOR_DEPTH];
    int depth = 0;
    int i;

    /*
     * Only collect ancestor SIDs under RCU. is_adbd()/is_task_ksu_domain()
     * may sleep in their secctx fallback (before cache_sid() or if SID
     * caching failed), so the comparisons run after rcu_read_unlock().
     */
    rcu_read_lock();
    // Stop at init: orphans reparented to it are not attached to a session any more
    for (t = current; t->pid > 1 && depth < MAX_ANCESTOR_DEPTH; t = rcu_dereference(t->real_parent), depth++) {
        sids[depth] = ksu_cred_sid(__task_cred(t));
    }
    rcu_read_unlock();

    for (i = 0; i < depth; i++) {
        if (is_sid_adbd(sids[i]) || is_sid_ksu_domain(sids[i]))
            return true;
    }
    return false;
}

bool ksu_shell_su_allowed_for_current(void)
{
    if (!static_branch_unlikely(&ksu_shell_su_adb_only)) {
        return true;
    }

    return has_trusted_ancestor();
}

static int shell_su_adb_only_feature_get(u64 *value)
{
    *value = static_key_enabled(&ksu_shell_su_adb_only) ? 1 : 0;
    return 0;
}

static int shell_su_adb_only_feature_set(u64 value)
{
    bool enable = value != 0;
    /* static_key_enable/disable are refcounted: only transition, so a
     * repeated set of the same value cannot unbalance the count and
     * leave the feature stuck on (or drive it below zero). */
    if (enable && !static_key_enabled(&ksu_shell_su_adb_only)) {
        static_key_enable(&ksu_shell_su_adb_only.key);
    } else if (!enable && static_key_enabled(&ksu_shell_su_adb_only)) {
        static_key_disable(&ksu_shell_su_adb_only.key);
    }
    pr_info("shell_su_adb_only: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler shell_su_adb_only_handler = {
    .feature_id = KSU_FEATURE_SHELL_SU_ADB_ONLY,
    .name = "shell_su_adb_only",
    .get_handler = shell_su_adb_only_feature_get,
    .set_handler = shell_su_adb_only_feature_set,
};

void __init ksu_shell_su_adb_only_init(void)
{
    if (ksu_register_feature_handler(&shell_su_adb_only_handler)) {
        pr_err("Failed to register shell_su_adb_only feature handler\n");
    }
}

void __exit ksu_shell_su_adb_only_exit(void)
{
    ksu_unregister_feature_handler(KSU_FEATURE_SHELL_SU_ADB_ONLY);
}
