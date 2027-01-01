#include "hook/tp_marker.h"

#include <linux/cred.h>
#include <linux/spinlock.h>
#include <linux/version.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>

#include "klog.h" // IWYU pragma: keep

#include "feature/susfs.h"
#include "policy/allowlist.h"
#include "selinux/selinux.h"
#include "compat/jailbreak.h"

static DEFINE_SPINLOCK(tracepoint_reg_lock);
static bool ksu_only_listener;

void ksu_tp_marker_lock(unsigned long *flags)
{
    spin_lock_irqsave(&tracepoint_reg_lock, *flags);
}

void ksu_tp_marker_unlock(unsigned long *flags)
{
    spin_unlock_irqrestore(&tracepoint_reg_lock, *flags);
}

static void set_syscall_tracepoint(struct task_struct *t, bool enable)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
    if (enable)
        set_task_syscall_work(t, SYSCALL_TRACEPOINT);
    else
        clear_task_syscall_work(t, SYSCALL_TRACEPOINT);
#else
    if (enable)
        set_tsk_thread_flag(t, TIF_SYSCALL_TRACEPOINT);
    else
        clear_tsk_thread_flag(t, TIF_SYSCALL_TRACEPOINT);
#endif
}

void ksu_set_only_listener_locked(bool only_listener)
{
    struct task_struct *p, *t;

    if (ksu_only_listener == only_listener)
        return;

    // Preserve manual marks when another listener joins or leaves
    WRITE_ONCE(ksu_only_listener, only_listener);
    read_lock(&tasklist_lock);
    for_each_process_thread (p, t) {
        set_syscall_tracepoint(t, !only_listener || ksu_task_marked(t));
    }
    read_unlock(&tasklist_lock);
}

void ksu_mark_task(struct task_struct *t, bool mark)
{
    if (mark)
        set_tsk_thread_flag(t, TIF_KSU_SYSCALL_TRACEPOINT_REDIRECT);
    else
        clear_tsk_thread_flag(t, TIF_KSU_SYSCALL_TRACEPOINT_REDIRECT);

    if (READ_ONCE(ksu_only_listener))
        set_syscall_tracepoint(t, mark);
}

void ksu_unmark_current(void)
{
    unsigned long flags;

    // Do not clear the shared flag while another listener joins
    ksu_tp_marker_lock(&flags);
    ksu_mark_task(current, false);
    ksu_tp_marker_unlock(&flags);
}

// Process marking management
static void handle_process_mark(bool mark)
{
    struct task_struct *p, *t;

    read_lock(&tasklist_lock);
    for_each_process_thread (p, t) {
        ksu_mark_task(t, mark);
    }
    read_unlock(&tasklist_lock);
}

void ksu_mark_all_process(void)
{
    handle_process_mark(true);
}

void ksu_unmark_all_process(void)
{
    handle_process_mark(false);
}

struct ksu_mark_entry {
    struct task_struct *task;
    bool mark;
};

void ksu_mark_running_process(void)
{
    struct ksu_mark_entry *entries = NULL;
    struct task_struct *p, *t;
    unsigned long flags;
    size_t cap = 256;
    size_t n = 0;
    size_t i;

    /*
     * Snapshot the task list first, evaluate marks without holding any
     * atomic lock, then apply them under tracepoint_reg_lock.
     *
     * The previous version evaluated is_task_ksu_domain()/is_zygote()
     * while holding tracepoint_reg_lock (spinlock) and tasklist_lock.
     * Before cache_sid() has run (early init calls this before the SID
     * cache exists) or if SID caching failed, those helpers fall back
     * to __security_secid_to_secctx(), which allocates with GFP_KERNEL
     * and may sleep -- sleeping in atomic context.
     */
    for (;;) {
        entries = kvmalloc_array(cap, sizeof(*entries), GFP_KERNEL);
        if (!entries) {
            pr_err("ksu_mark_running_process: alloc failed, marks not refreshed\n");
            return;
        }
        n = 0;
        read_lock(&tasklist_lock);
        for_each_process_thread (p, t) {
            if (t->pid != 1 && !t->mm) {
                // skip kernel threads, but always allow pid 1
                continue;
            }
            if (n == cap)
                break;
            get_task_struct(t);
            entries[n].task = t;
            entries[n].mark = false;
            n++;
        }
        read_unlock(&tasklist_lock);
        if (n < cap)
            break;
        /* Task count grew past the snapshot capacity; retry larger. */
        for (i = 0; i < n; i++)
            put_task_struct(entries[i].task);
        kvfree(entries);
        entries = NULL;
        cap *= 2;
    }

    /* Sleepable context: the secctx fallback may allocate here. */
    for (i = 0; i < n; i++) {
        struct task_struct *task = entries[i].task;
        const struct cred *cred = get_task_cred(task);
        int uid = cred->uid.val;
        bool ksu_root_process = uid == 0 && is_task_ksu_domain(cred);
        bool is_zygote_process = is_zygote(cred);
        bool is_shell = uid == 2000;
        // before boot completed, we shall mark init for marking zygote
        bool is_init = task->pid == 1;

        /* While SusFS is ON, app processes must be marked too: its
         * getdents64 listing filter rides the syscall dispatcher, which
         * only reaches marked tasks. Turning SusFS OFF and refreshing
         * restores the standard mark set. */
        entries[i].mark = ksu_root_process || is_zygote_process || is_shell || is_init || ksu_is_allow_uid(uid) ||
                          (ksu_susfs_enabled() && uid >= 10000);
        put_cred(cred);
    }

    /* Apply under the lock so marks stay consistent with
     * ksu_only_listener changes; that path re-walks tasks and repairs
     * syscall flags from the marks if it runs after us. */
    ksu_tp_marker_lock(&flags);
    for (i = 0; i < n; i++)
        ksu_mark_task(entries[i].task, entries[i].mark);
    ksu_tp_marker_unlock(&flags);

    for (i = 0; i < n; i++)
        put_task_struct(entries[i].task);
    kvfree(entries);
}

// Get task mark status
// Returns: 1 if marked, 0 if not marked, -ESRCH if task not found
int ksu_get_task_mark(pid_t pid)
{
    struct task_struct *task;
    int marked = -ESRCH;

    rcu_read_lock();
    task = find_task_by_vpid(pid);
    if (task)
        marked = ksu_task_marked(task);
    rcu_read_unlock();

    return marked;
}

// Set task mark status
// Returns: 0 on success, -ESRCH if task not found
int ksu_set_task_mark(pid_t pid, bool mark)
{
    struct task_struct *task;
    int ret = -ESRCH;

    rcu_read_lock();
    task = find_task_by_vpid(pid);
    if (task) {
        ksu_mark_task(task, mark);
        ret = 0;
    }
    rcu_read_unlock();

    return ret;
}
