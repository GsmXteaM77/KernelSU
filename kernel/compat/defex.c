#include "compat/jailbreak.h"
#include "infra/symbol_resolver.h"
#include "klog.h"

static void *defex_enforce_fn;
static int defex_allow(void)
{
    return 0;
}

int defex_jb_init(void)
{
    void *new_fn = defex_allow;

    defex_enforce_fn = (void *)ksu_resolve_symbol_for_functable_hook("task_defex_enforce");
    if (!defex_enforce_fn)
        return 0;

    if (ksu_rkp_branch_patch(&defex_enforce_fn, &new_fn)) {
        pr_err("KSU: DEFEX present but patch failed\n");
        return -EIO;
    }
    pr_info("KSU: Samsung DEFEX detected\n");
    return 0;
}
