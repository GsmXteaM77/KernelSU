#include <linux/errno.h>
#include <linux/jump_label.h>

#include "compat/jailbreak.h"
#include "klog.h"

int kdp_jb_init(void);
void kdp_jb_exit(void);
int rkp_jb_init(void);
void rkp_jb_exit(void);
int defex_jb_init(void);

int init_jailbreak(void)
{
    int ret;

    ret = kdp_jb_init();
    if (ret)
        return ret;
    ret = rkp_jb_init();
    if (ret) {
        kdp_jb_exit();
        return ret;
    }
    ret = defex_jb_init();
    if (ret) {
        pr_err("ksu: jailbreak init failed: %d\n", ret);
        rkp_jb_exit();
        kdp_jb_exit();
        return ret;
    }
    return 0;
}

void exit_jailbreak(void)
{
    /* Reverse of init order: RKP branch sites are restored while KDP
     * protections are still in their jailbreak state, KDP goes last. */
    rkp_jb_exit();
    kdp_jb_exit();
}
