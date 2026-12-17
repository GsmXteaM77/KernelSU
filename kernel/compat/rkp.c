/* SPDX-License-Identifier: GPL-2.0-only */

#include <linux/jump_label.h>

#include "compat/jailbreak.h"
#include "infra/symbol_resolver.h"
#include "klog.h"

DEFINE_STATIC_KEY_FALSE(ksu_rkp_key);

int rkp_jb_init(void)
{
    unsigned long addr = find_kernel_symbol_exact("rkp_started");

    if (!addr)
        return 0;
    /* rkp_started is a Samsung int flag: symbol present but zero means
     * RKP exists in the image yet never started, so branch patching is
     * neither needed nor safe to assume. */
    if (!*(int *)addr) {
        pr_warn("ksu: rkp_started present but RKP not started\n");
        return 0;
    }
    static_branch_enable(&ksu_rkp_key);
    pr_info("Samsung RKP detected\n");
    return 0;
}

#ifdef __aarch64__

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleloader.h>
#include <linux/mutex.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <linux/set_memory.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
#include <linux/execmem.h>
#define ksu_exec_alloc(sz) execmem_alloc(EXECMEM_MODULE_TEXT, (sz))
#define ksu_exec_free(p) execmem_free(p)
#else
#define ksu_exec_alloc(sz) module_alloc(sz)
#define ksu_exec_free(p) vfree(p)
#endif
#include "hook/patch_memory.h"

struct ksu_branch_site {
    void *fn_addr; /* real function entry that was patched */
    void *jt_addr; /* .cfi_jt jump-table entry aliasing fn_addr, or NULL */
    void *hook_fn; /* sole owner handler; a second owner is rejected */
    int refcount;
    u32 insn_at_patch; /* insn at fn+preamble_skip*4, overwritten with B new_fn */
    u32 insn_at_pac; /* PAC signing insn in the preamble; 0 if none */
    int stub_idx;
    int preamble_skip;
    int pac_skip; /* preamble index of insn_at_pac; -1 if none */
};

#define KSU_MAX_BRANCH_SITES 16
/*
 * Stub layout (16 bytes, callable entry at stub+4):
 *   [kcfi_hash][landing_pad][insn_at_patch][B fn+resume]
 *   landing_pad = insn_at_pac (PAC insn, signs LR) when PAC was replaced,
 *                 BTI C otherwise (valid BLR target; NOP when BTI not enforced).
 */
#define KSU_STUB_SIZE 16

static struct ksu_branch_site ksu_sites[KSU_MAX_BRANCH_SITES];
static int ksu_site_count;
static DEFINE_MUTEX(ksu_site_lock);
static void *ksu_stub_page;
static int ksu_stub_next;

static u32 ksu_encode_b(void *from, void *to)
{
    s64 imm26 = ((s64)(unsigned long)to - (s64)(unsigned long)from) >> 2;

    if (imm26 < -(1 << 25) || imm26 > (1 << 25) - 1)
        return 0;
    return 0x14000000u | (u32)(imm26 & 0x3FFFFFFu);
}

/* PACIASP/PACIBSP sign LR in place.  If left at fn+0 before branching to a new
 * function that also has PACXSP, LR gets double-signed and AUTXSP at the new
 * function's epilogue fails with an FPAC fatal exception. */
static bool ksu_insn_is_pac_signing(u32 insn)
{
    return insn == 0xD503233F /* PACIASP */
           || insn == 0xD503237F; /* PACIBSP */
}

static bool ksu_insn_is_bti_landing_pad(u32 insn)
{
    switch (insn) {
    case 0xD503241F: /* BTI    */
    case 0xD503245F: /* BTI c  */
    case 0xD503249F: /* BTI j  */
    case 0xD50324DF: /* BTI jc */
        return true;
    default:
        return ksu_insn_is_pac_signing(insn);
    }
}

static bool ksu_insn_is_pc_relative(u32 insn)
{
    return ((insn & 0x1F000000u) == 0x10000000u) || /* ADR/ADRP */
           ((insn & 0x3B000000u) == 0x18000000u) || /* LDR literal */
           ((insn & 0x7C000000u) == 0x14000000u) || /* B / BL */
           ((insn & 0xFE000000u) == 0x54000000u) || /* B.cond / BC.cond */
           ((insn & 0x7E000000u) == 0x34000000u) || /* CBZ / CBNZ */
           ((insn & 0x7E000000u) == 0x36000000u) || /* TBZ / TBNZ */
           ((insn & 0xFF000000u) == 0xD8000000u); /* PRFM literal */
}

static struct ksu_branch_site *ksu_find_site(void *fn)
{
    int i;

    for (i = 0; i < ksu_site_count; i++)
        if (ksu_sites[i].fn_addr == fn || ksu_sites[i].jt_addr == fn)
            return &ksu_sites[i];
    return NULL;
}

static int ksu_alloc_stub_idx(void)
{
    /*
     * Never reuse a stub slot: a call-through pointer published to a hook
     * handler may still be read after unhook, and reusing the slot for a
     * different function would resume into the wrong body (ABA).  The
     * page holds far more stubs than there are hook sites.
     */
    if (ksu_stub_next >= (int)(PAGE_SIZE / KSU_STUB_SIZE))
        return -1;
    return ksu_stub_next++;
}

static void ksu_release_stub_idx(int stub_idx)
{
    /* Intentionally a no-op: stub slots are never recycled, see above. */
    (void)stub_idx;
}

static int ksu_restore_site(struct ksu_branch_site *site)
{
    void *patch_addr = (u8 *)site->fn_addr + site->preamble_skip * 4;

    /*
     * Restore the PAC instruction and displaced instruction in one
     * stop_machine pass.  Restoring them separately can expose a function
     * whose PAC signing instruction is still replaced while its body
     * already runs, which can fail authentication in the epilogue.
     */
    if (site->insn_at_pac) {
        void *addrs[2] = { (u8 *)site->fn_addr + site->pac_skip * 4, patch_addr };
        u32 insns[2] = { site->insn_at_pac, site->insn_at_patch };

        return aarch64_insn_patch_text(addrs, insns, 2);
    }
    return aarch64_insn_patch_text(&patch_addr, &site->insn_at_patch, 1);
}

/*
 * Drop one reference to a hooked site, restoring the original text when
 * the last reference goes away.  Caller holds ksu_site_lock.  The
 * refcount is only decremented once the outcome is known: decrementing
 * before a restore that then fails would leave the site installed with
 * a refcount of zero (or negative on retry), so the next unhook would
 * skip the restore entirely and leak a live branch into module text.
 */
static int ksu_unhook_site(struct ksu_branch_site *site, void *current_fn)
{
    int stub_idx = site->stub_idx;
    int ret;

    if (site->refcount > 1) {
        site->refcount--;
        pr_info("ksu: branch site at %pS still held (refcount %d)\n", site->fn_addr, site->refcount);
        return 0;
    }

    ret = ksu_restore_site(site);
    if (ret) {
        pr_err("ksu: branch site restore failed at %pS: %d\n", current_fn, ret);
        return ret;
    }
    *site = ksu_sites[--ksu_site_count];
    ksu_release_stub_idx(stub_idx);
    module_put(THIS_MODULE);
    pr_info("ksu: branch site removed at %pS\n", current_fn);
    return 0;
}

/*
 * On pre-KCFI kernels (5.10/5.15) symbol resolution prefers the .cfi_jt
 * jump-table entry, whose first instruction is an unconditional B to the
 * real function.  Branch-patching the jump table itself is rejected as
 * PC-relative, so resolve through it and patch the real entry instead;
 * indirect callers still arrive via the jump table.  Returns the real
 * entry, or fn unchanged when fn does not start with B.
 */
static void *ksu_resolve_cfi_jt(void *fn)
{
    u32 insn = *(u32 *)fn;
    s64 imm26;

    if ((insn & 0xFC000000u) != 0x14000000u) /* B, not BL */
        return fn;
    imm26 = (s32)((insn & 0x03FFFFFFu) << 6) >> 6;
    return (u8 *)fn + imm26 * 4;
}

int ksu_rkp_branch_patch(void *dst, void *src)
{
    void *current_fn, *new_fn;
    struct ksu_branch_site *site;
    u32 insn_at_patch, branch_b;
    int ret, stub_idx;
    void *stub;

    if (!dst || !src)
        return -EINVAL;

    mutex_lock(&ksu_site_lock);

    current_fn = *(void **)dst;
    new_fn = *(void **)src;
    if (!current_fn || !new_fn) {
        mutex_unlock(&ksu_site_lock);
        pr_err("ksu: branch patch with NULL function pointer\n");
        return -EINVAL;
    }

    site = ksu_find_site(current_fn);
    if (site) {
        if (new_fn == site->fn_addr || new_fn == site->jt_addr) {
            ret = ksu_unhook_site(site, current_fn);
            mutex_unlock(&ksu_site_lock);
            return ret;
        }

        if (new_fn == site->hook_fn) {
            site->refcount++;
            mutex_unlock(&ksu_site_lock);
            return 0;
        }

        /*
         * A different handler for an already-hooked function is a second
         * owner: silently retargeting would steal the first owner's hook
         * and its later restore would unhook this one.  Reject loudly.
         */
        pr_err("ksu: %pS already hooked by %pS, refusing second hook %pS\n", site->fn_addr, site->hook_fn, new_fn);
        mutex_unlock(&ksu_site_lock);
        return -EBUSY;
    }

    if (current_fn == new_fn) {
        mutex_unlock(&ksu_site_lock);
        return 0;
    }

    /* Patch the real entry behind a .cfi_jt jump table, keep the alias
     * so stub lookup and restore by jump-table address still work. */
    void *jt_addr = NULL;
    void *real_fn = ksu_resolve_cfi_jt(current_fn);

    if (real_fn != current_fn) {
        jt_addr = current_fn;
        current_fn = real_fn;
        pr_info("ksu: resolved .cfi_jt %pS -> %pS\n", jt_addr, current_fn);
        site = ksu_find_site(current_fn);
        if (site) {
            /*
             * Real entry already hooked, possibly via its real address
             * with no jump-table alias recorded yet.  Learn the alias so
             * later lookups by .cfi_jt address find the site, and treat
             * a restore request here exactly like the main path instead
             * of refusing it as a second owner.
             */
            if (!site->jt_addr)
                site->jt_addr = jt_addr;
            if (new_fn == site->fn_addr || new_fn == site->jt_addr) {
                ret = ksu_unhook_site(site, jt_addr);
                mutex_unlock(&ksu_site_lock);
                return ret;
            }
            if (new_fn == site->hook_fn) {
                site->refcount++;
                mutex_unlock(&ksu_site_lock);
                return 0;
            }
            pr_err("ksu: %pS already hooked by %pS, refusing second hook %pS\n", site->fn_addr, site->hook_fn, new_fn);
            mutex_unlock(&ksu_site_lock);
            return -EBUSY;
        }
    }

    if (ksu_site_count >= KSU_MAX_BRANCH_SITES) {
        mutex_unlock(&ksu_site_lock);
        pr_err("ksu: branch site table full\n");
        return -ENOMEM;
    }

    if (!ksu_stub_page) {
        ksu_stub_page = ksu_exec_alloc(PAGE_SIZE);
        if (!ksu_stub_page) {
            mutex_unlock(&ksu_site_lock);
            return -ENOMEM;
        }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
        ret = set_memory_rox((unsigned long)ksu_stub_page, 1);
#else
        ret = set_memory_ro((unsigned long)ksu_stub_page, 1);
        if (!ret)
            ret = set_memory_x((unsigned long)ksu_stub_page, 1);
#endif
        if (ret) {
            /*
             * A stub page that is not RO+X must not be published:
             * call-through stubs would either fault on execute or sit
             * in writable executable memory.  Free it and clear the
             * pointer so a later install retries from scratch instead
             * of reusing a half-configured page.
             */
            pr_err("ksu: stub page set_memory failed: %d\n", ret);
            ksu_exec_free(ksu_stub_page);
            ksu_stub_page = NULL;
            mutex_unlock(&ksu_site_lock);
            return -EIO;
        }
    }

    u32 fn0_insn = *(u32 *)current_fn;
    insn_at_patch = fn0_insn;

    /* Advance past BTI/PAC preamble instructions (up to 2) so we don't
     * clobber the BTI landing pad at fn+0.  Indirect calls via the syscall
     * table use BLR; without a valid landing pad at fn+0 the CPU would raise
     * an EL1 BTI violation. */
    int preamble_skip = 0;
    int pac_skip = -1;
    u32 insn_at_pac = 0;

    while (preamble_skip < 2 && ksu_insn_is_bti_landing_pad(insn_at_patch)) {
        if (ksu_insn_is_pac_signing(insn_at_patch)) {
            pac_skip = preamble_skip;
            insn_at_pac = insn_at_patch;
        }
        preamble_skip++;
        insn_at_patch = *(u32 *)((u8 *)current_fn + preamble_skip * 4);
    }
    void *patch_addr = (u8 *)current_fn + preamble_skip * 4;
    void *stub_resume = (u8 *)current_fn + (preamble_skip + 1) * 4;

    if (ksu_insn_is_pc_relative(insn_at_patch)) {
        mutex_unlock(&ksu_site_lock);
        pr_err("ksu: %pS: insn at +%d is PC-relative, cannot install\n", current_fn, preamble_skip * 4);
        return -EINVAL;
    }

    /*
     * A PAC signing instruction anywhere in the skipped preamble cannot be
     * left in place: it would sign LR before the branch to new_fn, and if
     * new_fn also has PACXSP at its entry, LR gets double-signed and AUTXSP
     * at new_fn's epilogue fails (FPAC panic).  Replace PAC at fn+0 with
     * BTI C to preserve the landing pad; replace PAC after a BTI with NOP.
     * The call-through stub executes the saved PAC instruction instead.
     */

    branch_b = ksu_encode_b(patch_addr, new_fn);
    if (!branch_b) {
        mutex_unlock(&ksu_site_lock);
        pr_err("ksu: %pS: branch to %pS out of ±128MB range\n", patch_addr, new_fn);
        return -ERANGE;
    }

    stub_idx = ksu_alloc_stub_idx();
    if (stub_idx < 0) {
        mutex_unlock(&ksu_site_lock);
        pr_err("ksu: stub page full\n");
        return -ENOMEM;
    }
    stub = ksu_stub_page + stub_idx * KSU_STUB_SIZE;

    u32 stub_landing_pad = insn_at_pac ? insn_at_pac : 0xD503245F;
    u32 b_resume = ksu_encode_b(stub + 12, stub_resume);
    if (!b_resume) {
        ksu_release_stub_idx(stub_idx);
        mutex_unlock(&ksu_site_lock);
        pr_err("ksu: stub → %pS resume branch out of range\n", current_fn);
        return -ERANGE;
    }

    /* Stub page is RO+X; write each word via fixmap (same path as kprobes).
     * KCFI hash is copied from current_fn-4 so indirect callers pass the check.
     * Stub is not yet reachable, so these writes don't need to be atomic with
     * the live-function patch below. */
    aarch64_insn_write((u8 *)stub + 0, *(u32 *)((u8 *)current_fn - 4));
    aarch64_insn_write((u8 *)stub + 4, stub_landing_pad);
    aarch64_insn_write((u8 *)stub + 8, insn_at_patch);
    aarch64_insn_write((u8 *)stub + 12, b_resume);

    /* aarch64_insn_write() flushes the icache for each word; read the stub
     * back before publishing it so a failed write cannot leave a reachable
     * half-written call-through. */
    if (*(u32 *)((u8 *)stub + 4) != stub_landing_pad || *(u32 *)((u8 *)stub + 8) != insn_at_patch ||
        *(u32 *)((u8 *)stub + 12) != b_resume) {
        ksu_release_stub_idx(stub_idx);
        mutex_unlock(&ksu_site_lock);
        pr_err("ksu: stub readback mismatch for %pS\n", current_fn);
        return -EIO;
    }

    /* Commit the PAC replacement and fn+preamble_skip (B new_fn) in a
     * single stop_machine so no CPU ever sees a partial state. */
    if (insn_at_pac) {
        u32 pac_replacement = pac_skip == 0 ? 0xD503245F : 0xD503201F;
        void *addrs[2] = { (u8 *)current_fn + pac_skip * 4, patch_addr };
        u32 insns[2] = { pac_replacement, branch_b };
        ret = aarch64_insn_patch_text(addrs, insns, 2);
    } else {
        ret = aarch64_insn_patch_text(&patch_addr, &branch_b, 1);
    }
    if (ret) {
        ksu_release_stub_idx(stub_idx);
        mutex_unlock(&ksu_site_lock);
        return ret;
    }

    /*
     * Pin the module while a branch site points into its text.  The
     * reference is dropped only after a successful restore, so a failed
     * restore can never leave a live branch into freed module text;
     * instead the module simply stays loaded.  THIS_MODULE is NULL for
     * built-in builds, where both calls are no-ops.
     */
    __module_get(THIS_MODULE);
    ksu_sites[ksu_site_count++] = (struct ksu_branch_site){
        .fn_addr = current_fn,
        .jt_addr = jt_addr,
        .hook_fn = new_fn,
        .refcount = 1,
        .insn_at_patch = insn_at_patch,
        .insn_at_pac = insn_at_pac,
        .stub_idx = stub_idx,
        .preamble_skip = preamble_skip,
        .pac_skip = pac_skip,
    };
    pr_info("ksu: branch site installed: %pS → %pS (stub[%d])\n", current_fn, new_fn, stub_idx);

    mutex_unlock(&ksu_site_lock);
    return 0;
}

/*
 * Restore every installed site and return how many could not be
 * restored.  The header declares ksu_rkp_branch_exit() as void, so the
 * count is reported through this helper for the in-file caller that
 * decides whether the RKP static key may be turned off.
 */
static int ksu_rkp_branch_exit_count(void)
{
    int remaining;

    mutex_lock(&ksu_site_lock);
    /* Restore every site we can; a single failure must not leave the
     * remaining hooks installed.  Failed sites stay in the table and
     * keep their module reference, so the module cannot be unloaded
     * while a branch still targets its text. */
    for (int i = ksu_site_count - 1; i >= 0; i--) {
        struct ksu_branch_site *site = &ksu_sites[i];
        int ret = ksu_restore_site(site);

        if (ret) {
            pr_err("ksu: branch site restore failed at %pS: %d; keeping stub page\n", site->fn_addr, ret);
            continue;
        }
        ksu_release_stub_idx(site->stub_idx);
        ksu_sites[i] = ksu_sites[ksu_site_count - 1];
        ksu_site_count--;
        module_put(THIS_MODULE);
    }

    /*
     * Deliberately leak the stub page: a thread may still be executing
     * through a call-through stub, and freeing the page would turn that
     * into execution of freed memory.  One page per module load is the
     * safer trade.
     */
    remaining = ksu_site_count;
    mutex_unlock(&ksu_site_lock);
    return remaining;
}

void ksu_rkp_branch_exit(void)
{
    ksu_rkp_branch_exit_count();
}

void *ksu_rkp_get_stub(void *fn)
{
    struct ksu_branch_site *site;
    void *result = NULL;

    mutex_lock(&ksu_site_lock);
    site = ksu_find_site(fn);
    if (site && ksu_stub_page)
        result = ksu_stub_page + site->stub_idx * KSU_STUB_SIZE + 4;
    mutex_unlock(&ksu_site_lock);
    return result;
}

void rkp_jb_exit(void)
{
    /*
     * Only turn the static key off once every site is restored.  A
     * site that failed to restore still branches into module text, so
     * the RKP-aware paths must stay enabled for it.
     */
    if (!ksu_rkp_branch_exit_count())
        static_branch_disable(&ksu_rkp_key);
    else
        pr_err("ksu: RKP branch sites remain installed; keeping RKP key enabled\n");
}

#else /* !__aarch64__ */

void rkp_jb_exit(void)
{
    static_branch_disable(&ksu_rkp_key);
}

int ksu_rkp_branch_patch(void *dst, void *src)
{
    return -ENOSYS;
}
void *ksu_rkp_get_stub(void *fn)
{
    return NULL;
}

#endif /* __aarch64__ */
