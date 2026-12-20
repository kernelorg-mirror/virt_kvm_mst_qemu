/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * MIPS Virtualization (VZ) module support for TCG.
 *
 * Implements the root/guest context switch, the guest CP0 bank accessed
 * by mfgc0/mtgc0, the guest TLB accessed by the tlbg* operations, and the
 * routing of hypervisor exceptions from guest mode to the root context.
 *
 * The design is documented in kvm-tcg.md at the top of the worktree: the
 * guest-context subset of CPUMIPSState is swapped between env and a
 * shadow bank on every root<->guest transition ("software world switch"),
 * so the existing CP0 access translation, TLB operations and exception
 * delivery code all operate on the guest context unchanged while
 * env->vz.guest_mode is set.
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "internal.h"
#include "exec/cputlb.h"
#include "system/physmem.h"
#include "qemu/main-loop.h"
#include "exec/page-protection.h"
#include "qemu/log.h"
#include "exec/helper-proto.h"
#include "hw/core/cpu.h"
#include "tcg/tcg-internal.h"

static void vz_shadow_save(MIPSVZShadow *dst, const CPUMIPSState *env)
{
#define MIPSVZ_SAVE(f, t)  dst->f = env->f;
    MIPS_VZ_CP0_SWAPPED(MIPSVZ_SAVE)
#undef MIPSVZ_SAVE
    memcpy(dst->CP0_KScratch, env->CP0_KScratch,
           sizeof(dst->CP0_KScratch));
    dst->CP0_UserLocal = env->active_tc.CP0_UserLocal;
}

static void vz_shadow_load(CPUMIPSState *env, const MIPSVZShadow *src)
{
#define MIPSVZ_LOAD(f, t)  env->f = src->f;
    MIPS_VZ_CP0_SWAPPED(MIPSVZ_LOAD)
#undef MIPSVZ_LOAD
    memcpy(env->CP0_KScratch, src->CP0_KScratch,
           sizeof(env->CP0_KScratch));
    env->active_tc.CP0_UserLocal = src->CP0_UserLocal;
}

/*
 * Hard guest timer (GuestCtl0.GT): the guest CP0_Count/CP0_Compare bank
 * lives in guest_ctx and is driven by a dedicated QEMU timer, mirroring
 * how the root context's timer is driven by env->timer.  The live guest
 * count is guest_ctx.CP0_Count plus ticks of the count clock elapsed
 * since guest_count_resume_ns; it advances in both root and guest
 * context, like hardware with a full-width GTOffset.  Writing Compare
 * clears the pending guest timer interrupt, per architecture.
 */

static bool vz_guest_cause_dc(CPUMIPSState *env)
{
    int32_t cause = env->vz.guest_mode ? env->CP0_Cause
                                       : env->vz.guest_ctx.CP0_Cause;
    return cause & (1 << CP0Ca_DC);
}

/*
 * The count base (guest_ctx.CP0_Count) is relative to
 * guest_count_resume_ns.  vz_init_cpu runs at CPU realize time, when the
 * virtual clock still reads zero, so 0 means "not yet initialized" and
 * must be set lazily at the first real use.
 */
static int64_t vz_guest_ensure_resume(CPUMIPSState *env, int64_t now_ns)
{
    if (!env->vz.guest_count_resume_ns) {
        env->vz.guest_count_resume_ns = now_ns;
    }
    return env->vz.guest_count_resume_ns;
}

static uint32_t vz_guest_count_val(CPUMIPSState *env, int64_t now_ns)
{
    MIPSCPU *cpu = env_archcpu(env);
    int64_t resume_ns = vz_guest_ensure_resume(env, now_ns);

    return env->vz.guest_ctx.CP0_Count +
        (uint32_t)clock_ns_to_ticks(cpu->count_clock, now_ns - resume_ns);
}

static void vz_guest_timer_expire(CPUMIPSState *env)
{
    /*
     * Surface Cause.TI on the Cause.IP line given by IntCtl.IPTI at
     * the source, so that the standard pending check (and the wake-up
     * check of a vCPU halted by guest wait) sees it; the guest acks
     * both with a CP0_Compare write.
     */
    if (env->vz.guest_mode) {
        env->CP0_Cause |= (1 << CP0Ca_TI) |
                          (1 << (CP0Ca_IP + vz_guest_timer_ip(env)));
        /* env holds the guest context: assert TI and re-evaluate.  This
         * can run from a TCG helper on the vCPU thread, which does not
         * hold the BQL (unlike the timer callback). */
        bool locked = bql_locked();

        if (!locked) {
            bql_lock();
        }
        cpu_interrupt(env_cpu(env), CPU_INTERRUPT_HARD);
        if (!locked) {
            bql_unlock();
        }
    } else {
        /* Root context is executing: TI pends in the guest bank and is
         * delivered at the next guest entry. */
        env->vz.guest_ctx.CP0_Cause |= (1 << CP0Ca_TI) |
            (1 << (CP0Ca_IP + vz_guest_timer_ip(env)));
    }
}

static void vz_guest_timer_cb(void *opaque)
{
    vz_guest_timer_expire(opaque);
}

static void vz_guest_timer_arm(CPUMIPSState *env)
{
    MIPSCPU *cpu = env_archcpu(env);
    int64_t now_ns;
    uint32_t wait;

    if (!env->vz.guest_timer) {
        return;
    }
    if (vz_guest_cause_dc(env)) {
        timer_del(env->vz.guest_timer);
        return;
    }
    now_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    wait = env->vz.guest_ctx.CP0_Compare - vz_guest_count_val(env, now_ns);
    /* Clamp interval to overflow if the count has not progressed. */
    if (!wait) {
        wait = UINT32_MAX;
    }
    timer_mod(env->vz.guest_timer,
              now_ns + clock_ticks_to_ns(cpu->count_clock, wait));
}

uint32_t vz_guest_read_count(CPUMIPSState *env)
{
    int64_t now_ns;

    if (!env->vz.guest_timer) {
        /* vz_init_cpu has not run (no guest entry yet). */
        return env->vz.guest_ctx.CP0_Count;
    }
    if (vz_guest_cause_dc(env)) {
        return env->vz.guest_ctx.CP0_Count;
    }
    now_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    if (env->vz.guest_timer
        && timer_pending(env->vz.guest_timer)
        && timer_expired(env->vz.guest_timer, now_ns)) {
        vz_guest_timer_expire(env);
    }
    return vz_guest_count_val(env, now_ns);
}

void vz_guest_write_count(CPUMIPSState *env, uint32_t count)
{
    MIPSCPU *cpu = env_archcpu(env);
    int64_t now_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    if (!env->vz.guest_count_resume_ns) {
        env->vz.guest_count_resume_ns = now_ns;
    }
    if (vz_guest_cause_dc(env)) {
        env->vz.guest_ctx.CP0_Count = count;
        return;
    }
    /* Rebase so the live count equals the value written. */
    env->vz.guest_ctx.CP0_Count = count -
        (uint32_t)clock_ns_to_ticks(cpu->count_clock,
                                    now_ns - env->vz.guest_count_resume_ns);
    vz_guest_timer_arm(env);
}

/*
 * The guest timer interrupt (Cause.TI) is routed to the CPU interrupt
 * line given by the guest IntCtl.IPTI field, exactly like the root
 * timer's routing in cpu_mips_timer_expire.
 */
unsigned vz_guest_timer_ip(CPUMIPSState *env)
{
    int32_t intctl = env->vz.guest_mode ? env->CP0_IntCtl
                                        : env->vz.guest_ctx.CP0_IntCtl;
    unsigned ipti = intctl >> CP0IntCtl_IPTI;

    return ipti & 7;
}

void vz_guest_write_compare(CPUMIPSState *env, uint32_t compare)
{
    uint32_t clr = (1 << CP0Ca_TI) | (1 << (CP0Ca_IP + vz_guest_timer_ip(env)));

    env->vz.guest_ctx.CP0_Compare = compare;
    /*
     * A write to CP0_Compare clears the pending timer interrupt, which
     * appears as Cause.TI and on the Cause.IP line given by
     * IntCtl.IPTI; clear both.
     */
    if (env->vz.guest_mode) {
        env->CP0_Cause &= ~clr;
    } else {
        env->vz.guest_ctx.CP0_Cause &= ~clr;
    }
    vz_guest_timer_arm(env);
}

void vz_init_cpu(MIPSCPU *cpu)
{
    CPUMIPSState *env = &cpu->env;

    if (!env->vz.enabled) {
        return;
    }
    if (env->vz.guest_tlb) {
        return;
    }
    env->vz.guest_tlb = g_new0(CPUMIPSTLBContext, 1);
    env->vz.guest_timer =
        timer_new_ns(QEMU_CLOCK_VIRTUAL, vz_guest_timer_cb, env);
    env->vz.guest_count_resume_ns =
        qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    /* Same MMU type as the root context (only r4k is supported with VZ). */
    env->vz.guest_tlb->nb_tlb = env->tlb->nb_tlb;
    env->vz.guest_tlb->tlb_in_use = env->tlb->nb_tlb;
    env->vz.guest_tlb->map_address = env->tlb->map_address;
    env->vz.guest_tlb->helper_tlbwi = env->tlb->helper_tlbwi;
    env->vz.guest_tlb->helper_tlbwr = env->tlb->helper_tlbwr;
    env->vz.guest_tlb->helper_tlbp = env->tlb->helper_tlbp;
    env->vz.guest_tlb->helper_tlbr = env->tlb->helper_tlbr;
    env->vz.guest_tlb->helper_tlbinv = env->tlb->helper_tlbinv;
    env->vz.guest_tlb->helper_tlbinvf = env->tlb->helper_tlbinvf;
}

static void vz_flush(CPUMIPSState *env)
{
    tlb_flush(env_cpu(env));
}

void vz_enter_guest_mode(CPUMIPSState *env)
{
    uint32_t root_hflags = env->hflags;


    g_assert(!env->vz.guest_mode);

    vz_init_cpu(env_archcpu(env));

    /* Save the root context and load the guest context into env. */
    vz_shadow_save(&env->vz.root_ctx, env);
    vz_shadow_load(env, &env->vz.guest_ctx);

    env->vz.root_tlb = env->tlb;
    env->tlb = env->vz.guest_tlb;

    env->vz.root_hflags = root_hflags;
    env->vz.guest_mode = true;
    compute_hflags(env);
    env->hflags |= MIPS_HFLAG_GM;

    /* Re-arm the guest timer in case the root context changed the guest
     * Count/Compare bank via mtgc0 since the last exit. */
    vz_guest_timer_arm(env);

    vz_flush(env);
}

void vz_exit_to_root(CPUMIPSState *env)
{
    uint32_t guest_bmask;

    g_assert(env->vz.guest_mode);

    guest_bmask = env->hflags & MIPS_HFLAG_BMASK;

    /* Save the guest context and restore the root context. */
    vz_shadow_save(&env->vz.guest_ctx, env);
    vz_shadow_load(env, &env->vz.root_ctx);

    env->tlb = env->vz.root_tlb;
    env->vz.root_tlb = NULL;

    env->vz.guest_mode = false;
    env->hflags = (env->vz.root_hflags & ~MIPS_HFLAG_BMASK) | guest_bmask;

    vz_flush(env);
}

/*
 * Should the exception being delivered trap to the root context instead
 * of the guest's own exception vectors?  Called from mips_cpu_do_interrupt
 * while still in the guest context.
 *
 * Guest-internal exceptions (TLB refill, guest syscalls, guest RI, ...)
 * vector to the guest's own handlers.  Only hypervisor-exception
 * conditions exit to root:
 *  - EXCP_VZ_GE: GPSI/GSFC/hypercall intercepts (GuestCtl0.GExcCode
 *    already set by the raising helper).
 *  - EXCP_TLBL/TLBS/MOD raised from the two-stage translation path
 *    (stage-2 fault; vz.s2_gva_set).
 *  - EXCP_EXT_INTERRUPT when a root context interrupt is pending.
 */
bool vz_exception_exits_to_root(CPUMIPSState *env, int exception_index)
{
    switch (exception_index) {
    case EXCP_VZ_GE:
        return true;
    case EXCP_CpU: {
        unsigned ce = env->CP0_Cause >> CP0Ca_CE;

        /*
         * Coprocessor unusable in guest mode: if the guest's own
         * Status.CU bit for the coprocessor is set, the exception was
         * caused by the root context gate (root CU1 clear; the L1
         * kernel owns the FPU and enables it when it loads the guest
         * FPU state), so it exits to root.  Otherwise it is the
         * guest's own (lazy) coprocessor state to manage and vectors
         * to the guest's handler.
         */
        if ((ce & 3) == 1) {
            return env->CP0_Status & (1 << CP0St_CU1);
        }
        return false;
    }
    case EXCP_TLBL:
    case EXCP_TLBS:
    case EXCP_LTLBL:
        return env->vz.s2_gva_set;
    case EXCP_EXT_INTERRUPT:
        /* Handled by the interrupt routing in mips_cpu_exec_interrupt;
         * reaching do_interrupt in guest mode means the interrupt is
         * to be delivered inside the guest. */
        return false;
    default:
        return false;
    }
}

void vz_raise_ge(CPUMIPSState *env, int gexc)
{
    env->CP0_GuestCtl0 = (env->CP0_GuestCtl0 & ~MIPS_GCTL0_GEXC) |
                         ((target_ulong)gexc << MIPS_GCTL0_GEXC_SHIFT);
    do_raise_exception(env, EXCP_VZ_GE, 0);
}

/*
 * Root-context interrupt pending while executing in the guest context:
 * mirrors cpu_mips_hw_interrupts_{enabled,pending} on the root shadow
 * bank.  Hardware interrupts (device IRQ lines, the root timer) are
 * redirected there while the guest runs; a pending+enabled root
 * interrupt exits to the root context.
 *
 * The guest timer interrupt is separate: the hard guest timer (and, in
 * software timer mode, the L1 kernel via mtgc0) raises guest Cause.TI,
 * which hardware routes to the CPU interrupt line given by
 * IntCtl.IPTI.  mips_cpu_exec_interrupt surfaces it as the
 * corresponding Cause.IP line before the standard pending check, so
 * cpu_mips_hw_interrupts_pending sees it.
 */
bool vz_root_irq_pending(CPUMIPSState *env)
{
    const MIPSVZShadow *r = &env->vz.root_ctx;
    int32_t pending = r->CP0_Cause & CP0Ca_IP_mask;
    int32_t status = r->CP0_Status & CP0Ca_IP_mask;

    if (!(r->CP0_Status & (1 << CP0St_IE)) ||
        (r->CP0_Status & ((1 << CP0St_EXL) | (1 << CP0St_ERL)))) {
        return false;
    }
    if (env->CP0_Config3 & (1 << CP0C3_VEIC)) {
        return pending > status;
    }
    return pending & status;
}

/*
 * Stage-2 (GPA -> HPA) translation: walk the L1 kernel's gpa_mm page
 * tables.  The tree geometry matches the L1 kernel build (MIPS64,
 * 16 KiB pages, 3 levels: PGDIR_SHIFT 36, PMD_SHIFT 25), and the PTE
 * format is the kernel's software PTE layout for r4k MMUs with RIXI:
 *
 *   bit 0  _PAGE_PRESENT
 *   bit 1  _PAGE_WRITE
 *   bit 3  _PAGE_MODIFIED (dirty; __WRITEABLE)
 *   bit 5  _PAGE_NO_EXEC (NX)
 *   bit 6  _PAGE_NO_READ
 *   bit 8  _PAGE_VALID (__READABLE)
 *   bit 9  _PAGE_DIRTY (hardware dirty; __WRITEABLE)
 *   PFN at bit 15 (PFN_PTE_SHIFT)
 *
 * The root of the walk is CP0_PWBase, which the L1 world switch loads
 * with gpa_mm->pgd (a CKSEG0 kernel virtual address) right before every
 * guest entry; convert it to physical like the kernel's own
 * tlbmiss_handler_setup_pgd does.
 *
 * Returns TLBRET_MATCH on success (with the composed protection in
 * *prot, intersected with the stage-1 protection), or
 * TLBRET_NOMATCH / TLBRET_DIRTY / TLBRET_BADADDR for a stage-2 fault.
 */
int vz_stage2_translate(CPUMIPSState *env, hwaddr gpa, int *prot,
                        hwaddr *physical, MMUAccessType access_type)
{
    /*
     * On success the composed protection (stage-1 prot intersected with
     * the stage-2 permissions) is written back through @prot.
     */
    target_ulong root = env->CP0_PWBase;
    uint64_t pmd_entry, pte;
    hwaddr pgd_pa, pmd_pa, pte_pa;
    int idx;

    /*
     * The L1 kernel installs gpa_mm->pgd (a kernel virtual address):
     * either an XKPHYS direct-map address (MIPS64), a CKSEG0/CKSEG1
     * compat address, or already physical.  Intermediate entries hold
     * kernel virtual pointers to the next level table; only the final
     * PTE is pfn-encoded (pfn << 15 | flags).
     */
/*
 * Translate a kernel virtual address from the L1 kernel's gpa_mm page
 * tables into a physical address.
 */
#define MIPS_VZ_VA_TO_PA(va)                                                  \
    ((((uint64_t)(va) >> 62) == 2) ? ((va) & env->PAMask) :                   \
     (((uint64_t)(va) >> 32) == 0xffffffff ? ((va) & 0x1fffffff) : (va)))

    pgd_pa = MIPS_VZ_VA_TO_PA(root);
    if (!pgd_pa || pgd_pa >= 0x20000000) {
        return TLBRET_NOMATCH;
    }

    /* Level 1: pgd -> pmd table (kernel virtual pointer) */
    idx = (gpa >> 36) & 2047;
    physical_memory_read(pgd_pa + idx * 8, &pmd_entry, 8);
    pmd_entry = le64_to_cpu(pmd_entry);
    if (!pmd_entry) {
        return TLBRET_NOMATCH;
    }
    pmd_pa = MIPS_VZ_VA_TO_PA(pmd_entry);

    /* Level 2: pmd -> pte table (kernel virtual pointer) */
    idx = (gpa >> 25) & 2047;
    physical_memory_read(pmd_pa + idx * 8, &pmd_entry, 8);
    pmd_entry = le64_to_cpu(pmd_entry);
    if (!pmd_entry) {
        return TLBRET_NOMATCH;
    }
    pte_pa = MIPS_VZ_VA_TO_PA(pmd_entry);

    /* Level 3: pte (pfn-encoded) */
    idx = (gpa >> 14) & 2047;  /* PTRS_PER_PTE = 2048 for 16K pages */
    physical_memory_read(pte_pa + idx * 8, &pte, 8);
    pte = le64_to_cpu(pte);

    if (!(pte & 1)) { /* _PAGE_PRESENT */
        return TLBRET_NOMATCH;
    }
    if (!(pte & (1 << 8))) { /* _PAGE_VALID */
        return TLBRET_NOMATCH;
    }

    if (access_type == MMU_DATA_STORE &&
        (pte & (1 << 1)) && !(pte & (1 << 9))) {
        /* _PAGE_WRITE but clean _PAGE_DIRTY: mod fault */
        return TLBRET_DIRTY;
    }
    if ((access_type == MMU_DATA_STORE) && !(pte & (1 << 1))) {
        return TLBRET_NOMATCH; /* _PAGE_WRITE */
    }
    if ((access_type == MMU_INST_FETCH) && (pte & (1 << 5))) {
        return TLBRET_NOMATCH; /* _PAGE_NO_EXEC */
    }
    if ((access_type == MMU_DATA_LOAD) && (pte & (1 << 6))) {
        return TLBRET_NOMATCH; /* _PAGE_NO_READ */
    }

    /*
     * Compose: the softmmu entry is used for every access type, so the
     * cached protection must be the intersection of stage 1 and the
     * stage-2 permissions.
     */
    {
        int s2prot = 0;

        if (!(pte & (1 << 6))) {              /* !_PAGE_NO_READ */
            s2prot |= PAGE_READ;
        }
        if ((pte & (1 << 1)) && (pte & (1 << 9))) { /* WRITE && DIRTY */
            s2prot |= PAGE_WRITE;
        }
        if (!(pte & (1 << 5))) {              /* !_PAGE_NO_EXEC */
            s2prot |= PAGE_EXEC;
        }
        *prot &= s2prot;
    }

    /*
     * The stage-2 PTE maps a 16 KiB page (the L1 kernel's PAGE_SIZE);
     * preserve the offset within it so the 4 KiB softmmu entry QEMU
     * installs points at the accessed slice.
     */
    *physical = ((pte >> 15) << 14) | (gpa & 0x3fff);
    return TLBRET_MATCH;
#undef MIPS_VZ_VA_TO_PA
}

/*
 * Root-context access to the guest CP0 bank (mfgc0/dmfgc0/mtgc0/dmtgc0).
 * Registers the L1 kernel actually saves/restores are implemented;
 * accesses to registers outside that set are logged and return zero /
 * are dropped, matching "unsupported" hardware behaviour closely enough
 * for a well-behaved L1 kernel (which never touches them).
 */
target_ulong vz_mfgc0_read(CPUMIPSState *env, uint32_t reg, uint32_t sel)
{
    const MIPSVZShadow *g = &env->vz.guest_ctx;

    switch (reg) {
    case 0: /* Index */
        if (sel == 0) {
            return g->CP0_Index;
        }
        break;
    case 2: /* EntryLo0 */
        if (sel == 0) {
            return g->CP0_EntryLo0;
        }
        break;
    case 3: /* EntryLo1 */
        if (sel == 0) {
            return g->CP0_EntryLo1;
        }
        break;
    case 4: /* Context, sel 2 = UserLocal */
        if (sel == 0) {
            return g->CP0_Context;
        }
        if (sel == 2) {
            return g->CP0_UserLocal;
        }
        break;
    case 5: /* PageMask, sel 1 = PageGrain */
        if (sel == 0) {
            return g->CP0_PageMask;
        }
        if (sel == 1) {
            return g->CP0_PageGrain;
        }
        break;
    case 6: /* Wired */
        if (sel == 0) {
            return g->CP0_Wired;
        }
        break;
    case 7: /* HWREna */
        if (sel == 0) {
            return g->CP0_HWREna;
        }
        break;
    case 8: /* BadVAddr */
        if (sel == 0) {
            return g->CP0_BadVAddr;
        }
        if (sel == 1) { /* BadInstr */
            return g->CP0_BadInstr;
        }
        break;
    case 9: /* Count: live value of the hard guest timer */
        if (sel == 0) {
            return vz_guest_read_count(env);
        }
        break;
    case 10: /* EntryHi (GuestCtl1/2 are root context) */
        if (sel == 0) {
            return g->CP0_EntryHi;
        }
        break;
    case 11: /* Compare */
        if (sel == 0) {
            return g->CP0_Compare;
        }
        break;
    case 12: /* Status/IntCtl/SRSCtl/SRSMap */
        if (sel == 0) {
            return g->CP0_Status;
        }
        if (sel == 1) {
            return g->CP0_IntCtl;
        }
        if (sel == 2) {
            return g->CP0_SRSCtl;
        }
        if (sel == 3) {
            return g->CP0_SRSMap;
        }
        break;
    case 13: /* Cause */
        if (sel == 0) {
            return g->CP0_Cause;
        }
        break;
    case 14: /* EPC */
        if (sel == 0) {
            return g->CP0_EPC;
        }
        break;
    case 15: /* PRId/EBase */
        if (sel == 0) {
            return g->CP0_PRid;
        }
        if (sel == 1) {
            return g->CP0_EBase;
        }
        break;
    case 16: /* Config */
        switch (sel) {
        case 0:
            return g->CP0_Config0;
        case 1:
            return g->CP0_Config1;
        case 2:
            return g->CP0_Config2;
        case 3:
            return g->CP0_Config3;
        case 4:
            return g->CP0_Config4;
        case 5:
            return g->CP0_Config5;
        case 6:
            return g->CP0_Config6;
        case 7:
            return g->CP0_Config7;
        }
        break;
    case 17: /* LLAddr */
        if (sel == 0) {
            return g->CP0_LLAddr;
        }
        break;
    case 20: /* XContext */
        if (sel == 0) {
            return g->CP0_XContext;
        }
        break;
    case 30: /* ErrorEPC */
        if (sel == 0) {
            return g->CP0_ErrorEPC;
        }
        break;
    case 31: /* KScratch, sel 2..7 */
        if (sel >= 2 && sel < 2 + MIPS_KSCRATCH_NUM) {
            return g->CP0_KScratch[sel - 2];
        }
        break;
    }

    qemu_log_mask(LOG_GUEST_ERROR,
                  "%s: unsupported guest CP0 read reg=%u sel=%u\n",
                  __func__, reg, sel);
    return 0;
}

void vz_mtgc0_write(CPUMIPSState *env, uint32_t reg, uint32_t sel,
                    target_ulong val)
{
    MIPSVZShadow *g = &env->vz.guest_ctx;
    CPUState *cs = env_cpu(env);

    if (reg == 13 && sel == 0 && (val & (1 << CP0Ca_TI))) {
        /*
         * The L1 kernel injects the guest timer interrupt as Cause.TI;
         * surface it on the Cause.IP line given by IntCtl.IPTI, like
         * hardware routing, so the standard pending and wake-up checks
         * see it (the guest acks both with a CP0_Compare write).
         */
        val |= 1 << (CP0Ca_IP + vz_guest_timer_ip(env));
    }
    switch (reg) {
    case 0:
        if (sel == 0) {
            g->CP0_Index = val;
        }
        return;
    case 2:
        if (sel == 0) {
            g->CP0_EntryLo0 = val;
        }
        return;
    case 3:
        if (sel == 0) {
            g->CP0_EntryLo1 = val;
        }
        return;
    case 4:
        if (sel == 0) {
            g->CP0_Context = val;
        } else if (sel == 2) {
            g->CP0_UserLocal = val;
        }
        return;
    case 5:
        if (sel == 0) {
            g->CP0_PageMask = val;
        } else if (sel == 1) {
            g->CP0_PageGrain = val;
        }
        return;
    case 6:
        if (sel == 0) {
            g->CP0_Wired = val;
        }
        return;
    case 7:
        if (sel == 0) {
            g->CP0_HWREna = val;
        }
        return;
    case 8:
        if (sel == 0) {
            g->CP0_BadVAddr = val;
        }
        return;
    case 9:
        if (sel == 0) {
            vz_guest_write_count(env, (uint32_t)val);
        }
        return;
    case 10:
        if (sel == 0) {
            g->CP0_EntryHi = val;
        }
        return;
    case 11:
        if (sel == 0) {
            vz_guest_write_compare(env, (uint32_t)val);
        }
        return;
    case 12:
        if (sel == 0) {
            g->CP0_Status = val;
        } else if (sel == 1) {
            g->CP0_IntCtl = val;
        } else if (sel == 2) {
            g->CP0_SRSCtl = val;
        } else if (sel == 3) {
            g->CP0_SRSMap = val;
        }
        return;
    case 13:
        if (sel == 0) {
            g->CP0_Cause = val;
            /*
             * The L1 kernel injects guest interrupts by setting guest
             * Cause.IP bits; ask the cpu loop to re-check for delivery.
             */
            if (val & CP0Ca_IP_mask) {
                bql_lock();
                cpu_interrupt(cs, CPU_INTERRUPT_HARD);
                bql_unlock();
            }
        }
        return;
    case 14:
        if (sel == 0) {
            g->CP0_EPC = val;
        }
        return;
    case 15:
        if (sel == 1) {
        }
        return;
    case 16:
        switch (sel) {
        case 0:
            g->CP0_Config0 = val;
            return;
        case 1:
            g->CP0_Config1 = val;
            /* The L1 kernel resizes the guest VTLB through here. */
            if (env->vz.guest_tlb) {
                uint32_t size = ((val >> CP0C1_MMU) & 0x3f) + 1;

                if (size <= MIPS_TLB_MAX) {
                    env->vz.guest_tlb->nb_tlb = size;
                    env->vz.guest_tlb->tlb_in_use = size;
                }
            }
            return;
        case 2:
            g->CP0_Config2 = val;
            return;
        case 3:
            g->CP0_Config3 = val;
            return;
        case 4:
            g->CP0_Config4 = val;
            return;
        case 5:
            g->CP0_Config5 = val;
            return;
        case 6:
            g->CP0_Config6 = val;
            return;
        case 7:
            g->CP0_Config7 = val;
            return;
        }
        break;
    case 17:
        if (sel == 0) {
            g->CP0_LLAddr = val;
        }
        return;
    case 20:
        if (sel == 0) {
            g->CP0_XContext = val;
        }
        return;
    case 30:
        if (sel == 0) {
            g->CP0_ErrorEPC = val;
        }
        return;
    case 31:
        if (sel >= 2 && sel < 2 + MIPS_KSCRATCH_NUM) {
            g->CP0_KScratch[sel - 2] = val;
        }
        return;
    }

    qemu_log_mask(LOG_GUEST_ERROR,
                  "%s: unsupported guest CP0 write reg=%u sel=%u\n",
                  __func__, reg, sel);
}

/*
 * Root-context guest TLB operations (tlbgp/tlbgr/tlbgwi/tlbgwr/tlbginv).
 * These use the guest TLB together with the guest bank of the CP0
 * registers involved (Index/EntryHi/EntryLo/PageMask), like the
 * corresponding root operations.  Adopt the guest view of those
 * registers and the guest TLB around the existing r4k helpers.
 */
static void vz_guest_tlb_op(CPUMIPSState *env, int which)
{
    CPUMIPSTLBContext *tlb = env->tlb;
    MIPSVZShadow *g = &env->vz.guest_ctx;
    int32_t index = env->CP0_Index;
    target_ulong entryhi = env->CP0_EntryHi;
    uint64_t entrylo0 = env->CP0_EntryLo0, entrylo1 = env->CP0_EntryLo1;
    int32_t pagemask = env->CP0_PageMask;

    env->CP0_Index = g->CP0_Index;
    env->CP0_EntryHi = g->CP0_EntryHi;
    env->CP0_EntryLo0 = g->CP0_EntryLo0;
    env->CP0_EntryLo1 = g->CP0_EntryLo1;
    env->CP0_PageMask = g->CP0_PageMask;

    env->tlb = env->vz.guest_tlb;
    switch (which) {
    case 0:
        env->tlb->helper_tlbwi(env);
        break;
    case 1:
        env->tlb->helper_tlbwr(env);
        break;
    case 2:
        env->tlb->helper_tlbp(env);
        break;
    case 3:
        env->tlb->helper_tlbr(env);
        break;
    case 4:
        if (env->tlb->helper_tlbinv) {
            env->tlb->helper_tlbinv(env);
        }
        break;
    case 5:
        if (env->tlb->helper_tlbinvf) {
            env->tlb->helper_tlbinvf(env);
        }
        break;
    }
    env->tlb = tlb;

    g->CP0_Index = env->CP0_Index;
    g->CP0_EntryHi = env->CP0_EntryHi;
    g->CP0_EntryLo0 = env->CP0_EntryLo0;
    g->CP0_EntryLo1 = env->CP0_EntryLo1;
    g->CP0_PageMask = env->CP0_PageMask;

    env->CP0_Index = index;
    env->CP0_EntryHi = entryhi;
    env->CP0_EntryLo0 = entrylo0;
    env->CP0_EntryLo1 = entrylo1;
    env->CP0_PageMask = pagemask;

    /* Guest TLB contents changed: translations in the guest mmu may be
     * stale, but they are only used while in guest mode where the softmmu
     * is flushed on every mode switch anyway. */
    vz_flush(env);
}

void vz_helper_tlbgp(CPUMIPSState *env)
{
    vz_guest_tlb_op(env, 2);
}

void vz_helper_tlbgr(CPUMIPSState *env)
{
    vz_guest_tlb_op(env, 3);
}

void vz_helper_tlbgwi(CPUMIPSState *env)
{
    vz_guest_tlb_op(env, 0);
}

void vz_helper_tlbgwr(CPUMIPSState *env)
{
    vz_guest_tlb_op(env, 1);
}

void vz_helper_tlbginv(CPUMIPSState *env)
{
    vz_guest_tlb_op(env, 4);
}

void vz_helper_tlbginvf(CPUMIPSState *env)
{
    vz_guest_tlb_op(env, 5);
}

void vz_stage2_flush_all(CPUMIPSState *env)
{
    /* Stage-2 mappings live in L1's gpa_mm page tables, which QEMU does
     * not cache; only the composed softmmu entries need flushing. */
    vz_flush(env);
}

/* TCG helpers */

target_ulong HELPER(vz_mfgc0)(CPUMIPSState *env, uint32_t reg_sel)
{
    return vz_mfgc0_read(env, reg_sel & 0xff, (reg_sel >> 8) & 0xff);
}

/*
 * Guest-mode access to the hard guest timer registers.  With
 * GuestCtl0.GT set these go straight to the guest bank; without GT they
 * trap to root as GPSI and the L1 kernel emulates the timer in software.
 */
target_ulong HELPER(vz_gmfc0_count)(CPUMIPSState *env)
{
    if (!(env->CP0_GuestCtl0 & MIPS_GCTL0_GT)) {
        vz_raise_ge(env, MIPS_GCTL0_GEXC_GPSI);
    }
    return vz_guest_read_count(env);
}

void HELPER(vz_gmtc0_count)(CPUMIPSState *env, target_ulong val)
{
    if (!(env->CP0_GuestCtl0 & MIPS_GCTL0_GT)) {
        vz_raise_ge(env, MIPS_GCTL0_GEXC_GPSI);
    }
    vz_guest_write_count(env, (uint32_t)val);
}

void HELPER(vz_gmtc0_compare)(CPUMIPSState *env, target_ulong val)
{
    if (!(env->CP0_GuestCtl0 & MIPS_GCTL0_GT)) {
        vz_raise_ge(env, MIPS_GCTL0_GEXC_GPSI);
    }
    vz_guest_write_compare(env, (uint32_t)val);
}

void HELPER(vz_mtgc0)(CPUMIPSState *env, uint32_t reg_sel, target_ulong val)
{
    vz_mtgc0_write(env, reg_sel & 0xff, (reg_sel >> 8) & 0xff, val);
}

void HELPER(vz_trap)(CPUMIPSState *env, uint32_t gexc)
{
    vz_raise_ge(env, gexc);
}

void HELPER(vz_tlbgp)(CPUMIPSState *env)
{
    vz_helper_tlbgp(env);
}

void HELPER(vz_tlbgr)(CPUMIPSState *env)
{
    vz_helper_tlbgr(env);
}

void HELPER(vz_tlbgwi)(CPUMIPSState *env)
{
    vz_helper_tlbgwi(env);
}

void HELPER(vz_tlbgwr)(CPUMIPSState *env)
{
    vz_helper_tlbgwr(env);
}

void HELPER(vz_tlbginv)(CPUMIPSState *env)
{
    vz_helper_tlbginv(env);
}

void HELPER(vz_tlbginvf)(CPUMIPSState *env)
{
    vz_helper_tlbginvf(env);
}
