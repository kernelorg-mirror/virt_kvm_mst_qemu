/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * LoongArch CPU parameters for QEMU.
 *
 * Copyright (c) 2025 Loongson Technology Corporation Limited
 */
#include "qemu/osdep.h"
#include "qemu/accel.h"
#include "qemu/error-report.h"
#include "qemu/log.h"
#include "qemu/plugin.h"
#include "accel/tcg/cpu-ldst.h"
#include "accel/tcg/cpu-loop.h"
#include "accel/tcg/cpu-ops.h"
#include "exec/cputlb.h"
#include "system/physmem.h"
#include "exec/translation-block.h"
#include "exec/target_page.h"
#include "tcg/debug-assert.h"
#include "tcg_loongarch.h"
#include "internals.h"
#include "cpu-mmu.h"

void G_NORETURN do_raise_exception(CPULoongArchState *env,
                                   uint32_t exception,
                                   uintptr_t pc)
{
    CPUState *cs = env_cpu(env);

    qemu_log_mask(CPU_LOG_INT, "%s: exception: %d (%s)\n",
                  __func__,
                  exception,
                  loongarch_exception_name(exception));
    cs->exception_index = exception;

    cpu_loop_exit_restore(cs, pc);
}

#ifndef CONFIG_USER_ONLY
/*
 * LVZ: an exception or interrupt taken while the CPU runs in guest
 * mode traps to the root-mode exception entry (root CSR_EENTRY, as
 * installed by L1's world switch) with root CSRs updated; L1's exit
 * handler then emulates or injects it into the guest.  Guest TLB
 * refill exceptions are the exception: they vector to the guest's own
 * TLBRENTRY and stay in guest mode, so they are delivered normally.
 */
static bool lvz_deliver_to_root(CPULoongArchState *env)
{
    uint32_t exc = env_cpu(env)->exception_index;

    if (!cpu_in_guest_mode(env)) {
        return false;
    }
    switch (exc) {
    case EXCCODE_INT: {
        /*
         * A guest-internal interrupt (guest ESTAT pending, injected
         * by L1 through gcsr or KVM_INTERRUPT) vectors to the
         * guest's own EENTRY inside guest mode; only root-pending
         * interrupts exit to L1.
         */
        CPUSysState *root = &env->sys_states[VM_LEVEL0];
        uint32_t rpend = FIELD_EX64(root->CSR_ESTAT, CSR_ESTAT, IS);
        uint32_t rstat = FIELD_EX64(root->CSR_ECFG, CSR_ECFG, LIE);

        return (rpend & rstat) != 0;
    }
    case EXCCODE_PIL:
    case EXCCODE_PIS:
    case EXCCODE_PIF:
    case EXCCODE_PME:
    case EXCCODE_PNR:
    case EXCCODE_PNX:
        /*
         * TLB exceptions belong to the guest: the refill exception
         * is delivered to the guest's refill handler (ISTLBR set
         * by raise_mmu_exception), and a page fault after a failed
         * refill is the guest kernel's own exception.  Only stage-2
         * (GPA->HPA) faults exit to root, so L1 can map the GPA and
         * the guest retries; this holds even from inside the
         * guest's refill handler (env->stage2_exit, see
         * raise_mmu_exception).
         */
        return env->stage2_exit;
    case EXCCODE_GSPR:
    case EXCCODE_HVC:
    case EXCCODE_GCM:
        /* Emulated by L1 (cpucfg, IOCSR, hypercalls, CSR change). */
        return true;
    default:
        /*
         * L1 arms no GCFG trap bits, so every other guest exception
         * (syscall, break, INE, ADE, FPE, ...) is the guest's own:
         * deliver it to the guest's EENTRY handler in guest mode,
         * exactly like hardware.
         */
        return false;
    }
}

static void loongarch_cpu_do_interrupt_root(CPUState *cs)
{
    CPULoongArchState *env = cpu_env(cs);
    CPUSysState *root = &env->sys_states[VM_LEVEL0];
    CPUSysState *guest = &env->sys_states[VM_LEVEL1];
    uint32_t vec_size = FIELD_EX64(root->CSR_ECFG, CSR_ECFG, VS);

    env->stage2_exit = false;

    qemu_log_mask(CPU_LOG_INT,
                  "%s: guest exit: pc " TARGET_FMT_lx
                  " exception %d (%s) BADV " TARGET_FMT_lx "\n",
                  __func__, env->pc, cs->exception_index,
                  loongarch_exception_name(cs->exception_index),
                  guest->CSR_BADV);

    root->CSR_ERA = env->pc;
    root->CSR_BADV = guest->CSR_BADV;
    /*
     * BADI is the faulting guest instruction, fetched through the
     * (non-faulting) stage-2 translation of the guest pc. Only the
     * direct-address case is decoded; mapped-mode pcs read as 0 for
     * now.  The L1 only reads it for instruction emulation, so skip
     * the fetch entirely for interrupt exits - the mapped-mode path
     * is a full two-stage walk per exit, which the L1 timer tick
     * would otherwise pay on every tick.
     */
    root->CSR_BADI = 0;
    if (cs->exception_index != EXCCODE_INT) {
        if (!FIELD_EX64(guest->CSR_CRMD, CSR_CRMD, PG)) {
            uint64_t gpa = env->pc & loongarch_palen_mask(env);
            hwaddr hpa;

            if (loongarch_stage2_gpa_to_hpa(env, gpa, &hpa)) {
                uint32_t insn = 0;

                physical_memory_read(hpa, &insn, 4);
                root->CSR_BADI = le32_to_cpu(insn);
            }
        } else {
            /*
             * Mapped-mode guest pc: translate through stage 1 (DMW or
             * the guest TLB) and stage 2 via the debug translator; a
             * miss leaves BADI as 0.
             */
            TranslateForDebugResult res;

            if (loongarch_cpu_translate_for_debug(env_cpu(env), env->pc,
                                                  &res)) {
                uint32_t insn = 0;

                physical_memory_read(res.physaddr, &insn, 4);
                root->CSR_BADI = le32_to_cpu(insn);
            }
        }
    }

    if (cs->exception_index == EXCCODE_INT) {
        /*
         * Host interrupt exit: ECODE must read 0 so L1's exit path
         * dispatches on ESTAT.IS; its own vectoring never runs.
         */
        root->CSR_ESTAT = FIELD_DP64(root->CSR_ESTAT, CSR_ESTAT, ECODE, 0);
        root->CSR_ESTAT = FIELD_DP64(root->CSR_ESTAT, CSR_ESTAT,
                                      ESUBCODE, 0);
        root->CSR_PRMD = FIELD_DP64(root->CSR_PRMD, CSR_PRMD, PPLV,
                                    FIELD_EX64(root->CSR_CRMD,
                                               CSR_CRMD, PLV));
        root->CSR_PRMD = FIELD_DP64(root->CSR_PRMD, CSR_PRMD, PIE,
                                    FIELD_EX64(root->CSR_CRMD,
                                               CSR_CRMD, IE));
        set_pc(env, root->CSR_EENTRY);
    } else {
        root->CSR_ESTAT = FIELD_DP64(root->CSR_ESTAT, CSR_ESTAT, ECODE,
                                      EXCODE_MCODE(cs->exception_index));
        root->CSR_ESTAT = FIELD_DP64(root->CSR_ESTAT, CSR_ESTAT, ESUBCODE,
                                      EXCODE_SUBCODE(cs->exception_index));
        root->CSR_PRMD = FIELD_DP64(root->CSR_PRMD, CSR_PRMD, PPLV,
                                    FIELD_EX64(root->CSR_CRMD,
                                               CSR_CRMD, PLV));
        root->CSR_PRMD = FIELD_DP64(root->CSR_PRMD, CSR_PRMD, PIE,
                                    FIELD_EX64(root->CSR_CRMD,
                                               CSR_CRMD, IE));
        if (vec_size) {
            vec_size = (1 << vec_size) * 4;
        }
        set_pc(env, root->CSR_EENTRY +
               EXCODE_MCODE(cs->exception_index) * vec_size);
    }

    root->CSR_CRMD = FIELD_DP64(root->CSR_CRMD, CSR_CRMD, PLV, 0);
    root->CSR_CRMD = FIELD_DP64(root->CSR_CRMD, CSR_CRMD, IE, 0);
    root->CSR_GSTAT = FIELD_DP64(root->CSR_GSTAT, CSR_GSTAT, PVM, 0);
    root->CSR_GSTAT = FIELD_DP64(root->CSR_GSTAT, CSR_GSTAT, VM, 0);

    set_sys(env, VM_LEVEL0);
    env->in_stage2_walk = false;
    /*
     * Root and guest translations live in their own mmu_idx values
     * (see HELPER(ertn)), so no flush is needed on the exit side
     * either: root entries never depend on guest state, and the
     * guest's composed entries are invalidated by its own invtlb
     * and by the L1's LVZ invtlb ops.
     */
    cs->exception_index = -1;
}

static void loongarch_cpu_do_interrupt(CPUState *cs)
{
    CPULoongArchState *env = cpu_env(cs);
    CPUSysState *sys = env_sys(env);
    bool update_badinstr = 1;
    int cause = -1;
    bool tlbfill = FIELD_EX64(sys->CSR_TLBRERA, CSR_TLBRERA, ISTLBR);
    uint32_t vec_size = FIELD_EX64(sys->CSR_ECFG, CSR_ECFG, VS);
    uint64_t last_pc = env->pc;

    if (lvz_deliver_to_root(env)) {
        loongarch_cpu_do_interrupt_root(cs);
        return;
    }

    if (cs->exception_index != EXCCODE_INT) {
        qemu_log_mask(CPU_LOG_INT,
                     "%s enter: pc " TARGET_FMT_lx " ERA " TARGET_FMT_lx
                     " TLBRERA " TARGET_FMT_lx " exception: %d (%s)\n",
                     __func__, env->pc, sys->CSR_ERA, sys->CSR_TLBRERA,
                     cs->exception_index,
                     loongarch_exception_name(cs->exception_index));
    }

    switch (cs->exception_index) {
    case EXCCODE_DBP:
        sys->CSR_DBG = FIELD_DP64(sys->CSR_DBG, CSR_DBG, DCL, 1);
        sys->CSR_DBG = FIELD_DP64(sys->CSR_DBG, CSR_DBG, ECODE, 0xC);
        goto set_DERA;
    set_DERA:
        sys->CSR_DERA = env->pc;
        sys->CSR_DBG = FIELD_DP64(sys->CSR_DBG, CSR_DBG, DST, 1);
        set_pc(env, sys->CSR_EENTRY + 0x480);
        break;
    case EXCCODE_INT:
        if (FIELD_EX64(sys->CSR_DBG, CSR_DBG, DST)) {
            sys->CSR_DBG = FIELD_DP64(sys->CSR_DBG, CSR_DBG, DEI, 1);
            goto set_DERA;
        }
        QEMU_FALLTHROUGH;
    case EXCCODE_PIF:
    case EXCCODE_PNX:
    case EXCCODE_ADEF:
        cause = cs->exception_index;
        update_badinstr = 0;
        break;
    case EXCCODE_BCE:
        sys->CSR_BADV = env->pc;
        QEMU_FALLTHROUGH;
    case EXCCODE_SYS:
    case EXCCODE_BRK:
    case EXCCODE_INE:
    case EXCCODE_IPE:
    case EXCCODE_FPD:
    case EXCCODE_FPE:
    case EXCCODE_SXD:
    case EXCCODE_ASXD:
    case EXCCODE_ADEM:
    case EXCCODE_PIL:
    case EXCCODE_PIS:
    case EXCCODE_PME:
    case EXCCODE_PNR:
    case EXCCODE_PPI:
    case EXCCODE_ALE:
        cause = cs->exception_index;
        break;
    default:
        qemu_log("Error: exception(%d) has not been supported\n",
                 cs->exception_index);
        abort();
    }

    if (update_badinstr) {
        MemOpIdx oi = make_memop_idx(MO_LEUL, cpu_mmu_index(cs, true));

        sys->CSR_BADI = cpu_ldl_code_mmu(env, env->pc, oi, 0);
    }

    /* Save PLV and IE */
    if (tlbfill) {
        sys->CSR_TLBRPRMD = FIELD_DP64(sys->CSR_TLBRPRMD, CSR_TLBRPRMD, PPLV,
                                       FIELD_EX64(sys->CSR_CRMD,
                                       CSR_CRMD, PLV));
        sys->CSR_TLBRPRMD = FIELD_DP64(sys->CSR_TLBRPRMD, CSR_TLBRPRMD, PIE,
                                       FIELD_EX64(sys->CSR_CRMD, CSR_CRMD, IE));
        /* set the DA mode */
        sys->CSR_CRMD = FIELD_DP64(sys->CSR_CRMD, CSR_CRMD, DA, 1);
        sys->CSR_CRMD = FIELD_DP64(sys->CSR_CRMD, CSR_CRMD, PG, 0);
        sys->CSR_TLBRERA = FIELD_DP64(sys->CSR_TLBRERA, CSR_TLBRERA,
                                      PC, (env->pc >> 2));
    } else {
        sys->CSR_ESTAT = FIELD_DP64(sys->CSR_ESTAT, CSR_ESTAT, ECODE,
                                    EXCODE_MCODE(cause));
        sys->CSR_ESTAT = FIELD_DP64(sys->CSR_ESTAT, CSR_ESTAT, ESUBCODE,
                                    EXCODE_SUBCODE(cause));
        sys->CSR_PRMD = FIELD_DP64(sys->CSR_PRMD, CSR_PRMD, PPLV,
                                   FIELD_EX64(sys->CSR_CRMD, CSR_CRMD, PLV));
        sys->CSR_PRMD = FIELD_DP64(sys->CSR_PRMD, CSR_PRMD, PIE,
                                   FIELD_EX64(sys->CSR_CRMD, CSR_CRMD, IE));
        sys->CSR_ERA = env->pc;
    }

    sys->CSR_CRMD = FIELD_DP64(sys->CSR_CRMD, CSR_CRMD, PLV, 0);
    sys->CSR_CRMD = FIELD_DP64(sys->CSR_CRMD, CSR_CRMD, IE, 0);

    if (vec_size) {
        vec_size = (1 << vec_size) * 4;
    }

    if  (cs->exception_index == EXCCODE_INT) {
        /* Interrupt */
        uint32_t vector = 0;
        uint32_t pending = FIELD_EX64(sys->CSR_ESTAT, CSR_ESTAT, IS);
        /*
         * LVZ: external interrupts arrive through the guest GINTC
         * VIP field; fan them into the pending set here so the
         * delivery vector matches cpu_loongarch_hw_interrupts_pending
         * (VIP bit N = ESTAT IS bit N + 2) and survives the L1
         * rewriting the guest ESTAT from its software copy.
         */
        if (cpu_in_guest_mode(env)) {
            pending |= FIELD_EX64(sys->CSR_GINTC, CSR_GINTC, VIP) << 2;
        }
        pending &= FIELD_EX64(sys->CSR_ECFG, CSR_ECFG, LIE);

        /* Find the highest-priority interrupt. */
        vector = 31 - clz32(pending);
        set_pc(env, sys->CSR_EENTRY + \
               (EXCCODE_EXTERNAL_INT + vector) * vec_size);
        qemu_log_mask(CPU_LOG_INT,
                      "%s: PC " TARGET_FMT_lx " ERA " TARGET_FMT_lx
                      " cause %d\n" "    A " TARGET_FMT_lx " D "
                      TARGET_FMT_lx " vector = %d ExC " TARGET_FMT_lx "ExS"
                      TARGET_FMT_lx "\n",
                      __func__, env->pc, sys->CSR_ERA,
                      cause, sys->CSR_BADV, sys->CSR_DERA, vector,
                      sys->CSR_ECFG, sys->CSR_ESTAT);
        qemu_plugin_vcpu_interrupt_cb(cs, last_pc);
    } else {
        if (tlbfill) {
            set_pc(env, sys->CSR_TLBRENTRY);
        } else {
            set_pc(env, sys->CSR_EENTRY + EXCODE_MCODE(cause) * vec_size);
        }
        qemu_log_mask(CPU_LOG_INT,
                      "%s: PC " TARGET_FMT_lx " ERA " TARGET_FMT_lx
                      " cause %d%s\n, ESTAT " TARGET_FMT_lx
                      " EXCFG " TARGET_FMT_lx " BADVA " TARGET_FMT_lx
                      "BADI " TARGET_FMT_lx " SYS_NUM " TARGET_FMT_lu
                      " cpu %d asid " TARGET_FMT_lx "\n", __func__, env->pc,
                      tlbfill ? sys->CSR_TLBRERA : sys->CSR_ERA,
                      cause, tlbfill ? "(refill)" : "", sys->CSR_ESTAT,
                      sys->CSR_ECFG,
                      tlbfill ? sys->CSR_TLBRBADV : sys->CSR_BADV,
                      sys->CSR_BADI, env->gpr[11], cs->cpu_index,
                      sys->CSR_ASID);
        qemu_plugin_vcpu_exception_cb(cs, last_pc);
    }
    cs->exception_index = -1;
}

static void loongarch_cpu_do_transaction_failed(CPUState *cs, hwaddr physaddr,
                                                vaddr addr, unsigned size,
                                                MMUAccessType access_type,
                                                int mmu_idx, MemTxAttrs attrs,
                                                MemTxResult response,
                                                uintptr_t retaddr)
{
    CPULoongArchState *env = cpu_env(cs);
    CPUSysState *sys = env_sys(env);

    sys->CSR_BADV = addr;
    if (access_type == MMU_INST_FETCH) {
        do_raise_exception(env, EXCCODE_ADEF, retaddr);
    } else {
        do_raise_exception(env, EXCCODE_ADEM, retaddr);
    }
}

static inline bool cpu_loongarch_hw_interrupts_enabled(CPULoongArchState *env)
{
    bool ret = 0;
    CPUSysState *sys = env_sys(env);

    /*
     * LVZ: while the CPU runs in guest mode, root CRMD.IE is 1
     * (restored by L1's world switch) and host interrupts must always
     * be able to exit to L1, regardless of the guest's own CRMD.IE.
     * Guest-internal interrupts (L1-injected, guest ESTAT) obey the
     * guest's CRMD.IE like on hardware.
     */
    if (cpu_in_guest_mode(env)) {
        CPUSysState *root = &env->sys_states[VM_LEVEL0];
        uint32_t rpend = FIELD_EX64(root->CSR_ESTAT, CSR_ESTAT, IS);
        uint32_t rstat = FIELD_EX64(root->CSR_ECFG, CSR_ECFG, LIE);

        if (rpend & rstat) {
            return true;
        }
        return FIELD_EX64(sys->CSR_CRMD, CSR_CRMD, IE);
    }

    ret = (FIELD_EX64(sys->CSR_CRMD, CSR_CRMD, IE) &&
          !(FIELD_EX64(sys->CSR_DBG, CSR_DBG, DST)));

    return ret;
}

static bool loongarch_cpu_exec_interrupt(CPUState *cs, int interrupt_request)
{
    if (interrupt_request & CPU_INTERRUPT_HARD) {
        CPULoongArchState *env = cpu_env(cs);

        if (cpu_loongarch_hw_interrupts_enabled(env) &&
            cpu_loongarch_hw_interrupts_pending(env)) {
            /* Raise it */
            cs->exception_index = EXCCODE_INT;
            loongarch_cpu_do_interrupt(cs);
            return true;
        }
    }
    return false;
}

static vaddr loongarch_pointer_wrap(CPUState *cs, int mmu_idx,
                                    vaddr result, vaddr base)
{
    return is_va32(cpu_env(cs)) ? (uint32_t)result : result;
}
#endif

static TCGTBCPUState loongarch_get_tb_cpu_state(CPUState *cs)
{
    CPULoongArchState *env = cpu_env(cs);
    CPUSysState *sys = env_sys(env);
    uint32_t flags;

    flags = sys->CSR_CRMD & (R_CSR_CRMD_PLV_MASK | R_CSR_CRMD_PG_MASK);
    flags |= FIELD_EX64(sys->CSR_EUEN, CSR_EUEN, FPE) * HW_FLAGS_EUEN_FPE;
    flags |= FIELD_EX64(sys->CSR_EUEN, CSR_EUEN, SXE) * HW_FLAGS_EUEN_SXE;
    flags |= FIELD_EX64(sys->CSR_EUEN, CSR_EUEN, ASXE) * HW_FLAGS_EUEN_ASXE;
    flags |= is_va32(env) * HW_FLAGS_VA32;
    /*
     * LVZ: guest-mode translations use different mmu_idx values and
     * may hit the same virtual addresses as root mode, so the mode
     * must be part of the TB flags to keep the TB caches separate.
     */
    flags |= cpu_in_guest_mode(env) * HW_FLAGS_GUEST;

    return (TCGTBCPUState){ .pc = env->pc, .flags = flags };
}

static void loongarch_cpu_synchronize_from_tb(CPUState *cs,
                                              const TranslationBlock *tb)
{
    tcg_debug_assert(!tcg_cflags_has(cs, CF_PCREL));
    set_pc(cpu_env(cs), tb->pc);
}

static void loongarch_restore_state_to_opc(CPUState *cs,
                                           const TranslationBlock *tb,
                                           const uint64_t *data)
{
    set_pc(cpu_env(cs), data[0]);
}

static int loongarch_cpu_mmu_index(CPUState *cs, bool ifetch)
{
    CPULoongArchState *env = cpu_env(cs);
    CPUSysState *sys = env_sys(env);
    bool pg = FIELD_EX64(sys->CSR_CRMD, CSR_CRMD, PG);
    int plv = FIELD_EX64(sys->CSR_CRMD, CSR_CRMD, PLV);

    if (cpu_in_guest_mode(env)) {
        return pg ? MMU_GUEST_IDX_BASE + plv : MMU_GUEST_DA_IDX;
    }
    if (pg) {
        return plv;
    }
    return MMU_DA_IDX;
}

const TCGCPUOps loongarch_tcg_ops = {
    .guest_default_memory_order = 0,
    .mttcg_supported = true,

    .initialize = loongarch_translate_init,
    .translate_code = loongarch_translate_code,
    .get_tb_cpu_state = loongarch_get_tb_cpu_state,
    .synchronize_from_tb = loongarch_cpu_synchronize_from_tb,
    .restore_state_to_opc = loongarch_restore_state_to_opc,
    .mmu_index = loongarch_cpu_mmu_index,

#ifndef CONFIG_USER_ONLY
    .tlb_fill = loongarch_cpu_tlb_fill,
    .pointer_wrap = loongarch_pointer_wrap,
    .cpu_exec_interrupt = loongarch_cpu_exec_interrupt,
    .cpu_exec_reset = cpu_reset,
    .do_interrupt = loongarch_cpu_do_interrupt,
    .do_transaction_failed = loongarch_cpu_do_transaction_failed,
    .do_unaligned_access = loongarch_cpu_do_unaligned_access,
#endif
};
