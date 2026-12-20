/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * LoongArch emulation helpers for QEMU.
 *
 * Copyright (c) 2021 Loongson Technology Corporation Limited
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "cpu.h"
#include "qemu/host-utils.h"
#include "exec/helper-proto.h"
#include "accel/tcg/cpu-ldst.h"
#include "internals.h"
#include "qemu/crc32c.h"
#include <zlib.h> /* for crc32 */
#include "cpu-csr.h"
#include "cpu-mmu.h"
#include "exec/cputlb.h"

/* Exceptions helpers */
void HELPER(raise_exception)(CPULoongArchState *env, uint32_t exception)
{
    do_raise_exception(env, exception, GETPC());
}

/* loongarch assert op */
void HELPER(asrtle_d)(CPULoongArchState *env, target_ulong rj, target_ulong rk)
{
    CPUSysState *sys = env_sys(env);

    if ((target_long)rj > (target_long)rk) {
        sys->CSR_BADV = rj;
        do_raise_exception(env, EXCCODE_BCE, GETPC());
    }
}

void HELPER(asrtgt_d)(CPULoongArchState *env, target_ulong rj, target_ulong rk)
{
    CPUSysState *sys = env_sys(env);

    if ((target_long)rj <= (target_long)rk) {
        sys->CSR_BADV = rj;
        do_raise_exception(env, EXCCODE_BCE, GETPC());
    }
}

void HELPER(asrtle_du)(CPULoongArchState *env, target_ulong rj, target_ulong rk)
{
    CPUSysState *sys = env_sys(env);

    if (rj > rk) {
        sys->CSR_BADV = rj;
        do_raise_exception(env, EXCCODE_BCE, GETPC());
    }
}

void HELPER(asrtgt_du)(CPULoongArchState *env, target_ulong rj, target_ulong rk)
{
    CPUSysState *sys = env_sys(env);

    if (rj <= rk) {
        sys->CSR_BADV = rj;
        do_raise_exception(env, EXCCODE_BCE, GETPC());
    }
}

target_ulong HELPER(crc32)(target_ulong val, target_ulong m, uint64_t sz)
{
    uint8_t buf[8];
    target_ulong mask = ((sz * 8) == 64) ? -1ULL : ((1ULL << (sz * 8)) - 1);

    m &= mask;
    stq_le_p(buf, m);
    return (int32_t) (crc32(val ^ 0xffffffff, buf, sz) ^ 0xffffffff);
}

target_ulong HELPER(crc32c)(target_ulong val, target_ulong m, uint64_t sz)
{
    uint8_t buf[8];
    target_ulong mask = ((sz * 8) == 64) ? -1ULL : ((1ULL << (sz * 8)) - 1);
    m &= mask;
    stq_le_p(buf, m);
    return (int32_t) (crc32c(val, buf, sz) ^ 0xffffffff);
}

target_ulong HELPER(cpucfg)(CPULoongArchState *env, target_ulong rj)
{
    if (cpu_in_guest_mode(env)) {
        /*
         * LVZ: on hardware, cpucfg executed by the guest raises a
         * guest privileged instruction (EXCCODE_GSPR) exit; the root
         * (L1's KVM) then emulates it, presenting the feature set it
         * chooses for the nested guest.  Executing it natively here
         * would leak the host's feature bits (e.g. HPTW) into the
         * guest, which the root cannot see or mask.
         */
        do_raise_exception(env, EXCCODE_GSPR, GETPC());
    }
    return rj >= ARRAY_SIZE(env->cpucfg) ? 0 : env->cpucfg[rj];
}

uint64_t HELPER(rdtime_d)(CPULoongArchState *env)
{
#ifdef CONFIG_USER_ONLY
    return cpu_get_host_ticks();
#else
    uint64_t plv;
    CPUTimerState *timer = env_timer(env);
    CPUSysState *sys = container_of(timer, CPUSysState, timer_state);

    plv = FIELD_EX64(sys->CSR_CRMD, CSR_CRMD, PLV);
    if (extract64(sys->CSR_MISC, R_CSR_MISC_DRDTL_SHIFT + plv, 1)) {
        do_raise_exception(env, EXCCODE_IPE, GETPC());
    }

    return cpu_loongarch_get_timer_counter(timer);
#endif
}

#ifndef CONFIG_USER_ONLY
void HELPER(ertn)(CPULoongArchState *env)
{
    uint64_t csr_pplv, csr_pie;
    CPUSysState *sys = env_sys(env);

    if (FIELD_EX64(sys->CSR_TLBRERA, CSR_TLBRERA, ISTLBR)) {
        csr_pplv = FIELD_EX64(sys->CSR_TLBRPRMD, CSR_TLBRPRMD, PPLV);
        csr_pie = FIELD_EX64(sys->CSR_TLBRPRMD, CSR_TLBRPRMD, PIE);

        sys->CSR_TLBRERA = FIELD_DP64(sys->CSR_TLBRERA, CSR_TLBRERA, ISTLBR, 0);
        sys->CSR_CRMD = FIELD_DP64(sys->CSR_CRMD, CSR_CRMD, DA, 0);
        sys->CSR_CRMD = FIELD_DP64(sys->CSR_CRMD, CSR_CRMD, PG, 1);
        set_pc(env, sys->CSR_TLBRERA);
        qemu_log_mask(CPU_LOG_INT, "%s: TLBRERA " TARGET_FMT_lx "\n",
                      __func__, sys->CSR_TLBRERA);
    } else {
        csr_pplv = FIELD_EX64(sys->CSR_PRMD, CSR_PRMD, PPLV);
        csr_pie = FIELD_EX64(sys->CSR_PRMD, CSR_PRMD, PIE);

        set_pc(env, sys->CSR_ERA);
        qemu_log_mask(CPU_LOG_INT, "%s: ERA " TARGET_FMT_lx "\n",
                      __func__, sys->CSR_ERA);
    }
    sys->CSR_CRMD = FIELD_DP64(sys->CSR_CRMD, CSR_CRMD, PLV, csr_pplv);
    sys->CSR_CRMD = FIELD_DP64(sys->CSR_CRMD, CSR_CRMD, IE, csr_pie);

    /*
     * LVZ: an ertn in root mode with GSTAT.PVM set switches the CPU
     * into guest mode; execution then continues with the guest CSR
     * bank (GSTAT.VM=1).  An ertn executed by the guest itself is
     * handled entirely with guest state and never exits guest mode.
     */
    if (cpu_has_lvz(env) && env->vm_level == VM_LEVEL0) {
        CPUSysState *root = &env->sys_states[VM_LEVEL0];

        if (FIELD_EX64(root->CSR_GSTAT, CSR_GSTAT, PVM)) {
            root->CSR_GSTAT = FIELD_DP64(root->CSR_GSTAT, CSR_GSTAT, PVM, 0);
            root->CSR_GSTAT = FIELD_DP64(root->CSR_GSTAT, CSR_GSTAT, VM, 1);
            set_sys(env, VM_LEVEL1);
            env->in_stage2_walk = false;
            /*
             * Guest translations live in their own mmu_idx values
             * (MMU_GUEST_*), so nothing needs flushing here: root
             * entries cannot alias guest lookups, and guest entries
             * cached across exits stay valid because the stage-1
             * (guest) state they were composed from is only changed
             * by the guest itself, which invalidates them.
             */
            /*
             * L1 injects guest interrupts by writing the guest ESTAT
             * with gcsrwr from root mode; nothing raises an IRQ line
             * for that, so re-arm the hard-interrupt request here to
             * make the TCG loop sample the pending guest ESTAT.  This
             * runs on the vcpu's own thread, so the atomic flag set
             * needs neither the iothread lock nor a kick.
             */
            if (cpu_loongarch_hw_interrupts_pending(env)) {
                qatomic_or(&env_cpu(env)->interrupt_request,
                           CPU_INTERRUPT_HARD);
            }
            qemu_log_mask(CPU_LOG_INT, "%s: enter guest mode\n", __func__);
        }
    }

    env->lladdr = 1;
}

void HELPER(gcsr_gintc_sync)(CPULoongArchState *env)
{
    /*
     * LVZ: the root raises guest external interrupts through the
     * guest GINTC VIP field (CSR 0x52); L1's KVM uses KVM_INTERRUPT
     * for this.  VIP bit N corresponds to ESTAT IS bit N + 2
     * (INT_HWI0..INT_HWI7 = ESTAT IS bits 2..9), so mirror the VIP
     * bits into the guest ESTAT and re-arm the hard interrupt
     * request, matching what hardware does on guest entry.
     */
    CPUSysState *guest = &env->sys_states[VM_LEVEL1];
    CPUSysState *root = &env->sys_states[VM_LEVEL0];
    uint64_t vip = FIELD_EX64(guest->CSR_GINTC, CSR_GINTC, VIP);
    uint64_t is = FIELD_EX64(guest->CSR_ESTAT, CSR_ESTAT, IS)
                  & ~MAKE_64BIT_MASK(2, 8);

    is |= (vip << 2) & MAKE_64BIT_MASK(2, 8);
    guest->CSR_ESTAT = FIELD_DP64(guest->CSR_ESTAT, CSR_ESTAT, IS, is);

    if (!env->in_stage2_walk && cpu_loongarch_hw_interrupts_pending(env)) {
        qatomic_or(&env_cpu(env)->interrupt_request, CPU_INTERRUPT_HARD);
    }
    qemu_log_mask(CPU_LOG_INT,
                  "%s: GINTC VIP %lx -> guest ESTAT IS %lx (root pend %lx)\n",
                  __func__, (unsigned long)vip, (unsigned long)is,
                  (unsigned long)FIELD_EX64(root->CSR_ESTAT, CSR_ESTAT, IS));
}

/*
 * LVZ guest timer gcsr hooks: the L1's KVM programs the nested
 * guest's "hardware" constant timer with gcsrwr of TCFG/TVAL around
 * the world switch and clears its interrupt with TINTCLR.  The
 * stores above have already updated the guest bank; re-arm the
 * guest-bank virtual timer to match.
 */
target_ulong HELPER(gcsr_estat_rd)(CPULoongArchState *env)
{
    /*
     * LVZ: external interrupts live in the guest GINTC VIP field,
     * and hardware fans VIP bit N into ESTAT IS bit N + 2
     * combinationally - the guest reading its ESTAT (the kernel's
     * interrupt dispatch does exactly that) must see the injected
     * bits even if the L1 rewrote the ESTAT storage from its
     * software copy.  Only the IS bits 2..9 alias VIP; the rest of
     * the register reads as stored.
     */
    CPUSysState *guest = &env->sys_states[VM_LEVEL1];
    uint64_t vip = FIELD_EX64(guest->CSR_GINTC, CSR_GINTC, VIP);

    return (guest->CSR_ESTAT & ~MAKE_64BIT_MASK(2, 8))
           | ((vip << 2) & MAKE_64BIT_MASK(2, 8));
}

void HELPER(gcsr_tcfg_sync)(CPULoongArchState *env)
{
    cpu_loongarch_guest_timer_set_config(env);
}

void HELPER(gcsr_tval_sync)(CPULoongArchState *env)
{
    cpu_loongarch_guest_timer_set_tval(env);
}

void HELPER(gcsr_ticlr_sync)(CPULoongArchState *env)
{
    cpu_loongarch_guest_timer_clear_int(env);
}

target_ulong HELPER(gcsr_tval_rd)(CPULoongArchState *env)
{
    return cpu_loongarch_guest_timer_ticks(env);
}

void HELPER(idle)(CPULoongArchState *env, target_ulong next_pc)
{
    CPUState *cs = env_cpu(env);

    if (cpu_in_guest_mode(env)) {
        /*
         * LVZ: idle in the guest exits to the root as a guest
         * privileged instruction (EXCCODE_GSPR); L1's KVM then
         * decides whether to halt the vcpu.  ERA still points at
         * the idle itself, as on hardware.
         */
        do_raise_exception(env, EXCCODE_GSPR, 0);
    }
    env->pc = next_pc;
    cs->halted = 1;
    do_raise_exception(env, EXCP_HLT, 0);
}
#endif
