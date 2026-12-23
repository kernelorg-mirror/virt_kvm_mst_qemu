/*
 *  S/390 helpers - system only
 *
 *  Copyright (c) 2009 Ulrich Hecht
 *  Copyright (c) 2011 Alexander Graf
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "s390x-internal.h"
#include "tcg/tcg_s390x.h"
#include "qemu/timer.h"
#include "hw/s390x/tod.h"
#include "tcg/s390-tod.h"
#include "hw/s390x/ioinst.h"
#include "system/hw_accel.h"
#include "system/memory.h"
#include "system/runstate.h"
#include "exec/target_page.h"
#include "exec/watchpoint.h"

void s390x_tod_timer(void *opaque)
{
    S390CPU *cpu = opaque;
    CPUS390XState *env = &cpu->env;

    cpu_inject_clock_comparator(cpu);

    /*
     * While SIE is emulated, the fired comparator may belong to the L2
     * (its deadline was armed because it was the earlier one).  If the
     * L2 masks external interrupts, the pending bit alone never breaks
     * its TB loop again, so the L1 deadline would never be seen: the
     * SIE exit check only runs when a timer fire kicks the vCPU.  Re-
     * arm the timer for the L1 deadline so that happens.
     */
    if (env->sie_active && env->sie_ckc != -1ULL) {
        uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        uint64_t now_tod = s390_get_todstate()->base.low + time2tod(now);

        if (env->sie_ckc > now_tod) {
            timer_mod(env->tod_timer,
                      now + tod2time(env->sie_ckc - now_tod));
        }
    }
}

void s390x_cpu_timer(void *opaque)
{
    S390CPU *cpu = opaque;
    CPUS390XState *env = &cpu->env;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    cpu_inject_cpu_timer(cpu);

    /* Same as s390x_tod_timer() for the CPU timer deadline. */
    if (env->sie_active && env->sie_cputm > now) {
        timer_mod(env->cpu_timer, env->sie_cputm);
    }
}

/*
 * The SIE tick: real hardware ends the SIE on every host timer
 * interrupt, which lets the L1 kernel run its scheduler and deliver
 * its own pending events (signals, timers).  A guest that spins
 * without intercepting would otherwise keep the L1 inside the SIE
 * forever.  Break out periodically; the exit carries the external
 * request intercept code, which the L1 kernel treats as "recheck and
 * re-enter".
 */
void s390x_sie_tick(void *opaque)
{
    S390CPU *cpu = opaque;
    CPUS390XState *env = &cpu->env;

    if (env->sie_active) {
        cpu_interrupt(CPU(cpu), CPU_INTERRUPT_HARD);
    }
}

hwaddr s390_cpu_get_phys_addr_debug(CPUState *cs, vaddr addr)
{
    S390CPU *cpu = S390_CPU(cs);
    CPUS390XState *env = &cpu->env;
    hwaddr raddr;
    int prot;
    uint64_t asc = env->psw.mask & PSW_MASK_ASC;
    uint64_t tec;
    vaddr page = addr & TARGET_PAGE_MASK;

    /* 31-Bit mode */
    if (!(env->psw.mask & PSW_MASK_64)) {
        page &= 0x7fffffff;
    }

    /* We want to read the code (e.g., see what we are single-stepping).*/
    if (asc != PSW_ASC_HOME) {
        asc = PSW_ASC_PRIMARY;
    }

    /*
     * We want to read code even if IEP is active. Use MMU_DATA_LOAD instead
     * of MMU_INST_FETCH.
     */
    if (mmu_translate(env, page, MMU_DATA_LOAD, asc, &raddr, &prot, &tec)) {
        return -1;
    }
    raddr += (addr & ~TARGET_PAGE_MASK);
    return raddr;
}

static inline bool is_special_wait_psw(uint64_t psw_addr)
{
    /* signal quiesce */
    return (psw_addr & 0xfffUL) == 0xfffUL;
}

void s390_handle_wait(S390CPU *cpu)
{
    CPUState *cs = CPU(cpu);

#ifdef CONFIG_TCG
    /* a waiting L2 with nothing to deliver ends the SIE, see
     * s390_sie_exit_wait(); with a deliverable interrupt pending, halt
     * instead so the delivery wakes the L2 like hardware would */
    if (cpu->env.sie_active) {
        if (!s390_cpu_has_int(cpu)) {
            s390_sie_exit_wait(&cpu->env);
        }
    }
#endif
    s390_cpu_halt(cpu);

    if (s390_count_running_cpus() == 0) {
        if (is_special_wait_psw(cpu->env.psw.addr)) {
            qemu_system_shutdown_request(SHUTDOWN_CAUSE_GUEST_SHUTDOWN);
        } else {
            cpu->env.crash_reason = S390_CRASH_REASON_DISABLED_WAIT;
            qemu_system_guest_panicked(cpu_get_crash_info(cs));
        }
    }
}

/*
 * Address of a lowcore field while SIE is emulated: the L2 prefix pages
 * are guest absolute addresses and may map to non-contiguous L0 pages,
 * so each page has to be translated through the gmap separately.
 */
hwaddr s390_sie_lc_addr(CPUS390XState *env, uint64_t off)
{
    if (!env->sie_active) {
        return env->psa + off;
    }
    return env->sie_lowcore_abs[off >> 12] + (off & (TARGET_PAGE_SIZE - 1));
}

LowCore *cpu_map_lowcore(CPUS390XState *env)
{
    LowCore *lowcore;
    hwaddr len = sizeof(LowCore);
    CPUState *cs = env_cpu(env);
    const MemTxAttrs attrs = MEMTXATTRS_UNSPECIFIED;

    if (env->sie_active) {
        /*
         * While SIE is emulated, the lowcore belongs to the L2 and is
         * only reachable through the gmap; the two prefix pages may be
         * non-contiguous in L0, so bounce through a copy.
         */
        static LowCore *bounce;
        int i;

        if (!bounce) {
            bounce = g_malloc0(sizeof(LowCore));
        }
        for (i = 0; i < 2; i++) {
            hwaddr addr = s390_sie_lc_addr(env, i * TARGET_PAGE_SIZE);

            address_space_rw(cs->as, addr, attrs,
                             (uint8_t *)bounce + i * TARGET_PAGE_SIZE,
                             TARGET_PAGE_SIZE, false);
        }
        return bounce;
    }

    lowcore = address_space_map(cs->as, env->psa, &len, true, attrs);

    if (len < sizeof(LowCore)) {
        cpu_abort(cs, "Could not map lowcore\n");
    }

    return lowcore;
}

void cpu_unmap_lowcore(CPUS390XState *env, LowCore *lowcore)
{
    AddressSpace *as = env_cpu(env)->as;

    if (env->sie_active) {
        int i;

        for (i = 0; i < 2; i++) {
            hwaddr addr = s390_sie_lc_addr(env, i * TARGET_PAGE_SIZE);

            address_space_rw(as, addr, MEMTXATTRS_UNSPECIFIED,
                             (uint8_t *)lowcore + i * TARGET_PAGE_SIZE,
                             TARGET_PAGE_SIZE, true);
        }
        return;
    }

    address_space_unmap(as, lowcore, sizeof(LowCore), true, sizeof(LowCore));
}

void do_restart_interrupt(CPUS390XState *env)
{
    uint64_t mask, addr;
    LowCore *lowcore;

    lowcore = cpu_map_lowcore(env);

    lowcore->restart_old_psw.mask = cpu_to_be64(s390_cpu_get_psw_mask(env));
    lowcore->restart_old_psw.addr = cpu_to_be64(env->psw.addr);
    mask = be64_to_cpu(lowcore->restart_new_psw.mask);
    addr = be64_to_cpu(lowcore->restart_new_psw.addr);

    cpu_unmap_lowcore(env, lowcore);
    env->pending_int &= ~INTERRUPT_RESTART;

    s390_cpu_set_psw(env, mask, addr);
}
