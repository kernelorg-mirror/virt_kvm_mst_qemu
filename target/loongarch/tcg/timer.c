/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * QEMU LoongArch constant timer support
 *
 * Copyright (c) 2021 Loongson Technology Corporation Limited
 */

#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "cpu.h"
#include "cpu-mmu.h"
#include "internals.h"
#include "cpu-csr.h"

#define TIMER_PERIOD                10 /* 10 ns period for 100 MHz frequency */
#define CONSTANT_TIMER_TICK_MASK    0xfffffffffffcUL
#define CONSTANT_TIMER_ENABLE       0x1UL

uint64_t cpu_loongarch_get_timer_counter(CPUTimerState *timer)
{
    return qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) / TIMER_PERIOD;
}

/*
 * LVZ guest constant timer: counts the guest bank's TCFG/TVAL and
 * raises the guest ESTAT timer interrupt while the nested guest
 * runs, standing in for the hardware timer the L1's KVM virtualizes.
 */
CPUSysState *gtimer_sys(CPULoongArchState *env)
{
    return &env->sys_states[VM_LEVEL1];
}

void cpu_loongarch_guest_timer_cb(void *opaque)
{
    CPUTimerState *timer = opaque;
    CPULoongArchState *env = cpu_env(timer->cs);
    CPUSysState *guest = gtimer_sys(env);
    uint64_t now, next;

    if (FIELD_EX64(guest->CSR_TCFG, CSR_TCFG, PERIODIC)) {
        now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        next = now + (guest->CSR_TCFG & CONSTANT_TIMER_TICK_MASK) * TIMER_PERIOD;
        timer_mod(&timer->timer, next);
        guest->CSR_TVAL = guest->CSR_TCFG & CONSTANT_TIMER_TICK_MASK;
    } else {
        guest->CSR_TVAL = CONSTANT_TIMER_TICK_MASK;
    }

    /* The IS field occupies ESTAT bits [12:0]; IRQ_TIMER is 11. */
    guest->CSR_ESTAT |= 1 << IRQ_TIMER;
    /*
     * This runs in the main loop thread; raise the request and kick
     * the vcpu so the guest interrupt is sampled.  Only request the
     * hard interrupt when the guest can actually take it (see
     * HELPER(gcsr_gintc_sync)): a set-but-undeliverable request
     * makes the TCG interrupt loop spin without guest progress
     * while the guest keeps interrupts masked.  The pending ESTAT
     * bit is picked up by the re-arm on the next guest entry, or by
     * the next tick once the guest unmasks.  A one-shot timer has
     * no next tick, so retry shortly instead: an expiry that lands
     * while the guest briefly masks interrupts must not lose the
     * wakeup forever (the L2 kernel stops its periodic tick when
     * idle and lives on one-shot timers).
     */
    if (cpu_in_guest_mode(env)) {
        if (cpu_loongarch_hw_interrupts_pending(env)) {
            qatomic_or(&env_cpu(env)->interrupt_request,
                       CPU_INTERRUPT_HARD);
            cpu_interrupt(env_cpu(env), CPU_INTERRUPT_HARD);
        } else if (!FIELD_EX64(guest->CSR_TCFG, CSR_TCFG, PERIODIC)) {
            timer_mod(&timer->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL)
                      + 100000);
        }
    }
}

void cpu_loongarch_guest_timer_set_config(CPULoongArchState *env)
{
    CPUSysState *guest = gtimer_sys(env);
    CPUTimerState *timer = &env->guest_timer;
    uint64_t now, next;
    uint64_t cfg = guest->CSR_TCFG;

    if (cfg & CONSTANT_TIMER_ENABLE) {
        now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        next = now + (cfg & CONSTANT_TIMER_TICK_MASK) * TIMER_PERIOD;
        timer_mod(&timer->timer, next);
        guest->CSR_TVAL = cfg & CONSTANT_TIMER_TICK_MASK;
    } else {
        timer_del(&timer->timer);
        guest->CSR_TVAL = 0;
    }
}

void cpu_loongarch_guest_timer_set_tval(CPULoongArchState *env)
{
    CPUSysState *guest = gtimer_sys(env);
    CPUTimerState *timer = &env->guest_timer;
    uint64_t now, next;

    if (!(guest->CSR_TCFG & CONSTANT_TIMER_ENABLE)) {
        return;
    }
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    next = now + guest->CSR_TVAL * TIMER_PERIOD;
    timer_mod(&timer->timer, next);
}

uint64_t cpu_loongarch_guest_timer_ticks(CPULoongArchState *env)
{
    CPUSysState *guest = gtimer_sys(env);

    if ((guest->CSR_TCFG & CONSTANT_TIMER_ENABLE) &&
        (guest->CSR_TVAL < guest->CSR_TCFG)) {
        uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        int64_t expire = timer_expire_time_ns(&env->guest_timer.timer);

        if (expire < 0) {
            expire = now;
        }
        guest->CSR_TVAL = (expire - now) / TIMER_PERIOD;
    }

    return guest->CSR_TVAL;
}

void cpu_loongarch_guest_timer_clear_int(CPULoongArchState *env)
{
    CPUSysState *guest = gtimer_sys(env);

    guest->CSR_ESTAT &= ~(1 << IRQ_TIMER);
}

uint64_t cpu_loongarch_get_timer_ticks(CPUTimerState *timer)
{
    CPUSysState *sys = container_of(timer, CPUSysState, timer_state);
    uint64_t now, expire;

    if ((sys->CSR_TCFG & CONSTANT_TIMER_ENABLE) &&
        (sys->CSR_TVAL < sys->CSR_TCFG)) {
        now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        expire = timer_expire_time_ns(&timer->timer);
        sys->CSR_TVAL = (expire - now) / TIMER_PERIOD;
    }

    return sys->CSR_TVAL;
}

void cpu_loongarch_set_timer_config(CPUTimerState *timer, uint64_t value)
{
    CPUSysState *sys = container_of(timer, CPUSysState, timer_state);
    uint64_t now, next;

    sys->CSR_TCFG = value;
    if (value & CONSTANT_TIMER_ENABLE) {
        now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        next = now + (value & CONSTANT_TIMER_TICK_MASK) * TIMER_PERIOD;
        timer_mod(&timer->timer, next);
        sys->CSR_TVAL = sys->CSR_TCFG & CONSTANT_TIMER_TICK_MASK;
    } else {
        timer_del(&timer->timer);
        sys->CSR_TVAL = 0;
    }
}

void cpu_loongarch_timer_cb(void *opaque)
{
    CPUTimerState *timer = opaque;
    CPUSysState *sys = container_of(timer, CPUSysState, timer_state);
    uint64_t now, next;

    if (FIELD_EX64(sys->CSR_TCFG, CSR_TCFG, PERIODIC)) {
        now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        next = now + (sys->CSR_TCFG & CONSTANT_TIMER_TICK_MASK) * TIMER_PERIOD;
        timer_mod(&timer->timer, next);
        sys->CSR_TVAL = sys->CSR_TCFG & CONSTANT_TIMER_TICK_MASK;
    } else {
        sys->CSR_TVAL = CONSTANT_TIMER_TICK_MASK;
    }

    loongarch_cpu_set_irq(LOONGARCH_CPU(timer->cs), timer->irq, 1);
}
