/* SPDX-License-Identifier: GPL-2.0-or-later */

/*
 * When the L1 guest (a KVM-enabled kernel) executes the SIE instruction,
 * the arch state in env is swapped with the L2 state held in the SIE
 * control block (SCB) and execution simply continues at the L2 PSW:
 * L1-real addresses are L0 guest absolute addresses, so TCG's DAT walk
 * and the existing helpers work unchanged for L2.  On exit, the L2 state
 * and an exit reason are written back to the SCB and the L1 state is
 * restored.  GPRs, ARs and the FPC are not swapped at all: the L1
 * kernel loads them into the CPU before SIE and restores its own state
 * from its kernel stack after the exit, which under TCG means env->regs
 * etc. always hold the right values, exactly like real registers do.
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "s390x-internal.h"
#include "tcg/tcg_s390x.h"
#include "exec/helper-proto.h"
#include "exec/cputlb.h"
#include "exec/target_page.h"
#include "accel/tcg/cpu-loop.h"
#include "hw/s390x/s390_flic.h"
#include "hw/s390x/ioinst.h"
#include "system/physmem.h"
#include "trace.h"
#include "hw/s390x/tod.h"
#include "qemu/timer.h"
#include "qemu/main-loop.h"
#include "system/address-spaces.h"
#include "s390-tod.h"

#ifndef CONFIG_USER_ONLY

/* SIE interception codes, see arch/s390/include/asm/kvm_host_s390_types.h */
#define SIE_TICK_NS       10000000  /* 10 ms, like a host timer tick */

#define SIE_ICPT_INST     0x04
#define SIE_ICPT_PROGI    0x08
#define SIE_ICPT_EXTREQ   0x10
/* not a real intercept code: the periodic host-tick break, mapped to
 * the external request code in the state description */
#define SIE_ICPT_TICK     0x100
#define SIE_ICPT_IOREQ    0x18
#define SIE_ICPT_MCHKREQ  0x60
#define SIE_ICPT_WAIT     0x1c

/* Offsets of the fields we touch in the 512 byte SIE control block */
#define SIE_SCB_PREFIX    0x0004  /* 32 bit: rsvd(1) prefix(19) ibc(12) */
#define SIE_SCB_CPUTM     0x0028
#define SIE_SCB_CKC       0x0030
#define SIE_SCB_EPOCH     0x0038  /* 64 bit: L2 TOD - host TOD */
#define SIE_SCB_ICPTCODE  0x0050
#define SIE_SCB_ICPTSTATUS 0x0051
#define SIE_SCB_IPA       0x0056
#define SIE_SCB_IPB       0x0058
#define SIE_SCB_ECA       0x004c
#define SIE_SCB_TODPR     0x006c
#define SIE_SCB_GD        0x0070  /* 32 bit: gisa designation */
#define SIE_SCB_GPSW      0x0090  /* mask, then addr */
#define SIE_SCB_GG14      0x00a0
#define SIE_SCB_GG15      0x00a8
#define SIE_SCB_GCR       0x0100
#define SIE_SCB_GBEA      0x0180

/* eca bit: adapter interruption vector (gisa) active */
#define SIE_ECA_AIV       0x00200000

/* see arch/s390/kvm/s390/s390.h */
#define GUEST_PREFIX_SHIFT 12
#define GUEST_PREFIX_MASK_ZARCH 0x7fffe

static uint64_t scb_ld(CPUS390XState *env, uint64_t off)
{
    return address_space_ldq_be(env_cpu(env)->as, env->sie_scb_addr + off,
                                MEMTXATTRS_UNSPECIFIED, NULL);
}

static void scb_st(CPUS390XState *env, uint64_t off, uint64_t val)
{
    address_space_stq_be(env_cpu(env)->as, env->sie_scb_addr + off, val,
                         MEMTXATTRS_UNSPECIFIED, NULL);
}

/*
 * Deliver an adapter interruption pending in the L2 gisa straight to
 * the L2, the way the AIV interpretive machinery does: the L1 kernel
 * set the gisa designation (gd) and the AIV bit (eca) in the SCB, and
 * forwarded zPCI adapter interruptions of assigned functions mark the
 * interruption pending mask (ipm) of the gisa.  Consume the highest
 * priority deliverable bit and load the L2 I/O new PSW, writing the
 * interruption parameters into the L2 lowcore.  The ipm lives in the
 * first u64 of the gisa together with the alert list address and the
 * interruption alert mask, which the L1 kernel also updates
 * atomically, so the whole u64 has to be swapped.
 */
static bool s390_sie_gisa_deliver(CPUS390XState *env)
{
    CPUState *cs = env_cpu(env);
    const MemTxAttrs attrs = MEMTXATTRS_UNSPECIFIED;
    uint32_t eca, gd;
    uint64_t gisa, raw, w, *hva;
    uint8_t ipm, iam, isc, cr6;
    hwaddr len = 8;
    bool delivered = false;
    int i;
    LowCore *lowcore;

    eca = address_space_ldl_be(cs->as, env->sie_scb_addr + SIE_SCB_ECA,
                               attrs, NULL);
    if (!(eca & SIE_ECA_AIV)) {
        return false;
    }
    gd = address_space_ldl_be(cs->as, env->sie_scb_addr + SIE_SCB_GD,
                              attrs, NULL);
    if (!gd) {
        return false;
    }
    gisa = gd & ~0x3ULL;

    if (!(env->psw.mask & PSW_MASK_IO)) {
        return false;
    }

    hva = physical_memory_map(gisa, &len, true);
    if (!hva) {
        return false;
    }

    raw = qatomic_read(hva);
    w = be64_to_cpu(raw);
    ipm = (w >> 24) & 0xff;
    iam = w & 0xff;
    /*
     * CR6 bits 24-31 hold the I/O interruption subclass masks,
     * ISC n enabled at bit (7 - n) of that byte - the same
     * convention the qemu flic (CR6_TO_PENDING_IO) and the L1
     * kernel (isc_to_isc_bits) use.
     */
    cr6 = (env->cregs[6] >> 24) & 0xff;

    if (ipm & iam) {
        trace_s390_sie_gisa_scan(gisa, ipm, iam, cr6,
                                 env->psw.mask & PSW_MASK_IO ? 1 : 0);
    }

    for (i = 0; i < 8; i++) {
        isc = i;
        if (!(ipm & iam & (0x80 >> isc))) {
            continue;
        }
        if (!(cr6 & (0x80 >> isc))) {
            continue;
        }
        /* take only this bit, so lower priority ISCs stay pending */
        w &= ~((uint64_t)(0x80 >> isc) << 24);
        if (qatomic_cmpxchg(hva, raw, cpu_to_be64(w)) != raw) {
            /* raced with the L1 kernel: it will deliver instead */
            break;
        }
        delivered = true;

        lowcore = cpu_map_lowcore(env);
        lowcore->subchannel_id = 0;
        lowcore->subchannel_nr = 0;
        lowcore->io_int_parm = 0;
        lowcore->io_int_word = cpu_to_be32((isc << 27) | IO_INT_WORD_AI);
        lowcore->io_old_psw.mask = cpu_to_be64(s390_cpu_get_psw_mask(env));
        lowcore->io_old_psw.addr = cpu_to_be64(env->psw.addr);
        {
            uint64_t mask = be64_to_cpu(lowcore->io_new_psw.mask);
            uint64_t addr = be64_to_cpu(lowcore->io_new_psw.addr);

            cpu_unmap_lowcore(env, lowcore);
            s390_cpu_set_psw(env, mask, addr);
        }
        trace_s390_sie_gisa_deliver(gisa, isc);
        break;
    }

    physical_memory_unmap(hva, len, true, len);
    return delivered;
}

/*
 * Interrupts that L0 queued for L1 while L2 is running must not be
 * delivered to L2: they cause a request intercept exit.  Returns the
 * intercept code, or 0 if none is pending.
 */
static int s390_sie_pending_host_int(CPUS390XState *env)
{
    QEMUS390FLICState *flic = s390_get_qemu_flic(s390_get_flic());
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    if (qemu_s390_flic_has_io(flic, 0xff000000)) {
        return SIE_ICPT_IOREQ;
    }
    if (qemu_s390_flic_has_crw_mchk(flic)) {
        return SIE_ICPT_MCHKREQ;
    }
    if (qemu_s390_flic_has_service(flic) ||
        (env->pending_int & (INTERRUPT_EMERGENCY_SIGNAL |
                             INTERRUPT_EXTERNAL_CALL |
                             INTERRUPT_RESTART | INTERRUPT_STOP))) {
        return SIE_ICPT_EXTREQ;
    }
    /*
     * The L1 clock comparator keeps running while the L2 does: a passed
     * L1 CKC deadline is a host interrupt, independently of the
     * pending bit, which the QEMUTimer may have consumed for the L2
     * deadline that was armed first.  The L1 kernel always programs a
     * real CKC deadline before entering KVM, so unlike the CPU timer
     * below there is no stale-value hazard.
     */
    if (env->sie_ckc != -1ULL &&
        s390_get_todstate()->base.low + time2tod(now) >= env->sie_ckc) {
        return SIE_ICPT_EXTREQ;
    }
    if ((env->pending_int & INTERRUPT_EXT_CPU_TIMER) &&
        now >= env->sie_cputm) {
        return SIE_ICPT_EXTREQ;
    }
    /* the periodic SIE break, so the L1 gets to run (see
     * s390x_sie_tick); reported separately so its wake-up flag is
     * not mistaken for a pending interrupt */
    if (env->sie_tick_deadline && now >= env->sie_tick_deadline) {
        return SIE_ICPT_TICK;
    }
    return 0;
}

/*
 * Exit SIE: store the L2 state and the exit reason to the SCB, restore
 * the L1 state and resume after the SIE instruction.
 */
static void s390_sie_exit_common(CPUS390XState *env, uint8_t icptcode)
{
    CPUState *cs = env_cpu(env);
    uint64_t word, now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    int i;

    g_assert(env->sie_active);

    /* L2 state back into the SCB */
    scb_st(env, SIE_SCB_GPSW, s390_cpu_get_psw_mask(env));
    scb_st(env, SIE_SCB_GPSW + 8, env->psw.addr);
    scb_st(env, SIE_SCB_GG14, env->regs[14]);
    scb_st(env, SIE_SCB_GG15, env->regs[15]);
    for (i = 0; i < 16; i++) {
        scb_st(env, SIE_SCB_GCR + i * 8, env->cregs[i]);
    }
    word = address_space_ldl_be(cs->as, env->sie_scb_addr + SIE_SCB_PREFIX,
                                MEMTXATTRS_UNSPECIFIED, NULL);
    address_space_stl_be(cs->as, env->sie_scb_addr + SIE_SCB_PREFIX,
                         (word & 0xfff) |
                         (((env->psa >> GUEST_PREFIX_SHIFT) &
                           GUEST_PREFIX_MASK_ZARCH) << GUEST_PREFIX_SHIFT),
                         MEMTXATTRS_UNSPECIFIED, NULL);
    scb_st(env, SIE_SCB_CPUTM, time2tod(env->cputm - now));
    scb_st(env, SIE_SCB_CKC, env->ckc);
    address_space_stl_be(cs->as, env->sie_scb_addr + SIE_SCB_TODPR,
                         env->todpr, MEMTXATTRS_UNSPECIFIED, NULL);
    scb_st(env, SIE_SCB_GBEA, env->gbea);
    address_space_stb(cs->as, env->sie_scb_addr + SIE_SCB_ICPTSTATUS, 0,
                      MEMTXATTRS_UNSPECIFIED, NULL);
    address_space_stb(cs->as, env->sie_scb_addr + SIE_SCB_ICPTCODE,
                      icptcode, MEMTXATTRS_UNSPECIFIED, NULL);

    /* the CKC/CPU timer bits belong to the L2 timers; re-arm for L1 */
    env->pending_int &= ~(INTERRUPT_EXT_CLOCK_COMPARATOR |
                          INTERRUPT_EXT_CPU_TIMER);
    env->sie_tick_deadline = 0;
    timer_del(env->sie_tick_timer);

    /* restore L1 state; the TOD delta first, so the L1 clock
       comparator handling below compares against the L1 TOD */
    env->sie_tod_delta = env->sie_tod_delta_l1;
    memcpy(env->cregs, env->sie_cregs, sizeof(env->cregs));
    env->regs[14] = env->sie_r14;
    env->regs[15] = env->sie_r15;
    env->psa = env->sie_psa;
    env->ckc = env->sie_ckc;
    env->cputm = env->sie_cputm;
    env->todpr = env->sie_todpr;
    env->gbea = env->sie_gbea;
    update_ckc_timer(env);
    timer_mod(env->cpu_timer, env->cputm);

    /*
     * An L1 CKC/CPU-timer deadline that passed while the L2 ran must
     * be delivered before the L1 can re-enter the SIE: the re-armed
     * QEMUTimers only fire from the main loop, and a vCPU thread
     * bouncing in and out of the SIE may never give it a chance to
     * catch up, so the interrupt is lost and the L1 livelocks inside
     * KVM_RUN.  Fire them here instead.
     */
    if (env->ckc != -1ULL &&
        s390_get_todstate()->base.low + time2tod(now) >= env->ckc) {
        cpu_inject_clock_comparator(S390_CPU(cs));
    }
    if (now >= env->cputm) {
        cpu_inject_cpu_timer(S390_CPU(cs));
    }

    env->sie_active = false;
    tlb_flush(cs);

}

/*
 * The BQL is needed for the SCB access and the timers.  It may be held
 * already when called from s390_cpu_exec_interrupt(); it is released
 * either here or by the cpu_loop_exit() longjmp cleanup.
 */
static G_NORETURN void s390_sie_exit(CPUS390XState *env, uint8_t icptcode)
{
    bool held = bql_locked();

    if (!held) {
        bql_lock();
    }
    s390_sie_exit_common(env, icptcode);
    if (!held) {
        bql_unlock();
    }
    s390_cpu_set_psw(env, env->sie_psw_mask, env->sie_psw_addr);
    cpu_loop_exit(env_cpu(env));
}

G_NORETURN
static void s390_sie_exit_icpt(CPUS390XState *env, uint8_t icptcode,
                               uint16_t ipa, uint32_t ipb)
{
    CPUState *cs = env_cpu(env);

    address_space_stw_be(cs->as, env->sie_scb_addr + SIE_SCB_IPA, ipa,
                         MEMTXATTRS_UNSPECIFIED, NULL);
    address_space_stl_be(cs->as, env->sie_scb_addr + SIE_SCB_IPB, ipb,
                         MEMTXATTRS_UNSPECIFIED, NULL);
    s390_sie_exit(env, icptcode);
}

/*
 * The L2 executed a PSW with the wait bit set (or was loaded with one
 * at SIE entry).  Real hardware ends the SIE with a wait interception
 * so the L1 kernel halts its vcpu and manages the wakeup itself;
 * halting the emulated CPU here would leave the L1 stuck inside the
 * SIE with nobody able to kick it.
 */
G_NORETURN
void s390_sie_exit_wait(CPUS390XState *env)
{
    s390_sie_exit(env, SIE_ICPT_WAIT);
}

/*
 * Exit for a host-side DAT fault (L1 gmap shadow page missing): the L1
 * kernel sees the program interrupt at the SIE instruction; its pgm
 * check handler notices __TI_sie and routes it to the gmap fault
 * handling, which populates the shadow tables and re-enters the SIE.
 */
G_NORETURN
void s390_sie_exit_fault(CPUS390XState *env, int code, uint64_t tec)
{
    CPUState *cs = env_cpu(env);
    bool held = bql_locked();

    if (!held) {
        bql_lock();
    }
    s390_sie_exit_common(env, 0);

    /* the L1 kernel handles the fault like a DAT fault on its own SIE */
    cs->exception_index = EXCP_PGM;
    env->int_pgm_code = code;
    env->int_pgm_ilen = 4;
    env->tlb_fill_exc = code;
    env->tlb_fill_tec = tec;

    if (!held) {
        bql_unlock();
    }
    /* the pgm check must be raised at the SIE instruction itself */
    s390_cpu_set_psw(env, env->sie_psw_mask, env->sie_psw_addr - 4);
    cpu_loop_exit(cs);
}

/*
 * SIE entry: save the L1 state, load the L2 state from the SCB and
 * continue at the L2 PSW.  Never returns to the translated code; the
 * cpu loop re-enters the TB at the new PSW.
 */
void HELPER(sie)(CPUS390XState *env, uint64_t scb, uint64_t insn)
{
    CPUState *cs = env_cpu(env);
    uint64_t now, word, mask, addr;
    hwaddr gaddr;
    uint64_t tec;
    int icpt, i;

    if (env->sie_active) {
        /*
         * SIE in SIE: the outer SIE exits with an instruction
         * intercept; L1's vsie path then re-enters it sequentially.
         */
        s390_sie_exit_icpt(env, SIE_ICPT_INST, insn >> 48, insn >> 16);
    }
    if (scb & 0x1ff) {
        /* the state description must be 512-byte aligned */
        tcg_s390_program_interrupt(env, PGM_SPECIFICATION, GETPC());
    }
    env->sie_scb_addr = scb;

    /* take the BQL around the state swap and the timers */
    bql_lock();

    /* save the L1 state */
    env->sie_psw_mask = s390_cpu_get_psw_mask(env);
    env->sie_psw_addr = env->psw.addr;
    memcpy(env->sie_cregs, env->cregs, sizeof(env->cregs));
    env->sie_psa = env->psa;
    env->sie_ckc = env->ckc;
    env->sie_cputm = env->cputm;
    env->sie_todpr = env->todpr;
    env->sie_gbea = env->gbea;
    env->sie_r14 = env->regs[14];
    env->sie_r15 = env->regs[15];

    /* the CKC/CPU-timer pending bits belong to the L1 timers and are
       re-armed below, so they reappear if the deadlines have passed */
    env->pending_int &= ~(INTERRUPT_EXT_CLOCK_COMPARATOR |
                          INTERRUPT_EXT_CPU_TIMER);

    /* load the L2 state from the SCB */
    for (i = 0; i < 16; i++) {
        env->cregs[i] = scb_ld(env, SIE_SCB_GCR + i * 8);
    }
    /*
     * The guest's %r14/%r15 reach the physical registers through the
     * SCB gg14/gg15 (the L1's __sie64a loads only %r0..%r13 from the
     * register save area); the hardware swaps them back at the SIE
     * exit, before L1 code runs again.
     */
    env->regs[14] = scb_ld(env, SIE_SCB_GG14);
    env->regs[15] = scb_ld(env, SIE_SCB_GG15);
    word = address_space_ldl_be(cs->as, env->sie_scb_addr + SIE_SCB_PREFIX,
                                MEMTXATTRS_UNSPECIFIED, NULL);
    env->psa = word & (GUEST_PREFIX_MASK_ZARCH << GUEST_PREFIX_SHIFT);

    env->ckc = scb_ld(env, SIE_SCB_CKC);
    env->sie_tod_delta_l1 = env->sie_tod_delta;
    env->sie_tod_delta = (int64_t)scb_ld(env, SIE_SCB_EPOCH);
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    update_ckc_timer(env);

    /*
     * The L1 clock comparator/CPU timer must stay armed while the L2
     * runs, otherwise a spinning L2 with no L1 device interrupts
     * freezes the L1 forever.  Arm both timers for the earlier of the
     * L1/L2 deadlines; a fired timer is attributed to L1 or L2 by
     * comparing the deadlines against the saved L1 ones.
     */
    if (env->sie_ckc != -1ULL) {
        S390TODState *td = s390_get_todstate();
        /* the L2 clock comparator lives in L2 TOD (host TOD + epoch) */
        uint64_t l2_base = td->base.low + env->sie_tod_delta;
        uint64_t l1 = 0;

        if (env->sie_ckc >= td->base.low) {
            l1 = tod2time(env->sie_ckc - td->base.low);
        }
        if (env->ckc == -1ULL) {
            timer_mod(env->tod_timer, l1);
        } else if (l2_base < env->ckc) {
            uint64_t l2 = tod2time(env->ckc - l2_base);

            if (l2 > l1) {
                timer_mod(env->tod_timer, l1);
            }
        }
    }

    env->cputm = tod2time(scb_ld(env, SIE_SCB_CPUTM)) + now;
    timer_mod(env->cpu_timer, MIN(env->cputm, env->sie_cputm));
    env->sie_tick_deadline = now + SIE_TICK_NS;
    timer_mod(env->sie_tick_timer, env->sie_tick_deadline);

    env->todpr = address_space_ldl_be(cs->as,
                                      env->sie_scb_addr + SIE_SCB_TODPR,
                                      MEMTXATTRS_UNSPECIFIED, NULL);
    env->gbea = scb_ld(env, SIE_SCB_GBEA);

    env->sie_active = true;
    tlb_flush(cs);

    mask = scb_ld(env, SIE_SCB_GPSW);
    addr = scb_ld(env, SIE_SCB_GPSW + 8);
    s390_cpu_set_psw(env, mask, addr);

    if (cs->exception_index < 0) {
        /*
         * The L2 lowcore lives at the L2 prefix, which is only
         * reachable through the gmap; translate the two prefix pages
         * now so interrupt delivery can bounce through them.
         */
        for (i = 1; i >= 0; i--) {
            gaddr = env->psa + i * TARGET_PAGE_SIZE;
            tec = 0;
            /* interrupt delivery writes to the lowcore, so the
             * translation must apply write (not load) semantics */
            icpt = s390_sie_gmap_translate(env, &gaddr, MMU_DATA_STORE,
                                           &tec, NULL);
            if (icpt) {
                s390_sie_exit_fault(env, icpt, tec);
            }
            env->sie_lowcore_abs[i] = gaddr;
        }
        if (cs->exception_index < 0) {
            /* adapter interruptions pending in the gisa go to the L2 */
            s390_sie_gisa_deliver(env);
        }
        if (cs->exception_index < 0) {
            icpt = s390_sie_pending_host_int(env);
            if (icpt) {
                if (icpt == SIE_ICPT_TICK) {
                    /* not an interrupt: drop the wake-up request */
                    cpu_reset_interrupt(cs, CPU_INTERRUPT_HARD);
                    icpt = SIE_ICPT_EXTREQ;
                }
                s390_sie_exit(env, icpt);
            }
        }
    }

    bql_unlock();
    cpu_loop_exit(cs);
}

/*
 * While SIE is emulated, instructions that must not act on the L0/L1
 * state (I/O, SIGP, DIAG, ...) exit with an instruction intercept.
 * ipa is the opcode pair, ipb the rest of the instruction.  This is a
 * no-op unless the CPU is in SIE.
 */
void HELPER(sie_check)(CPUS390XState *env, uint32_t ipa, uint64_t insn)
{
    if (!env->sie_active) {
        return;
    }

    bql_lock();
    s390_sie_exit_icpt(env, SIE_ICPT_INST, ipa, insn >> 16);
}

/*
 * Called from s390_cpu_exec_interrupt() with the BQL held: interrupts
 * L0 queued for L1 while the L2 runs must first cause the SIE exit
 * (which does not return) before they are delivered to L1.
 */
void s390_sie_maybe_exit(CPUS390XState *env)
{
    int icpt;

    /*
     * An adapter interruption that arrived while the L2 was running
     * is delivered straight to the L2, without exiting to L1 first.
     */
    if (s390_sie_gisa_deliver(env)) {
        cpu_loop_exit(env_cpu(env));
    }

    icpt = s390_sie_pending_host_int(env);

    if (icpt) {
        if (icpt == SIE_ICPT_TICK) {
            /* not an interrupt: drop the wake-up request */
            cpu_reset_interrupt(env_cpu(env), CPU_INTERRUPT_HARD);
            icpt = SIE_ICPT_EXTREQ;
        }
        s390_sie_exit(env, icpt);
    }
}

#endif /* CONFIG_USER_ONLY */
