/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (c) 2021 Loongson Technology Corporation Limited
 *
 * Helpers for IOCSR reads/writes
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "qemu/host-utils.h"
#include "exec/helper-proto.h"
#include "internals.h"
#include "cpu-mmu.h"
#include "accel/tcg/cpu-ldst.h"

#define GET_MEMTXATTRS(cas) \
        ((MemTxAttrs){.requester_id = env_cpu(cas)->cpu_index})

/*
 * LVZ: an iocsrrd/iocsrwr executed by the guest must not touch the
 * physical IOCSR window.  On hardware it traps to the root as
 * EXCCODE_GSPR with the instruction in BADI; the root's KVM then
 * services the access from the per-VM KVM_IOCSR_BUS (in-kernel
 * extioi/ipi emulation) or forwards it to userspace via
 * KVM_EXIT_IOCSR.  Executing it natively here would program the
 * L0-level device model behind the root's back - e.g. the nested
 * guest's extioi interrupt routing would be lost, and no external
 * interrupt could ever be delivered to the nested guest.
 */
static void lvz_iocsr_check(CPULoongArchState *env, uintptr_t pc)
{
    if (cpu_in_guest_mode(env)) {
        do_raise_exception(env, EXCCODE_GSPR, pc);
    }
}

uint64_t HELPER(iocsrrd_b)(CPULoongArchState *env, target_ulong r_addr)
{
    lvz_iocsr_check(env, GETPC());
    return address_space_ldub(env->address_space_iocsr, r_addr,
                              GET_MEMTXATTRS(env), NULL);
}

uint64_t HELPER(iocsrrd_h)(CPULoongArchState *env, target_ulong r_addr)
{
    lvz_iocsr_check(env, GETPC());
    return address_space_lduw_le(env->address_space_iocsr, r_addr,
                                 GET_MEMTXATTRS(env), NULL);
}

uint64_t HELPER(iocsrrd_w)(CPULoongArchState *env, target_ulong r_addr)
{
    lvz_iocsr_check(env, GETPC());
    return address_space_ldl_le(env->address_space_iocsr, r_addr,
                                GET_MEMTXATTRS(env), NULL);
}

uint64_t HELPER(iocsrrd_d)(CPULoongArchState *env, target_ulong r_addr)
{
    lvz_iocsr_check(env, GETPC());
    return address_space_ldq_le(env->address_space_iocsr, r_addr,
                                GET_MEMTXATTRS(env), NULL);
}

void HELPER(iocsrwr_b)(CPULoongArchState *env, target_ulong w_addr,
                      target_ulong val)
{
    lvz_iocsr_check(env, GETPC());
    address_space_stb(env->address_space_iocsr, w_addr,
                      val, GET_MEMTXATTRS(env), NULL);
}

void HELPER(iocsrwr_h)(CPULoongArchState *env, target_ulong w_addr,
                      target_ulong val)
{
    lvz_iocsr_check(env, GETPC());
    address_space_stw_le(env->address_space_iocsr, w_addr,
                         val, GET_MEMTXATTRS(env), NULL);
}

void HELPER(iocsrwr_w)(CPULoongArchState *env, target_ulong w_addr,
                      target_ulong val)
{
    lvz_iocsr_check(env, GETPC());
    address_space_stl_le(env->address_space_iocsr, w_addr,
                         val, GET_MEMTXATTRS(env), NULL);
}

void HELPER(iocsrwr_d)(CPULoongArchState *env, target_ulong w_addr,
                      target_ulong val)
{
    lvz_iocsr_check(env, GETPC());
    address_space_stq_le(env->address_space_iocsr, w_addr,
                         val, GET_MEMTXATTRS(env), NULL);
}
