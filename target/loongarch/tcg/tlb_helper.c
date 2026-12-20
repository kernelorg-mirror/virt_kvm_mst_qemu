/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * QEMU LoongArch TLB helpers
 *
 * Copyright (c) 2021 Loongson Technology Corporation Limited
 *
 */

#include "qemu/osdep.h"
#include "qemu/guest-random.h"

#include "cpu.h"
#include "cpu-mmu.h"
#include "internals.h"
#include "system/physmem.h"
#include "exec/helper-proto.h"
#include "exec/cputlb.h"
#include "exec/page-protection.h"
#include "exec/target_page.h"
#include "accel/tcg/cpu-ldst.h"
#include "accel/tcg/cpu-loop.h"
#include "exec/log.h"
#include "cpu-csr.h"
#include "tcg/tcg_loongarch.h"

typedef bool (*tlb_match)(bool global, int asid, int tlb_asid);

static bool tlb_match_any(bool global, int asid, int tlb_asid)
{
    return global || tlb_asid == asid;
}

static bool tlb_match_asid(bool global, int asid, int tlb_asid)
{
    return !global && tlb_asid == asid;
}

bool check_ps(CPULoongArchState *env, uint8_t tlb_ps)
{
    CPUSysState *sys = env_sys(env);

    if (tlb_ps >= 64) {
        return false;
    }
    return BIT_ULL(tlb_ps) & (sys->CSR_PRCFG2);
}

static void raise_mmu_exception(CPULoongArchState *env, vaddr address,
                                MMUAccessType access_type, TLBRet tlb_error,
                                bool stage2_fault, vaddr stage2_addr)
{
    CPUState *cs = env_cpu(env);
    CPUSysState *sys = env_sys(env);

    if (stage2_fault) {
        /*
         * LVZ stage-2 (GPA->HPA) fault: reported with the GPA in
         * BADV so it exits to L1 rather than refilling inside the
         * guest.  The guest's TLBRERA must stay untouched: the
         * fault may be raised from inside the guest's own TLB
         * refill handler, whose ertn depends on ISTLBR; mark the
         * exit in env->stage2_exit instead.
         */
        env->stage2_exit = true;
        address = stage2_addr;
    }

    switch (tlb_error) {
    default:
    case TLBRET_BADADDR:
        cs->exception_index = access_type == MMU_INST_FETCH
                              ? EXCCODE_ADEF : EXCCODE_ADEM;
        break;
    case TLBRET_NOMATCH:
        /* No TLB match for a mapped address */
        if (access_type == MMU_DATA_LOAD) {
            cs->exception_index = EXCCODE_PIL;
        } else if (access_type == MMU_DATA_STORE) {
            cs->exception_index = EXCCODE_PIS;
        } else if (access_type == MMU_INST_FETCH) {
            cs->exception_index = EXCCODE_PIF;
        }
        if (!stage2_fault) {
            sys->CSR_TLBRERA = FIELD_DP64(sys->CSR_TLBRERA, CSR_TLBRERA,
                                          ISTLBR, 1);
        }
        break;
    case TLBRET_INVALID:
        /* TLB match with no valid bit */
        if (access_type == MMU_DATA_LOAD) {
            cs->exception_index = EXCCODE_PIL;
        } else if (access_type == MMU_DATA_STORE) {
            cs->exception_index = EXCCODE_PIS;
        } else if (access_type == MMU_INST_FETCH) {
            cs->exception_index = EXCCODE_PIF;
        }
        break;
    case TLBRET_DIRTY:
        /* TLB match but 'D' bit is cleared */
        cs->exception_index = EXCCODE_PME;
        break;
    case TLBRET_XI:
        /* Execute-Inhibit Exception */
        cs->exception_index = EXCCODE_PNX;
        break;
    case TLBRET_RI:
        /* Read-Inhibit Exception */
        cs->exception_index = EXCCODE_PNR;
        break;
    case TLBRET_PE:
        /* Privileged Exception */
        cs->exception_index = EXCCODE_PPI;
        break;
    }

    if (tlb_error == TLBRET_NOMATCH && !stage2_fault) {
        sys->CSR_TLBRBADV = address;
        if (is_la64(env)) {
            sys->CSR_TLBREHI = FIELD_DP64(sys->CSR_TLBREHI, CSR_TLBREHI_64,
                                        VPPN, extract64(address, 13, 35));
        } else {
            sys->CSR_TLBREHI = FIELD_DP64(sys->CSR_TLBREHI, CSR_TLBREHI_32,
                                        VPPN, extract64(address, 13, 19));
        }
    } else {
        if (!FIELD_EX64(sys->CSR_DBG, CSR_DBG, DST)) {
            sys->CSR_BADV = address;
        }
        sys->CSR_TLBEHI = address & (TARGET_PAGE_MASK << 1);
   }
}

/*
 * Softmmu tables that cached translations of the current mode's
 * TLB bank (env_tlb(env)).  Root-mode TLB operations only change
 * the root TLB, so they need only drop the root entries (which the
 * L1 re-establishes slowly, each through a full guest page walk);
 * guest-mode operations only change the guest TLB, whose composed
 * entries live in the guest mmu_idx values.
 */
int loongarch_mmu_idxmap_for_mode(CPULoongArchState *env)
{
    int idxmap = 0;
    int plv;

    if (cpu_in_guest_mode(env)) {
        for (plv = 0; plv < 4; plv++) {
            idxmap |= BIT(MMU_GUEST_IDX_BASE + plv);
        }
        return idxmap | BIT(MMU_GUEST_DA_IDX);
    }
    for (plv = 0; plv < 4; plv++) {
        idxmap |= BIT(plv);
    }
    return idxmap | BIT(MMU_DA_IDX);
}

static void invalidate_tlb_entry(CPULoongArchState *env, int index)
{
    target_ulong addr, mask, pagesize;
    uint8_t tlb_ps;
    LoongArchTLB *tlb = &env_tlb(env)[index];
    int idxmap = loongarch_mmu_idxmap_for_mode(env);
    uint64_t tlb_vppn = FIELD_EX64(tlb->tlb_misc, TLB_MISC, VPPN);
    bool tlb_v;

    tlb_ps = FIELD_EX64(tlb->tlb_misc, TLB_MISC, PS);
    pagesize = MAKE_64BIT_MASK(tlb_ps, 1);
    mask = MAKE_64BIT_MASK(0, tlb_ps + 1);
    addr = (tlb_vppn << R_TLB_MISC_VPPN_SHIFT) & ~mask;
    addr = sextract64(addr, 0, TARGET_VIRT_ADDR_SPACE_BITS);

    loongarch_tcache_flush(env);
    tlb_v = pte_present(env, tlb->tlb_entry0);
    if (tlb_v) {
        tlb_flush_range_by_mmuidx(env_cpu(env), addr, pagesize,
                                  idxmap, TARGET_LONG_BITS);
    }

    tlb_v = pte_present(env, tlb->tlb_entry1);
    if (tlb_v) {
        tlb_flush_range_by_mmuidx(env_cpu(env), addr + pagesize, pagesize,
                                  idxmap, TARGET_LONG_BITS);
    }
}

static void invalidate_tlb(CPULoongArchState *env, int index)
{
    LoongArchTLB *tlb;
    uint16_t csr_asid, tlb_asid, tlb_g;
    uint8_t tlb_e;
    CPUSysState *sys = env_sys(env);

    csr_asid = FIELD_EX64(sys->CSR_ASID, CSR_ASID, ASID);
    tlb = &env_tlb(env)[index];
    tlb_e = FIELD_EX64(tlb->tlb_misc, TLB_MISC, E);
    if (!tlb_e) {
        return;
    }

    tlb->tlb_misc = FIELD_DP64(tlb->tlb_misc, TLB_MISC, E, 0);
    tlb_asid = FIELD_EX64(tlb->tlb_misc, TLB_MISC, ASID);
    tlb_g = FIELD_EX64(tlb->tlb_entry0, TLBENTRY, G);
    /* QEMU TLB is flushed when asid is changed */
    if (tlb_g == 0 && tlb_asid != csr_asid) {
        return;
    }
    invalidate_tlb_entry(env, index);
}

/* Prepare tlb entry information in software PTW mode */
static void sptw_prepare_context(CPULoongArchState *env, MMUContext *context)
{
    uint64_t lo0, lo1, csr_vppn;
    uint8_t csr_ps;
    CPUSysState *sys = env_sys(env);

    if (FIELD_EX64(sys->CSR_TLBRERA, CSR_TLBRERA, ISTLBR)) {
        csr_ps = FIELD_EX64(sys->CSR_TLBREHI, CSR_TLBREHI, PS);
        if (is_la64(env)) {
            csr_vppn = FIELD_EX64(sys->CSR_TLBREHI, CSR_TLBREHI_64, VPPN);
        } else {
            csr_vppn = FIELD_EX64(sys->CSR_TLBREHI, CSR_TLBREHI_32, VPPN);
        }
        lo0 = sys->CSR_TLBRELO0;
        lo1 = sys->CSR_TLBRELO1;
    } else {
        csr_ps = FIELD_EX64(sys->CSR_TLBIDX, CSR_TLBIDX, PS);
        if (is_la64(env)) {
            csr_vppn = FIELD_EX64(sys->CSR_TLBEHI, CSR_TLBEHI_64, VPPN);
        } else {
            csr_vppn = FIELD_EX64(sys->CSR_TLBEHI, CSR_TLBEHI_32, VPPN);
        }
        lo0 = sys->CSR_TLBELO0;
        lo1 = sys->CSR_TLBELO1;
    }

    context->ps = csr_ps;
    context->addr = csr_vppn << R_TLB_MISC_VPPN_SHIFT;
    context->pte_buddy[0] = lo0;
    context->pte_buddy[1] = lo1;
}

static void fill_tlb_entry(CPULoongArchState *env, LoongArchTLB *tlb,
                           MMUContext *context)
{
    uint64_t lo0, lo1, csr_vppn;
    uint16_t csr_asid;
    uint8_t csr_ps;
    CPUSysState *sys = env_sys(env);

    csr_vppn = context->addr >> R_TLB_MISC_VPPN_SHIFT;
    csr_ps   = context->ps;
    lo0      = context->pte_buddy[0];
    lo1      = context->pte_buddy[1];

    /* Store page size in field PS */
    tlb->tlb_misc = FIELD_DP64(tlb->tlb_misc, TLB_MISC, PS, csr_ps);
    tlb->tlb_misc = FIELD_DP64(tlb->tlb_misc, TLB_MISC, VPPN, csr_vppn);
    tlb->tlb_misc = FIELD_DP64(tlb->tlb_misc, TLB_MISC, E, 1);
    csr_asid = FIELD_EX64(sys->CSR_ASID, CSR_ASID, ASID);
    tlb->tlb_misc = FIELD_DP64(tlb->tlb_misc, TLB_MISC, ASID, csr_asid);

    tlb->tlb_entry0 = lo0;
    tlb->tlb_entry1 = lo1;
}

/* Return an random value between low and high */
static uint32_t get_random_tlb(uint32_t low, uint32_t high)
{
    uint32_t val;

    qemu_guest_getrandom_nofail(&val, sizeof(val));
    return val % (high - low + 1) + low;
}

/*
 * One tlb entry holds an adjacent odd/even pair, the vpn is the
 * content of the virtual page number divided by 2. So the
 * compare vpn is bit[47:15] for 16KiB page. while the vppn
 * field in tlb entry contains bit[47:13], so need adjust.
 * virt_vpn = vaddr[47:13]
 */
static const LoongArchTLB *
loongarch_tlb_search_cb(CPULoongArchState *env, vaddr vaddr,
                        int csr_asid, tlb_match func)
{
    const LoongArchTLB *tlb;
    uint16_t tlb_asid, stlb_idx;
    uint8_t tlb_e, tlb_ps, stlb_ps;
    bool tlb_g;
    int i, compare_shift;
    uint64_t vpn, tlb_vppn;
    CPUSysState *sys = env_sys(env);

    stlb_ps = FIELD_EX64(sys->CSR_STLBPS, CSR_STLBPS, PS);
    vpn = (vaddr & TARGET_VIRT_MASK) >> (stlb_ps + 1);
    stlb_idx = vpn & 0xff; /* VA[25:15] <==> TLBIDX.index for 16KiB Page */
    compare_shift = stlb_ps + 1 - R_TLB_MISC_VPPN_SHIFT;

    /* Search STLB */
    for (i = 0; i < 8; ++i) {
        tlb = &env_tlb(env)[i * 256 + stlb_idx];
        tlb_e = FIELD_EX64(tlb->tlb_misc, TLB_MISC, E);
        if (tlb_e) {
            tlb_vppn = FIELD_EX64(tlb->tlb_misc, TLB_MISC, VPPN);
            tlb_asid = FIELD_EX64(tlb->tlb_misc, TLB_MISC, ASID);
            tlb_g = !!FIELD_EX64(tlb->tlb_entry0, TLBENTRY, G);

            if (func(tlb_g, csr_asid, tlb_asid) &&
                (vpn == (tlb_vppn >> compare_shift))) {
                return tlb;
            }
        }
    }

    /* Search MTLB */
    for (i = LOONGARCH_STLB; i < LOONGARCH_TLB_MAX; ++i) {
        tlb = &env_tlb(env)[i];
        tlb_e = FIELD_EX64(tlb->tlb_misc, TLB_MISC, E);
        if (tlb_e) {
            tlb_vppn = FIELD_EX64(tlb->tlb_misc, TLB_MISC, VPPN);
            tlb_ps = FIELD_EX64(tlb->tlb_misc, TLB_MISC, PS);
            tlb_asid = FIELD_EX64(tlb->tlb_misc, TLB_MISC, ASID);
            tlb_g = FIELD_EX64(tlb->tlb_entry0, TLBENTRY, G);
            compare_shift = tlb_ps + 1 - R_TLB_MISC_VPPN_SHIFT;
            vpn = (vaddr & TARGET_VIRT_MASK) >> (tlb_ps + 1);
            if (func(tlb_g, csr_asid, tlb_asid) &&
                (vpn == (tlb_vppn >> compare_shift))) {
                return tlb;
            }
        }
    }
    return NULL;
}

static bool loongarch_tlb_search(CPULoongArchState *env, vaddr vaddr,
                                 int *index)
{
    int csr_asid;
    tlb_match func;
    const LoongArchTLB *tlb;
    CPUSysState *sys = env_sys(env);

    func = tlb_match_any;
    csr_asid = FIELD_EX64(sys->CSR_ASID, CSR_ASID, ASID);
    tlb = loongarch_tlb_search_cb(env, vaddr, csr_asid, func);
    if (tlb) {
        *index = tlb - env_tlb(env);
        return true;
    }

    return false;
}

void HELPER(tlbsrch)(CPULoongArchState *env)
{
    int index, match;
    CPUSysState *sys = env_sys(env);

    if (FIELD_EX64(sys->CSR_TLBRERA, CSR_TLBRERA, ISTLBR)) {
        match = loongarch_tlb_search(env, sys->CSR_TLBREHI, &index);
    } else {
        match = loongarch_tlb_search(env, sys->CSR_TLBEHI, &index);
    }

    if (match) {
        sys->CSR_TLBIDX = FIELD_DP64(sys->CSR_TLBIDX, CSR_TLBIDX, INDEX, index);
        sys->CSR_TLBIDX = FIELD_DP64(sys->CSR_TLBIDX, CSR_TLBIDX, NE, 0);
        return;
    }

    sys->CSR_TLBIDX = FIELD_DP64(sys->CSR_TLBIDX, CSR_TLBIDX, NE, 1);
}

void HELPER(tlbrd)(CPULoongArchState *env)
{
    LoongArchTLB *tlb;
    int index;
    uint8_t tlb_ps, tlb_e;
    CPUSysState *sys = env_sys(env);

    index = FIELD_EX64(sys->CSR_TLBIDX, CSR_TLBIDX, INDEX);
    tlb = &env_tlb(env)[index];
    tlb_ps = FIELD_EX64(tlb->tlb_misc, TLB_MISC, PS);
    tlb_e = FIELD_EX64(tlb->tlb_misc, TLB_MISC, E);

    if (!tlb_e) {
        /* Invalid TLB entry */
        sys->CSR_TLBIDX = FIELD_DP64(sys->CSR_TLBIDX, CSR_TLBIDX, NE, 1);
        sys->CSR_ASID  = FIELD_DP64(sys->CSR_ASID, CSR_ASID, ASID, 0);
        sys->CSR_TLBEHI = 0;
        sys->CSR_TLBELO0 = 0;
        sys->CSR_TLBELO1 = 0;
        sys->CSR_TLBIDX = FIELD_DP64(sys->CSR_TLBIDX, CSR_TLBIDX, PS, 0);
    } else {
        /* Valid TLB entry */
        sys->CSR_TLBIDX = FIELD_DP64(sys->CSR_TLBIDX, CSR_TLBIDX, NE, 0);
        sys->CSR_TLBIDX = FIELD_DP64(sys->CSR_TLBIDX, CSR_TLBIDX,
                                     PS, (tlb_ps & 0x3f));
        sys->CSR_TLBEHI = FIELD_EX64(tlb->tlb_misc, TLB_MISC, VPPN) <<
                                     R_TLB_MISC_VPPN_SHIFT;
        sys->CSR_TLBELO0 = tlb->tlb_entry0;
        sys->CSR_TLBELO1 = tlb->tlb_entry1;
    }
}

static void update_tlb_index(CPULoongArchState *env, MMUContext *context,
                             int index)
{
    LoongArchTLB *old, new = {};
    bool skip_inv = false, tlb_v0, tlb_v1;

    old = env_tlb(env) + index;
    fill_tlb_entry(env, &new, context);
    /* Check whether ASID/VPPN is the same */
    if (old->tlb_misc == new.tlb_misc) {
        /* Check whether both even/odd pages is the same or invalid */
        tlb_v0 = pte_present(env, old->tlb_entry0);
        tlb_v1 = pte_present(env, old->tlb_entry1);
        if ((!tlb_v0 || new.tlb_entry0 == old->tlb_entry0) &&
            (!tlb_v1 || new.tlb_entry1 == old->tlb_entry1)) {
            skip_inv = true;
        }
    }

    /* flush tlb before updating the entry */
    if (!skip_inv) {
        invalidate_tlb(env, index);
    }

    *old = new;
}

void HELPER(tlbwr)(CPULoongArchState *env)
{
    CPUSysState *sys = env_sys(env);
    int index = FIELD_EX64(sys->CSR_TLBIDX, CSR_TLBIDX, INDEX);
    MMUContext context;

    if (FIELD_EX64(sys->CSR_TLBIDX, CSR_TLBIDX, NE)) {
        invalidate_tlb(env, index);
        return;
    }

    sptw_prepare_context(env, &context);
    update_tlb_index(env, &context, index);
}

static int get_tlb_random_index(CPULoongArchState *env, vaddr addr,
                                int pagesize)
{
    uint64_t address;
    int index, set, i, stlb_idx;
    uint16_t asid, tlb_asid, stlb_ps;
    LoongArchTLB *tlb;
    uint8_t tlb_e, tlb_g;
    CPUSysState *sys = env_sys(env);

    /* Validity of stlb_ps is checked in helper_csrwr_stlbps() */
    stlb_ps = FIELD_EX64(sys->CSR_STLBPS, CSR_STLBPS, PS);
    asid = FIELD_EX64(sys->CSR_ASID, CSR_ASID, ASID);
    if (pagesize == stlb_ps) {
        /* Only write into STLB bits [47:13] */
        address = addr & ~MAKE_64BIT_MASK(0, R_CSR_TLBEHI_64_VPPN_SHIFT);
        set = -1;
        stlb_idx = (address >> (stlb_ps + 1)) & 0xff; /* [0,255] */
        for (i = 0; i < 8; ++i) {
            tlb = &env_tlb(env)[i * 256 + stlb_idx];
            tlb_e = FIELD_EX64(tlb->tlb_misc, TLB_MISC, E);
            if (!tlb_e) {
                set = i;
                break;
            }

            tlb_asid = FIELD_EX64(tlb->tlb_misc, TLB_MISC, ASID);
            tlb_g = FIELD_EX64(tlb->tlb_entry0, TLBENTRY, G);
            if (tlb_g == 0 && asid != tlb_asid) {
                set = i;
            }
        }

        /* Choose one set randomly */
        if (set < 0) {
            set = get_random_tlb(0, 7);
        }
        index = set * 256 + stlb_idx;
    } else {
        /* Only write into MTLB */
        index = -1;
        for (i = LOONGARCH_STLB; i < LOONGARCH_TLB_MAX; i++) {
            tlb = &env_tlb(env)[i];
            tlb_e = FIELD_EX64(tlb->tlb_misc, TLB_MISC, E);

            if (!tlb_e) {
                index = i;
                break;
            }

            tlb_asid = FIELD_EX64(tlb->tlb_misc, TLB_MISC, ASID);
            tlb_g = FIELD_EX64(tlb->tlb_entry0, TLBENTRY, G);
            if (tlb_g == 0 && asid != tlb_asid) {
                index = i;
            }
        }

        if (index < 0) {
            index = get_random_tlb(LOONGARCH_STLB, LOONGARCH_TLB_MAX - 1);
        }
    }

    return index;
}

void HELPER(tlbfill)(CPULoongArchState *env)
{
    vaddr entryhi;
    int index, pagesize;
    MMUContext context;
    CPUSysState *sys = env_sys(env);

    if (FIELD_EX64(sys->CSR_TLBRERA, CSR_TLBRERA, ISTLBR)) {
        entryhi = sys->CSR_TLBREHI;
        /* Validity of pagesize is checked in helper_ldpte() */
        pagesize = FIELD_EX64(sys->CSR_TLBREHI, CSR_TLBREHI, PS);
    } else {
        entryhi = sys->CSR_TLBEHI;
        /* Validity of pagesize is checked in helper_tlbrd() */
        pagesize = FIELD_EX64(sys->CSR_TLBIDX, CSR_TLBIDX, PS);
    }

    sptw_prepare_context(env, &context);
    index = get_tlb_random_index(env, entryhi, pagesize);
    invalidate_tlb(env, index);
    fill_tlb_entry(env, env_tlb(env) + index, &context);
}

void HELPER(tlbclr)(CPULoongArchState *env)
{
    LoongArchTLB *tlb;
    int i, index;
    uint16_t csr_asid, tlb_asid, tlb_g;
    CPUSysState *sys = env_sys(env);

    csr_asid = FIELD_EX64(sys->CSR_ASID, CSR_ASID, ASID);
    index = FIELD_EX64(sys->CSR_TLBIDX, CSR_TLBIDX, INDEX);

    if (index < LOONGARCH_STLB) {
        /* STLB. One line per operation */
        for (i = 0; i < 8; i++) {
            tlb = &env_tlb(env)[i * 256 + (index % 256)];
            tlb_asid = FIELD_EX64(tlb->tlb_misc, TLB_MISC, ASID);
            tlb_g = FIELD_EX64(tlb->tlb_entry0, TLBENTRY, G);
            if (!tlb_g && tlb_asid == csr_asid) {
                tlb->tlb_misc = FIELD_DP64(tlb->tlb_misc, TLB_MISC, E, 0);
            }
        }
    } else if (index < LOONGARCH_TLB_MAX) {
        /* All MTLB entries */
        for (i = LOONGARCH_STLB; i < LOONGARCH_TLB_MAX; i++) {
            tlb = &env_tlb(env)[i];
            tlb_asid = FIELD_EX64(tlb->tlb_misc, TLB_MISC, ASID);
            tlb_g = FIELD_EX64(tlb->tlb_entry0, TLBENTRY, G);
            if (!tlb_g && tlb_asid == csr_asid) {
                tlb->tlb_misc = FIELD_DP64(tlb->tlb_misc, TLB_MISC, E, 0);
            }
        }
    }

    loongarch_tcache_flush(env);
    tlb_flush_by_mmuidx(env_cpu(env), loongarch_mmu_idxmap_for_mode(env));
}

void HELPER(tlbflush)(CPULoongArchState *env)
{
    int i, index;
    CPUSysState *sys = env_sys(env);

    index = FIELD_EX64(sys->CSR_TLBIDX, CSR_TLBIDX, INDEX);

    if (index < LOONGARCH_STLB) {
        /* STLB. One line per operation */
        for (i = 0; i < 8; i++) {
            int s_idx = i * 256 + (index % 256);
            env_tlb(env)[s_idx].tlb_misc = FIELD_DP64(env_tlb(env)[s_idx].tlb_misc,
                                                  TLB_MISC, E, 0);
        }
    } else if (index < LOONGARCH_TLB_MAX) {
        /* All MTLB entries */
        for (i = LOONGARCH_STLB; i < LOONGARCH_TLB_MAX; i++) {
            env_tlb(env)[i].tlb_misc = FIELD_DP64(env_tlb(env)[i].tlb_misc,
                                              TLB_MISC, E, 0);
        }
    }

    loongarch_tcache_flush(env);
    tlb_flush_by_mmuidx(env_cpu(env), loongarch_mmu_idxmap_for_mode(env));
}

void HELPER(invtlb_all)(CPULoongArchState *env)
{
    for (int i = 0; i < LOONGARCH_TLB_MAX; i++) {
        env_tlb(env)[i].tlb_misc = FIELD_DP64(env_tlb(env)[i].tlb_misc,
                                          TLB_MISC, E, 0);
    }
    loongarch_tcache_flush(env);
    tlb_flush_by_mmuidx(env_cpu(env), loongarch_mmu_idxmap_for_mode(env));
}

/*
 * LVZ invtlb ops, used by L1's KVM for stage-1/stage-2 maintenance:
 *   0x10 INVTLB_ALLGID_GVA_TO_GPA   flush guest TLB (all gids)
 *   0x11 INVTLB_ALLGID_GPA_TO_HPA   flush stage-2 (page tables only)
 *   0x12 INVTLB_ALLGID              flush root and guest TLBs
 *   0x13 INVTLB_GID_GVA_TO_GPA      flush guest TLB (one gid)
 *   0x14 INVTLB_GID_GPA_TO_HPA      flush stage-2 (one gid)
 *   0x15 INVTLB_GID_ALL             flush root and guest TLBs (one gid)
 *   0x16 INVTLB_GID_ADDR            flush stage-2 page (one gid, addr)
 * The QEMU softmmu TLB caches composed GVA->HPA entries, so every
 * stage-2 invalidation must flush it as well; gid filtering is not
 * implemented (everything is flushed).
 */
void HELPER(invtlb_lvz)(CPULoongArchState *env, uint32_t op)
{
    bool flush_root, flush_guest;
    int guest_idxmap = 0;
    int plv;

    for (plv = 0; plv < 4; plv++) {
        guest_idxmap |= BIT(MMU_GUEST_IDX_BASE + plv);
    }
    guest_idxmap |= BIT(MMU_GUEST_DA_IDX);

    switch (op) {
    case 0x10:      /* INVTLB_ALLGID_GVA_TO_GPA */
    case 0x13:      /* INVTLB_GID_GVA_TO_GPA */
        flush_root = false;
        flush_guest = true;
        break;
    case 0x11:      /* INVTLB_ALLGID_GPA_TO_HPA */
    case 0x14:      /* INVTLB_GID_GPA_TO_HPA */
    case 0x16:      /* INVTLB_GID_ADDR */
        flush_root = false;
        flush_guest = false;
        break;
    case 0x12:      /* INVTLB_ALLGID */
    case 0x15:      /* INVTLB_GID_ALL */
    default:
        flush_root = true;
        flush_guest = true;
        break;
    }

    if (flush_guest) {
        for (int i = 0; i < LOONGARCH_TLB_MAX; i++) {
            env->gtlb[i].tlb_misc = FIELD_DP64(env->gtlb[i].tlb_misc,
                                               TLB_MISC, E, 0);
        }
    }
    if (flush_root) {
        for (int i = 0; i < LOONGARCH_TLB_MAX; i++) {
            env->tlb[i].tlb_misc = FIELD_DP64(env->tlb[i].tlb_misc,
                                              TLB_MISC, E, 0);
        }
    }
    /*
     * Root-mode translations never depend on stage 2 or on the guest
     * TLB, so a guest-TLB or stage-2 flush only needs to drop the
     * composed guest entries; conversely a root-TLB flush does not
     * disturb them (the L1 re-establishes each one only slowly,
     * through a full stage-2 walk).
     */
    loongarch_tcache_flush(env);
    tlb_flush_by_mmuidx(env_cpu(env),
                        (flush_root ? loongarch_mmu_idxmap_for_mode(env)
                                    : 0) |
                        (flush_guest ? guest_idxmap : 0));
}

void HELPER(invtlb_all_g)(CPULoongArchState *env, uint32_t g)
{
    for (int i = 0; i < LOONGARCH_TLB_MAX; i++) {
        LoongArchTLB *tlb = &env_tlb(env)[i];
        uint8_t tlb_g = FIELD_EX64(tlb->tlb_entry0, TLBENTRY, G);

        if (tlb_g == g) {
            tlb->tlb_misc = FIELD_DP64(tlb->tlb_misc, TLB_MISC, E, 0);
        }
    }
    loongarch_tcache_flush(env);
    tlb_flush_by_mmuidx(env_cpu(env), loongarch_mmu_idxmap_for_mode(env));
}

void HELPER(invtlb_all_asid)(CPULoongArchState *env, target_ulong info)
{
    uint16_t asid = info & R_CSR_ASID_ASID_MASK;

    for (int i = 0; i < LOONGARCH_TLB_MAX; i++) {
        LoongArchTLB *tlb = &env_tlb(env)[i];
        uint8_t tlb_g = FIELD_EX64(tlb->tlb_entry0, TLBENTRY, G);
        uint16_t tlb_asid = FIELD_EX64(tlb->tlb_misc, TLB_MISC, ASID);

        if (!tlb_g && (tlb_asid == asid)) {
            tlb->tlb_misc = FIELD_DP64(tlb->tlb_misc, TLB_MISC, E, 0);
        }
    }
    loongarch_tcache_flush(env);
    tlb_flush_by_mmuidx(env_cpu(env), loongarch_mmu_idxmap_for_mode(env));
}

void HELPER(invtlb_page_asid)(CPULoongArchState *env, target_ulong info,
                             target_ulong addr)
{
    int asid = info & 0x3ff;
    const LoongArchTLB *tlb;
    tlb_match func;

    func = tlb_match_asid;
    tlb = loongarch_tlb_search_cb(env, addr, asid, func);
    if (tlb) {
        invalidate_tlb(env, tlb - env_tlb(env));
    }
}

void HELPER(invtlb_page_asid_or_g)(CPULoongArchState *env,
                                  target_ulong info, target_ulong addr)
{
    int asid = info & 0x3ff;
    const LoongArchTLB *tlb;
    tlb_match func;

    func = tlb_match_any;
    tlb = loongarch_tlb_search_cb(env, addr, asid, func);
    if (tlb) {
        invalidate_tlb(env, tlb - env_tlb(env));
    }
}

static void ptw_update_tlb(CPULoongArchState *env, MMUContext *context)
{
    int index;

    index = context->tlb_index;
    if (index < 0) {
        index = get_tlb_random_index(env, context->addr, context->ps);
    }

    update_tlb_index(env, context, index);
}

/*
 * Translation-result cache.  See cpu.h.  Direct-mapped on the
 * target-page number; an ASID/mmu_idx mismatch or a permission
 * mismatch just misses and falls back to the full walk, so the
 * cache never needs to raise anything itself.
 */
static LoongArchTCacheEntry *tcache_slot(CPULoongArchState *env,
                                         vaddr address)
{
    return &env->tcache[(address >> TARGET_PAGE_BITS) &
                        (LOONGARCH_TCACHE_SIZE - 1)];
}

void loongarch_tcache_flush(CPULoongArchState *env)
{
    memset(env->tcache, 0, sizeof(env->tcache));
}

static bool tcache_lookup(CPULoongArchState *env, vaddr address,
                          MMUAccessType access_type, int mmu_idx,
                          MMUContext *context)
{
    const LoongArchTCacheEntry *e = tcache_slot(env, address);
    uint32_t need;

    if (!e->valid || e->vaddr != (address & TARGET_PAGE_MASK) ||
        e->mmu_idx != mmu_idx ||
        e->asid != env_sys(env)->CSR_ASID) {
        return false;
    }
    need = access_type == MMU_DATA_STORE ? PAGE_WRITE :
           access_type == MMU_INST_FETCH ? PAGE_EXEC : PAGE_READ;
    if (!(e->prot & need)) {
        /* Let the full walk produce the right fault. */
        return false;
    }
    context->physical = e->physical;
    context->prot = e->prot;
    context->ps = e->ps;
    return true;
}

static void tcache_insert(CPULoongArchState *env, vaddr address, int mmu_idx,
                          const MMUContext *context, uint32_t prot)
{
    LoongArchTCacheEntry *e = tcache_slot(env, address);

    e->vaddr = address & TARGET_PAGE_MASK;
    e->asid = env_sys(env)->CSR_ASID;
    e->physical = context->physical;
    e->pte = context->pte;
    e->prot = prot;
    e->mmu_idx = mmu_idx;
    e->ps = context->ps;
    e->valid = true;
}

bool loongarch_cpu_tlb_fill(CPUState *cs, vaddr address, int size,
                            MMUAccessType access_type, int mmu_idx,
                            bool probe, uintptr_t retaddr)
{
    CPULoongArchState *env = cpu_env(cs);
    hwaddr physical;
    int prot;
    MMUContext context;
    TLBRet ret;

    /* Data access */
    context.addr = address;
    context.tlb_index = -1;
    context.stage2_fault = false;
    if (tcache_lookup(env, address, access_type, mmu_idx, &context)) {
        tlb_set_page(cs, address & TARGET_PAGE_MASK,
                     context.physical & TARGET_PAGE_MASK, context.prot,
                     mmu_idx, TARGET_PAGE_SIZE);
        return true;
    }
    ret = get_physical_address(env, &context, access_type, mmu_idx, 0);
    /*
     * The A/D pre-check below is root-only: in guest mode the
     * stage-2 walker has overwritten context.pte with the stage-2
     * PTE, and the hardware walk in the block after it performs the
     * stage-1 A/D update on the stage-1 PTE itself.
     */
    if (ret == TLBRET_MATCH && context.mmu_index != MMU_DA_IDX
        && context.mmu_index != MMU_GUEST_DA_IDX
        && cpu_has_ptw(env) && !cpu_in_guest_mode(env)) {
        bool need_update = true;

        if (access_type == MMU_DATA_STORE && pte_dirty(context.pte)) {
            need_update = false;
        } else if (access_type != MMU_DATA_STORE && pte_access(context.pte)) {
            need_update = false;
        }

        if (need_update) {
            /* Need update bit A/D in PTE entry, take PTW again */
            ret = TLBRET_NOMATCH;
        }
    }

    if (ret != TLBRET_MATCH && cpu_has_ptw(env)) {
        /* Take HW PTW if TLB missed or bit P is zero */
        if (ret == TLBRET_NOMATCH || ret == TLBRET_INVALID) {
            ret = loongarch_ptw(env, &context, access_type, mmu_idx, 0);
            if (ret == TLBRET_MATCH) {
                if (cpu_in_guest_mode(env)) {
                    /*
                     * LVZ: the walk produced a stage-1 translation,
                     * i.e. a GPA.  Compose it with stage 2 before
                     * anything is cached: the composed entry may
                     * only allow what both stages allow, and a
                     * stage-2 miss must exit to L1 (kvm_map_page
                     * fixes the mapping) rather than refill inside
                     * the guest.
                     */
                    int s1_prot = context.prot;
                    TLBRet s2_ret = loongarch_stage2_ptw(env, &context,
                                                         access_type);

                    if (s2_ret != TLBRET_MATCH) {
                        ret = s2_ret;
                    } else {
                        context.prot &= s1_prot;
                    }
                }
            }
            if (ret == TLBRET_MATCH) {
                ptw_update_tlb(env, &context);
            }
        } else if (context.tlb_index >= 0) {
            invalidate_tlb(env, context.tlb_index);
        }
    }

    if (ret == TLBRET_MATCH) {
        physical = context.physical;
        prot = context.prot;

        /*
         * Loads or instruction fetches must not cache write access to a
         * clean PTE. The first store must enter PTW to set D, whether this
         * translation came from the LoongArch TLB or a page table walk.
         * Store walks have already handled D, but context.pte may still
         * contain its old value. Direct mappings have no PTE to check.
         */
        if (cpu_has_ptw(env) && context.mmu_index != MMU_DA_IDX
            && context.mmu_index != MMU_GUEST_DA_IDX
            && access_type != MMU_DATA_STORE && !pte_dirty(context.pte)) {
            prot &= ~PAGE_WRITE;
        }

        if (context.mmu_index != MMU_DA_IDX &&
            context.mmu_index != MMU_GUEST_DA_IDX) {
            tcache_insert(env, address, mmu_idx, &context, prot);
        }

        tlb_set_page(cs, address & TARGET_PAGE_MASK,
                     physical & TARGET_PAGE_MASK, prot,
                     mmu_idx, TARGET_PAGE_SIZE);
        qemu_log_mask(CPU_LOG_MMU,
                      "%s address=%" VADDR_PRIx " physical " HWADDR_FMT_plx
                      " prot %d\n", __func__, address, physical, prot);
        return true;
    } else {
        qemu_log_mask(CPU_LOG_MMU,
                      "%s address=%" VADDR_PRIx " ret %d\n", __func__, address,
                      ret);
    }
    if (probe) {
        return false;
    }
    raise_mmu_exception(env, address, access_type, ret,
                        context.stage2_fault, context.physical);
    cpu_loop_exit_restore(cs, retaddr);
}

G_NORETURN void loongarch_cpu_do_unaligned_access(CPUState *cs, vaddr vaddr,
                                                  MMUAccessType access_type,
                                                  int mmu_idx,
                                                  uintptr_t retaddr)
{
    CPULoongArchState *env = cpu_env(cs);
    CPUSysState *sys = env_sys(env);

    /*
     * Unaligned accesses are currently triggered by atomic instructions
     * that impose alignment requirements on memory operands.
     */
    sys->CSR_BADV = vaddr;
    do_raise_exception(env, EXCCODE_ALE, retaddr);
}

static inline uint64_t loongarch_sanitize_hw_pte(CPULoongArchState *env,
                                                 uint64_t pte)
{
    uint64_t palen_mask = loongarch_palen_mask(env);
    uint64_t ppn_mask = is_la64(env) ? R_TLBENTRY_64_PPN_MASK : R_TLBENTRY_32_PPN_MASK;

    /*
     * Keep only architecturally-defined PTE bits. Guests may use some
     * otherwise-unused bits for software purposes.
     */
    pte &= env->hw_pte_mask;

    return (pte & ~ppn_mask) | ((pte & ppn_mask) & palen_mask);
}

/*
 * LVZ: the page-walk helper instructions (lddir/ldpte) executed by
 * the guest walk the L2 page tables, whose addresses are GPAs.
 * Translate each table read through the stage-2 tables first; a
 * stage-2 miss on a table page exits to L1 (kvm_map_page fixes the
 * mapping) and the walk restarts when the guest is re-entered.
 */
static uint64_t ptw_ldq(CPULoongArchState *env, uint64_t addr,
                        uintptr_t ra)
{
    if (cpu_in_guest_mode(env)) {
        MMUContext ctx = { .physical = addr, .addr = addr };
        TLBRet ret = loongarch_stage2_ptw(env, &ctx, MMU_DATA_LOAD);
        uint64_t val = 0;

        if (ret != TLBRET_MATCH) {
            raise_mmu_exception(env, addr, MMU_DATA_LOAD, ret,
                                ctx.stage2_fault, ctx.physical);
            cpu_loop_exit_restore(env_cpu(env), ra);
        }
        /*
         * ctx.physical is now the HPA; it must NOT go through the
         * softmmu again (the translated address would be treated as
         * a guest VA and re-translated through stage 2).
         */
        physical_memory_read(ctx.physical, &val, 8);
        return le64_to_cpu(val);
    }
    return cpu_ldq_le_data_ra(env, addr, ra);
}

target_ulong HELPER(lddir)(CPULoongArchState *env, target_ulong base,
                          uint32_t level, uint32_t mem_idx)
{
    uint64_t badvaddr;
    hwaddr index, phys;
    uint64_t palen_mask = loongarch_palen_mask(env);
    uint64_t dir_base, dir_width;
    uint64_t val;
    CPUSysState *sys = env_sys(env);

    if (unlikely((level == 0) || (level > 4))) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "Attepted LDDIR with level %u\n", level);
        return base;
    }

    if (FIELD_EX64(base, TLBENTRY, HUGE)) {
        if (unlikely(level == 4)) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "Attempted use of level 4 huge page\n");
            return base;
        }

        if (FIELD_EX64(base, TLBENTRY, LEVEL)) {
            return base;
        } else {
            return FIELD_DP64(base, TLBENTRY, LEVEL, level);
        }
    }

    badvaddr = sys->CSR_TLBRBADV;
    base = base & palen_mask;
    get_dir_base_width(env, &dir_base, &dir_width, level);
    index = (badvaddr >> dir_base) & ((1 << dir_width) - 1);
    phys = base | index << 3;
    val = ptw_ldq(env, phys, GETPC());

    return val & palen_mask;
}

void HELPER(ldpte)(CPULoongArchState *env, target_ulong base, target_ulong odd,
                  uint32_t mem_idx)
{
    hwaddr phys, tmp0, ptindex, ptoffset0, ptoffset1;
    CPUSysState *sys = env_sys(env);
    uint64_t pte_raw;
    uint64_t badv;
    uint64_t ptbase = FIELD_EX64(sys->CSR_PWCL, CSR_PWCL, PTBASE);
    uint64_t ptwidth = FIELD_EX64(sys->CSR_PWCL, CSR_PWCL, PTWIDTH);
    uint64_t palen_mask = loongarch_palen_mask(env);
    uint64_t dir_base, dir_width;
    uint8_t  ps;


    /*
     * The parameter "base" has only two types,
     * one is the page table base address,
     * whose bit 6 should be 0,
     * and the other is the huge page entry,
     * whose bit 6 should be 1.
     */
    if (FIELD_EX64(base, TLBENTRY, HUGE)) {
        /*
         * Gets the huge page level and Gets huge page size.
         * Clears the huge page level information in the entry.
         * Clears huge page bit.
         * Move HGLOBAL bit to GLOBAL bit.
         */
        get_dir_base_width(env, &dir_base, &dir_width,
                           FIELD_EX64(base, TLBENTRY, LEVEL));

        base = FIELD_DP64(base, TLBENTRY, LEVEL, 0);
        base = FIELD_DP64(base, TLBENTRY, HUGE, 0);
        if (FIELD_EX64(base, TLBENTRY, HGLOBAL)) {
            base = FIELD_DP64(base, TLBENTRY, HGLOBAL, 0);
            base = FIELD_DP64(base, TLBENTRY, G, 1);
        }

        ps = dir_base + dir_width - 1;
        /*
         * Huge pages are evenly split into parity pages
         * when loaded into the tlb,
         * so the tlb page size needs to be divided by 2.
         */
        tmp0 = loongarch_sanitize_hw_pte(env, base);
        if (odd) {
            tmp0 += MAKE_64BIT_MASK(ps, 1);
        }

        if (!check_ps(env, ps)) {
            qemu_log_mask(LOG_GUEST_ERROR, "Illegal huge pagesize %d\n", ps);
            return;
        }
    } else {
        badv = sys->CSR_TLBRBADV;

        base = base & palen_mask;

        ptindex = (badv >> ptbase) & ((1 << ptwidth) - 1);
        ptindex = ptindex & ~0x1;   /* clear bit 0 */
        ptoffset0 = ptindex << 3;
        ptoffset1 = (ptindex + 1) << 3;
        phys = base | (odd ? ptoffset1 : ptoffset0);
        pte_raw = ptw_ldq(env, phys, GETPC());
        tmp0 = loongarch_sanitize_hw_pte(env, pte_raw);
        ps = ptbase;
    }

    if (odd) {
        sys->CSR_TLBRELO1 = tmp0;
    } else {
        sys->CSR_TLBRELO0 = tmp0;
    }
    sys->CSR_TLBREHI = FIELD_DP64(sys->CSR_TLBREHI, CSR_TLBREHI, PS, ps);
}

static TLBRet loongarch_map_tlb_entry(CPULoongArchState *env,
                                      MMUContext *context,
                                      MMUAccessType access_type, int index,
                                      int mmu_idx)
{
    const LoongArchTLB *tlb = &env_tlb(env)[index];
    uint8_t tlb_ps, n;

    tlb_ps = FIELD_EX64(tlb->tlb_misc, TLB_MISC, PS);
    n = (context->addr >> tlb_ps) & 0x1;/* Odd or even */
    context->pte = n ? tlb->tlb_entry1 : tlb->tlb_entry0;
    context->ps = tlb_ps;
    context->tlb_index = index;
    return loongarch_check_pte(env, context, access_type, mmu_idx);
}

TLBRet loongarch_get_addr_from_tlb(CPULoongArchState *env,
                                   MMUContext *context,
                                   MMUAccessType access_type, int mmu_idx)
{
    int index, match;

    match = loongarch_tlb_search(env, context->addr, &index);
    if (match) {
        return loongarch_map_tlb_entry(env, context, access_type, index,
                                       mmu_idx);
    }

    return TLBRET_NOMATCH;
}
