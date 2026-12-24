/* SPDX-License-Identifier: GPL-2.0-or-later */


#include "qemu/osdep.h"
#include "trace.h"
#include "hw/s390x/s390-aen.h"

static S390AenState aen_state;

S390AenState *s390_aen(void)
{
    return &aen_state;
}

void s390_aen_set_controls(uint64_t faisb, uint64_t gait, uint8_t afi,
                           uint16_t faal)
{
    aen_state.enabled = true;
    aen_state.faisb = faisb;
    aen_state.gait = gait;
    aen_state.afi = afi;
    aen_state.faal = faal;
    trace_s390_aen_controls(faisb, gait, afi, faal);
}

void s390_aen_set_gib(uint64_t gib, uint8_t nisc)
{
    aen_state.gib = gib;
    aen_state.gib_nisc = nisc;
    trace_s390_aen_sgib(gib, nisc);
}

void s390_aen_clear(void)
{
    memset(&aen_state, 0, sizeof(aen_state));
}
