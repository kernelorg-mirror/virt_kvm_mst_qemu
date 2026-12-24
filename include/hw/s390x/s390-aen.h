/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifndef HW_S390X_AEN_H
#define HW_S390X_AEN_H

#include "qemu/osdep.h"

typedef struct S390AenState {
    /* set by SIC mode 2 (set AEN controls) */
    bool enabled;
    uint64_t faisb;         /* host summary bit vector address */
    uint64_t gait;          /* GAITE array address */
    uint8_t afi;            /* forwarding ISC */
    uint16_t faal;          /* GAITE array length */

    /* set by CHSC SGB (set GIB) */
    uint64_t gib;           /* guest interruption bridge address */
    uint8_t gib_nisc;       /* forwarding ISC from the GIB */
} S390AenState;

S390AenState *s390_aen(void);
void s390_aen_clear(void);
void s390_aen_set_controls(uint64_t faisb, uint64_t gait, uint8_t afi,
                           uint16_t faal);
void s390_aen_set_gib(uint64_t gib, uint8_t nisc);

#endif /* HW_S390X_AEN_H */
