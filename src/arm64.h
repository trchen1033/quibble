/* Copyright (c) Mark Harmstone 2020
 *
 * This file is part of Quibble.
 *
 * Quibble is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public Licence as published by
 * the Free Software Foundation, either version 3 of the Licence, or
 * (at your option) any later version.
 *
 * Quibble is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public Licence for more details.
 *
 * You should have received a copy of the GNU Lesser General Public Licence
 * along with Quibble.  If not, see <http://www.gnu.org/licenses/>. */

#pragma once

#include <stdint.h>

#ifdef __aarch64__

#define read_sysreg(r) ({ \
    uint64_t __val; \
    __asm__ __volatile__ ("mrs %0, " #r : "=r" (__val)); \
    __val; \
})

#define write_sysreg(r, v) do { \
    uint64_t __val = (uint64_t)(v); \
    __asm__ __volatile__ ("msr " #r ", %0" : : "r" (__val)); \
} while (0)

static inline void isb() {
    __asm__ __volatile__ ("isb" ::: "memory");
}

static inline void dsb_sy() {
    __asm__ __volatile__ ("dsb sy" ::: "memory");
}

static inline unsigned int current_el() {
    return (read_sysreg(CurrentEL) >> 2) & 3;
}

/* Stage 1 translation table descriptor, 4KB granule. */
typedef union {
    struct {
        uint64_t Valid : 1;
        uint64_t Table : 1;          // 1 for table and page descriptors
        uint64_t AttrIndx : 3;       // index into MAIR_EL1
        uint64_t NS : 1;
        uint64_t AP : 2;             // access permissions
        uint64_t SH : 2;             // shareability
        uint64_t AF : 1;             // access flag
        uint64_t nG : 1;             // not global
        uint64_t PageFrameNumber : 36;
        uint64_t Reserved : 4;
        uint64_t Contiguous : 1;
        uint64_t PXN : 1;
        uint64_t UXN : 1;
        uint64_t Writable : 1;       // NT software bit
        uint64_t Software : 3;
        uint64_t Ignored : 5;
    };
    uint64_t Value;
} ARM64_PTE;

static_assert(sizeof(ARM64_PTE) == 8, "ARM64_PTE has incorrect size.");

#define ARM64_SH_INNER          3

/* The system register values winload's BlpMmArm64KernelSetup hands to the
 * kernel. NT never programs MAIR_EL1 itself, and its PTEs assume this layout:
 * 0 is normal write-back memory, 1 is device memory, 2 is write-through and
 * 3 is non-cacheable. */
#define ARM64_NT_MAIR           0x44bb00ff44bb00ffull
#define ARM64_NT_TCR            0x15b5513511ull // T0SZ = T1SZ = 17, 4KB granules, WB walks, 48-bit IPS, 16-bit ASIDs
#define ARM64_NT_SCTLR          0x30d0591dull   // MMU and caches on, no alignment checking

#define ARM64_ATTR_NORMAL       0
#define ARM64_ATTR_DEVICE       1
#define ARM64_ATTR_WRITETHROUGH 2
#define ARM64_ATTR_NONCACHED    3

#define ARM64_AP_KERNEL_RW      0

#endif
