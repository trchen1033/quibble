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

#include <stdint.h>
#include <intrin.h>
#include "quibble.h"
#include "tpm.h"
#include "misc.h"
#include "x86.h"
#include "arm64.h"
#include "print.h"

#ifdef _X86_
bool pae = true;
HARDWARE_PTE* page_directory;
HARDWARE_PTE_PAE* pdpt;
#elif defined(__x86_64__)
HARDWARE_PTE_PAE* pml4;
#elif defined(__aarch64__)
ARM64_PTE* ttbr_root; // shared by TTBR0_EL1 and TTBR1_EL1
#endif

#ifdef _WIN64
#define HAL_MEMORY 0xffffffffffc00000
#endif

EFI_MEMORY_DESCRIPTOR* efi_memory_map;
EFI_MEMORY_DESCRIPTOR* efi_runtime_map;
UINTN efi_map_size, efi_runtime_map_size, map_desc_size;
extern void* apic;

static TYPE_OF_MEMORY map_memory_type(UINTN memory_type) {
    switch (memory_type) {
        case EfiACPIReclaimMemory:
        case EfiACPIMemoryNVS:
        case EfiPalCode:
            return LoaderSpecialMemory;

        case EfiUnusableMemory:
            return LoaderBad;

        default:
            return LoaderFree;
    }
}

void* fix_address_mapping(void* addr, void* pa, void* va) {
    return (uint8_t*)addr - (uint8_t*)pa + (uint8_t*)va;
}

void* find_virtual_address(void* pa, LIST_ENTRY* mappings) {
    LIST_ENTRY* le;

    le = mappings->Flink;
    while (le != mappings) {
        mapping* m = _CR(le, mapping, list_entry);

        if (m->va) {
            if ((uint8_t*)pa >= (uint8_t*)m->pa && (uint8_t*)pa < (uint8_t*)m->pa + (m->pages * EFI_PAGE_SIZE))
                return (uint8_t*)pa - (uint8_t*)m->pa + (uint8_t*)m->va;
        }

        le = le->Flink;
    }

    {
        char s[255], *p;

        p = stpcpy(s, "Could not find virtual address for physical address ");
        p = hex_to_str(p, (uintptr_t)pa);
        p = stpcpy(p, ".\n");

        print_string(s);
    }

    return NULL;
}

#ifdef __aarch64__
/* Switch from the firmware's identity map to our tables. The loader's code is
 * identity-mapped (see process_memory_map), so execution carries on regardless. */
static void arm64_switch_page_tables() {
    // mask debug, SError, IRQ and FIQ - the kernel unmasks them when it's ready
    __asm__ __volatile__ ("msr daifset, #0xf" ::: "memory");

    dsb_sy();

    /* Same sequence as winload's BlpArchTransferToKernelState: turn off the MMU
     * and caches, swap the tables and attributes, and turn it all back on with
     * the values NT expects. Nothing in here touches memory, and the loader's
     * code is identity-mapped in our tables. */
    __asm__ __volatile__ (
        "mrs x4, sctlr_el1\n\t"
        "mov x5, #0x1005\n\t"             // M, C, I
        "bic x4, x4, x5\n\t"
        "msr sctlr_el1, x4\n\t"
        "dsb sy\n\t"
        "isb\n\t"
        "msr mair_el1, %4\n\t"
        "msr tcr_el1, %2\n\t"
        "isb\n\t"
        "msr ttbr1_el1, %1\n\t"
        "isb\n\t"
        "msr ttbr0_el1, %0\n\t"
        "isb\n\t"
        "tlbi vmalle1\n\t"
        "dsb sy\n\t"
        "isb\n\t"
        "ic iallu\n\t"
        "dsb sy\n\t"
        "isb\n\t"
        "msr sctlr_el1, %3\n\t"
        "dsb sy\n\t"
        "isb\n\t"
        :
        : "r" ((uintptr_t)ttbr_root), "r" ((uintptr_t)ttbr_root + 0x800), "r" (ARM64_NT_TCR),
          "r" (ARM64_NT_SCTLR), "r" (ARM64_NT_MAIR)
        : "x4", "x5", "memory"
    );
}

/* Anything which the firmware describes as RAM gets mapped as normal cacheable
 * memory, everything else (MMIO, the framebuffer, etc.) as device memory. */
static unsigned int arm64_memory_attribute(uint64_t pa) {
    if (!efi_memory_map)
        return ARM64_ATTR_NORMAL;

    for (auto desc = efi_memory_map;
         (uint8_t*)desc < (uint8_t*)efi_memory_map + efi_map_size;
         desc = (EFI_MEMORY_DESCRIPTOR*)((uint8_t*)desc + map_desc_size)) {
        if (pa < desc->PhysicalStart || pa >= desc->PhysicalStart + (desc->NumberOfPages << EFI_PAGE_SHIFT))
            continue;

        switch (desc->Type) {
            case EfiReservedMemoryType:
            case EfiMemoryMappedIO:
            case EfiMemoryMappedIOPortSpace:
                return ARM64_ATTR_DEVICE;

            default:
                return desc->Attribute & EFI_MEMORY_WB ? ARM64_ATTR_NORMAL : ARM64_ATTR_DEVICE;
        }
    }

    return ARM64_ATTR_DEVICE;
}
#endif

#ifdef __aarch64__
/* Return the level 3 entry for va, creating any missing tables on the way. */
static EFI_STATUS arm64_get_pte(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings, uintptr_t va, ARM64_PTE** ret) {
    ARM64_PTE* table = ttbr_root;

    // levels 0 to 2 are table descriptors, level 3 is the page itself
    for (unsigned int level = 0; level < 3; level++) {
        unsigned int index = (va >> (39 - (9 * level))) & 0x1ff;

        if (!table[index].Valid) {
            EFI_STATUS Status;
            EFI_PHYSICAL_ADDRESS addr;

            Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
            if (EFI_ERROR(Status)) {
                print_error("AllocatePages", Status);
                return Status;
            }

            Status = add_mapping(bs, mappings, NULL, (void*)(uintptr_t)addr, 1, LoaderMemoryData);
            if (EFI_ERROR(Status)) {
                print_error("add_mapping", Status);
                return Status;
            }

            memset((void*)(uintptr_t)addr, 0, EFI_PAGE_SIZE);

            /* NT walks its page tables through the self-map, where table
             * descriptors get used as page descriptors - so they need an access
             * flag and memory attributes, like a page. The self-map shows each
             * process's own tables, so in the kernel half these translations
             * must also be non-global, or the TLB hands out stale page tables
             * after an address space switch. This matches the "OS" PTEs which
             * winload's BlpMmArm64KernelSetup converts everything to. */
            table[index].Value = 0;
            table[index].PageFrameNumber = addr >> EFI_PAGE_SHIFT;
            table[index].AttrIndx = ARM64_ATTR_NORMAL;
            table[index].SH = ARM64_SH_INNER;
            table[index].AF = 1;
            table[index].nG = va >= 0xffff800000000000 ? 1 : 0;
            table[index].UXN = 1;
            table[index].Table = 1;
            table[index].Valid = 1;
        }

        table = (ARM64_PTE*)(uintptr_t)((uint64_t)table[index].PageFrameNumber << EFI_PAGE_SHIFT);
    }

    *ret = &table[(va >> 12) & 0x1ff];

    return EFI_SUCCESS;
}

/* Like on amd64, the HAL maps pages in the last four megabytes of VA space,
 * and expects the page tables for that to be there already. */
static EFI_STATUS add_hal_mappings(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings) {
    for (uintptr_t va = HAL_MEMORY; va != 0; va += 0x200000) { // one page table per 2MB
        EFI_STATUS Status;
        ARM64_PTE* pte;

        Status = arm64_get_pte(bs, mappings, va, &pte);
        if (EFI_ERROR(Status))
            return Status;
    }

    return EFI_SUCCESS;
}
#endif

static EFI_STATUS map_memory(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings, uintptr_t va, uintptr_t pa, unsigned int pages) {
    uintptr_t pfn = pa >> EFI_PAGE_SHIFT;

#ifdef _X86_
    UNUSED(mappings);

    if (pae) {
        do {
            HARDWARE_PTE_PAE* dir = (HARDWARE_PTE_PAE*)(pdpt[va >> 30].PageFrameNumber * EFI_PAGE_SIZE);
            unsigned int index = (va >> 21) & 0x1ff;
            unsigned int index2 = (va & 0x1ff000) >> 12;
            HARDWARE_PTE_PAE* page_table;

            if (!dir[index].Valid) { // allocate new page table
                EFI_STATUS Status;
                EFI_PHYSICAL_ADDRESS addr;

                Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
                if (EFI_ERROR(Status)) {
                    print_error("AllocatePages", Status);
                    return Status;
                }

                memset((void*)(uintptr_t)addr, 0, EFI_PAGE_SIZE);

                dir[index].PageFrameNumber = addr / EFI_PAGE_SIZE;
                dir[index].Valid = 1;
                dir[index].Write = 1;

                page_table = (HARDWARE_PTE_PAE*)(uintptr_t)addr;
            } else
                page_table = (HARDWARE_PTE_PAE*)(dir[index].PageFrameNumber * EFI_PAGE_SIZE);

            page_table[index2].PageFrameNumber = pfn;
            page_table[index2].Valid = 1;
            page_table[index2].Write = 1;

            va += EFI_PAGE_SIZE;
            pfn++;
            pages--;
        } while (pages > 0);
    } else {
        do {
            unsigned int index = va >> 22;
            unsigned int index2 = (va & 0x3ff000) >> 12;
            HARDWARE_PTE* page_table;

            if (!page_directory[index].Valid) { // allocate new page table
                EFI_STATUS Status;
                EFI_PHYSICAL_ADDRESS addr;

                Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
                if (EFI_ERROR(Status)) {
                    print_error("AllocatePages", Status);
                    return Status;
                }

                memset((void*)(uintptr_t)addr, 0, EFI_PAGE_SIZE);

                page_directory[index].PageFrameNumber = addr / EFI_PAGE_SIZE;
                page_directory[index].Valid = 1;
                page_directory[index].Write = 1;

                page_table = (HARDWARE_PTE*)(uintptr_t)addr;
            } else
                page_table = (HARDWARE_PTE*)(page_directory[index].PageFrameNumber * EFI_PAGE_SIZE);

            page_table[index2].PageFrameNumber = pfn;
            page_table[index2].Valid = 1;
            page_table[index2].Write = 1;

            va += EFI_PAGE_SIZE;
            pfn++;
            pages--;
        } while (pages > 0);
    }
#elif defined(__x86_64__)
    do {
        HARDWARE_PTE_PAE* pdpt;
        HARDWARE_PTE_PAE* pd;
        HARDWARE_PTE_PAE* pt;
        unsigned int index = (va & 0xff8000000000) >> 39;
        unsigned int index2 = (va & 0x7fc0000000) >> 30;
        unsigned int index3 = (va & 0x3fe00000) >> 21;
        unsigned int index4 = (va & 0x1ff000) >> 12;

        if (!pml4[index].Valid) {
            EFI_STATUS Status;
            EFI_PHYSICAL_ADDRESS addr;

            Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
            if (EFI_ERROR(Status)) {
                print_error("AllocatePages", Status);
                return Status;
            }

            Status = add_mapping(bs, mappings, NULL, (void*)(uintptr_t)addr, 1, LoaderMemoryData);
            if (EFI_ERROR(Status)) {
                print_error("add_mapping", Status);
                return Status;
            }

            memset((void*)(uintptr_t)addr, 0, EFI_PAGE_SIZE);

            pml4[index].PageFrameNumber = addr / EFI_PAGE_SIZE;
            pml4[index].Valid = 1;
            pml4[index].Write = 1;

            pdpt = (HARDWARE_PTE_PAE*)(uintptr_t)addr;
        } else {
            uint64_t ptr;

            /* Somewhat surprising behaviour from gcc here - combining the following two lines into one
             * results in the value being sign-extended. Compiler bug? */

            ptr = pml4[index].PageFrameNumber;
            ptr <<= EFI_PAGE_SHIFT;

            pdpt = (HARDWARE_PTE_PAE*)(uintptr_t)ptr;
        }

        if (!pdpt[index2].Valid) {
            EFI_STATUS Status;
            EFI_PHYSICAL_ADDRESS addr;

            Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
            if (EFI_ERROR(Status)) {
                print_error("AllocatePages", Status);
                return Status;
            }

            Status = add_mapping(bs, mappings, NULL, (void*)(uintptr_t)addr, 1, LoaderMemoryData);
            if (EFI_ERROR(Status)) {
                print_error("add_mapping", Status);
                return Status;
            }

            memset((void*)(uintptr_t)addr, 0, EFI_PAGE_SIZE);

            pdpt[index2].PageFrameNumber = addr / EFI_PAGE_SIZE;
            pdpt[index2].Valid = 1;
            pdpt[index2].Write = 1;

            pd = (HARDWARE_PTE_PAE*)(uintptr_t)addr;
        } else {
            uint64_t ptr;

            ptr = pdpt[index2].PageFrameNumber;
            ptr <<= EFI_PAGE_SHIFT;

            pd = (HARDWARE_PTE_PAE*)(uintptr_t)ptr;
        }

        if (!pd[index3].Valid) {
            EFI_STATUS Status;
            EFI_PHYSICAL_ADDRESS addr;

            Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
            if (EFI_ERROR(Status)) {
                print_error("AllocatePages", Status);
                return Status;
            }

            Status = add_mapping(bs, mappings, NULL, (void*)(uintptr_t)addr, 1, LoaderMemoryData);
            if (EFI_ERROR(Status)) {
                print_error("add_mapping", Status);
                return Status;
            }

            memset((void*)(uintptr_t)addr, 0, EFI_PAGE_SIZE);

            pd[index3].PageFrameNumber = addr / EFI_PAGE_SIZE;
            pd[index3].Valid = 1;
            pd[index3].Write = 1;

            pt = (HARDWARE_PTE_PAE*)(uintptr_t)addr;
        } else {
            uint64_t ptr;

            ptr = pd[index3].PageFrameNumber;
            ptr <<= EFI_PAGE_SHIFT;

            pt = (HARDWARE_PTE_PAE*)(uintptr_t)ptr;
        }

        pt[index4].PageFrameNumber = pfn;
        pt[index4].Valid = 1;
        pt[index4].Write = 1;

        va += EFI_PAGE_SIZE;
        pfn++;
        pages--;
    } while (pages > 0);
#elif defined(__aarch64__)
    do {
        EFI_STATUS Status;
        ARM64_PTE* pte;

        Status = arm64_get_pte(bs, mappings, va, &pte);
        if (EFI_ERROR(Status))
            return Status;

        pte->Value = 0;
        pte->PageFrameNumber = pfn;
        pte->AttrIndx = arm64_memory_attribute(pfn << EFI_PAGE_SHIFT);
        pte->SH = pte->AttrIndx == ARM64_ATTR_DEVICE ? 0 : ARM64_SH_INNER;
        pte->AP = ARM64_AP_KERNEL_RW;
        pte->AF = 1;
        pte->UXN = 1;
        pte->PXN = pte->AttrIndx == ARM64_ATTR_DEVICE ? 1 : 0;
        pte->Table = 1;
        pte->Valid = 1;

        va += EFI_PAGE_SIZE;
        pfn++;
        pages--;
    } while (pages > 0);
#endif

    return EFI_SUCCESS;
}

EFI_STATUS add_mapping(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings, void* va, void* pa, unsigned int pages,
                       TYPE_OF_MEMORY type) {
    EFI_STATUS Status;
    mapping* m;
    LIST_ENTRY* le;
    void* pa_end = (uint8_t*)pa + (pages * EFI_PAGE_SIZE) - 1;

    Status = bs->AllocatePool(EfiLoaderData, sizeof(mapping), (void**)&m);
    if (EFI_ERROR(Status)) {
        print_error("AllocatePool", Status);
        return Status;
    }

    m->va = va;
    m->pa = pa;
    m->pages = pages;
    m->type = type;

    le = mappings->Flink;
    while (le != mappings) {
        mapping* m2 = _CR(le, mapping, list_entry);
        void* pa2_end = (uint8_t*)m2->pa + (m2->pages * EFI_PAGE_SIZE) - 1;

        if (pa_end > m2->pa && pa_end <= pa2_end) { // split off beginning of block
            mapping* m3;
            size_t pages2;

            if (m2->type != LoaderFree) {
                print_string("error - cutting into non-free mapping\n");
                halt();
                return EFI_INVALID_PARAMETER;
            }

            pages2 = ((uint8_t*)pa2_end - (uint8_t*)pa_end) / EFI_PAGE_SIZE;

            if (pages2 > 0) {
                Status = bs->AllocatePool(EfiLoaderData, sizeof(mapping), (void**)&m3);
                if (EFI_ERROR(Status)) {
                    print_error("AllocatePool", Status);
                    return Status;
                }

                m3->va = NULL;
                m3->pa = (uint8_t*)pa_end + 1;
                m3->pages = pages2;
                m3->type = m2->type;

                InsertHeadList(&m2->list_entry, &m3->list_entry);
            }

            m2->pages = ((uint8_t*)pa_end + 1 - (uint8_t*)m2->pa) / EFI_PAGE_SIZE;

            pa2_end = (uint8_t*)m2->pa + (m2->pages * EFI_PAGE_SIZE) - 1;
        }

        if (m->pa > m2->pa && m->pa < pa2_end) { // split off end of block
            mapping* m3;
            size_t pages2;

            if (m2->type != LoaderFree) {
                print_string("error - cutting into non-free mapping\n");
                halt();
                return EFI_INVALID_PARAMETER;
            }

            pages2 = ((uint8_t*)pa2_end + 1 - (uint8_t*)m->pa) / EFI_PAGE_SIZE;

            if (pages2 > 0) {
                Status = bs->AllocatePool(EfiLoaderData, sizeof(mapping), (void**)&m3);
                if (EFI_ERROR(Status)) {
                    print_error("AllocatePool", Status);
                    return Status;
                }

                m3->va = NULL;
                m3->pa = m->pa;
                m3->pages = pages2;
                m3->type = m2->type;

                InsertHeadList(&m2->list_entry, &m3->list_entry);
            }

            m2->pages = ((uint8_t*)m->pa - (uint8_t*)m2->pa) / EFI_PAGE_SIZE;

            pa2_end = (uint8_t*)m2->pa + (m2->pages * EFI_PAGE_SIZE) - 1;
        }

        if ((m2->pa >= m->pa && pa2_end <= pa_end) || m2->pages == 0) { // remove block entirely
            LIST_ENTRY* le2 = le->Flink;

            if (m2->type != LoaderFree) {
                print_string("error - cutting into non-free mapping\n");
                halt();
                return EFI_INVALID_PARAMETER;
            }

            RemoveEntryList(&m2->list_entry);
            bs->FreePool(m2);

            le = le2;
            continue;
        }

        if (m2->pa > m->pa) {
            InsertHeadList(m2->list_entry.Blink, &m->list_entry);

            return EFI_SUCCESS;
        }

        le = le->Flink;
    }

    InsertTailList(mappings, &m->list_entry);

    return EFI_SUCCESS;
}

EFI_STATUS process_memory_map(EFI_BOOT_SERVICES* bs, void** va, LIST_ENTRY* mappings) {
    EFI_STATUS Status;
    UINTN key, count;
    UINT32 version;
    EFI_MEMORY_DESCRIPTOR* desc = NULL;
    uint8_t* va2 = (uint8_t*)*va;
    bool map_video_ram = true, map_first_page = true;

    efi_map_size = 0;

    do {
        EFI_STATUS Status2;

        Status = bs->GetMemoryMap(&efi_map_size, desc, &key, &map_desc_size, &version);

        if (!EFI_ERROR(Status))
            break;
        else if (Status != EFI_BUFFER_TOO_SMALL) {
            print_error("GetMemoryMap", Status);

            if (desc)
                bs->FreePool(desc);

            return Status;
        }

        if (desc)
            bs->FreePool(desc);

        Status2 = bs->AllocatePool(EfiLoaderData, efi_map_size, (void**)&desc);
        if (EFI_ERROR(Status2)) {
            print_error("AllocatePool", Status2);
            return Status2;
        }
    } while (Status == EFI_BUFFER_TOO_SMALL);

    if (!desc)
        return EFI_INVALID_PARAMETER;

    count = efi_map_size / map_desc_size;
    efi_memory_map = desc;

    for (unsigned int i = 0; i < count; i++) {
        TYPE_OF_MEMORY memory_type = map_memory_type(desc->Type);

#ifdef _X86_
        if (desc->PhysicalStart > 0xffffffff) {
            desc = (EFI_MEMORY_DESCRIPTOR*)((uint8_t*)desc + map_desc_size);
            continue;
        }

        if (desc->PhysicalStart + (desc->NumberOfPages << EFI_PAGE_SHIFT) > 0xffffffff)
            desc->NumberOfPages = (0x100000000 - desc->PhysicalStart) >> EFI_PAGE_SHIFT;
#endif

        // skip addresses not intended to be mapped, e.g. PCI BAR on qemu q35
        if (desc->Type == EfiReservedMemoryType) {
            desc = (EFI_MEMORY_DESCRIPTOR*)((uint8_t*)desc + map_desc_size);
            continue;
        }

        if (memory_type != LoaderFree) {
            Status = add_mapping(bs, mappings, va2, (void*)(uintptr_t)desc->PhysicalStart,
                                 desc->NumberOfPages, memory_type);
            if (EFI_ERROR(Status)) {
                print_error("add_mapping", Status);
                return Status;
            }

            va2 += desc->NumberOfPages * EFI_PAGE_SIZE;

            if (desc->PhysicalStart <= 0xa0000 && desc->PhysicalStart + (desc->NumberOfPages << EFI_PAGE_SHIFT) > 0xa0000)
                map_video_ram = false;

            if (desc->PhysicalStart == 0)
                map_first_page = false;
        } else {
            Status = add_mapping(bs, mappings, NULL, (void*)(uintptr_t)desc->PhysicalStart,
                                 desc->NumberOfPages, LoaderFree);
            if (EFI_ERROR(Status)) {
                print_error("add_mapping", Status);
                return Status;
            }
        }

        // do identity map where we need to
        if (desc->Type == EfiLoaderCode) {
            Status = add_mapping(bs, mappings, (void*)(uintptr_t)desc->PhysicalStart, (void*)(uintptr_t)desc->PhysicalStart,
                                 desc->NumberOfPages, LoaderFirmwareTemporary);
            if (EFI_ERROR(Status)) {
                print_error("add_mapping", Status);
                return Status;
            }
        }

        desc = (EFI_MEMORY_DESCRIPTOR*)((uint8_t*)desc + map_desc_size);
    }

    // add video RAM and BIOS ROM, if not reported by GetMemoryMap
    if (map_video_ram) {
        Status = add_mapping(bs, mappings, NULL, (void*)0xa0000, 0x60, LoaderFirmwarePermanent);
        if (EFI_ERROR(Status)) {
            print_error("add_mapping", Status);
            return Status;
        }
    }

    if (map_first_page) {
        Status = add_mapping(bs, mappings, NULL, (void*)0, 1, LoaderFirmwarePermanent);
        if (EFI_ERROR(Status)) {
            print_error("add_mapping", Status);
            return Status;
        }
    }

    *va = va2;

    return EFI_SUCCESS;
}

template<typename D>
static EFI_STATUS setup_memory_descriptor_list(LIST_ENTRY* mappings, LIST_ENTRY& mdl, void* pa, void* va) {
    LIST_ENTRY* le;
    void* data;

    data = pa;

    // populate list based on mappings

    le = mappings->Flink;
    while (le != mappings) {
        mapping* m = _CR(le, mapping, list_entry);
        D* mad = (D*)data;

        mad->MemoryType = m->type;
        mad->BasePage = (uintptr_t)m->pa / EFI_PAGE_SIZE;
        mad->PageCount = m->pages;

        InsertTailList(&mdl, &mad->ListEntry);

        data = (uint8_t*)data + sizeof(D);

        le = le->Flink;
    }

    // merge together where we can

    le = mdl.Flink;
    while (le != &mdl) {
        D* mad = _CR(le, D, ListEntry);
        D* mad2 = _CR(le->Flink, D, ListEntry);

        if (le->Flink == &mdl)
            break;

        if (mad->BasePage + mad->PageCount == mad2->BasePage && mad->MemoryType == mad2->MemoryType) {
            mad->PageCount += mad2->PageCount;
            RemoveEntryList(&mad2->ListEntry);
            continue;
        }

        le = le->Flink;
    }

    // change to virtual addresses

    le = mdl.Flink;

    while (le != &mdl) {
        LIST_ENTRY* le2 = le->Flink;

        if (le->Flink == &mdl)
            le->Flink = mdl.Flink->Blink;
        else
            le->Flink = (LIST_ENTRY*)fix_address_mapping(le->Flink, pa, va);

        if (le->Blink == &mdl)
            le->Blink = (LIST_ENTRY*)find_virtual_address(le->Blink, mappings);
        else
            le->Blink = (LIST_ENTRY*)fix_address_mapping(le->Blink, pa, va);

        le = le2;
    }

    mdl.Flink = (LIST_ENTRY*)fix_address_mapping(mdl.Flink, pa, va);
    mdl.Blink = (LIST_ENTRY*)fix_address_mapping(mdl.Blink, pa, va);

    return EFI_SUCCESS;
}

static EFI_STATUS allocate_mdl(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings, void* va,
                               void** pa, size_t* mdl_pages, bool win11_descriptors) {
    EFI_STATUS Status;
    unsigned int num_entries = 0;
    LIST_ENTRY* le;
    size_t pages;
    EFI_PHYSICAL_ADDRESS addr;

    // FIXME - ought to loop until no. of pages required for list is stable

    // count entries needed
    le = mappings->Flink;
    while (le != mappings) {
        num_entries++;
        le = le->Flink;
    }

    // add one for list itself
    num_entries++;

    // allocate pages for list
#ifdef __x86_64__
    if (win11_descriptors)
        pages = page_count(num_entries * sizeof(MEMORY_ALLOCATION_DESCRIPTOR_WIN11));
    else
#endif
        pages = page_count(num_entries * sizeof(MEMORY_ALLOCATION_DESCRIPTOR));

    Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, pages, &addr);
    if (EFI_ERROR(Status)) {
        print_error("AllocatePages", Status);
        return Status;
    }

    Status = add_mapping(bs, mappings, va, (void*)(uintptr_t)addr, pages, LoaderMemoryData);
    if (EFI_ERROR(Status)) {
        print_error("add_mapping", Status);
        return Status;
    }

    *pa = (void*)(uintptr_t)addr;
    *mdl_pages = pages;

    return EFI_SUCCESS;
}

#ifdef _X86_
// Vista seems to assume that all our virtual addresses are the physical addresses
// plus 0x80000000. Here we trawl through the memory map to find an address which
// satisfies this.
static EFI_STATUS find_cr3(EFI_BOOT_SERVICES* bs, void* va, EFI_PHYSICAL_ADDRESS* addr) {
    EFI_STATUS Status;
    UINTN size = 0, key, descsize, count;
    UINT32 version;
    EFI_MEMORY_DESCRIPTOR *desc = NULL, *desc2;
    uintptr_t pa = (uintptr_t)va - MM_KSEG0_BASE;

    do {
        EFI_STATUS Status2;

        Status = bs->GetMemoryMap(&size, desc, &key, &descsize, &version);

        if (!EFI_ERROR(Status))
            break;
        else if (Status != EFI_BUFFER_TOO_SMALL) {
            print_error("GetMemoryMap", Status);

            if (desc)
                bs->FreePool(desc);

            return Status;
        }

        if (desc)
            bs->FreePool(desc);

        Status2 = bs->AllocatePool(EfiLoaderData, size, (void**)&desc);
        if (EFI_ERROR(Status2)) {
            print_error("AllocatePool", Status2);
            return Status2;
        }
    } while (Status == EFI_BUFFER_TOO_SMALL);

    if (!desc)
        return EFI_INVALID_PARAMETER;

    count = size / descsize;
    desc2 = desc;

    for (unsigned int i = 0; i < count; i++) {
        if (desc2->Type == EfiConventionalMemory) {
            if (desc2->PhysicalStart + ((desc2->NumberOfPages - 1) * EFI_PAGE_SIZE) >= pa) {
                if (pa >= desc2->PhysicalStart)
                    *addr = pa;
                else
                    *addr = desc2->PhysicalStart;

                Status = bs->AllocatePages(AllocateAddress, EfiBootServicesData, 1, addr);
                if (EFI_ERROR(Status)) {
                    print_error("AllocatePages", Status);
                    return Status;
                }

                return EFI_SUCCESS;
            }
        }

        desc2 = (EFI_MEMORY_DESCRIPTOR*)((uint8_t*)desc2 + descsize);
    }

    print_string("Unable to find address for CR3.\n");

    return EFI_NOT_FOUND;
}
#endif

#ifdef __x86_64__
// HAL on amd64 wants page directories set up for the last four megabytes of VA space
static EFI_STATUS add_hal_mappings(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings) {
    HARDWARE_PTE_PAE* pdpt;
    HARDWARE_PTE_PAE* pd;

    if (!pml4[(HAL_MEMORY >> 39) & 0x1ff].Valid) {
        EFI_STATUS Status;
        EFI_PHYSICAL_ADDRESS addr;

        Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
        if (EFI_ERROR(Status)) {
            print_error("AllocatePages", Status);
            return Status;
        }

        Status = add_mapping(bs, mappings, NULL, (void*)(uintptr_t)addr, 1, LoaderMemoryData);
        if (EFI_ERROR(Status)) {
            print_error("add_mapping", Status);
            return Status;
        }

        memset((void*)(uintptr_t)addr, 0, EFI_PAGE_SIZE);

        pml4[(HAL_MEMORY >> 39) & 0x1ff].PageFrameNumber = addr / EFI_PAGE_SIZE;
        pml4[(HAL_MEMORY >> 39) & 0x1ff].Valid = 1;
        pml4[(HAL_MEMORY >> 39) & 0x1ff].Write = 1;

        pdpt = (HARDWARE_PTE_PAE*)(uintptr_t)addr;
    } else {
        uint64_t ptr;

        ptr = pml4[(HAL_MEMORY >> 39) & 0x1ff].PageFrameNumber;
        ptr <<= EFI_PAGE_SHIFT;

        pdpt = (HARDWARE_PTE_PAE*)(uintptr_t)ptr;
    }

    if (!pdpt[(HAL_MEMORY >> 30) & 0x1ff].Valid) {
        EFI_STATUS Status;
        EFI_PHYSICAL_ADDRESS addr;

        Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
        if (EFI_ERROR(Status)) {
            print_error("AllocatePages", Status);
            return Status;
        }

        Status = add_mapping(bs, mappings, NULL, (void*)(uintptr_t)addr, 1, LoaderMemoryData);
        if (EFI_ERROR(Status)) {
            print_error("add_mapping", Status);
            return Status;
        }

        memset((void*)(uintptr_t)addr, 0, EFI_PAGE_SIZE);

        pdpt[(HAL_MEMORY >> 30) & 0x1ff].PageFrameNumber = addr / EFI_PAGE_SIZE;
        pdpt[(HAL_MEMORY >> 30) & 0x1ff].Valid = 1;
        pdpt[(HAL_MEMORY >> 30) & 0x1ff].Write = 1;

        pd = (HARDWARE_PTE_PAE*)(uintptr_t)addr;
    } else {
        uint64_t ptr;

        ptr = pdpt[(HAL_MEMORY >> 30) & 0x1ff].PageFrameNumber;
        ptr <<= EFI_PAGE_SHIFT;

        pd = (HARDWARE_PTE_PAE*)(uintptr_t)ptr;
    }

    for (unsigned int i = 0; i < 2; i++) {
        if (!pd[((HAL_MEMORY >> 21) & 0x1ff) + i].Valid) {
            EFI_STATUS Status;
            EFI_PHYSICAL_ADDRESS addr;

            Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
            if (EFI_ERROR(Status)) {
                print_error("AllocatePages", Status);
                return Status;
            }

            Status = add_mapping(bs, mappings, NULL, (void*)(uintptr_t)addr, 1, LoaderMemoryData);
            if (EFI_ERROR(Status)) {
                print_error("add_mapping", Status);
                return Status;
            }

            memset((void*)(uintptr_t)addr, 0, EFI_PAGE_SIZE);

            pd[((HAL_MEMORY >> 21) & 0x1ff) + i].PageFrameNumber = addr / EFI_PAGE_SIZE;
            pd[((HAL_MEMORY >> 21) & 0x1ff) + i].Valid = 1;
            pd[((HAL_MEMORY >> 21) & 0x1ff) + i].Write = 1;
        }
    }

    return EFI_SUCCESS;
}
#endif

EFI_STATUS map_efi_runtime(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings, void*& va, uint16_t version) {
    EFI_STATUS Status;
    unsigned int num_entries = 0;
    EFI_MEMORY_DESCRIPTOR* desc;
    EFI_MEMORY_DESCRIPTOR* desc2;
    EFI_PHYSICAL_ADDRESS addr;

    desc = efi_memory_map;

    /* Unfortunately faulty UEFI implementations mean that we have to identity-map
     * the boot services code as well, otherwise there can be a page fault within
     * SetVirtualAddressMap. See https://lwn.net/Articles/444666/ for Matthew Garrett's
     * dispassionate discussion of the issue. */

    for (unsigned int i = 0; i < efi_map_size / map_desc_size; i++) {
        if (desc->Attribute & EFI_MEMORY_RUNTIME || desc->Type == EfiBootServicesData || desc->Type == EfiBootServicesCode)
            num_entries++;

        desc = (EFI_MEMORY_DESCRIPTOR*)((uint8_t*)desc + map_desc_size);
    }

    efi_runtime_map_size = num_entries * map_desc_size;

    if (num_entries == 0) {
        efi_runtime_map = NULL;
        return EFI_SUCCESS;
    }

    Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, page_count(efi_runtime_map_size), &addr);
    if (EFI_ERROR(Status)) {
        print_error("AllocatePages", Status);
        return Status;
    }

    efi_runtime_map = (EFI_MEMORY_DESCRIPTOR*)(uintptr_t)addr;

    memset(efi_runtime_map, 0, efi_runtime_map_size);

    desc = efi_memory_map;
    desc2 = efi_runtime_map;

    for (unsigned int i = 0; i < efi_map_size / map_desc_size; i++) {
        if (desc->Attribute & EFI_MEMORY_RUNTIME || desc->Type == EfiBootServicesData || desc->Type == EfiBootServicesCode) {
            memcpy(desc2, desc, map_desc_size);

            if (desc->Attribute & EFI_MEMORY_RUNTIME) {
                desc2->VirtualStart = (EFI_VIRTUAL_ADDRESS)(uintptr_t)va;

                Status = add_mapping(bs, mappings, va, (void*)(uintptr_t)desc->PhysicalStart,
                                     desc->NumberOfPages, LoaderFirmwarePermanent);
                if (EFI_ERROR(Status)) {
                    print_error("add_mapping", Status);
                    return Status;
                }

                va = (uint8_t*)va + (desc->NumberOfPages * EFI_PAGE_SIZE);
            }

            desc2 = (EFI_MEMORY_DESCRIPTOR*)((uint8_t*)desc2 + map_desc_size);
        }

        desc = (EFI_MEMORY_DESCRIPTOR*)((uint8_t*)desc + map_desc_size);
    }

    if (version >= _WIN32_WINNT_WINBLUE) {
        Status = add_mapping(bs, mappings, va, (void*)(uintptr_t)efi_runtime_map,
                             page_count(efi_runtime_map_size), LoaderFirmwarePermanent);
        if (EFI_ERROR(Status)) {
            print_error("add_mapping", Status);
            return Status;
        }

        va = (uint8_t*)va + (page_count(efi_runtime_map_size) * EFI_PAGE_SIZE);
    }

    return EFI_SUCCESS;
}

EFI_STATUS enable_paging(EFI_HANDLE image_handle, EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings,
                         LIST_ENTRY& mdl_head, void* mdl_tree, void* va, uintptr_t* loader_pages_spanned) {
    EFI_STATUS Status;
    UINTN size, key, descsize;
    UINT32 version;
    EFI_MEMORY_DESCRIPTOR* mapdesc;
    unsigned int num_entries, j;
    EFI_PHYSICAL_ADDRESS addr;
    LIST_ENTRY* le;
    EFI_SYSTEM_TABLE* new_ST;
    void* mdl_pa;
    size_t mdl_pages;
    mapping* first_map = _CR(mappings->Flink, mapping, list_entry);

    size = 0;

    // map first physical page, if not already done so
    if (first_map->pa) {
        Status = add_mapping(bs, mappings, 0, 0, 1, LoaderFirmwarePermanent);
        if (EFI_ERROR(Status)) {
            print_error("add_mapping", Status);
            return Status;
        }
    }

    // identity map our stack
    Status = add_mapping(bs, mappings, stack, stack, STACK_SIZE, LoaderOsloaderStack);
    if (EFI_ERROR(Status)) {
        print_error("add_mapping", Status);
        return Status;
    }

#if defined(__aarch64__) && defined(DEBUG)
    // keep the serial port usable for debug messages once our page tables are live
    if (serial_mmio_address()) {
        void* uart = (void*)(serial_mmio_address() & ~(uintptr_t)(EFI_PAGE_SIZE - 1));

        Status = add_mapping(bs, mappings, uart, uart, 1, LoaderFirmwarePermanent);
        if (EFI_ERROR(Status)) {
            print_error("add_mapping", Status);
            return Status;
        }
    }
#endif

#ifdef _X86_
    if (pae) {
        EFI_PHYSICAL_ADDRESS cr3addr;

        Status = find_cr3(bs, va, &cr3addr);
        if (EFI_ERROR(Status)) {
            print_error("find_cr3", Status);
            return Status;
        }

        va = (void*)(uintptr_t)(cr3addr + EFI_PAGE_SIZE + MM_KSEG0_BASE);

        // Windows 8 needs these to be below 0x100000 for some reason
        addr = 0x100000;

        Status = bs->AllocatePages(AllocateMaxAddress, EfiBootServicesData, 4, &addr);
        if (EFI_ERROR(Status)) {
            print_error("AllocatePages", Status);
            return Status;
        }

        pdpt = (HARDWARE_PTE_PAE*)(uintptr_t)cr3addr;

        memset(pdpt, 0, EFI_PAGE_SIZE);
        memset((void*)(uintptr_t)addr, 0, EFI_PAGE_SIZE * 4);

        for (unsigned int i = 0; i < 4; i++) {
            pdpt[i].PageFrameNumber = addr / EFI_PAGE_SIZE;
            pdpt[i].Valid = 1;

            addr += EFI_PAGE_SIZE;
        }
    } else {
        Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
        if (EFI_ERROR(Status)) {
            print_error("AllocatePages", Status);
            return Status;
        }

        page_directory = (HARDWARE_PTE*)(uintptr_t)addr;
        memset(page_directory, 0, EFI_PAGE_SIZE);
    }
#elif defined(__x86_64__)
    Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
    if (EFI_ERROR(Status)) {
        print_error("AllocatePages", Status);
        return Status;
    }

    pml4 = (HARDWARE_PTE_PAE*)(uintptr_t)addr;

    memset(pml4, 0, EFI_PAGE_SIZE);

    Status = add_mapping(bs, mappings, NULL, pml4, 1, LoaderMemoryData);
    if (EFI_ERROR(Status)) {
        print_error("add_mapping", Status);
        return Status;
    }
#elif defined(__aarch64__)
    Status = bs->AllocatePages(AllocateAnyPages, EfiBootServicesData, 1, &addr);
    if (EFI_ERROR(Status)) {
        print_error("AllocatePages", Status);
        return Status;
    }

    ttbr_root = (ARM64_PTE*)(uintptr_t)addr;

    memset(ttbr_root, 0, EFI_PAGE_SIZE);

    Status = add_mapping(bs, mappings, NULL, ttbr_root, 1, LoaderMemoryData);
    if (EFI_ERROR(Status)) {
        print_error("add_mapping", Status);
        return Status;
    }
#endif

    num_entries = 0;

    le = mappings->Flink;
    while (le != mappings) {
        num_entries++;
        le = le->Flink;
    }

    Status = bs->AllocatePool(EfiLoaderData, num_entries * sizeof(EFI_MEMORY_DESCRIPTOR), (void**)&mapdesc);
    if (EFI_ERROR(Status)) {
        print_error("AllocatePool", Status);
        return Status;
    }

    j = 0;

    new_ST = systable;

    le = mappings->Flink;
    while (le != mappings) {
        mapping* m = _CR(le, mapping, list_entry);

//         mapdesc[j].Type = ?
        mapdesc[j].PhysicalStart = (uintptr_t)m->pa;
        mapdesc[j].VirtualStart = (uintptr_t)m->va;
        mapdesc[j].NumberOfPages = m->pages;
//         mapdesc[j].Attribute = ?
        // FIXME

        j++;
        le = le->Flink;
    }

    // add self-map
#ifdef _X86_
    if (pae) {
        HARDWARE_PTE_PAE* dir = (HARDWARE_PTE_PAE*)(pdpt[SELFMAP >> 30].PageFrameNumber * EFI_PAGE_SIZE);

        for (unsigned int i = 0; i < 4; i++) {
            dir[(SELFMAP >> 21 & 0x1ff) + i].PageFrameNumber = pdpt[i].PageFrameNumber;
            dir[(SELFMAP >> 21 & 0x1ff) + i].Valid = 1;
            dir[(SELFMAP >> 21 & 0x1ff) + i].Write = 1;
        }
    } else {
        page_directory[SELFMAP >> 22].PageFrameNumber = (uintptr_t)page_directory / EFI_PAGE_SIZE;
        page_directory[SELFMAP >> 22].Valid = 1;
        page_directory[SELFMAP >> 22].Write = 1;
    }
#elif defined(__x86_64__)
    pml4[(SELFMAP & 0xff8000000000) >> 39].PageFrameNumber = (uintptr_t)pml4 / EFI_PAGE_SIZE;
    pml4[(SELFMAP & 0xff8000000000) >> 39].Valid = 1;
    pml4[(SELFMAP & 0xff8000000000) >> 39].Write = 1;
#elif defined(__aarch64__)
    {
        ARM64_PTE& pte = ttbr_root[(SELFMAP & 0xff8000000000) >> 39];

        // as winload leaves it - also used as a page descriptor through the self-map
        pte.Value = 0;
        pte.PageFrameNumber = (uintptr_t)ttbr_root >> EFI_PAGE_SHIFT;
        pte.AttrIndx = ARM64_ATTR_NORMAL;
        pte.SH = ARM64_SH_INNER;
        pte.AF = 1;
        pte.nG = 1;
        pte.UXN = 1;
        pte.PXN = 1;
        pte.Table = 1;
        pte.Valid = 1;
    }
#endif

    // do mappings
    {
        LIST_ENTRY* le = mappings->Flink;

        while (le != mappings) {
            mapping* m = _CR(le, mapping, list_entry);

            if (m->va) {
                if ((uint8_t*)systable >= (uint8_t*)m->pa && (uint8_t*)systable < (uint8_t*)m->pa + (m->pages * EFI_PAGE_SIZE))
                    new_ST = (EFI_SYSTEM_TABLE*)((uint8_t*)systable - (uint8_t*)m->pa + (uint8_t*)m->va);

                Status = map_memory(bs, mappings, (uintptr_t)m->va, (uintptr_t)m->pa, m->pages);
                if (EFI_ERROR(Status)) {
                    print_error("map_memory", Status);
                    return Status;
                }
            }

            le = le->Flink;
        }
    }

    // map first page (doesn't get mapped above because VA is 0)
    // needed by HalInitializeBios unless DbgNoLegacyServices is set
    Status = map_memory(bs, mappings, 0, 0, 1);
    if (EFI_ERROR(Status)) {
        print_error("map_memory", Status);
        return Status;
    }

#if defined(_X86_) || defined(__x86_64__)
    if (apic) {
        Status = map_memory(bs, mappings, APIC_BASE, (uintptr_t)apic, 1);
        if (EFI_ERROR(Status)) {
            print_error("map_memory", Status);
            return Status;
        }
    }
#endif

    if (ft_pool) {
        Status = map_memory(bs, mappings, (uintptr_t)ft_pool, (uintptr_t)ft_pool, FT_POOL_PAGES);
        if (EFI_ERROR(Status)) {
            print_error("map_memory", Status);
            return Status;
        }
    }

    if (shadow_fb) {
        Status = map_memory(bs, mappings, (uintptr_t)shadow_fb, (uintptr_t)shadow_fb, page_count(framebuffer_size));
        if (EFI_ERROR(Status)) {
            print_error("map_memory", Status);
            return Status;
        }
    }

    if (efi_runtime_map) {
        auto desc = efi_runtime_map;

        while ((uint8_t*)desc < (uint8_t*)efi_runtime_map + efi_runtime_map_size) {
            Status = map_memory(bs, mappings, (uintptr_t)desc->PhysicalStart, (uintptr_t)desc->PhysicalStart, desc->NumberOfPages);
            if (EFI_ERROR(Status)) {
                print_error("map_memory", Status);
                return Status;
            }

            desc = (EFI_MEMORY_DESCRIPTOR*)((uint8_t*)desc + map_desc_size);
        }

        Status = map_memory(bs, mappings, (uintptr_t)efi_runtime_map, (uintptr_t)efi_runtime_map,
                            page_count(efi_runtime_map_size));
        if (EFI_ERROR(Status)) {
            print_error("map_memory", Status);
            return Status;
        }
    }

#ifdef _X86_
    if (pae) { // map cr3
        Status = map_memory(bs, mappings, ((uintptr_t)pdpt + MM_KSEG0_BASE), (uintptr_t)pdpt, 1);
        if (EFI_ERROR(Status)) {
            print_error("map_memory", Status);
            return Status;
        }
    }

    if (pae) {
        for (unsigned int i = 0; i < 4; i++) {
            HARDWARE_PTE_PAE* dir = (HARDWARE_PTE_PAE*)(pdpt[i].PageFrameNumber * EFI_PAGE_SIZE);

            for (unsigned int j = 0; j < EFI_PAGE_SIZE / sizeof(HARDWARE_PTE_PAE); j++) {
                if (dir[j].Valid) {
                    Status = add_mapping(bs, mappings, NULL, (void*)(uintptr_t)(dir[j].PageFrameNumber * EFI_PAGE_SIZE),
                                         1, LoaderMemoryData);
                    if (EFI_ERROR(Status)) {
                        print_error("add_mapping", Status);
                        return Status;
                    }
                }
            }
        }

        Status = add_mapping(bs, mappings, NULL, pdpt, 1, LoaderMemoryData);
        if (EFI_ERROR(Status)) {
            print_error("add_mapping", Status);
            return Status;
        }
    } else {
        for (unsigned int i = 0; i < EFI_PAGE_SIZE / sizeof(HARDWARE_PTE); i++) {
            if (page_directory[i].Valid) {
                Status = add_mapping(bs, mappings, NULL, (void*)(uintptr_t)(page_directory[i].PageFrameNumber * EFI_PAGE_SIZE),
                                     1, LoaderMemoryData);
                if (EFI_ERROR(Status)) {
                    print_error("add_mapping", Status);
                    return Status;
                }
            }
        }
    }
#elif defined(_WIN64)
    Status = add_hal_mappings(bs, mappings);
    if (EFI_ERROR(Status)) {
        print_error("add_hal_mappings", Status);
        return Status;
    }
#endif

    Status = allocate_mdl(bs, mappings, va, &mdl_pa, &mdl_pages, mdl_tree != nullptr);
    if (EFI_ERROR(Status)) {
        print_error("allocate_mdl", Status);
        return Status;
    }

    Status = map_memory(bs, mappings, (uintptr_t)va, (uintptr_t)mdl_pa, mdl_pages);
    if (EFI_ERROR(Status)) {
        print_error("map_memory", Status);
        return Status;
    }

#ifdef __x86_64__
    if (mdl_tree) {
        // Windows 11 22H2 and later: the descriptors are bigger, but they are still passed as a list.
        // The tree (mdl_tree) is made by the kernel, so is left empty.
        Status = setup_memory_descriptor_list<MEMORY_ALLOCATION_DESCRIPTOR_WIN11>(mappings, mdl_head, mdl_pa, va);
    } else
#endif
        Status = setup_memory_descriptor_list<MEMORY_ALLOCATION_DESCRIPTOR>(mappings, mdl_head, mdl_pa, va);

    if (EFI_ERROR(Status)) {
        print_error("setup_memory_descriptor_list", Status);
        return Status;
    }

    va = (uint8_t*)va + (mdl_pages * EFI_PAGE_SIZE);

    // get new key
    Status = bs->GetMemoryMap(&size, NULL, &key, &descsize, &version);
    if (EFI_ERROR(Status) && Status != EFI_BUFFER_TOO_SMALL) {
        print_error("GetMemoryMap", Status);
        return Status;
    }

    size *= 2;

    Status = bs->AllocatePool(EfiLoaderData, size, (void**)&mapdesc);
    if (EFI_ERROR(Status)) {
        print_error("AllocatePool", Status);
        return Status;
    }

    Status = bs->GetMemoryMap(&size, mapdesc, &key, &descsize, &version);
    if (EFI_ERROR(Status)) {
        print_error("GetMemoryMap", Status);
        return Status;
    }

#ifdef DEBUG
    print_string("Calling ExitBootServices" ELLIPSIS "\n");
#endif

#ifdef DEBUG
    serial_exit_boot_services();
#endif

    Status = bs->ExitBootServices(image_handle, key);
    if (EFI_ERROR(Status)) {
        print_error("ExitBootServices", Status);
        return Status;
    }

    // the firmware measures ExitBootServices, so the TPM log is only complete now
    tpm_finish_wbcl();

#ifdef DEBUG
    print_string("Enabling paging" ELLIPSIS "\n");
#endif

    if (loader_pages_spanned)
        *loader_pages_spanned = ((uintptr_t)va - MM_KSEG0_BASE) / EFI_PAGE_SIZE;

#ifdef _X86_
    // disable paging
    __writecr0(__readcr0() & ~CR0_PG);

    // disable write-protection (Windows will set this itself)
    __writecr0(__readcr0() & ~CR0_WP);

    if (pae) {
        // enable PAE
        __writecr4(__readcr4() | CR4_PAE);

        // set cr3
        __writecr3((uintptr_t)pdpt);
    } else {
        // disable PAE
        __writecr4(__readcr4() & ~CR4_PAE);

        // set cr3
        __writecr3((uintptr_t)page_directory);
    }

    // enable paging again
    __writecr0(__readcr0() | CR0_PG);
#elif defined(__x86_64__)
    // set PGE (HalpFlushTLB won't work if this isn't set)
    __writecr4(__readcr4() | CR4_PGE);

    // enable write-protection
    __writecr0(__readcr0() | CR0_WP);

    // set alignment mask
    __writecr0(__readcr0() | CR0_AM);

    // clear MP flag
    __writecr0(__readcr0() & ~CR0_MP);

    // set cr3
    __writecr3((uintptr_t)pml4);
#elif defined(__aarch64__)
    arm64_switch_page_tables();
#endif

    systable = new_ST;

    return EFI_SUCCESS;
}

#ifdef __aarch64__
typedef struct {
    uint64_t BasePage;
    uint64_t PageCount;
    uint32_t CachingType; // MEMORY_CACHING_TYPE: 0 = MmNonCached, 1 = MmCached
} memory_caching_requirement;

static_assert(sizeof(memory_caching_requirement) == 0x18, "memory_caching_requirement has incorrect size.");

/* The arm64 HAL looks up physical ranges in this list (built by winload's
 * OslFwBuildMemoryCachingRequirementsList) to decide how to map them. Anything
 * not in it gets mapped as device memory - which breaks e.g. the unaligned
 * reads it does of the ACPI tables. */
EFI_STATUS build_caching_requirements(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings, void*& va,
                                      void** list, uint32_t* count) {
    EFI_STATUS Status;
    EFI_PHYSICAL_ADDRESS addr;
    unsigned int max_entries = efi_map_size / map_desc_size;
    unsigned int pages = page_count(max_entries * sizeof(memory_caching_requirement));
    memory_caching_requirement* reqs;
    unsigned int n = 0;

    Status = bs->AllocatePages(AllocateAnyPages, EfiLoaderData, pages, &addr);
    if (EFI_ERROR(Status)) {
        print_error("AllocatePages", Status);
        return Status;
    }

    reqs = (memory_caching_requirement*)(uintptr_t)addr;

    for (auto desc = efi_memory_map;
         (uint8_t*)desc < (uint8_t*)efi_memory_map + efi_map_size;
         desc = (EFI_MEMORY_DESCRIPTOR*)((uint8_t*)desc + map_desc_size)) {
        uint32_t type;

        switch (desc->Type) {
            case EfiReservedMemoryType:
            case EfiMemoryMappedIO:
            case EfiMemoryMappedIOPortSpace:
                type = 0;
            break;

            default:
                type = desc->Attribute & EFI_MEMORY_WB ? 1 : 0;
        }

        if (n > 0 && reqs[n - 1].CachingType == type &&
            reqs[n - 1].BasePage + reqs[n - 1].PageCount == desc->PhysicalStart >> EFI_PAGE_SHIFT) {
            reqs[n - 1].PageCount += desc->NumberOfPages;
            continue;
        }

        reqs[n].BasePage = desc->PhysicalStart >> EFI_PAGE_SHIFT;
        reqs[n].PageCount = desc->NumberOfPages;
        reqs[n].CachingType = type;
        n++;
    }

    Status = add_mapping(bs, mappings, va, reqs, pages, LoaderMemoryData);
    if (EFI_ERROR(Status)) {
        print_error("add_mapping", Status);
        return Status;
    }

    *list = va;
    *count = n;

    va = (uint8_t*)va + (pages * EFI_PAGE_SIZE);

    return EFI_SUCCESS;
}
#endif

void merge_mappings(LIST_ENTRY* mappings) {
    LIST_ENTRY* le = mappings->Flink;

    while (le != mappings) {
        if (le->Flink == mappings)
            break;

        mapping* m = _CR(le, mapping, list_entry);
        mapping* m2 = _CR(le->Flink, mapping, list_entry);

        if (m->type == LoaderFree && m2->type == LoaderFree && !m->va && !m2->va && m2->pa == (uint8_t*)m->pa + (m->pages * EFI_PAGE_SIZE)) {
            m->pages += m2->pages;
            RemoveEntryList(&m2->list_entry);
            continue;
        }

        le = le->Flink;
    }
}
