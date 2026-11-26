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

/* Mirror of the console output on the serial port, for debugging. Uses the
 * firmware's serial protocol while boot services are around, and on arm64 the
 * PL011 described by the ACPI SPCR table after that. */

#include <string.h>
#include <efi.h>
#include <efiser.h>
#include "quibble.h"
#include "misc.h"
#include "x86.h"
#include "print.h"

static EFI_SERIAL_IO_PROTOCOL* serial_io = nullptr;
static bool serial_initialized = false;
static bool boot_services_gone = false;

#ifdef __aarch64__
static volatile uint32_t* pl011 = nullptr;

#define PL011_DR    0x00
#define PL011_FR    0x18
#define PL011_FR_TXFF   0x20

#pragma pack(push,1)

typedef struct {
    char signature[4];
    uint32_t length;
    uint8_t revision;
    uint8_t checksum;
    char oem_id[6];
    char oem_table_id[8];
    uint32_t oem_revision;
    uint32_t creator_id;
    uint32_t creator_revision;
} acpi_header;

typedef struct {
    acpi_header header;
    uint8_t interface_type;
    uint8_t reserved[3];
    uint8_t address_space_id;
    uint8_t register_bit_width;
    uint8_t register_bit_offset;
    uint8_t access_size;
    uint64_t address;
} acpi_spcr;

#pragma pack(pop)

static void find_spcr() {
    EFI_GUID acpi2_guid = ACPI_20_TABLE_GUID;
    RSDP_DESCRIPTOR* rsdp = nullptr;

    for (unsigned int i = 0; i < systable->NumberOfTableEntries; i++) {
        if (!memcmp(&systable->ConfigurationTable[i].VendorGuid, &acpi2_guid, sizeof(EFI_GUID))) {
            rsdp = (RSDP_DESCRIPTOR*)systable->ConfigurationTable[i].VendorTable;
            break;
        }
    }

    if (!rsdp || rsdp->revision < 2 || !rsdp->xsdt_physical_address)
        return;

    auto xsdt = (acpi_header*)(uintptr_t)rsdp->xsdt_physical_address;
    auto entries = (uint64_t*)((uint8_t*)xsdt + sizeof(acpi_header));
    unsigned int count = (xsdt->length - sizeof(acpi_header)) / sizeof(uint64_t);

    for (unsigned int i = 0; i < count; i++) {
        uint64_t addr;

        memcpy(&addr, &entries[i], sizeof(addr)); // not necessarily aligned

        auto hdr = (acpi_header*)(uintptr_t)addr;

        if (memcmp(hdr->signature, "SPCR", 4))
            continue;

        auto spcr = (acpi_spcr*)hdr;

        // interface types 3 and 0xe are both PL011-compatible; address space 0 is MMIO
        if ((spcr->interface_type == 3 || spcr->interface_type == 0xe) && spcr->address_space_id == 0)
            pl011 = (volatile uint32_t*)(uintptr_t)spcr->address;

        return;
    }
}

static void pl011_write(std::string_view s) {
    for (auto c : s) {
        if (c == '\n') {
            while (pl011[PL011_FR / 4] & PL011_FR_TXFF) { }
            pl011[PL011_DR / 4] = '\r';
        }

        while (pl011[PL011_FR / 4] & PL011_FR_TXFF) { }
        pl011[PL011_DR / 4] = (uint8_t)c;
    }
}
#endif

static void serial_init() {
    EFI_GUID guid = EFI_SERIAL_IO_PROTOCOL_GUID;

    serial_initialized = true;

    if (EFI_ERROR(systable->BootServices->LocateProtocol(&guid, nullptr, (void**)&serial_io)))
        serial_io = nullptr;

#ifdef __aarch64__
    find_spcr();
#endif
}

void serial_print(std::string_view s) {
    if (!systable)
        return;

    if (boot_services_gone) {
#ifdef __aarch64__
        if (pl011)
            pl011_write(s);
#endif
        return;
    }

    if (!serial_initialized)
        serial_init();

    if (serial_io) {
        for (auto c : s) {
            UINTN size = 1;

            if (c == '\n') {
                char cr = '\r';

                serial_io->Write(serial_io, &size, &cr);
                size = 1;
            }

            serial_io->Write(serial_io, &size, (void*)&c);
        }
    }
#ifdef __aarch64__
    else if (pl011)
        pl011_write(s);
#endif
}

#ifdef __aarch64__
uintptr_t serial_mmio_address() {
    if (!serial_initialized && systable)
        serial_init();

    return (uintptr_t)pl011;
}
#endif

/* Called just before ExitBootServices. After this we can only use the UART
 * directly - and only through its virtual mapping once paging is on.
 * FIXME - map the UART for the kernel handoff */
void serial_exit_boot_services() {
    if (!serial_initialized && systable)
        serial_init();

    boot_services_gone = true;
}
