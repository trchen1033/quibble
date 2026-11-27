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

#include <efi.h>
#include <stdint.h>

/* Unseal the key held by a BitLocker TPM-only protector, given its "TPM
 * encoded key" property. On success out holds what the TPM returned (a key
 * entry with the volume master key) and *out_len its size. Returns
 * EFI_NOT_FOUND if there's no TPM, and EFI_ACCESS_DENIED if the TPM won't
 * unseal it, i.e. the boot measurements aren't the ones it was sealed to. */
EFI_STATUS tpm_unseal_bitlocker(EFI_BOOT_SERVICES* bs, const uint8_t* blob, size_t blob_len,
                                uint8_t* out, size_t* out_len);

/* Extend PCR 11 like bootmgr does once it's done with BitLocker, so that the
 * TPM won't unseal the protectors again until the next boot. Does nothing if
 * there's no TPM. */
void tpm_cap_bitlocker_pcr(EFI_BOOT_SERVICES* bs);

/* Pass the TPM event log on to the kernel, adding it to the loader block's
 * BootApplicationPersistentData list. The pages are mapped at *va, which is
 * advanced past them. Returns EFI_NOT_FOUND if there's no TPM. */
EFI_STATUS tpm_create_wbcl(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings, void** va, LIST_ENTRY* list);

/* Called after ExitBootServices: add the events the firmware has logged since
 * tpm_create_wbcl to the log we pass to the kernel. */
void tpm_finish_wbcl();
