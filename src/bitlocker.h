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
#include "quibble.h"

// Is the partition at this device path a BitLocker volume?
bool bitlocker_is_encrypted(EFI_BOOT_SERVICES* bs, EFI_DEVICE_PATH_PROTOCOL* device_path);

/* Unlock a BitLocker volume with the TPM, or failing that with a recovery
 * password, prompting for it if recovery_password is NULL. On success a
 * decrypted block device is installed as a child of the partition, and
 * bd->device_path is changed to point to it. */
EFI_STATUS bitlocker_unlock(EFI_BOOT_SERVICES* bs, block_device* bd, const char* recovery_password);

/* Build the key ring which passes the volume master keys of the unlocked
 * volumes to fvevol.sys, which finds it through "FVEBOOT=<address>" in the
 * kernel's load options. Returns EFI_NOT_FOUND if no volumes were unlocked. */
EFI_STATUS bitlocker_create_keyring(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings, uint64_t* address);
