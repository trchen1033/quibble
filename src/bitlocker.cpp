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

/* Unlocking BitLocker volumes (Windows 7 and later, i.e. version 2 metadata)
 * with the TPM or a recovery password. The on-disk format is described in
 * libbde's "BitLocker Drive Encryption (BDE) format" document, apart from the
 * TPM protectors (see tpm.cpp). The key ring which passes the volume master
 * key on to fvevol.sys is undocumented; its format here was worked out from
 * fvevol.sys and winload.efi. */

#include <string.h>
#include <efi.h>
#include "bitlocker.h"
#include "crypto.h"
#include "tpm.h"
#include "misc.h"
#include "x86.h" // page_count
#include "print.h"

#define FVE_SIGNATURE                   "-FVE-FS-"
#define FVE_METADATA_BLOCK_SIZE         0x10000

#define FVE_ENTRY_VMK                   0x0002
#define FVE_ENTRY_FVEK                  0x0003

#define FVE_VALUE_KEY                   0x0001
#define FVE_VALUE_STRETCH_KEY           0x0003
#define FVE_VALUE_AES_CCM_KEY           0x0005
#define FVE_VALUE_TPM_KEY               0x0006
#define FVE_VALUE_VMK                   0x0008

#define FVE_PROTECTION_TPM              0x0100
#define FVE_PROTECTION_RECOVERY_PASSWORD 0x0800

#define FVE_METHOD_AES_128_CBC          0x8002
#define FVE_METHOD_AES_256_CBC          0x8003
#define FVE_METHOD_AES_128_XTS          0x8004
#define FVE_METHOD_AES_256_XTS          0x8005

#define FVE_KEYRING_SIZE                0x4000
#define FVE_KEYRING_HEADER_SIZE         0x20
#define FVE_KEYRING_ROLE_VMK            5

#define STRETCH_ITERATIONS              0x100000

#pragma pack(push,1)

typedef struct {
    uint8_t jump[3];
    char signature[8];
    uint16_t bytes_per_sector;
    uint8_t unknown1[147];
    EFI_GUID guid;
    uint64_t metadata_offset[3];
} fve_volume_header;

static_assert(offsetof(fve_volume_header, metadata_offset) == 176, "fve_volume_header has incorrect layout.");

typedef struct {
    char signature[8];
    uint16_t size;
    uint16_t version;
    uint16_t unknown1;
    uint16_t unknown2;
    uint64_t encrypted_volume_size;
    uint32_t unknown3;
    uint32_t volume_header_sectors;
    uint64_t metadata_offset[3];
    uint64_t volume_header_offset;
} fve_block_header;

static_assert(sizeof(fve_block_header) == 64, "fve_block_header has incorrect size.");

typedef struct {
    uint32_t size;
    uint32_t version;
    uint32_t header_size;
    uint32_t size_copy;
    EFI_GUID volume_id;
    uint32_t next_nonce;
    uint32_t encryption_method;
    uint64_t creation_time;
} fve_metadata_header;

static_assert(sizeof(fve_metadata_header) == 48, "fve_metadata_header has incorrect size.");

typedef struct {
    uint16_t size;
    uint16_t type;          // the "role" of the entry
    uint16_t value_type;
    uint16_t version;
} fve_entry;

typedef struct {
    uint8_t nonce[12];
    uint8_t mac[16];
    uint8_t data[];
} fve_aes_ccm_key;

typedef struct {
    uint8_t last_sha256[32];
    uint8_t initial_sha256[32];
    uint8_t salt[16];
    uint64_t count;
} fve_stretch_state;

#pragma pack(pop)

typedef struct {
    EFI_BLOCK_IO_PROTOCOL io;       // must be first
    EFI_BLOCK_IO_MEDIA media;
    LIST_ENTRY list_entry;
    EFI_BLOCK_IO_PROTOCOL* parent;
    EFI_HANDLE handle;
    EFI_DEVICE_PATH_PROTOCOL* device_path;
    uint16_t method;
    uint32_t unit_size;             // the BitLocker sector size, i.e. the XTS data unit
    aes_key key1, key2;
    uint64_t encrypted_size;
    uint64_t volume_header_offset;
    uint64_t volume_header_size;
    uint64_t metadata_offset[3];
    fve_metadata_header metadata_header;
    uint8_t vmk_datum[44];          // key entry holding the volume master key
} bitlocker_volume;

static LIST_ENTRY volumes = { &volumes, &volumes };

static const EFI_GUID bitlocker_dp_guid = { 0x3f6bd0de, 0x2c14, 0x4c6b, { 0x9a, 0x1e, 0x37, 0x2a, 0x10, 0x55, 0x3b, 0x8d } };

static EFI_STATUS open_block_io(EFI_BOOT_SERVICES* bs, EFI_DEVICE_PATH_PROTOCOL* device_path,
                                EFI_BLOCK_IO_PROTOCOL** io, EFI_HANDLE* handle) {
    EFI_GUID guid = BLOCK_IO_PROTOCOL;
    EFI_DEVICE_PATH_PROTOCOL* dp = device_path;
    EFI_STATUS Status;

    Status = bs->LocateDevicePath(&guid, &dp, handle);
    if (EFI_ERROR(Status))
        return Status;

    return bs->HandleProtocol(*handle, &guid, (void**)io);
}

// read bytes from a block device, which needn't be block-aligned
static EFI_STATUS read_bytes(EFI_BOOT_SERVICES* bs, EFI_BLOCK_IO_PROTOCOL* io, uint64_t offset, void* buf, size_t len) {
    EFI_STATUS Status;
    uint32_t bs_size = io->Media->BlockSize;
    uint64_t start = offset / bs_size;
    uint64_t end = (offset + len + bs_size - 1) / bs_size;
    size_t size = (size_t)((end - start) * bs_size);
    EFI_PHYSICAL_ADDRESS addr;

    // page-aligned, so it satisfies any IoAlign
    Status = bs->AllocatePages(AllocateAnyPages, EfiLoaderData, page_count(size), &addr);
    if (EFI_ERROR(Status))
        return Status;

    Status = io->ReadBlocks(io, io->Media->MediaId, start, size, (void*)(uintptr_t)addr);
    if (!EFI_ERROR(Status))
        memcpy(buf, (uint8_t*)(uintptr_t)addr + (offset - (start * bs_size)), len);

    bs->FreePages(addr, page_count(size));

    return Status;
}

bool bitlocker_is_encrypted(EFI_BOOT_SERVICES* bs, EFI_DEVICE_PATH_PROTOCOL* device_path) {
    EFI_BLOCK_IO_PROTOCOL* io;
    EFI_HANDLE handle;
    fve_volume_header vh;

    if (EFI_ERROR(open_block_io(bs, device_path, &io, &handle)))
        return false;

    if (EFI_ERROR(read_bytes(bs, io, 0, &vh, sizeof(vh))))
        return false;

    return !memcmp(vh.signature, FVE_SIGNATURE, 8);
}

/* Iterate over the entries in a run of FVE metadata, or the properties of an
 * entry. Returns NULL at the end, or if an entry is malformed. */
static const fve_entry* next_entry(const uint8_t* start, size_t len, const fve_entry* prev) {
    size_t off = prev ? (size_t)((const uint8_t*)prev - start) + prev->size : 0;
    const fve_entry* e;

    if (off + sizeof(fve_entry) > len)
        return nullptr;

    e = (const fve_entry*)(start + off);

    if (e->size < sizeof(fve_entry) || off + e->size > len)
        return nullptr;

    return e;
}

static void derive_recovery_key(const uint16_t* words, const uint8_t* salt, uint8_t* key) {
    fve_stretch_state st;

    memset(&st, 0, sizeof(st));
    sha256(words, 16, st.initial_sha256);
    memcpy(st.salt, salt, sizeof(st.salt));

    for (uint64_t i = 0; i < STRETCH_ITERATIONS; i++) {
        st.count = i;
        sha256(&st, sizeof(st), st.last_sha256);
    }

    memcpy(key, st.last_sha256, 32);
    memset(&st, 0, sizeof(st));
}

// decrypt an AES-CCM encrypted key value into out, returning its size
static size_t decrypt_key(const uint8_t* key, const fve_entry* e, uint8_t* out, size_t out_len) {
    auto ccm = (const fve_aes_ccm_key*)(e + 1);
    size_t len;
    aes_key ak;

    if (e->size < sizeof(fve_entry) + sizeof(fve_aes_ccm_key))
        return 0;

    len = e->size - sizeof(fve_entry) - sizeof(fve_aes_ccm_key);

    if (len > out_len)
        return 0;

    aes_set_key(&ak, key, 32);

    if (!aes_ccm_decrypt(&ak, ccm->nonce, ccm->mac, ccm->data, out, len))
        return 0;

    return len;
}

// parse "123456-123456-...", returning false if it's not a valid recovery password
static bool parse_recovery_password(const char* s, uint16_t* words) {
    for (unsigned int i = 0; i < 8; i++) {
        uint32_t v = 0;

        for (unsigned int j = 0; j < 6; j++) {
            if (*s < '0' || *s > '9')
                return false;

            v = (v * 10) + (*s - '0');
            s++;
        }

        if (v % 11 != 0 || v / 11 > 0xffff)
            return false;

        words[i] = (uint16_t)(v / 11);

        if (i != 7) {
            if (*s == '-')
                s++;
        } else if (*s != 0)
            return false;
    }

    return true;
}

// ask for a recovery password, putting in the dashes as we go
static void prompt_recovery_password(char* buf) {
    unsigned int digits = 0;
    char* p = buf;

    print_string("Enter the BitLocker recovery password (Esc to start again):\n");

    while (digits < 48) {
        UINTN index;
        EFI_INPUT_KEY key;

        systable->BootServices->WaitForEvent(1, &systable->ConIn->WaitForKey, &index);

        if (EFI_ERROR(systable->ConIn->ReadKeyStroke(systable->ConIn, &key)))
            continue;

        if (key.ScanCode == SCAN_ESC) {
            print_string("\n");
            digits = 0;
            p = buf;
            continue;
        }

        if (key.UnicodeChar < '0' || key.UnicodeChar > '9')
            continue;

        *p = (char)key.UnicodeChar;
        p++;
        digits++;

        if (digits % 6 == 0 && digits != 48) {
            *p = '-';
            p++;
        }

        p[0] = 0;
        print_string(std::string_view(p - (digits % 6 == 0 && digits != 48 ? 2 : 1)));
    }

    *p = 0;
    print_string("\n");
}

static EFI_STATUS EFIAPI bl_reset(EFI_BLOCK_IO_PROTOCOL* This, BOOLEAN ExtendedVerification) {
    auto vol = (bitlocker_volume*)This;

    return vol->parent->Reset(vol->parent, ExtendedVerification);
}

static EFI_STATUS EFIAPI bl_write(EFI_BLOCK_IO_PROTOCOL*, UINT32, EFI_LBA, UINTN, VOID*) {
    return EFI_WRITE_PROTECTED;
}

static EFI_STATUS EFIAPI bl_flush(EFI_BLOCK_IO_PROTOCOL*) {
    return EFI_SUCCESS;
}

static bool in_range(uint64_t off, uint64_t start, uint64_t len) {
    return off >= start && off < start + len;
}

static void decrypt_unit(bitlocker_volume* vol, uint64_t offset, uint8_t* data) {
    if (offset >= vol->encrypted_size) // not encrypted (yet)
        return;

    if (vol->method == FVE_METHOD_AES_128_XTS || vol->method == FVE_METHOD_AES_256_XTS)
        aes_xts_decrypt(&vol->key1, &vol->key2, offset / vol->unit_size, data, data, vol->unit_size);
    else { // CBC, with the IV the encrypted byte offset
        uint8_t iv[16], prev[16];

        memset(iv, 0, sizeof(iv));
        memcpy(iv, &offset, sizeof(offset));
        aes_encrypt_block(&vol->key1, iv, iv);

        for (uint32_t i = 0; i < vol->unit_size; i += 16) {
            memcpy(prev, &data[i], 16);
            aes_decrypt_block(&vol->key1, &data[i], &data[i]);

            for (unsigned int j = 0; j < 16; j++) {
                data[i + j] ^= iv[j];
            }

            memcpy(iv, prev, 16);
        }
    }
}

static EFI_STATUS EFIAPI bl_read(EFI_BLOCK_IO_PROTOCOL* This, UINT32 MediaId, EFI_LBA Lba, UINTN BufferSize, VOID* Buffer) {
    auto vol = (bitlocker_volume*)This;
    uint32_t block_size = vol->media.BlockSize;
    EFI_STATUS Status;

    if (MediaId != vol->media.MediaId)
        return EFI_MEDIA_CHANGED;

    if (BufferSize % block_size != 0)
        return EFI_BAD_BUFFER_SIZE;

    if (Lba > vol->media.LastBlock || BufferSize / block_size > vol->media.LastBlock - Lba + 1)
        return EFI_INVALID_PARAMETER;

    Status = vol->parent->ReadBlocks(vol->parent, vol->parent->Media->MediaId, Lba, BufferSize, Buffer);
    if (EFI_ERROR(Status))
        return Status;

    for (UINTN done = 0; done < BufferSize; done += vol->unit_size) {
        uint64_t offset = (Lba * block_size) + done;
        auto data = (uint8_t*)Buffer + done;

        if (offset < vol->volume_header_size) {
            // the start of the volume was moved elsewhere, encrypted in its new place
            uint64_t moved = vol->volume_header_offset + offset;

            Status = read_bytes(systable->BootServices, vol->parent, moved, data, vol->unit_size);
            if (EFI_ERROR(Status))
                return Status;

            decrypt_unit(vol, moved, data);
        } else if (in_range(offset, vol->volume_header_offset, vol->volume_header_size) ||
                   in_range(offset, vol->metadata_offset[0], FVE_METADATA_BLOCK_SIZE) ||
                   in_range(offset, vol->metadata_offset[1], FVE_METADATA_BLOCK_SIZE) ||
                   in_range(offset, vol->metadata_offset[2], FVE_METADATA_BLOCK_SIZE)) {
            memset(data, 0, vol->unit_size); // BitLocker's own areas read as zeroes
        } else
            decrypt_unit(vol, offset, data);
    }

    return EFI_SUCCESS;
}

static EFI_STATUS install_child(EFI_BOOT_SERVICES* bs, bitlocker_volume* vol, EFI_DEVICE_PATH_PROTOCOL* parent_dp) {
    EFI_STATUS Status;
    EFI_GUID io_guid = BLOCK_IO_PROTOCOL;
    EFI_GUID dp_guid = DEVICE_PATH_PROTOCOL;
    size_t parent_len = 0;
    EFI_DEVICE_PATH_PROTOCOL* dp = parent_dp;
    VENDOR_DEVICE_PATH* vendor;
    EFI_DEVICE_PATH_PROTOCOL* end;

    while (dp->Type != END_DEVICE_PATH_TYPE) {
        size_t len = dp->Length[0] | (dp->Length[1] << 8);

        parent_len += len;
        dp = (EFI_DEVICE_PATH_PROTOCOL*)((uint8_t*)dp + len);
    }

    Status = bs->AllocatePool(EfiLoaderData, parent_len + sizeof(VENDOR_DEVICE_PATH) + END_DEVICE_PATH_LENGTH,
                              (void**)&vol->device_path);
    if (EFI_ERROR(Status))
        return Status;

    memcpy(vol->device_path, parent_dp, parent_len);

    vendor = (VENDOR_DEVICE_PATH*)((uint8_t*)vol->device_path + parent_len);
    vendor->Header.Type = HARDWARE_DEVICE_PATH;
    vendor->Header.SubType = HW_VENDOR_DP;
    vendor->Header.Length[0] = sizeof(VENDOR_DEVICE_PATH);
    vendor->Header.Length[1] = 0;
    memcpy(&vendor->Guid, &bitlocker_dp_guid, sizeof(EFI_GUID));

    end = (EFI_DEVICE_PATH_PROTOCOL*)(vendor + 1);
    end->Type = END_DEVICE_PATH_TYPE;
    end->SubType = END_ENTIRE_DEVICE_PATH_SUBTYPE;
    end->Length[0] = END_DEVICE_PATH_LENGTH;
    end->Length[1] = 0;

    vol->handle = NULL;

    Status = bs->InstallMultipleProtocolInterfaces(&vol->handle, &io_guid, &vol->io, &dp_guid, vol->device_path, NULL);
    if (EFI_ERROR(Status)) {
        print_error("InstallMultipleProtocolInterfaces", Status);
        return Status;
    }

    // let the filesystem drivers have a go at it
    bs->ConnectController(vol->handle, NULL, NULL, true);

    return EFI_SUCCESS;
}

/* Take the VMK from a decrypted or unsealed key entry: size, role, value type,
 * version, method, key. */
static bool take_vmk(bitlocker_volume* vol, const uint8_t* plain, size_t len, uint8_t* vmk) {
    if (len < sizeof(vol->vmk_datum) || plain[4] != FVE_VALUE_KEY || *(uint16_t*)plain != sizeof(vol->vmk_datum))
        return false;

    memcpy(vol->vmk_datum, plain, sizeof(vol->vmk_datum));
    memcpy(vmk, plain + 12, 32);

    return true;
}

// try the volume's TPM-only protectors
static bool unlock_with_tpm(EFI_BOOT_SERVICES* bs, bitlocker_volume* vol, const uint8_t* entries,
                            size_t entries_len, uint8_t* vmk) {
    bool have_vmk = false;

    for (auto e = next_entry(entries, entries_len, nullptr); e && !have_vmk; e = next_entry(entries, entries_len, e)) {
        auto data = (const uint8_t*)(e + 1);
        size_t data_len = e->size - sizeof(fve_entry);

        if (e->type != FVE_ENTRY_VMK || e->value_type != FVE_VALUE_VMK || data_len < 28)
            continue;

        if (*(uint16_t*)(data + 26) != FVE_PROTECTION_TPM)
            continue;

        for (auto p = next_entry(data + 28, data_len - 28, nullptr); p && !have_vmk; p = next_entry(data + 28, data_len - 28, p)) {
            uint8_t plain[128];
            size_t len = sizeof(plain);

            if (p->value_type != FVE_VALUE_TPM_KEY)
                continue;

            print_string("Unlocking BitLocker volume with the TPM" ELLIPSIS "\n");

            if (!EFI_ERROR(tpm_unseal_bitlocker(bs, (const uint8_t*)(p + 1), p->size - sizeof(fve_entry), plain, &len)))
                have_vmk = take_vmk(vol, plain, len, vmk);

            memset(plain, 0, sizeof(plain));
        }
    }

    return have_vmk;
}

static EFI_STATUS read_metadata(EFI_BOOT_SERVICES* bs, EFI_BLOCK_IO_PROTOCOL* io, uint64_t offset, uint8_t* buf) {
    EFI_STATUS Status;
    auto bh = (fve_block_header*)buf;
    auto mh = (fve_metadata_header*)(buf + sizeof(fve_block_header));

    Status = read_bytes(bs, io, offset, buf, FVE_METADATA_BLOCK_SIZE);
    if (EFI_ERROR(Status))
        return Status;

    if (memcmp(bh->signature, FVE_SIGNATURE, 8) || bh->version != 2)
        return EFI_VOLUME_CORRUPTED;

    if (mh->header_size != sizeof(fve_metadata_header) || mh->size < mh->header_size ||
        mh->size > FVE_METADATA_BLOCK_SIZE - sizeof(fve_block_header))
        return EFI_VOLUME_CORRUPTED;

    return EFI_SUCCESS;
}

EFI_STATUS bitlocker_unlock(EFI_BOOT_SERVICES* bs, block_device* bd, const char* recovery_password) {
    EFI_STATUS Status;
    EFI_BLOCK_IO_PROTOCOL* io;
    EFI_HANDLE handle;
    fve_volume_header vh;
    EFI_PHYSICAL_ADDRESS addr;
    uint8_t* block = nullptr;
    fve_block_header* bh;
    fve_metadata_header* mh;
    const uint8_t* entries;
    size_t entries_len;
    bitlocker_volume* vol = nullptr;
    uint8_t vmk[32], plain[128];
    bool have_vmk = false;
    char typed[64];

    Status = open_block_io(bs, bd->device_path, &io, &handle);
    if (EFI_ERROR(Status)) {
        print_error("open_block_io", Status);
        return Status;
    }

    Status = read_bytes(bs, io, 0, &vh, sizeof(vh));
    if (EFI_ERROR(Status)) {
        print_error("read_bytes", Status);
        return Status;
    }

    Status = bs->AllocatePages(AllocateAnyPages, EfiLoaderData, page_count(FVE_METADATA_BLOCK_SIZE), &addr);
    if (EFI_ERROR(Status)) {
        print_error("AllocatePages", Status);
        return Status;
    }

    block = (uint8_t*)(uintptr_t)addr;

    // use the first copy of the metadata which looks valid
    Status = EFI_VOLUME_CORRUPTED;
    for (unsigned int i = 0; i < 3 && EFI_ERROR(Status); i++) {
        Status = read_metadata(bs, io, vh.metadata_offset[i], block);
    }

    if (EFI_ERROR(Status)) {
        print_string("Could not read BitLocker metadata.\n");
        goto end;
    }

    bh = (fve_block_header*)block;
    mh = (fve_metadata_header*)(block + sizeof(fve_block_header));
    entries = (const uint8_t*)(mh + 1);
    entries_len = mh->size - mh->header_size;

    Status = bs->AllocatePool(EfiLoaderData, sizeof(bitlocker_volume), (void**)&vol);
    if (EFI_ERROR(Status)) {
        print_error("AllocatePool", Status);
        goto end;
    }

    memset(vol, 0, sizeof(bitlocker_volume));
    memcpy(&vol->metadata_header, mh, sizeof(fve_metadata_header));

    have_vmk = unlock_with_tpm(bs, vol, entries, entries_len, vmk);

    for (unsigned int attempt = 0; attempt < 3 && !have_vmk; attempt++) {
        uint16_t words[8];

        if (!recovery_password) {
            prompt_recovery_password(typed);
            recovery_password = typed;
        }

        if (!parse_recovery_password(recovery_password, words)) {
            print_string("That is not a valid BitLocker recovery password.\n");
            recovery_password = nullptr;
            continue;
        }

        print_string("Unlocking BitLocker volume" ELLIPSIS "\n");

        // try the password on each recovery password protector
        for (auto e = next_entry(entries, entries_len, nullptr); e && !have_vmk; e = next_entry(entries, entries_len, e)) {
            auto data = (const uint8_t*)(e + 1);
            size_t data_len = e->size - sizeof(fve_entry);
            const uint8_t* salt = nullptr;
            const fve_entry* ccm = nullptr;
            uint8_t key[32];
            size_t len;

            if (e->type != FVE_ENTRY_VMK || e->value_type != FVE_VALUE_VMK || data_len < 28)
                continue;

            if (*(uint16_t*)(data + 26) != FVE_PROTECTION_RECOVERY_PASSWORD)
                continue;

            for (auto p = next_entry(data + 28, data_len - 28, nullptr); p; p = next_entry(data + 28, data_len - 28, p)) {
                if (p->value_type == FVE_VALUE_STRETCH_KEY && p->size >= sizeof(fve_entry) + 20)
                    salt = (const uint8_t*)(p + 1) + 4;
                else if (p->value_type == FVE_VALUE_AES_CCM_KEY)
                    ccm = p;
            }

            if (!salt || !ccm)
                continue;

            derive_recovery_key(words, salt, key);
            len = decrypt_key(key, ccm, plain, sizeof(plain));
            memset(key, 0, sizeof(key));

            have_vmk = take_vmk(vol, plain, len, vmk);
        }

        if (!have_vmk) {
            print_string("The recovery password is incorrect.\n");
            recovery_password = nullptr;
        }
    }

    if (!have_vmk) {
        Status = EFI_ACCESS_DENIED;
        goto end;
    }

    // decrypt the full volume encryption key with the VMK
    Status = EFI_NOT_FOUND;

    for (auto e = next_entry(entries, entries_len, nullptr); e; e = next_entry(entries, entries_len, e)) {
        size_t len;

        if (e->type != FVE_ENTRY_FVEK || e->value_type != FVE_VALUE_AES_CCM_KEY)
            continue;

        len = decrypt_key(vmk, e, plain, sizeof(plain));
        if (len < 12) {
            print_string("Could not decrypt the BitLocker FVEK.\n");
            Status = EFI_VOLUME_CORRUPTED;
            break;
        }

        vol->method = *(uint16_t*)(plain + 8);

        switch (vol->method) {
            case FVE_METHOD_AES_128_XTS:
                aes_set_key(&vol->key1, plain + 12, 16);
                aes_set_key(&vol->key2, plain + 28, 16);
                Status = EFI_SUCCESS;
            break;

            case FVE_METHOD_AES_256_XTS:
                aes_set_key(&vol->key1, plain + 12, 32);
                aes_set_key(&vol->key2, plain + 44, 32);
                Status = EFI_SUCCESS;
            break;

            case FVE_METHOD_AES_128_CBC:
                aes_set_key(&vol->key1, plain + 12, 16);
                Status = EFI_SUCCESS;
            break;

            case FVE_METHOD_AES_256_CBC:
                aes_set_key(&vol->key1, plain + 12, 32);
                Status = EFI_SUCCESS;
            break;

            default: {
                char s[255], *p;

                // FIXME - the Elephant diffuser (Windows 7 / Vista)
                p = stpcpy(s, "Unsupported BitLocker encryption method ");
                p = hex_to_str(p, vol->method);
                p = stpcpy(p, ".\n");
                print_string(s);

                Status = EFI_UNSUPPORTED;
            }
        }

        break;
    }

    memset(plain, 0, sizeof(plain));
    memset(vmk, 0, sizeof(vmk));

    if (EFI_ERROR(Status))
        goto end;

    vol->parent = io;
    vol->unit_size = vh.bytes_per_sector;
    vol->encrypted_size = bh->encrypted_volume_size;
    vol->volume_header_offset = bh->volume_header_offset;
    vol->volume_header_size = (uint64_t)bh->volume_header_sectors * vh.bytes_per_sector;
    memcpy(vol->metadata_offset, bh->metadata_offset, sizeof(vol->metadata_offset));

    if (vol->unit_size == 0 || io->Media->BlockSize % vol->unit_size != 0) {
        print_string("Unsupported BitLocker sector size.\n");
        Status = EFI_UNSUPPORTED;
        goto end;
    }

    memcpy(&vol->media, io->Media, sizeof(EFI_BLOCK_IO_MEDIA));
    vol->media.ReadOnly = true;
    vol->media.LogicalPartition = true;

    vol->io.Revision = EFI_BLOCK_IO_PROTOCOL_REVISION;
    vol->io.Media = &vol->media;
    vol->io.Reset = bl_reset;
    vol->io.ReadBlocks = bl_read;
    vol->io.WriteBlocks = bl_write;
    vol->io.FlushBlocks = bl_flush;

    Status = install_child(bs, vol, bd->device_path);
    if (EFI_ERROR(Status))
        goto end;

    InsertTailList(&volumes, &vol->list_entry);
    bd->device_path = vol->device_path;
    vol = nullptr;

    print_string("BitLocker volume unlocked.\n");

end:
    if (vol) {
        memset(vol, 0, sizeof(bitlocker_volume));
        bs->FreePool(vol);
    }

    memset(block, 0, FVE_METADATA_BLOCK_SIZE);
    bs->FreePages(addr, page_count(FVE_METADATA_BLOCK_SIZE));

    return Status;
}

EFI_STATUS bitlocker_create_keyring(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings, uint64_t* address) {
    EFI_STATUS Status;
    EFI_PHYSICAL_ADDRESS addr;
    uint8_t* kr;
    uint32_t end = FVE_KEYRING_HEADER_SIZE;

    if (IsListEmpty(&volumes))
        return EFI_NOT_FOUND;

    Status = bs->AllocatePages(AllocateAnyPages, EfiLoaderData, page_count(FVE_KEYRING_SIZE), &addr);
    if (EFI_ERROR(Status)) {
        print_error("AllocatePages", Status);
        return Status;
    }

    kr = (uint8_t*)(uintptr_t)addr;
    memset(kr, 0, FVE_KEYRING_SIZE);

    memcpy(kr, FVE_SIGNATURE, 8);
    *(uint32_t*)(kr + 0x8) = FVE_KEYRING_SIZE;
    *(uint32_t*)(kr + 0xc) = 1;                         // version
    *(uint32_t*)(kr + 0x10) = FVE_KEYRING_HEADER_SIZE;  // first dataset

    /* One dataset per volume: a copy of its metadata header (which identifies it
     * by GUID), followed by the VMK as a key entry with role 5. fvevol.sys uses
     * this to decrypt the FVEK from the volume's metadata. */
    for (auto le = volumes.Flink; le != &volumes; le = le->Flink) {
        auto vol = _CR(le, bitlocker_volume, list_entry);
        uint32_t used = sizeof(fve_metadata_header) + sizeof(vol->vmk_datum);
        uint32_t size = (used + 15) & ~15;
        auto ds = (fve_metadata_header*)(kr + end);
        fve_entry* datum;

        if (end + size > FVE_KEYRING_SIZE)
            break;

        memcpy(ds, &vol->metadata_header, sizeof(fve_metadata_header));
        ds->size = size;
        ds->header_size = sizeof(fve_metadata_header);
        ds->size_copy = used;

        datum = (fve_entry*)(ds + 1);
        memcpy(datum, vol->vmk_datum, sizeof(vol->vmk_datum));
        datum->type = FVE_KEYRING_ROLE_VMK;
        datum->version |= 1;

        end += size;
    }

    *(uint32_t*)(kr + 0x14) = end;

    // keep the kernel's hands off it - fvevol.sys maps it by physical address
    Status = add_mapping(bs, mappings, NULL, kr, page_count(FVE_KEYRING_SIZE), LoaderFirmwarePermanent);
    if (EFI_ERROR(Status)) {
        print_error("add_mapping", Status);
        return Status;
    }

    *address = addr;

    return EFI_SUCCESS;
}
