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

/* Unsealing BitLocker TPM-only protectors with a TPM 2.0, through the
 * firmware's EFI_TCG2_PROTOCOL. Neither the protector's format nor the way
 * it's used is documented; both were worked out from what winload.efi sends
 * to the TPM.
 *
 * The "TPM encoded key" property of a TPM-only protector is:
 *
 *   uint32_t pcr_mask;            // little-endian, e.g. 0x815 for PCRs 0, 2, 4 and 11
 *   TPM2B_PRIVATE private;        // the sealed object...
 *   TPM2B_PUBLIC public;          // ...a keyed hash object under the SRK
 *   TPM2B_DIGEST pcr_digest;      // the PCR values it's sealed to, as hashed by PolicyPCR
 *   TPMS_PCR_SELECT pcr_select;   // sizeofSelect and the PCR bitmap
 *
 * (TPM structures being big-endian as usual.) The object has an empty
 * authValue, and its policy is PolicyAuthValue followed by PolicyPCR. Like
 * winload, we load it under the storage root key at 0x81000001, satisfy the
 * policy in a policy session, and unseal it, which gives a key entry holding
 * the volume master key. */

#include <string.h>
#include "tpm.h"
#include "quibble.h"
#include "crypto.h"
#include "misc.h"
#include "x86.h" // page_count
#include "print.h"

#define TPM_ST_NO_SESSIONS          0x8001
#define TPM_ST_SESSIONS             0x8002

#define TPM_CC_Load                 0x00000157
#define TPM_CC_Unseal               0x0000015e
#define TPM_CC_FlushContext         0x00000165
#define TPM_CC_PolicyAuthValue      0x0000016b
#define TPM_CC_StartAuthSession     0x00000176
#define TPM_CC_GetRandom            0x0000017b
#define TPM_CC_PolicyPCR            0x0000017f

#define TPM_RH_NULL                 0x40000007
#define TPM_RS_PW                   0x40000009

#define TPM_SE_POLICY               0x01
#define TPM_ALG_SHA256              0x000b
#define TPM_ALG_NULL                0x0010

#define TPM_RC_SUCCESS              0x000
#define TPM_RC_POLICY_FAIL          0x09d

// where Windows puts the storage root key
#define SRK_HANDLE                  0x81000001

#define NONCE_SIZE                  32
#define TPM_BUFFER_SIZE             1024

// the PCR BitLocker's protectors are sealed to as zero, extended after unlocking
#define BITLOCKER_PCR               11
#define EV_COMPACT_HASH             0x0000000c
#define BITLOCKER_CAP_EVENT         0x00000010 // what bootmgr logs

typedef struct _EFI_TCG2_PROTOCOL EFI_TCG2_PROTOCOL;

#pragma pack(push,1)

typedef struct {
    UINT32 HeaderSize;
    UINT16 HeaderVersion;
    UINT32 PCRIndex;
    UINT32 EventType;
} EFI_TCG2_EVENT_HEADER;

typedef struct {
    UINT32 Size;
    EFI_TCG2_EVENT_HEADER Header;
    UINT8 Event[4];
} EFI_TCG2_EVENT;

#pragma pack(pop)

#define EFI_TCG2_EVENT_LOG_FORMAT_TCG_2     0x00000002
#define EFI_TCG2_BOOT_HASH_ALG_SHA256       0x00000002

typedef EFI_STATUS (EFIAPI* EFI_TCG2_GET_EVENT_LOG)(EFI_TCG2_PROTOCOL* This, UINT32 EventLogFormat,
                                                    EFI_PHYSICAL_ADDRESS* EventLogLocation,
                                                    EFI_PHYSICAL_ADDRESS* EventLogLastEntry,
                                                    BOOLEAN* EventLogTruncated);

typedef EFI_STATUS (EFIAPI* EFI_TCG2_GET_ACTIVE_PCR_BANKS)(EFI_TCG2_PROTOCOL* This, UINT32* ActivePcrBanks);

typedef EFI_STATUS (EFIAPI* EFI_TCG2_HASH_LOG_EXTEND_EVENT)(EFI_TCG2_PROTOCOL* This, UINT64 Flags,
                                                            EFI_PHYSICAL_ADDRESS DataToHash, UINT64 DataToHashLen,
                                                            EFI_TCG2_EVENT* EfiTcgEvent);

typedef EFI_STATUS (EFIAPI* EFI_TCG2_SUBMIT_COMMAND)(EFI_TCG2_PROTOCOL* This, UINT32 InputParameterBlockSize,
                                                     UINT8* InputParameterBlock, UINT32 OutputParameterBlockSize,
                                                     UINT8* OutputParameterBlock);

struct _EFI_TCG2_PROTOCOL {
    void* GetCapability;
    EFI_TCG2_GET_EVENT_LOG GetEventLog;
    EFI_TCG2_HASH_LOG_EXTEND_EVENT HashLogExtendEvent;
    EFI_TCG2_SUBMIT_COMMAND SubmitCommand;
    EFI_TCG2_GET_ACTIVE_PCR_BANKS GetActivePcrBanks;
    void* SetActivePcrBanks;
    void* GetResultOfSetActivePcrBanks;
};

static const EFI_GUID tcg2_guid = { 0x607f766c, 0x7455, 0x42be, { 0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f } };

// a TPM command or response
typedef struct {
    uint8_t data[TPM_BUFFER_SIZE];
    size_t len;
    bool overflow;
} tpm_buf;

static void put(tpm_buf* b, const void* data, size_t len) {
    if (b->len + len > sizeof(b->data)) {
        b->overflow = true;
        return;
    }

    memcpy(b->data + b->len, data, len);
    b->len += len;
}

static void put8(tpm_buf* b, uint8_t v) {
    put(b, &v, 1);
}

static void put16(tpm_buf* b, uint16_t v) {
    uint8_t d[2] = { (uint8_t)(v >> 8), (uint8_t)v };

    put(b, d, sizeof(d));
}

static void put32(tpm_buf* b, uint32_t v) {
    uint8_t d[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };

    put(b, d, sizeof(d));
}

// a TPM2B: a 16-bit size, then the data
static void put2b(tpm_buf* b, const void* data, uint16_t len) {
    put16(b, len);
    put(b, data, len);
}

static uint16_t get16(const uint8_t* p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t get32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void start_command(tpm_buf* b, uint16_t tag, uint32_t cc) {
    b->len = 0;
    b->overflow = false;
    put16(b, tag);
    put32(b, 0); // size, filled in by submit
    put32(b, cc);
}

/* Send a command, returning the TPM's response code (or 0xffffffff if we
 * couldn't talk to it). The response is left in rsp. */
static uint32_t submit(EFI_TCG2_PROTOCOL* tcg2, tpm_buf* cmd, tpm_buf* rsp) {
    EFI_STATUS Status;

    if (cmd->overflow)
        return 0xffffffff;

    cmd->data[2] = (uint8_t)(cmd->len >> 24);
    cmd->data[3] = (uint8_t)(cmd->len >> 16);
    cmd->data[4] = (uint8_t)(cmd->len >> 8);
    cmd->data[5] = (uint8_t)cmd->len;

    memset(rsp->data, 0, sizeof(rsp->data));

    Status = tcg2->SubmitCommand(tcg2, (UINT32)cmd->len, cmd->data, sizeof(rsp->data), rsp->data);
    if (EFI_ERROR(Status)) {
        print_error("SubmitCommand", Status);
        return 0xffffffff;
    }

    rsp->len = get32(rsp->data + 2);

    if (rsp->len < 10 || rsp->len > sizeof(rsp->data))
        return 0xffffffff;

    return get32(rsp->data + 6);
}

static void print_tpm_error(const char* what, uint32_t rc) {
    char s[255], *p;

    p = stpcpy(s, what);
    p = stpcpy(p, " failed (TPM error ");
    p = hex_to_str(p, rc);
    p = stpcpy(p, ").\n");
    print_string(s);
}

static void flush_context(EFI_TCG2_PROTOCOL* tcg2, uint32_t handle) {
    tpm_buf cmd, rsp;

    start_command(&cmd, TPM_ST_NO_SESSIONS, TPM_CC_FlushContext);
    put32(&cmd, handle);
    submit(tcg2, &cmd, &rsp);
}

// the password session with an empty password, which is all the SRK needs
static void put_empty_password_session(tpm_buf* b) {
    put32(b, 9); // authorizationSize
    put32(b, TPM_RS_PW);
    put16(b, 0); // nonce
    put8(b, 0); // sessionAttributes
    put16(b, 0); // hmac
}

static bool get_random(EFI_TCG2_PROTOCOL* tcg2, uint8_t* out, uint16_t len) {
    tpm_buf cmd, rsp;
    uint32_t rc;

    start_command(&cmd, TPM_ST_NO_SESSIONS, TPM_CC_GetRandom);
    put16(&cmd, len);

    rc = submit(tcg2, &cmd, &rsp);
    if (rc != TPM_RC_SUCCESS || rsp.len < 12 + (size_t)len || get16(rsp.data + 10) != len) {
        print_tpm_error("TPM2_GetRandom", rc);
        return false;
    }

    memcpy(out, rsp.data + 12, len);

    return true;
}

// the parts of a TPM-only protector
typedef struct {
    const uint8_t* priv;
    uint16_t priv_len;
    const uint8_t* pub;
    uint16_t pub_len;
    const uint8_t* pcr_select;
    uint8_t pcr_select_len;
} tpm_protector;

static bool parse_protector(const uint8_t* blob, size_t len, tpm_protector* tp) {
    size_t off = 4; // skip the PCR mask, which pcr_select duplicates
    uint16_t digest_len;

    if (off + 2 > len)
        return false;

    tp->priv_len = get16(blob + off);
    tp->priv = blob + off + 2;
    off += 2 + tp->priv_len;

    if (off + 2 > len)
        return false;

    tp->pub_len = get16(blob + off);
    tp->pub = blob + off + 2;
    off += 2 + tp->pub_len;

    if (off + 2 > len)
        return false;

    digest_len = get16(blob + off);
    off += 2 + digest_len;

    if (off + 1 > len)
        return false;

    tp->pcr_select_len = blob[off];
    tp->pcr_select = blob + off + 1;
    off += 1 + tp->pcr_select_len;

    // the public area starts with the type and the name algorithm
    return off <= len && tp->pub_len >= 4 && tp->pcr_select_len > 0;
}

EFI_STATUS tpm_unseal_bitlocker(EFI_BOOT_SERVICES* bs, const uint8_t* blob, size_t blob_len,
                                uint8_t* out, size_t* out_len) {
    EFI_GUID guid = tcg2_guid;
    EFI_TCG2_PROTOCOL* tcg2;
    tpm_protector tp;
    tpm_buf cmd, rsp;
    uint32_t rc, item = 0, session = 0;
    uint8_t nonce_caller[NONCE_SIZE], nonce_tpm[NONCE_SIZE], name[2 + SHA256_DIGEST_SIZE];
    uint8_t cp_hash[SHA256_DIGEST_SIZE], hmac[SHA256_DIGEST_SIZE];
    uint8_t attrs = 0; // continueSession clear, so the TPM flushes the session for us
    EFI_STATUS Status = EFI_DEVICE_ERROR;

    if (EFI_ERROR(bs->LocateProtocol(&guid, nullptr, (void**)&tcg2)))
        return EFI_NOT_FOUND;

    if (!parse_protector(blob, blob_len, &tp)) {
        print_string("Could not parse the BitLocker TPM protector.\n");
        return EFI_VOLUME_CORRUPTED;
    }

    // the HMAC and the object's name both use its name algorithm
    if (get16(tp.pub + 2) != TPM_ALG_SHA256) {
        print_string("Unsupported hash algorithm in the BitLocker TPM protector.\n");
        return EFI_UNSUPPORTED;
    }

    // load the sealed object under the SRK
    start_command(&cmd, TPM_ST_SESSIONS, TPM_CC_Load);
    put32(&cmd, SRK_HANDLE);
    put_empty_password_session(&cmd);
    put2b(&cmd, tp.priv, tp.priv_len);
    put2b(&cmd, tp.pub, tp.pub_len);

    rc = submit(tcg2, &cmd, &rsp);
    if (rc != TPM_RC_SUCCESS || rsp.len < 14) {
        print_tpm_error("TPM2_Load", rc);
        return EFI_DEVICE_ERROR;
    }

    item = get32(rsp.data + 10);

    // its name, which goes into the command parameter hash for Unseal
    name[0] = TPM_ALG_SHA256 >> 8;
    name[1] = TPM_ALG_SHA256 & 0xff;
    sha256(tp.pub, tp.pub_len, name + 2);

    // an unbound, unsalted policy session
    if (!get_random(tcg2, nonce_caller, sizeof(nonce_caller)))
        goto end;

    start_command(&cmd, TPM_ST_NO_SESSIONS, TPM_CC_StartAuthSession);
    put32(&cmd, TPM_RH_NULL); // tpmKey
    put32(&cmd, TPM_RH_NULL); // bind
    put2b(&cmd, nonce_caller, sizeof(nonce_caller));
    put16(&cmd, 0); // encryptedSalt
    put8(&cmd, TPM_SE_POLICY);
    put16(&cmd, TPM_ALG_NULL); // symmetric
    put16(&cmd, TPM_ALG_SHA256); // authHash

    rc = submit(tcg2, &cmd, &rsp);
    if (rc != TPM_RC_SUCCESS || rsp.len < 16 + NONCE_SIZE || get16(rsp.data + 14) != NONCE_SIZE) {
        print_tpm_error("TPM2_StartAuthSession", rc);
        goto end;
    }

    session = get32(rsp.data + 10);
    memcpy(nonce_tpm, rsp.data + 16, NONCE_SIZE);

    // the object's policy: PolicyAuthValue, then PolicyPCR
    start_command(&cmd, TPM_ST_NO_SESSIONS, TPM_CC_PolicyAuthValue);
    put32(&cmd, session);

    rc = submit(tcg2, &cmd, &rsp);
    if (rc != TPM_RC_SUCCESS) {
        print_tpm_error("TPM2_PolicyAuthValue", rc);
        goto end;
    }

    /* We leave pcrDigest empty, which makes the TPM use the current PCR values:
     * if they're not the ones the object was sealed to, the policy digest won't
     * match its authPolicy, and Unseal will fail. */
    start_command(&cmd, TPM_ST_NO_SESSIONS, TPM_CC_PolicyPCR);
    put32(&cmd, session);
    put16(&cmd, 0); // pcrDigest
    put32(&cmd, 1); // TPML_PCR_SELECTION count
    put16(&cmd, TPM_ALG_SHA256);
    put8(&cmd, tp.pcr_select_len);
    put(&cmd, tp.pcr_select, tp.pcr_select_len);

    rc = submit(tcg2, &cmd, &rsp);
    if (rc != TPM_RC_SUCCESS) {
        print_tpm_error("TPM2_PolicyPCR", rc);
        goto end;
    }

    /* Because of PolicyAuthValue, Unseal needs an HMAC keyed with the session
     * key (none, as the session's unbound and unsalted) and the object's
     * authValue (empty), i.e. with an empty key. */
    if (!get_random(tcg2, nonce_caller, sizeof(nonce_caller)))
        goto end;

    {
        uint8_t cc[4] = { 0, 0, TPM_CC_Unseal >> 8, TPM_CC_Unseal & 0xff };
        sha256_ctx ctx;

        sha256_init(&ctx);
        sha256_update(&ctx, cc, sizeof(cc));
        sha256_update(&ctx, name, sizeof(name));
        sha256_final(&ctx, cp_hash);
    }

    {
        const void* data[] = { cp_hash, nonce_caller, nonce_tpm, &attrs };
        const size_t lens[] = { sizeof(cp_hash), sizeof(nonce_caller), sizeof(nonce_tpm), sizeof(attrs) };

        hmac_sha256(nullptr, 0, data, lens, 4, hmac);
    }

    start_command(&cmd, TPM_ST_SESSIONS, TPM_CC_Unseal);
    put32(&cmd, item);
    put32(&cmd, 4 + 2 + NONCE_SIZE + 1 + 2 + SHA256_DIGEST_SIZE); // authorizationSize
    put32(&cmd, session);
    put2b(&cmd, nonce_caller, sizeof(nonce_caller));
    put8(&cmd, attrs);
    put2b(&cmd, hmac, sizeof(hmac));

    rc = submit(tcg2, &cmd, &rsp);

    if (rc == TPM_RC_SUCCESS) {
        session = 0; // flushed by the TPM
    } else if ((rc & 0xbf) == TPM_RC_POLICY_FAIL) { // ignoring which session it's about
        print_string("The TPM would not unseal the BitLocker key, as the boot measurements have changed.\n");
        Status = EFI_ACCESS_DENIED;
        goto end;
    } else {
        print_tpm_error("TPM2_Unseal", rc);
        goto end;
    }

    // parameterSize, then outData
    if (rsp.len < 16 || get16(rsp.data + 14) > *out_len || 16 + (size_t)get16(rsp.data + 14) > rsp.len) {
        print_string("Unexpected response from TPM2_Unseal.\n");
        goto end;
    }

    *out_len = get16(rsp.data + 14);
    memcpy(out, rsp.data + 16, *out_len);

    Status = EFI_SUCCESS;

end:
    if (session != 0)
        flush_context(tcg2, session);

    flush_context(tcg2, item);

    memset(rsp.data, 0, sizeof(rsp.data));

    return Status;
}

void tpm_cap_bitlocker_pcr(EFI_BOOT_SERVICES* bs) {
    EFI_GUID guid = tcg2_guid;
    EFI_TCG2_PROTOCOL* tcg2;
    EFI_TCG2_EVENT ev;
    EFI_STATUS Status;

    if (EFI_ERROR(bs->LocateProtocol(&guid, nullptr, (void**)&tcg2)))
        return;

    ev.Size = sizeof(ev);
    ev.Header.HeaderSize = sizeof(ev.Header);
    ev.Header.HeaderVersion = 1;
    ev.Header.PCRIndex = BITLOCKER_PCR;
    ev.Header.EventType = EV_COMPACT_HASH;
    *(uint32_t*)ev.Event = BITLOCKER_CAP_EVENT;

    Status = tcg2->HashLogExtendEvent(tcg2, 0, (EFI_PHYSICAL_ADDRESS)(uintptr_t)ev.Event, sizeof(ev.Event), &ev);
    if (EFI_ERROR(Status))
        print_error("HashLogExtendEvent", Status);
}

/* The measured boot log goes to the kernel as "boot application persistent
 * data", which it copies into the registry (the WBCL value under
 * HKLM\SYSTEM\CurrentControlSet\Control\IntegrityServices), where the TPM
 * driver and BitLocker find it. Each item of persistent data is a record
 * with a header, and a node in the loader block's BootApplicationPersistentData
 * list points to it. The format of both, and of the WBCL data, was worked out
 * from winload.efi (BlpPdSaveData, SipPackageWbclLog) and ntoskrnl.exe
 * (BapdpRegisterWbclData). */

#pragma pack(push,1)

typedef struct {
    LIST_ENTRY list_entry;
    void* record;
    uint32_t size;          // of the record, including its header
} bapd_node;

typedef struct {
    EFI_GUID owner;
    EFI_GUID type;
    uint32_t version;       // 1, or 2 if a timestamp follows
    uint32_t data_size;
    uint32_t data_offset;   // from the start of the record
} bapd_record;

static_assert(sizeof(bapd_record) == 0x2c, "bapd_record has incorrect size.");

// follows the log in the WBCL data
typedef struct {
    uint32_t size;
    uint32_t version;
    uint64_t event_count;
    uint64_t boot_count;
    uint64_t counter_id;
    uint8_t tpm_info_valid;
    uint8_t padding[3];
    uint32_t digest_alg_id;
    uint32_t active_pcr_banks;
    uint32_t log_format;
} wbcl_info;

static_assert(sizeof(wbcl_info) == 0x30, "wbcl_info has incorrect size.");

#pragma pack(pop)

// what the kernel looks for: the "static root of trust" log, as opposed to DRTM
static const EFI_GUID wbcl_guid = { 0xb639d9dd, 0x6272, 0x471c, { 0xb1, 0xb2, 0x59, 0x34, 0x10, 0x48, 0xe0, 0x2f } };

#define MAX_EVENT_LOG_SIZE 0x100000

// room for the events the firmware logs after we copy the log, i.e. ExitBootServices
#define WBCL_SLACK 0x2000

typedef struct {
    uint64_t version;
    uint64_t number_of_events;
    uint8_t events[];
} final_events_table;

static const EFI_GUID final_events_guid = { 0x1e2ed096, 0x30e2, 0x4254, { 0xbd, 0x89, 0x86, 0x3b, 0xbe, 0xf8, 0x23, 0x25 } };

// what tpm_finish_wbcl needs
static struct {
    bapd_node* node;
    bapd_record* rec;
    uint8_t* data;
    size_t capacity;            // for the log and the information after it
    const final_events_table* final_events;
    uint32_t active_pcr_banks;
    unsigned int num_algs;
    uint16_t digest_sizes[8][2];
} wbcl;

/* Get the digest sizes from the start of a crypto-agile event log: an old-style
 * event holding the Spec ID event. Returns the size of that first event, or 0
 * if it doesn't make sense. */
static size_t parse_spec_id_event(const uint8_t* log) {
    uint32_t spec_size = *(uint32_t*)(log + 28);

    if (spec_size < 28 || spec_size > 0x1000)
        return 0;

    wbcl.num_algs = *(uint32_t*)(log + 32 + 24);
    if (wbcl.num_algs == 0 || wbcl.num_algs > 8 || 28 + (wbcl.num_algs * 4) > spec_size)
        return 0;

    for (unsigned int i = 0; i < wbcl.num_algs; i++) {
        wbcl.digest_sizes[i][0] = *(uint16_t*)(log + 32 + 28 + (i * 4));
        wbcl.digest_sizes[i][1] = *(uint16_t*)(log + 32 + 30 + (i * 4));
    }

    return 32 + spec_size;
}

// the size of a crypto-agile event, or 0 if it doesn't make sense
static size_t event2_size(const uint8_t* ev) {
    uint32_t count = *(uint32_t*)(ev + 8);
    const uint8_t* p = ev + 12;

    if (count > wbcl.num_algs)
        return 0;

    for (unsigned int i = 0; i < count; i++) {
        uint16_t alg = *(uint16_t*)p;
        unsigned int j;

        for (j = 0; j < wbcl.num_algs; j++) {
            if (wbcl.digest_sizes[j][0] == alg)
                break;
        }

        if (j == wbcl.num_algs)
            return 0;

        p += 2 + wbcl.digest_sizes[j][1];
    }

    p += 4 + *(uint32_t*)p;

    if (p - ev > MAX_EVENT_LOG_SIZE)
        return 0;

    return p - ev;
}

// the size of an event log, given where the last entry is; 0 if it doesn't make sense
static size_t event_log_size(const uint8_t* log, const uint8_t* last) {
    size_t off;

    if (last < log || last - log > MAX_EVENT_LOG_SIZE)
        return 0;

    off = parse_spec_id_event(log);
    if (off == 0)
        return 0;

    if (last == log)
        return off;

    while (log + off < last) {
        size_t size = event2_size(log + off);

        if (size == 0)
            return 0;

        off += size;
    }

    if (log + off != last)
        return 0;

    off += event2_size(last);

    return off > MAX_EVENT_LOG_SIZE ? 0 : off;
}

static void set_wbcl_info(size_t log_size) {
    auto info = (wbcl_info*)(wbcl.data + sizeof(uint32_t) + log_size);
    wbcl_info tmp;

    memset(&tmp, 0, sizeof(tmp));
    tmp.size = sizeof(wbcl_info);
    tmp.version = 2;
    tmp.tpm_info_valid = 1;
    tmp.digest_alg_id = wbcl.active_pcr_banks & EFI_TCG2_BOOT_HASH_ALG_SHA256 ? TPM_ALG_SHA256 : 0x0004; // TPM_ALG_SHA1
    tmp.active_pcr_banks = wbcl.active_pcr_banks;
    tmp.log_format = EFI_TCG2_EVENT_LOG_FORMAT_TCG_2;

    memcpy(info, &tmp, sizeof(tmp));

    *(uint32_t*)wbcl.data = (uint32_t)log_size;
}

EFI_STATUS tpm_create_wbcl(EFI_BOOT_SERVICES* bs, LIST_ENTRY* mappings, void** va, LIST_ENTRY* list) {
    EFI_GUID guid = tcg2_guid;
    EFI_TCG2_PROTOCOL* tcg2;
    EFI_PHYSICAL_ADDRESS log_addr, last_addr, addr;
    BOOLEAN truncated;
    UINT32 banks = 0;
    size_t log_size, size;
    EFI_STATUS Status;
    bapd_node* node;
    bapd_record* rec;
    unsigned int pages;

    if (EFI_ERROR(bs->LocateProtocol(&guid, nullptr, (void**)&tcg2)))
        return EFI_NOT_FOUND;

    /* After this, the firmware also logs events in the final events table,
     * from which tpm_finish_wbcl picks up the ones from ExitBootServices. */
    Status = tcg2->GetEventLog(tcg2, EFI_TCG2_EVENT_LOG_FORMAT_TCG_2, &log_addr, &last_addr, &truncated);
    if (EFI_ERROR(Status))
        return Status;

    if (log_addr == 0)
        return EFI_NOT_FOUND;

    log_size = event_log_size((uint8_t*)(uintptr_t)log_addr, (uint8_t*)(uintptr_t)last_addr);
    if (log_size == 0) {
        print_string("Could not parse the TPM event log.\n");
        return EFI_VOLUME_CORRUPTED;
    }

    tcg2->GetActivePcrBanks(tcg2, &banks);
    wbcl.active_pcr_banks = banks;

    size = sizeof(bapd_node) + sizeof(bapd_record) + sizeof(uint32_t) + log_size + WBCL_SLACK + sizeof(wbcl_info);
    pages = page_count(size);

    Status = bs->AllocatePages(AllocateAnyPages, EfiLoaderData, pages, &addr);
    if (EFI_ERROR(Status))
        return Status;

    memset((void*)(uintptr_t)addr, 0, pages * EFI_PAGE_SIZE);

    node = (bapd_node*)(uintptr_t)addr;
    rec = (bapd_record*)(node + 1);

    wbcl.data = (uint8_t*)(rec + 1);
    wbcl.capacity = (pages * EFI_PAGE_SIZE) - (wbcl.data - (uint8_t*)node) - sizeof(uint32_t);

    // the data: the size of the log, the log, then information about it
    memcpy(wbcl.data + sizeof(uint32_t), (void*)(uintptr_t)log_addr, log_size);
    set_wbcl_info(log_size);

    rec->type = wbcl_guid;
    rec->version = 1;
    rec->data_size = (uint32_t)(sizeof(uint32_t) + log_size + sizeof(wbcl_info));
    rec->data_offset = sizeof(bapd_record);

    // the node points to the record by its kernel address
    node->record = (uint8_t*)*va + ((uint8_t*)rec - (uint8_t*)node);
    node->size = sizeof(bapd_record) + rec->data_size;

    Status = add_mapping(bs, mappings, *va, (void*)(uintptr_t)addr, pages, LoaderSystemBlock);
    if (EFI_ERROR(Status)) {
        bs->FreePages(addr, pages);
        wbcl.data = nullptr;
        return Status;
    }

    *va = (uint8_t*)*va + (pages * EFI_PAGE_SIZE);

    InsertTailList(list, &node->list_entry);

    wbcl.node = node;
    wbcl.rec = rec;

    for (unsigned int i = 0; i < systable->NumberOfTableEntries; i++) {
        if (!memcmp(&systable->ConfigurationTable[i].VendorGuid, &final_events_guid, sizeof(EFI_GUID))) {
            wbcl.final_events = (const final_events_table*)systable->ConfigurationTable[i].VendorTable;
            break;
        }
    }

    return EFI_SUCCESS;
}

void tpm_finish_wbcl() {
    size_t log_size, off = 0;

    if (!wbcl.data || !wbcl.final_events)
        return;

    log_size = *(uint32_t*)wbcl.data;

    for (uint64_t i = 0; i < wbcl.final_events->number_of_events; i++) {
        const uint8_t* ev = wbcl.final_events->events + off;
        size_t size = event2_size(ev);

        if (size == 0 || log_size + size + sizeof(wbcl_info) > wbcl.capacity)
            break;

        memcpy(wbcl.data + sizeof(uint32_t) + log_size, ev, size);
        log_size += size;
        off += size;
    }

    set_wbcl_info(log_size);

    wbcl.rec->data_size = (uint32_t)(sizeof(uint32_t) + log_size + sizeof(wbcl_info));
    wbcl.node->size = sizeof(bapd_record) + wbcl.rec->data_size;
}
