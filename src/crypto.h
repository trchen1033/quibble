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
#include <stddef.h>

#define AES_BLOCK_SIZE 16

typedef struct {
    unsigned int rounds;
    uint8_t enc[15 * 16]; // encryption round keys
    uint8_t dec[15 * 16]; // decryption round keys, in "equivalent inverse cipher" form
} aes_key;

// key_len is 16 or 32 bytes
void aes_set_key(aes_key* key, const uint8_t* data, unsigned int key_len);
void aes_encrypt_block(const aes_key* key, const uint8_t* in, uint8_t* out);
void aes_decrypt_block(const aes_key* key, const uint8_t* in, uint8_t* out);

/* AES-XTS (IEEE 1619) decryption of one data unit; len must be a multiple of
 * 16. The tweak is the 128-bit little-endian data unit number. */
void aes_xts_decrypt(const aes_key* key1, const aes_key* key2, uint64_t unit, const uint8_t* in,
                     uint8_t* out, size_t len);

/* AES-CCM (RFC 3610) decryption with a 12-byte nonce, a 16-byte tag and no
 * associated data. Returns false if the tag doesn't match. */
bool aes_ccm_decrypt(const aes_key* key, const uint8_t* nonce, const uint8_t* tag,
                     const uint8_t* in, uint8_t* out, size_t len);

#define SHA1_DIGEST_SIZE 20

typedef struct {
    uint32_t state[5];
    uint64_t length;
    uint8_t buf[64];
    unsigned int buf_len;
} sha1_ctx;

void sha1_init(sha1_ctx* ctx);
void sha1_update(sha1_ctx* ctx, const void* data, size_t len);
void sha1_final(sha1_ctx* ctx, uint8_t* digest);

#define SHA256_DIGEST_SIZE 32

typedef struct {
    uint32_t state[8];
    uint64_t length;
    uint8_t buf[64];
    unsigned int buf_len;
} sha256_ctx;

void sha256_init(sha256_ctx* ctx);
void sha256_update(sha256_ctx* ctx, const void* data, size_t len);
void sha256_final(sha256_ctx* ctx, uint8_t* digest);
void sha256(const void* data, size_t len, uint8_t* digest);

// HMAC-SHA256 of the concatenation of count buffers
void hmac_sha256(const void* key, size_t key_len, const void* const* data, const size_t* lens,
                 unsigned int count, uint8_t* digest);
