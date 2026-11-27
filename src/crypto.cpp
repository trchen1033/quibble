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

/* AES (FIPS 197), AES-XTS, AES-CCM and SHA-256 (FIPS 180-4), as needed for
 * BitLocker. On arm64 the AES instructions of the Cryptography Extension are
 * used when the CPU has them. */

#include <string.h>
#include "crypto.h"

#ifdef __aarch64__
#include <arm_neon.h>
#include "arm64.h"
#endif

static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static uint8_t inv_sbox[256];
static bool tables_ready = false;
#ifdef __aarch64__
static bool have_ce = false;
#endif

static void init_tables() {
    for (unsigned int i = 0; i < 256; i++) {
        inv_sbox[sbox[i]] = (uint8_t)i;
    }

#if defined(__aarch64__) && !defined(CRYPTO_NO_CE)
    have_ce = ((read_sysreg(id_aa64isar0_el1) >> 4) & 0xf) != 0;
#endif

    tables_ready = true;
}

static inline uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
}

static inline uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t r = 0;

    while (b) {
        if (b & 1)
            r ^= a;

        a = xtime(a);
        b >>= 1;
    }

    return r;
}

static void inv_mix_column(uint8_t* c) {
    uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];

    c[0] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
    c[1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
    c[2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
    c[3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
}

void aes_set_key(aes_key* key, const uint8_t* data, unsigned int key_len) {
    unsigned int nk = key_len / 4;
    unsigned int words;
    uint8_t rcon = 1;

    if (!tables_ready)
        init_tables();

    key->rounds = nk + 6;
    words = 4 * (key->rounds + 1);

    memcpy(key->enc, data, key_len);

    for (unsigned int i = nk; i < words; i++) {
        uint8_t t[4];

        memcpy(t, &key->enc[(i - 1) * 4], 4);

        if (i % nk == 0) {
            uint8_t u = t[0];

            t[0] = sbox[t[1]] ^ rcon;
            t[1] = sbox[t[2]];
            t[2] = sbox[t[3]];
            t[3] = sbox[u];
            rcon = xtime(rcon);
        } else if (nk > 6 && i % nk == 4) {
            for (unsigned int j = 0; j < 4; j++) {
                t[j] = sbox[t[j]];
            }
        }

        for (unsigned int j = 0; j < 4; j++) {
            key->enc[i * 4 + j] = key->enc[(i - nk) * 4 + j] ^ t[j];
        }
    }

    // round keys for the equivalent inverse cipher: reversed, InvMixColumns on the middle ones
    for (unsigned int r = 0; r <= key->rounds; r++) {
        memcpy(&key->dec[r * 16], &key->enc[(key->rounds - r) * 16], 16);

        if (r != 0 && r != key->rounds) {
            for (unsigned int c = 0; c < 4; c++) {
                inv_mix_column(&key->dec[r * 16 + c * 4]);
            }
        }
    }
}

#ifdef __aarch64__
__attribute__((target("aes")))
static void aes_encrypt_ce(const aes_key* key, const uint8_t* in, uint8_t* out) {
    uint8x16_t s = vld1q_u8(in);

    for (unsigned int r = 0; r < key->rounds - 1; r++) {
        s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(&key->enc[r * 16])));
    }

    s = vaeseq_u8(s, vld1q_u8(&key->enc[(key->rounds - 1) * 16]));
    s = veorq_u8(s, vld1q_u8(&key->enc[key->rounds * 16]));

    vst1q_u8(out, s);
}

__attribute__((target("aes")))
static void aes_decrypt_ce(const aes_key* key, const uint8_t* in, uint8_t* out) {
    uint8x16_t s = vld1q_u8(in);

    for (unsigned int r = 0; r < key->rounds - 1; r++) {
        s = vaesimcq_u8(vaesdq_u8(s, vld1q_u8(&key->dec[r * 16])));
    }

    s = vaesdq_u8(s, vld1q_u8(&key->dec[(key->rounds - 1) * 16]));
    s = veorq_u8(s, vld1q_u8(&key->dec[key->rounds * 16]));

    vst1q_u8(out, s);
}
#endif

static void add_round_key(uint8_t* s, const uint8_t* k) {
    for (unsigned int i = 0; i < 16; i++) {
        s[i] ^= k[i];
    }
}

void aes_encrypt_block(const aes_key* key, const uint8_t* in, uint8_t* out) {
    uint8_t s[16], t[16];

#ifdef __aarch64__
    if (have_ce) {
        aes_encrypt_ce(key, in, out);
        return;
    }
#endif

    memcpy(s, in, 16);
    add_round_key(s, key->enc);

    for (unsigned int r = 1; r <= key->rounds; r++) {
        // SubBytes and ShiftRows - the state is column-major
        for (unsigned int c = 0; c < 4; c++) {
            for (unsigned int row = 0; row < 4; row++) {
                t[c * 4 + row] = sbox[s[((c + row) % 4) * 4 + row]];
            }
        }

        if (r != key->rounds) { // MixColumns
            for (unsigned int c = 0; c < 4; c++) {
                uint8_t* col = &t[c * 4];
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                uint8_t all = a0 ^ a1 ^ a2 ^ a3;

                col[0] ^= all ^ xtime(a0 ^ a1);
                col[1] ^= all ^ xtime(a1 ^ a2);
                col[2] ^= all ^ xtime(a2 ^ a3);
                col[3] ^= all ^ xtime(a3 ^ a0);
            }
        }

        add_round_key(t, &key->enc[r * 16]);
        memcpy(s, t, 16);
    }

    memcpy(out, s, 16);
}

void aes_decrypt_block(const aes_key* key, const uint8_t* in, uint8_t* out) {
    uint8_t s[16], t[16];

#ifdef __aarch64__
    if (have_ce) {
        aes_decrypt_ce(key, in, out);
        return;
    }
#endif

    memcpy(s, in, 16);
    add_round_key(s, &key->enc[key->rounds * 16]);

    for (unsigned int r = key->rounds; r >= 1; r--) {
        // InvShiftRows and InvSubBytes
        for (unsigned int c = 0; c < 4; c++) {
            for (unsigned int row = 0; row < 4; row++) {
                t[((c + row) % 4) * 4 + row] = inv_sbox[s[c * 4 + row]];
            }
        }

        add_round_key(t, &key->enc[(r - 1) * 16]);

        if (r != 1) {
            for (unsigned int c = 0; c < 4; c++) {
                inv_mix_column(&t[c * 4]);
            }
        }

        memcpy(s, t, 16);
    }

    memcpy(out, s, 16);
}

void aes_xts_decrypt(const aes_key* key1, const aes_key* key2, uint64_t unit, const uint8_t* in,
                     uint8_t* out, size_t len) {
    uint8_t tweak[16], buf[16];

    memset(tweak, 0, sizeof(tweak));
    memcpy(tweak, &unit, sizeof(unit)); // little-endian
    aes_encrypt_block(key2, tweak, tweak);

    for (size_t off = 0; off < len; off += 16) {
        uint8_t carry;

        for (unsigned int i = 0; i < 16; i++) {
            buf[i] = in[off + i] ^ tweak[i];
        }

        aes_decrypt_block(key1, buf, buf);

        for (unsigned int i = 0; i < 16; i++) {
            out[off + i] = buf[i] ^ tweak[i];
        }

        // multiply the tweak by x in GF(2^128)
        carry = tweak[15] >> 7;

        for (unsigned int i = 15; i > 0; i--) {
            tweak[i] = (uint8_t)((tweak[i] << 1) | (tweak[i - 1] >> 7));
        }

        tweak[0] = (uint8_t)((tweak[0] << 1) ^ (carry ? 0x87 : 0));
    }
}

bool aes_ccm_decrypt(const aes_key* key, const uint8_t* nonce, const uint8_t* tag,
                     const uint8_t* in, uint8_t* out, size_t len) {
    uint8_t ctr[16], ks[16], mac[16], s0[16];
    uint8_t diff = 0;

    // counter blocks: flags = L - 1 = 2, then the nonce, then a 3-byte big-endian counter
    ctr[0] = 2;
    memcpy(&ctr[1], nonce, 12);

    for (size_t off = 0; off < len; off += 16) {
        uint32_t i = (uint32_t)(off / 16) + 1;

        ctr[13] = (uint8_t)(i >> 16);
        ctr[14] = (uint8_t)(i >> 8);
        ctr[15] = (uint8_t)i;
        aes_encrypt_block(key, ctr, ks);

        for (size_t j = 0; j < 16 && off + j < len; j++) {
            out[off + j] = in[off + j] ^ ks[j];
        }
    }

    // CBC-MAC over B_0 (flags: M' = (16 - 2) / 2, L' = 2) and the plaintext
    mac[0] = (7 << 3) | 2;
    memcpy(&mac[1], nonce, 12);
    mac[13] = (uint8_t)(len >> 16);
    mac[14] = (uint8_t)(len >> 8);
    mac[15] = (uint8_t)len;
    aes_encrypt_block(key, mac, mac);

    for (size_t off = 0; off < len; off += 16) {
        for (size_t j = 0; j < 16 && off + j < len; j++) {
            mac[j] ^= out[off + j];
        }

        aes_encrypt_block(key, mac, mac);
    }

    ctr[13] = ctr[14] = ctr[15] = 0;
    aes_encrypt_block(key, ctr, s0);

    for (unsigned int i = 0; i < 16; i++) {
        diff |= (uint8_t)((mac[i] ^ s0[i]) ^ tag[i]);
    }

    return diff == 0;
}

static inline uint32_t rol(uint32_t x, unsigned int n) {
    return (x << n) | (x >> (32 - n));
}

static void sha1_block(uint32_t* state, const uint8_t* p) {
    uint32_t w[80], a, b, c, d, e;

    for (unsigned int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | p[i * 4 + 3];
    }

    for (unsigned int i = 16; i < 80; i++) {
        w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3]; e = state[4];

    for (unsigned int i = 0; i < 80; i++) {
        uint32_t f, k, t;

        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5a827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdc;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6;
        }

        t = rol(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol(b, 30); b = a; a = t;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

void sha1_init(sha1_ctx* ctx) {
    static const uint32_t init[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };

    memcpy(ctx->state, init, sizeof(init));
    ctx->length = 0;
    ctx->buf_len = 0;
}

void sha1_update(sha1_ctx* ctx, const void* data, size_t len) {
    auto p = (const uint8_t*)data;

    ctx->length += len;

    while (len > 0) {
        size_t n = 64 - ctx->buf_len;

        if (n > len)
            n = len;

        memcpy(&ctx->buf[ctx->buf_len], p, n);
        ctx->buf_len += (unsigned int)n;
        p += n;
        len -= n;

        if (ctx->buf_len == 64) {
            sha1_block(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }
}

void sha1_final(sha1_ctx* ctx, uint8_t* digest) {
    uint64_t bits = ctx->length * 8;
    uint8_t pad = 0x80;

    sha1_update(ctx, &pad, 1);

    pad = 0;
    while (ctx->buf_len != 56) {
        sha1_update(ctx, &pad, 1);
    }

    for (int i = 7; i >= 0; i--) {
        uint8_t b = (uint8_t)(bits >> (i * 8));

        sha1_update(ctx, &b, 1);
    }

    for (unsigned int i = 0; i < 5; i++) {
        digest[i * 4] = (uint8_t)(ctx->state[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)ctx->state[i];
    }
}

static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static inline uint32_t ror(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32 - n));
}

static void sha256_block(uint32_t* state, const uint8_t* p) {
    uint32_t w[64], a, b, c, d, e, f, g, h;

    for (unsigned int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | p[i * 4 + 3];
    }

    for (unsigned int i = 16; i < 64; i++) {
        uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    for (unsigned int i = 0; i < 64; i++) {
        uint32_t t1 = h + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + sha256_k[i] + w[i];
        uint32_t t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void sha256_init(sha256_ctx* ctx) {
    static const uint32_t init[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    memcpy(ctx->state, init, sizeof(init));
    ctx->length = 0;
    ctx->buf_len = 0;
}

void sha256_update(sha256_ctx* ctx, const void* data, size_t len) {
    auto p = (const uint8_t*)data;

    ctx->length += len;

    while (len > 0) {
        size_t n = 64 - ctx->buf_len;

        if (n > len)
            n = len;

        memcpy(&ctx->buf[ctx->buf_len], p, n);
        ctx->buf_len += (unsigned int)n;
        p += n;
        len -= n;

        if (ctx->buf_len == 64) {
            sha256_block(ctx->state, ctx->buf);
            ctx->buf_len = 0;
        }
    }
}

void sha256_final(sha256_ctx* ctx, uint8_t* digest) {
    uint64_t bits = ctx->length * 8;
    uint8_t pad = 0x80;

    sha256_update(ctx, &pad, 1);

    pad = 0;
    while (ctx->buf_len != 56) {
        sha256_update(ctx, &pad, 1);
    }

    for (int i = 7; i >= 0; i--) {
        uint8_t b = (uint8_t)(bits >> (i * 8));

        sha256_update(ctx, &b, 1);
    }

    for (unsigned int i = 0; i < 8; i++) {
        digest[i * 4] = (uint8_t)(ctx->state[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        digest[i * 4 + 3] = (uint8_t)ctx->state[i];
    }
}

void sha256(const void* data, size_t len, uint8_t* digest) {
    sha256_ctx ctx;

    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, digest);
}

// HMAC-SHA256 (RFC 2104) over the concatenation of count buffers
void hmac_sha256(const void* key, size_t key_len, const void* const* data, const size_t* lens,
                 unsigned int count, uint8_t* digest) {
    uint8_t k[64], pad[64], inner[SHA256_DIGEST_SIZE];
    sha256_ctx ctx;

    memset(k, 0, sizeof(k));

    if (key_len > sizeof(k))
        sha256(key, key_len, k);
    else
        memcpy(k, key, key_len);

    for (unsigned int i = 0; i < sizeof(pad); i++) {
        pad[i] = k[i] ^ 0x36;
    }

    sha256_init(&ctx);
    sha256_update(&ctx, pad, sizeof(pad));

    for (unsigned int i = 0; i < count; i++) {
        sha256_update(&ctx, data[i], lens[i]);
    }

    sha256_final(&ctx, inner);

    for (unsigned int i = 0; i < sizeof(pad); i++) {
        pad[i] = k[i] ^ 0x5c;
    }

    sha256_init(&ctx);
    sha256_update(&ctx, pad, sizeof(pad));
    sha256_update(&ctx, inner, sizeof(inner));
    sha256_final(&ctx, digest);

    memset(k, 0, sizeof(k));
    memset(pad, 0, sizeof(pad));
}
