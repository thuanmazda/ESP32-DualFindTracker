#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto_compat.h"
#include "dult.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "fmdn.h"
#include "fmdn_gatt.h"
#include "host/ble_hs.h"
#include "main.h"
#include "sdkconfig.h"

/* ============================================================================
 * Compact SHA-256 (FIPS 180-4)
 * ============================================================================ */

static const uint32_t k_sha256[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k_sha256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

bool crypto_sha256(const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    uint8_t block[64];
    size_t offset = 0;

    while (msg_len - offset >= 64) {
        sha256_transform(state, msg + offset);
        offset += 64;
    }

    size_t rem = msg_len - offset;
    memset(block, 0, sizeof(block));
    if (rem > 0) {
        memcpy(block, msg + offset, rem);
    }
    block[rem] = 0x80;
    if (rem >= 56) {
        sha256_transform(state, block);
        memset(block, 0, sizeof(block));
    }

    uint64_t bit_len = (uint64_t)msg_len * 8ULL;
    for (int i = 0; i < 8; i++) {
        block[63 - i] = (uint8_t)(bit_len >> (i * 8));
    }
    sha256_transform(state, block);

    for (int i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)(state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(state[i]);
    }
    return true;
}

bool crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[32]) {
    uint8_t k_block[64];
    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64) {
        crypto_sha256(key, key_len, k_block);
    } else if (key_len > 0) {
        memcpy(k_block, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5c);
    }

    uint8_t inner_buf[64 + 256];
    assert(msg_len <= 256);
    memcpy(inner_buf, ipad, 64);
    if (msg_len > 0) {
        memcpy(inner_buf + 64, msg, msg_len);
    }

    uint8_t inner_hash[32];
    crypto_sha256(inner_buf, 64 + msg_len, inner_hash);

    uint8_t outer_buf[64 + 32];
    memcpy(outer_buf, opad, 64);
    memcpy(outer_buf + 64, inner_hash, 32);
    return crypto_sha256(outer_buf, sizeof(outer_buf), out);
}

/* ============================================================================
 * Compact AES-128 / AES-256 ECB (FIPS 197)
 * ============================================================================ */

static const uint8_t k_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t k_inv_sbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static const uint8_t k_rcon[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t res = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) {
            res ^= a;
        }
        uint8_t hi = (uint8_t)(a & 0x80);
        a = (uint8_t)(a << 1);
        if (hi) {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    return res;
}

static void aes_key_expand(const uint8_t *key, size_t nk, size_t nr, uint8_t *rk) {
    memcpy(rk, key, nk * 4);
    uint8_t temp[4];
    for (size_t i = nk; i < 4 * (nr + 1); i++) {
        memcpy(temp, rk + (i - 1) * 4, 4);
        if (i % nk == 0) {
            uint8_t t = temp[0];
            temp[0] = (uint8_t)(k_sbox[temp[1]] ^ k_rcon[i / nk]);
            temp[1] = k_sbox[temp[2]];
            temp[2] = k_sbox[temp[3]];
            temp[3] = k_sbox[t];
        } else if (nk > 6 && (i % nk == 4)) {
            for (int j = 0; j < 4; j++) {
                temp[j] = k_sbox[temp[j]];
            }
        }
        for (int j = 0; j < 4; j++) {
            rk[i * 4 + j] = (uint8_t)(rk[(i - nk) * 4 + j] ^ temp[j]);
        }
    }
}

static void aes_add_rk(uint8_t s[16], const uint8_t *rk) {
    for (int i = 0; i < 16; i++) {
        s[i] ^= rk[i];
    }
}

static void aes_encrypt_block(const uint8_t in[16], uint8_t out[16], const uint8_t *rk, size_t nr) {
    uint8_t s[16], t[16];
    memcpy(s, in, 16);
    aes_add_rk(s, rk);

    for (size_t r = 1; r <= nr; r++) {
        for (int i = 0; i < 16; i++) {
            s[i] = k_sbox[s[i]];
        }
        memcpy(t, s, 16);
        s[1] = t[5];  s[5] = t[9];  s[9] = t[13]; s[13] = t[1];
        s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
        s[3] = t[15]; s[7] = t[3];  s[11] = t[7]; s[15] = t[11];

        if (r < nr) {
            for (int c = 0; c < 4; c++) {
                uint8_t *p = &s[c * 4];
                uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
                p[0] = (uint8_t)(gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3);
                p[1] = (uint8_t)(a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3);
                p[2] = (uint8_t)(a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3));
                p[3] = (uint8_t)(gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2));
            }
        }
        aes_add_rk(s, rk + r * 16);
    }
    memcpy(out, s, 16);
}

static void aes_decrypt_block(const uint8_t in[16], uint8_t out[16], const uint8_t *rk, size_t nr) {
    uint8_t s[16], t[16];
    memcpy(s, in, 16);
    aes_add_rk(s, rk + nr * 16);

    for (size_t r = nr; r >= 1; r--) {
        memcpy(t, s, 16);
        s[1] = t[13]; s[5] = t[1];  s[9] = t[5];  s[13] = t[9];
        s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
        s[3] = t[7];  s[7] = t[11]; s[11] = t[15]; s[15] = t[3];
        for (int i = 0; i < 16; i++) {
            s[i] = k_inv_sbox[s[i]];
        }
        aes_add_rk(s, rk + (r - 1) * 16);
        if (r > 1) {
            for (int c = 0; c < 4; c++) {
                uint8_t *p = &s[c * 4];
                uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
                p[0] = (uint8_t)(gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9));
                p[1] = (uint8_t)(gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13));
                p[2] = (uint8_t)(gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11));
                p[3] = (uint8_t)(gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14));
            }
        }
    }
    memcpy(out, s, 16);
}

bool crypto_aes_ecb(const uint8_t *key, size_t key_len,
                    const uint8_t *input, uint8_t *output,
                    size_t len, bool is_encrypt) {
    if ((key_len != 16 && key_len != 32) || (len % 16) != 0) {
        return false;
    }
    size_t nk = key_len / 4;
    size_t nr = nk + 6;
    uint8_t rk[240];
    aes_key_expand(key, nk, nr, rk);
    for (size_t i = 0; i < len; i += 16) {
        if (is_encrypt) {
            aes_encrypt_block(input + i, output + i, rk, nr);
        } else {
            aes_decrypt_block(input + i, output + i, rk, nr);
        }
    }
    return true;
}

/* ============================================================================
 * Fake ESP-IDF, NimBLE, fmdn.h, and main.h state
 * ============================================================================ */

typedef struct {
    uint16_t conn_handle;
    uint16_t att_handle;
    uint8_t data[256];
    uint16_t len;
} captured_pkt_t;

static captured_pkt_t s_notifs[16];
static int s_notif_count = 0;
static captured_pkt_t s_inds[16];
static int s_ind_count = 0;
static bool s_fail_mbuf_alloc = false;

static const struct ble_gatt_svc_def *s_registered_svcs[8];
static int s_registered_svc_count = 0;

static uint32_t s_prng_state = 0x12345678U;
static int64_t s_fake_time_us = 1000000LL;

static bool s_provisioned = true;
static bool s_has_acct_key = true;
static uint8_t s_acct_key[FMDN_ACCOUNT_KEY_LEN] = {
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
};
static uint8_t s_eik[FMDN_EIK_LEN] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
};
static uint8_t s_eid[FMDN_EID_LEN] = {
    0xE2,0x21,0x35,0x5B,0x8B,0xA1,0xD8,0xFE,0xA8,0xA2,
    0x04,0x48,0xCB,0x05,0x5E,0x7D,0xF6,0x32,0xE4,0x9F
};
static bool s_clock_synced = false;
static uint32_t s_clock_s = 0x12345678U;
static bool s_ringing = false;
static uint8_t s_ring_components = 0;
static uint16_t s_ring_remaining_ds = 0;
static bool s_utp_active = false;
static bool s_skip_ring_auth = false;

static int s_adv_update_calls = 0;
static int s_utp_changed_calls = 0;
static int s_eid_update_calls = 0;
static int s_factory_reset_calls = 0;
static uint32_t s_factory_reset_delay = 0;
static uint8_t s_base_mac[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };

static uint32_t next_u32(void) {
    uint32_t x = s_prng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    s_prng_state = x;
    return x;
}

uint32_t esp_random(void) { return next_u32(); }

void esp_fill_random(void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        p[i] = (uint8_t)(next_u32() & 0xFF);
    }
}

int64_t esp_timer_get_time(void) { return s_fake_time_us; }

int os_mbuf_append(struct os_mbuf *om, const void *data, uint16_t len) {
    if (om == NULL || (size_t)om->om_len + len > FAKE_OS_MBUF_CAP) {
        return BLE_HS_ENOMEM;
    }
    memcpy(om->om_data + om->om_len, data, len);
    om->om_len = (uint16_t)(om->om_len + len);
    return 0;
}

int os_mbuf_free_chain(struct os_mbuf *om) {
    if (om != NULL && om->om_heap) {
        free(om);
    }
    return 0;
}

struct os_mbuf *ble_hs_mbuf_from_flat(const void *buf, uint16_t len) {
    if (s_fail_mbuf_alloc || len > FAKE_OS_MBUF_CAP) {
        return NULL;
    }
    struct os_mbuf *om = (struct os_mbuf *)calloc(1, sizeof(*om));
    if (om == NULL) {
        return NULL;
    }
    om->om_heap = true;
    memcpy(om->om_data, buf, len);
    om->om_len = len;
    return om;
}

int ble_hs_mbuf_to_flat(const struct os_mbuf *om, void *flat, uint16_t max_len, uint16_t *out_copy_len) {
    if (om == NULL || om->om_len > max_len) {
        return BLE_HS_EINVAL;
    }
    memcpy(flat, om->om_data, om->om_len);
    if (out_copy_len != NULL) {
        *out_copy_len = om->om_len;
    }
    return 0;
}

int ble_gatts_count_cfg(const struct ble_gatt_svc_def *defs) {
    return (defs != NULL) ? 0 : BLE_HS_EINVAL;
}

int ble_gatts_add_svcs(const struct ble_gatt_svc_def *svcs) {
    if (svcs == NULL || s_registered_svc_count >= 8) {
        return BLE_HS_EINVAL;
    }
    s_registered_svcs[s_registered_svc_count++] = svcs;
    for (int s = 0; svcs[s].type != BLE_GATT_SVC_TYPE_END; s++) {
        for (int c = 0; svcs[s].characteristics[c].uuid != NULL; c++) {
            if (svcs[s].characteristics[c].val_handle != NULL) {
                *svcs[s].characteristics[c].val_handle = (uint16_t)(100 + s_registered_svc_count * 10 + c);
            }
        }
    }
    return 0;
}

int ble_gatts_notify_custom(uint16_t conn_handle, uint16_t att_handle, struct os_mbuf *om) {
    assert(om != NULL);
    if (s_notif_count < 16) {
        captured_pkt_t *p = &s_notifs[s_notif_count++];
        p->conn_handle = conn_handle;
        p->att_handle = att_handle;
        p->len = om->om_len;
        memcpy(p->data, om->om_data, om->om_len);
    }
    os_mbuf_free_chain(om);
    return 0;
}

int ble_gatts_indicate_custom(uint16_t conn_handle, uint16_t att_handle, struct os_mbuf *om) {
    assert(om != NULL);
    if (s_ind_count < 16) {
        captured_pkt_t *p = &s_inds[s_ind_count++];
        p->conn_handle = conn_handle;
        p->att_handle = att_handle;
        p->len = om->om_len;
        memcpy(p->data, om->om_data, om->om_len);
    }
    os_mbuf_free_chain(om);
    return 0;
}

bool fmdn_is_provisioned(void) { return s_provisioned; }
bool fmdn_has_account_key(void) { return s_has_acct_key; }
const uint8_t *fmdn_get_account_key(void) { return s_acct_key; }
const uint8_t *fmdn_get_eik(void) { return s_eik; }
const uint8_t *fmdn_get_current_eid(void) { return s_eid; }
bool fmdn_is_clock_synced(void) { return s_clock_synced; }
void fmdn_set_clock_synced(bool synced) { s_clock_synced = synced; }
uint32_t fmdn_get_clock(void) { return s_clock_s; }

void fmdn_derive_subkey(uint8_t suffix, uint8_t out[8]) {
    uint8_t buf[FMDN_EIK_LEN + 1];
    uint8_t digest[32];
    memcpy(buf, s_eik, FMDN_EIK_LEN);
    buf[FMDN_EIK_LEN] = suffix;
    crypto_sha256(buf, sizeof(buf), digest);
    memcpy(out, digest, 8);
}

void fmdn_update_eid(void) { s_eid_update_calls++; }
bool fmdn_is_ringing(void) { return s_ringing; }

void fmdn_start_ringing(uint8_t components, uint16_t timeout_ds, uint8_t volume) {
    (void)volume;
    s_ringing = true;
    s_ring_components = components;
    s_ring_remaining_ds = timeout_ds;
    fmdn_gatt_on_ring_state_changed(FMDN_RING_STATE_STARTED, components, timeout_ds);
}

void fmdn_stop_ringing(uint8_t reason) {
    if (!s_ringing) {
        return;
    }
    s_ringing = false;
    s_ring_components = 0;
    s_ring_remaining_ds = 0;
    fmdn_gatt_on_ring_state_changed(reason, 0, 0);
}

uint8_t fmdn_get_ringing_components(void) { return s_ring_components; }
uint16_t fmdn_get_ring_remaining_ds(void) { return s_ring_remaining_ds; }
bool fmdn_is_tracking_protection_active(void) { return s_utp_active; }
bool fmdn_is_skip_ring_auth(void) { return s_skip_ring_auth; }

void fmdn_set_tracking_protection(bool active, bool skip_ring_auth) {
    s_utp_active = active;
    s_skip_ring_auth = active ? skip_ring_auth : false;
}

void tag_update_advertising(void) { s_adv_update_calls++; }
void tag_handle_utp_changed(void) { s_utp_changed_calls++; }
void tag_schedule_factory_reset(uint32_t delay_ms) {
    s_factory_reset_calls++;
    s_factory_reset_delay = delay_ms;
}
void tag_get_base_mac(uint8_t mac[6]) { memcpy(mac, s_base_mac, 6); }

/* ============================================================================
 * Test Helpers
 * ============================================================================ */

static void reset_captures(void) {
    s_notif_count = 0;
    s_ind_count = 0;
}

static void reset_state(void) {
    s_registered_svc_count = 0;
    s_fail_mbuf_alloc = false;
    s_provisioned = true;
    s_has_acct_key = true;
    s_clock_synced = false;
    s_clock_s = 0x12345678U;
    s_ringing = false;
    s_ring_components = 0;
    s_ring_remaining_ds = 0;
    s_utp_active = false;
    s_skip_ring_auth = false;
    s_adv_update_calls = 0;
    s_utp_changed_calls = 0;
    s_eid_update_calls = 0;
    s_factory_reset_calls = 0;
    s_factory_reset_delay = 0;
    s_fake_time_us = 1000000LL;
    reset_captures();
    assert(fmdn_gatt_init() == 0);
    assert(dult_init() == 0);
}

static void read_nonce(uint16_t conn, uint8_t nonce[8]) {
    struct os_mbuf om;
    memset(&om, 0, sizeof(om));
    struct ble_gatt_access_ctxt ctxt = { .op = BLE_GATT_ACCESS_OP_READ_CHR, .om = &om };
    int rc = fmdn_gatt_access_beacon_actions(conn, fmdn_beacon_actions_handle, &ctxt, NULL);
    assert(rc == 0);
    assert(om.om_len == 9);
    assert(om.om_data[0] == 0x01);
    memcpy(nonce, &om.om_data[1], 8);
}

static void compute_auth(const uint8_t *key, size_t key_len, const uint8_t nonce[8],
                         uint8_t data_id, const uint8_t *add, size_t add_len,
                         bool is_resp, uint8_t out[8]) {
    uint8_t msg[1 + 8 + 2 + 40 + 1];
    size_t pos = 0;
    msg[pos++] = 0x01;
    memcpy(&msg[pos], nonce, 8); pos += 8;
    msg[pos++] = data_id;
    msg[pos++] = (uint8_t)(8 + add_len);
    if (add_len > 0) {
        memcpy(&msg[pos], add, add_len); pos += add_len;
    }
    if (is_resp) {
        msg[pos++] = 0x01;
    }
    uint8_t h[32];
    assert(crypto_hmac_sha256(key, key_len, msg, pos, h));
    memcpy(out, h, 8);
}

static int write_beacon(uint16_t conn, const uint8_t *data, uint16_t len) {
    struct os_mbuf om;
    memset(&om, 0, sizeof(om));
    assert(len <= FAKE_OS_MBUF_CAP);
    if (len > 0) {
        memcpy(om.om_data, data, len);
    }
    om.om_len = len;
    struct ble_gatt_access_ctxt ctxt = { .op = BLE_GATT_ACCESS_OP_WRITE_CHR, .om = &om };
    return fmdn_gatt_access_beacon_actions(conn, fmdn_beacon_actions_handle, &ctxt, NULL);
}

static int send_beacon_cmd(uint16_t conn, const uint8_t nonce[8], const uint8_t *key, size_t key_len,
                           uint8_t data_id, const uint8_t *add, size_t add_len) {
    uint8_t req[64];
    req[0] = data_id;
    req[1] = (uint8_t)(8 + add_len);
    if (key != NULL) {
        compute_auth(key, key_len, nonce, data_id, add, add_len, false, &req[2]);
    } else {
        memset(&req[2], 0, 8);
    }
    if (add_len > 0) {
        memcpy(&req[10], add, add_len);
    }
    return write_beacon(conn, req, (uint16_t)(10 + add_len));
}

static int write_dult(uint16_t conn, const uint8_t *data, uint16_t len) {
    struct os_mbuf om;
    memset(&om, 0, sizeof(om));
    assert(len <= FAKE_OS_MBUF_CAP);
    if (len > 0) {
        memcpy(om.om_data, data, len);
    }
    om.om_len = len;
    struct ble_gatt_access_ctxt ctxt = { .op = BLE_GATT_ACCESS_OP_WRITE_CHR, .om = &om };
    return dult_access_anos(conn, 0, &ctxt, NULL);
}

static int send_dult_op(uint16_t conn, uint16_t opcode) {
    uint8_t pkt[2] = { (uint8_t)(opcode & 0xFF), (uint8_t)(opcode >> 8) };
    return write_dult(conn, pkt, 2);
}

static void assert_notif_auth(const captured_pkt_t *p, const uint8_t *key, size_t key_len,
                              const uint8_t nonce[8], uint8_t expected_id) {
    assert(p->len >= 10);
    assert(p->data[0] == expected_id);
    assert(p->data[1] == p->len - 2);
    uint8_t expected_auth[8];
    compute_auth(key, key_len, nonce, expected_id, &p->data[10], p->len - 10, true, expected_auth);
    assert(memcmp(&p->data[2], expected_auth, 8) == 0);
}

/* ============================================================================
 * Unit Tests
 * ============================================================================ */

static void test_crypto_fips_vectors(void) {
    /* AES-128 FIPS 197 Appendix B */
    const uint8_t key[16] = {
        0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
    };
    const uint8_t pt[16] = {
        0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
    };
    const uint8_t expected_ct[16] = {
        0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
    };
    uint8_t ct[16], dec[16];
    assert(crypto_aes_ecb(key, 16, pt, ct, 16, true));
    assert(memcmp(ct, expected_ct, 16) == 0);
    assert(crypto_aes_ecb(key, 16, ct, dec, 16, false));
    assert(memcmp(dec, pt, 16) == 0);

    /* SHA-256("abc") */
    uint8_t hash[32];
    const uint8_t expected_sha[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    assert(crypto_sha256((const uint8_t *)"abc", 3, hash));
    assert(memcmp(hash, expected_sha, 32) == 0);
}

static void test_uuid_registration(void) {
    reset_state();
    assert(s_registered_svc_count == 2);

    const ble_uuid16_t *fp_uuid = (const ble_uuid16_t *)s_registered_svcs[0][0].uuid;
    assert(fp_uuid->u.type == BLE_UUID_TYPE_16 && fp_uuid->value == 0xFE2C);
    const uint8_t expected_ba[16] = {
        0xEA,0x0B,0x10,0x32,0xDE,0x01,0xB0,0x8E,0x14,0x48,0x66,0x83,0x38,0x12,0x2C,0xFE
    };
    const ble_uuid128_t *ba_uuid = (const ble_uuid128_t *)s_registered_svcs[0][0].characteristics[0].uuid;
    assert(ba_uuid->u.type == BLE_UUID_TYPE_128 && memcmp(ba_uuid->value, expected_ba, 16) == 0);
    assert(fmdn_beacon_actions_handle != 0);

    const uint8_t expected_dult_svc[16] = {
        0x85,0x2A,0x9F,0x57,0xC5,0x2A,0xED,0x88,0x26,0xC2,0xF4,0x12,0x01,0x00,0x19,0x15
    };
    const uint8_t expected_dult_chr[16] = {
        0x0E,0x68,0x21,0x74,0x37,0x48,0x61,0xBF,0x92,0xFB,0x68,0x1D,0x01,0x00,0x0C,0x8E
    };
    const ble_uuid128_t *ds = (const ble_uuid128_t *)s_registered_svcs[1][0].uuid;
    const ble_uuid128_t *dc = (const ble_uuid128_t *)s_registered_svcs[1][0].characteristics[0].uuid;
    assert(memcmp(ds->value, expected_dult_svc, 16) == 0);
    assert(memcmp(dc->value, expected_dult_chr, 16) == 0);
}

static void test_malformed_and_replay(void) {
    reset_state();
    uint8_t nonce[8];
    uint8_t bad[64] = { 0 };

    /* Write without prior nonce read */
    assert(write_beacon(1, bad, 10) == FMDN_ATT_ERR_UNAUTHENTICATED);

    /* Short write consumes nonce */
    read_nonce(1, nonce);
    assert(write_beacon(1, bad, 9) == FMDN_ATT_ERR_INVALID_VALUE);
    assert(send_beacon_cmd(1, nonce, s_acct_key, 16, FMDN_DATA_ID_READ_PARAMETERS, NULL, 0)
           == FMDN_ATT_ERR_UNAUTHENTICATED);

    /* Oversized write (>50) */
    read_nonce(1, nonce);
    assert(write_beacon(1, bad, 51) == FMDN_ATT_ERR_INVALID_VALUE);

    /* Bad length byte */
    read_nonce(1, nonce);
    bad[0] = 0x00; bad[1] = 0x09;
    assert(write_beacon(1, bad, 10) == FMDN_ATT_ERR_INVALID_VALUE);

    /* Valid write then replay same nonce */
    read_nonce(1, nonce);
    assert(send_beacon_cmd(1, nonce, s_acct_key, 16, FMDN_DATA_ID_READ_PARAMETERS, NULL, 0) == 0);
    assert(send_beacon_cmd(1, nonce, s_acct_key, 16, FMDN_DATA_ID_READ_PARAMETERS, NULL, 0)
           == FMDN_ATT_ERR_UNAUTHENTICATED);
}

static void test_read_params_and_prov_state(void) {
    reset_state();
    uint8_t nonce[8];

    read_nonce(2, nonce);
    assert(send_beacon_cmd(2, nonce, s_acct_key, 16, FMDN_DATA_ID_READ_PARAMETERS, NULL, 0) == 0);
    assert(s_notif_count == 1);
    assert_notif_auth(&s_notifs[0], s_acct_key, 16, nonce, FMDN_DATA_ID_READ_PARAMETERS);
    assert(s_notifs[0].len == 26);

    uint8_t plain[16];
    assert(crypto_aes_ecb(s_acct_key, 16, &s_notifs[0].data[10], plain, 16, false));
    assert((int8_t)plain[0] == CONFIG_FMDN_CALIBRATED_TX_POWER);
    uint32_t got_clk = ((uint32_t)plain[1] << 24) | ((uint32_t)plain[2] << 16) |
                       ((uint32_t)plain[3] << 8) | plain[4];
    assert(got_clk == s_clock_s);
    assert(plain[5] == 0x00); /* SECP160r1 */
    assert(plain[6] == 0x01); /* ringable components */
    assert(plain[7] == 0x01); /* volume sel */
    assert(fmdn_is_clock_synced());
    assert(s_adv_update_calls == 1);
    assert(fmdn_gatt_is_conn_authenticated(2));

    /* Provisioned state */
    reset_captures();
    read_nonce(2, nonce);
    assert(send_beacon_cmd(2, nonce, s_acct_key, 16, FMDN_DATA_ID_READ_PROVISIONING_STATE, NULL, 0) == 0);
    assert(s_notif_count == 1);
    assert_notif_auth(&s_notifs[0], s_acct_key, 16, nonce, FMDN_DATA_ID_READ_PROVISIONING_STATE);
    assert(s_notifs[0].len == 10 + 1 + FMDN_EID_LEN);
    assert(s_notifs[0].data[10] == 0x03);
    assert(memcmp(&s_notifs[0].data[11], s_eid, FMDN_EID_LEN) == 0);

    /* Unprovisioned state */
    s_provisioned = false;
    reset_captures();
    read_nonce(2, nonce);
    assert(send_beacon_cmd(2, nonce, s_acct_key, 16, FMDN_DATA_ID_READ_PROVISIONING_STATE, NULL, 0) == 0);
    assert(s_notif_count == 1 && s_notifs[0].len == 11 && s_notifs[0].data[10] == 0x02);
}

static void test_set_read_clear_eik(void) {
    reset_state();
    uint8_t nonce[8];
    uint8_t wrong_key[16] = { 0xFF };

    /* Unauthenticated SET/READ EIK rejected with 0x80 */
    read_nonce(1, nonce);
    assert(send_beacon_cmd(1, nonce, wrong_key, 16, FMDN_DATA_ID_READ_EIK, NULL, 0)
           == FMDN_ATT_ERR_UNAUTHENTICATED);

    /* Authenticated SET/READ EIK return 0x82 */
    read_nonce(1, nonce);
    assert(send_beacon_cmd(1, nonce, s_acct_key, 16, FMDN_DATA_ID_READ_EIK, NULL, 0)
           == FMDN_ATT_ERR_NO_USER_CONSENT);
    read_nonce(1, nonce);
    uint8_t dummy_eik[32] = { 0xAA };
    assert(send_beacon_cmd(1, nonce, s_acct_key, 16, FMDN_DATA_ID_SET_EIK, dummy_eik, 32)
           == FMDN_ATT_ERR_NO_USER_CONSENT);

    /* CLEAR_EIK bad hash -> 0x80 */
    read_nonce(1, nonce);
    uint8_t bad_hash[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    assert(send_beacon_cmd(1, nonce, s_acct_key, 16, FMDN_DATA_ID_CLEAR_EIK, bad_hash, 8)
           == FMDN_ATT_ERR_UNAUTHENTICATED);
    assert(s_factory_reset_calls == 0);

    /* CLEAR_EIK valid hash -> notify + factory reset(2000) */
    reset_captures();
    read_nonce(1, nonce);
    uint8_t buf[FMDN_EIK_LEN + 8], digest[32];
    memcpy(buf, s_eik, FMDN_EIK_LEN);
    memcpy(buf + FMDN_EIK_LEN, nonce, 8);
    crypto_sha256(buf, sizeof(buf), digest);
    assert(send_beacon_cmd(1, nonce, s_acct_key, 16, FMDN_DATA_ID_CLEAR_EIK, digest, 8) == 0);
    assert(s_notif_count == 1);
    assert_notif_auth(&s_notifs[0], s_acct_key, 16, nonce, FMDN_DATA_ID_CLEAR_EIK);
    assert(s_factory_reset_calls == 1 && s_factory_reset_delay == 2000);
}

static void test_ring_and_utp(void) {
    reset_state();
    uint8_t nonce[8];
    uint8_t ring_key[8], utp_key[8], wrong_key[8] = { 9, 9, 9, 9, 9, 9, 9, 9 };
    fmdn_derive_subkey(FMDN_KEY_SUFFIX_RING, ring_key);
    fmdn_derive_subkey(FMDN_KEY_SUFFIX_UTP, utp_key);

    /* Wrong ring key rejected */
    uint8_t start_cmd[4] = { 0x01, 0x00, 0x64, 0x02 }; /* comp=1, timeout=100ds, vol=2 */
    read_nonce(3, nonce);
    assert(send_beacon_cmd(3, nonce, wrong_key, 8, FMDN_DATA_ID_RING, start_cmd, 4)
           == FMDN_ATT_ERR_UNAUTHENTICATED);

    /* Invalid timeout (> 6000) rejected */
    uint8_t bad_timeout[4] = { 0x01, 0x17, 0x71, 0x02 }; /* 6001 */
    read_nonce(3, nonce);
    assert(send_beacon_cmd(3, nonce, ring_key, 8, FMDN_DATA_ID_RING, bad_timeout, 4)
           == FMDN_ATT_ERR_INVALID_VALUE);

    /* Invalid component / volume rejected */
    uint8_t bad_comp[4] = { 0x08, 0x00, 0x32, 0x01 };
    read_nonce(3, nonce);
    assert(send_beacon_cmd(3, nonce, ring_key, 8, FMDN_DATA_ID_RING, bad_comp, 4)
           == FMDN_ATT_ERR_INVALID_VALUE);
    uint8_t bad_vol[4] = { 0x01, 0x00, 0x32, 0x04 };
    read_nonce(3, nonce);
    assert(send_beacon_cmd(3, nonce, ring_key, 8, FMDN_DATA_ID_RING, bad_vol, 4)
           == FMDN_ATT_ERR_INVALID_VALUE);

    /* Valid start: exactly 1 notification (no double notify) */
    reset_captures();
    read_nonce(3, nonce);
    assert(send_beacon_cmd(3, nonce, ring_key, 8, FMDN_DATA_ID_RING, start_cmd, 4) == 0);
    assert(s_ringing && s_notif_count == 1);
    assert_notif_auth(&s_notifs[0], ring_key, 8, nonce, FMDN_DATA_ID_RING);
    assert(s_notifs[0].data[10] == FMDN_RING_STATE_STARTED);
    assert(s_notifs[0].data[11] == 0x01);
    assert(s_notifs[0].data[12] == 0x00 && s_notifs[0].data[13] == 0x64);

    /* Read ringing state */
    reset_captures();
    read_nonce(3, nonce);
    assert(send_beacon_cmd(3, nonce, ring_key, 8, FMDN_DATA_ID_READ_RINGING_STATE, NULL, 0) == 0);
    assert(s_notif_count == 1);
    assert_notif_auth(&s_notifs[0], ring_key, 8, nonce, FMDN_DATA_ID_READ_RINGING_STATE);
    assert(s_notifs[0].data[10] == 0x01 && s_notifs[0].data[11] == 0x00 && s_notifs[0].data[12] == 0x64);

    /* Stop ringing: exactly 1 notification */
    uint8_t stop_cmd[4] = { 0x00, 0x00, 0x00, 0x00 };
    reset_captures();
    read_nonce(3, nonce);
    assert(send_beacon_cmd(3, nonce, ring_key, 8, FMDN_DATA_ID_RING, stop_cmd, 4) == 0);
    assert(!s_ringing && s_notif_count == 1);
    assert(s_notifs[0].data[10] == FMDN_RING_STATE_STOPPED_GATT);

    /* Stop when already stopped still sends 1 notification */
    reset_captures();
    read_nonce(3, nonce);
    assert(send_beacon_cmd(3, nonce, ring_key, 8, FMDN_DATA_ID_RING, stop_cmd, 4) == 0);
    assert(s_notif_count == 1 && s_notifs[0].data[10] == FMDN_RING_STATE_STOPPED_GATT);

    /* Activate UTP with skip_ring_auth flag 0x01 */
    reset_captures();
    read_nonce(4, nonce);
    uint8_t utp_flag = 0x01;
    assert(send_beacon_cmd(4, nonce, utp_key, 8, FMDN_DATA_ID_ACTIVATE_UTP, &utp_flag, 1) == 0);
    assert(s_utp_active && s_skip_ring_auth);
    assert(s_eid_update_calls == 1 && s_utp_changed_calls == 1);
    assert_notif_auth(&s_notifs[0], utp_key, 8, nonce, FMDN_DATA_ID_ACTIVATE_UTP);

    /* Unauthenticated RING allowed on fresh conn 5 in UTP skip mode */
    reset_captures();
    read_nonce(5, nonce);
    assert(send_beacon_cmd(5, nonce, NULL, 0, FMDN_DATA_ID_RING, start_cmd, 4) == 0);
    assert(s_ringing && s_notif_count == 1);
    assert(!fmdn_gatt_is_conn_authenticated(5));

    /* Unauthenticated READ_RINGING_STATE allowed */
    reset_captures();
    read_nonce(5, nonce);
    assert(send_beacon_cmd(5, nonce, NULL, 0, FMDN_DATA_ID_READ_RINGING_STATE, NULL, 0) == 0);
    assert(s_notif_count == 1);

    /* Disconnect clears conn state */
    fmdn_gatt_handle_disconnect(4);
    assert(!fmdn_gatt_is_conn_authenticated(4));

    /* Deactivate UTP requires valid SHA256(EIK || nonce)[:8] */
    read_nonce(4, nonce);
    assert(send_beacon_cmd(4, nonce, utp_key, 8, FMDN_DATA_ID_DEACTIVATE_UTP, wrong_key, 8)
           == FMDN_ATT_ERR_UNAUTHENTICATED);
    assert(s_utp_active);

    reset_captures();
    read_nonce(4, nonce);
    uint8_t buf[FMDN_EIK_LEN + 8], digest[32];
    memcpy(buf, s_eik, FMDN_EIK_LEN);
    memcpy(buf + FMDN_EIK_LEN, nonce, 8);
    crypto_sha256(buf, sizeof(buf), digest);
    assert(send_beacon_cmd(4, nonce, utp_key, 8, FMDN_DATA_ID_DEACTIVATE_UTP, digest, 8) == 0);
    assert(!s_utp_active && !s_skip_ring_auth);
    assert(s_eid_update_calls == 2 && s_utp_changed_calls == 2);

    /* NULL mbuf allocation fails gracefully without crashing */
    s_fail_mbuf_alloc = true;
    read_nonce(4, nonce);
    assert(send_beacon_cmd(4, nonce, s_acct_key, 16, FMDN_DATA_ID_READ_PARAMETERS, NULL, 0) == 0);
    s_fail_mbuf_alloc = false;
}

static void test_dult_protocol(void) {
    reset_state();

    /* Info opcodes 0x0003..0x000A */
    assert(send_dult_op(10, DULT_OP_GET_PRODUCT_DATA) == 0);
    assert(s_ind_count == 1 && s_inds[0].len == 10);
    assert(s_inds[0].data[0] == 0x03 && s_inds[0].data[1] == 0x08);
    uint8_t prod_in[15], prod_digest[32];
    memcpy(prod_in, "DULT-PROD", 9);
    memcpy(prod_in + 9, s_base_mac, 6);
    crypto_sha256(prod_in, sizeof(prod_in), prod_digest);
    assert(memcmp(&s_inds[0].data[2], prod_digest, 8) == 0);

    reset_captures();
    assert(send_dult_op(10, DULT_OP_GET_MANUFACTURER_NAME) == 0);
    assert(s_inds[0].data[0] == 0x04 && s_inds[0].data[1] == 0x08);
    assert(memcmp(&s_inds[0].data[2], "TestMfg", 7) == 0 && s_inds[0].len == 9);

    reset_captures();
    assert(send_dult_op(10, DULT_OP_GET_MODEL_NAME) == 0);
    assert(s_inds[0].data[0] == 0x05 && s_inds[0].data[1] == 0x08);
    assert(memcmp(&s_inds[0].data[2], "ESP32-TestTag", 13) == 0 && s_inds[0].len == 15);

    reset_captures();
    assert(send_dult_op(10, DULT_OP_GET_ACCESSORY_CATEGORY) == 0);
    assert(s_inds[0].len == 6 && s_inds[0].data[2] == 1 && s_inds[0].data[5] == 0);

    reset_captures();
    assert(send_dult_op(10, DULT_OP_GET_PROTOCOL_VERSION) == 0);
    assert(s_inds[0].len == 6 && s_inds[0].data[0] == 0x07 && s_inds[0].data[4] == 0x01);

    reset_captures();
    assert(send_dult_op(10, DULT_OP_GET_ACCESSORY_CAPABILITIES) == 0);
    assert(s_inds[0].len == 6 && s_inds[0].data[2] == 0x01);

    reset_captures();
    assert(send_dult_op(10, DULT_OP_GET_NETWORK_ID) == 0);
    assert(s_inds[0].len == 3 && s_inds[0].data[2] == 0x02);

    reset_captures();
    assert(send_dult_op(10, DULT_OP_GET_FIRMWARE_VERSION) == 0);
    assert(s_inds[0].len == 6);
    uint32_t fw = (uint32_t)s_inds[0].data[2] | ((uint32_t)s_inds[0].data[3] << 8) |
                  ((uint32_t)s_inds[0].data[4] << 16) | ((uint32_t)s_inds[0].data[5] << 24);
    assert(fw == ((2U << 16) | (1U << 8) | 3U));

    /* Denied outside UTP */
    reset_captures();
    assert(send_dult_op(10, DULT_OP_SOUND_START) == 0);
    assert(s_ind_count == 1 && s_inds[0].len == 6);
    assert(s_inds[0].data[0] == 0x02 && s_inds[0].data[1] == 0x03);
    assert(s_inds[0].data[4] == DULT_STATUS_INVALID_STATE && s_inds[0].data[5] == 0x00);
    assert(!dult_is_sounding());

    reset_captures();
    assert(send_dult_op(10, DULT_OP_GET_IDENTIFIER) == 0);
    assert(s_ind_count == 1 && s_inds[0].data[0] == 0x02 && s_inds[0].data[4] == DULT_STATUS_INVALID_STATE);

    /* Allowed inside UTP */
    s_utp_active = true;
    reset_captures();
    assert(send_dult_op(10, DULT_OP_GET_IDENTIFIER) == 0);
    assert(s_ind_count == 1 && s_inds[0].data[0] == 0x05 && s_inds[0].data[1] == 0x04);
    assert(s_inds[0].len == 12 && memcmp(&s_inds[0].data[2], s_eid, 10) == 0);

    reset_captures();
    assert(send_dult_op(10, DULT_OP_SOUND_START) == 0);
    assert(dult_is_sounding() && s_ringing);
    assert(s_ind_count == 1 && s_inds[0].data[4] == DULT_STATUS_SUCCESS);

    reset_captures();
    assert(send_dult_op(10, DULT_OP_SOUND_STOP) == 0);
    assert(!dult_is_sounding() && !s_ringing);
    assert(s_ind_count == 2);
    assert(s_inds[0].data[0] == 0x02 && s_inds[0].data[4] == DULT_STATUS_SUCCESS);
    assert(s_inds[1].data[0] == 0x03 && s_inds[1].data[1] == 0x03); /* SOUND_COMPLETED */

    /* Button stop sends SOUND_COMPLETED */
    reset_captures();
    assert(send_dult_op(10, DULT_OP_SOUND_START) == 0);
    reset_captures();
    dult_stop_sound_by_button();
    assert(!dult_is_sounding() && !s_ringing);
    assert(s_ind_count == 1 && s_inds[0].data[0] == 0x03 && s_inds[0].data[1] == 0x03);

    /* 12s timeout via dult_tick() sends SOUND_COMPLETED */
    reset_captures();
    assert(send_dult_op(10, DULT_OP_SOUND_START) == 0);
    reset_captures();
    s_fake_time_us += 11999999LL;
    dult_tick();
    assert(dult_is_sounding());
    s_fake_time_us += 1LL;
    dult_tick();
    assert(!dult_is_sounding() && !s_ringing);
    assert(s_ind_count == 1 && s_inds[0].data[0] == 0x03 && s_inds[0].data[1] == 0x03);

    /* Unknown opcode & bad length */
    reset_captures();
    assert(send_dult_op(10, 0x0999) == 0);
    assert(s_inds[0].data[4] == DULT_STATUS_INVALID_COMMAND);
    uint8_t bad_len[3] = { 0x04, 0x00, 0xFF };
    reset_captures();
    assert(write_dult(10, bad_len, 3) == 0);
    assert(s_inds[0].data[4] == DULT_STATUS_INVALID_LENGTH);
}

static void test_fuzz_parsers(void) {
    reset_state();
    s_prng_state = 0xDEADBEEFU;
    uint8_t buf[200];
    uint8_t nonce[8];

    for (int i = 0; i < 50000; i++) {
        uint16_t len = (uint16_t)(next_u32() % (sizeof(buf) + 1));
        uint16_t conn = (uint16_t)(next_u32() % 5);
        for (uint16_t j = 0; j < len; j++) {
            buf[j] = (uint8_t)(next_u32() & 0xFF);
        }
        if ((i & 3) == 0) {
            read_nonce(conn, nonce);
        }
        if ((i & 1) == 0) {
            (void)write_beacon(conn, buf, len);
        } else {
            (void)write_dult(conn, buf, len);
        }
        reset_captures();
    }
}

int main(void) {
    test_crypto_fips_vectors();
    test_uuid_registration();
    test_malformed_and_replay();
    test_read_params_and_prov_state();
    test_set_read_clear_eik();
    test_ring_and_utp();
    test_dult_protocol();
    test_fuzz_parsers();
    printf("PASS: test_gatt_parser (all unit tests + 50000 fuzz iterations)\n");
    return 0;
}
