/*
 * Host unit test for ESP32FirmwareV2 core (secp160r1 + fmdn.c).
 *
 * Build & run (Windows MinGW + ESP-IDF v5.2.7 micro-ecc):
 *   C:\Strawberry\c\bin\gcc.exe -std=c11 -Wall -Wextra -Werror \
 *     -Itest/fakes -Imain -Icomponents/secp160r1 \
 *     -IC:\esp\v5.2.7\esp-idf\components\bootloader\subproject\components\micro-ecc\micro-ecc \
 *     -D'esp_err_to_name(e)="ERR"' \
 *     test/test_fmdn_core.c main/fmdn.c components/secp160r1/secp160r1.c \
 *     -ladvapi32 -o test_fmdn_core.exe && .\test_fmdn_core.exe
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "crypto_compat.h"
#include "fmdn.h"
#include "main.h"
#include "secp160r1.h"

/* ---------------- Minimal stubs for ESP-IDF / NVS ---------------- */

nvs_handle_t g_fmdn_nvs = 1;
static int64_t g_fake_time_us = 0;

typedef struct {
    bool has_prov;
    uint8_t prov;
    bool has_eik;
    uint8_t eik[32];
    bool has_acct;
    uint8_t acct[16];
    bool has_clock;
    uint32_t clock;
    bool has_pair_date;
    uint32_t pair_date;
} fake_nvs_t;

static fake_nvs_t g_nvs;

int64_t esp_timer_get_time(void)
{
    return g_fake_time_us;
}

esp_err_t nvs_open(const char *ns, nvs_open_mode_t mode, nvs_handle_t *out)
{
    (void)ns;
    (void)mode;
    *out = 1;
    return ESP_OK;
}

esp_err_t nvs_get_blob(nvs_handle_t h, const char *key, void *out, size_t *len)
{
    (void)h;
    if (strcmp(key, "eik") == 0 && g_nvs.has_eik && *len >= 32) {
        memcpy(out, g_nvs.eik, 32);
        *len = 32;
        return ESP_OK;
    }
    if (strcmp(key, "acct_key") == 0 && g_nvs.has_acct && *len >= 16) {
        memcpy(out, g_nvs.acct, 16);
        *len = 16;
        return ESP_OK;
    }
    return ESP_ERR_NVS_NOT_FOUND;
}

esp_err_t nvs_set_blob(nvs_handle_t h, const char *key, const void *val, size_t len)
{
    (void)h;
    if (strcmp(key, "eik") == 0 && len == 32) {
        memcpy(g_nvs.eik, val, 32);
        g_nvs.has_eik = true;
        return ESP_OK;
    }
    if (strcmp(key, "acct_key") == 0 && len == 16) {
        memcpy(g_nvs.acct, val, 16);
        g_nvs.has_acct = true;
        return ESP_OK;
    }
    return ESP_FAIL;
}

esp_err_t nvs_get_u32(nvs_handle_t h, const char *key, uint32_t *out)
{
    (void)h;
    if (strcmp(key, "clock") == 0 && g_nvs.has_clock) {
        *out = g_nvs.clock;
        return ESP_OK;
    }
    if (strcmp(key, "pair_date") == 0 && g_nvs.has_pair_date) {
        *out = g_nvs.pair_date;
        return ESP_OK;
    }
    return ESP_ERR_NVS_NOT_FOUND;
}

esp_err_t nvs_set_u32(nvs_handle_t h, const char *key, uint32_t val)
{
    (void)h;
    if (strcmp(key, "clock") == 0) {
        g_nvs.clock = val;
        g_nvs.has_clock = true;
        return ESP_OK;
    }
    if (strcmp(key, "pair_date") == 0) {
        g_nvs.pair_date = val;
        g_nvs.has_pair_date = true;
        return ESP_OK;
    }
    return ESP_FAIL;
}

esp_err_t nvs_get_u8(nvs_handle_t h, const char *key, uint8_t *out)
{
    (void)h;
    if (strcmp(key, "prov") == 0 && g_nvs.has_prov) {
        *out = g_nvs.prov;
        return ESP_OK;
    }
    return ESP_ERR_NVS_NOT_FOUND;
}

esp_err_t nvs_set_u8(nvs_handle_t h, const char *key, uint8_t val)
{
    (void)h;
    if (strcmp(key, "prov") == 0) {
        g_nvs.prov = val;
        g_nvs.has_prov = true;
        return ESP_OK;
    }
    return ESP_FAIL;
}

esp_err_t nvs_erase_key(nvs_handle_t h, const char *key)
{
    (void)h;
    if (strcmp(key, "prov") == 0) g_nvs.has_prov = false;
    if (strcmp(key, "eik") == 0) g_nvs.has_eik = false;
    if (strcmp(key, "acct_key") == 0) g_nvs.has_acct = false;
    if (strcmp(key, "clock") == 0) g_nvs.has_clock = false;
    if (strcmp(key, "pair_date") == 0) g_nvs.has_pair_date = false;
    return ESP_OK;
}

esp_err_t nvs_erase_all(nvs_handle_t h)
{
    (void)h;
    memset(&g_nvs, 0, sizeof(g_nvs));
    return ESP_OK;
}

esp_err_t nvs_commit(nvs_handle_t h)
{
    (void)h;
    return ESP_OK;
}

void nvs_close(nvs_handle_t h)
{
    (void)h;
}

/* ---------------- Portable FIPS-197 AES-256-ECB (encrypt) ---------------- */

static const uint8_t AES_SBOX[256] = {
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

static const uint8_t AES_RCON[8] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40};

static uint8_t xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

static void aes256_expand_key(const uint8_t key[32], uint8_t rk[240])
{
    memcpy(rk, key, 32);
    int i = 8;
    while (i < 60) {
        uint8_t tmp[4];
        memcpy(tmp, &rk[(i - 1) * 4], 4);
        if (i % 8 == 0) {
            uint8_t t = tmp[0];
            tmp[0] = (uint8_t)(AES_SBOX[tmp[1]] ^ AES_RCON[i / 8]);
            tmp[1] = AES_SBOX[tmp[2]];
            tmp[2] = AES_SBOX[tmp[3]];
            tmp[3] = AES_SBOX[t];
        } else if (i % 8 == 4) {
            for (int j = 0; j < 4; ++j) tmp[j] = AES_SBOX[tmp[j]];
        }
        for (int j = 0; j < 4; ++j) {
            rk[i * 4 + j] = (uint8_t)(rk[(i - 8) * 4 + j] ^ tmp[j]);
        }
        i++;
    }
}

static void aes256_encrypt_block(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; ++i) s[i] = (uint8_t)(in[i] ^ rk[i]);

    for (int round = 1; round <= 14; ++round) {
        for (int i = 0; i < 16; ++i) s[i] = AES_SBOX[s[i]];

        uint8_t t;
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

        if (round < 14) {
            for (int c = 0; c < 4; ++c) {
                uint8_t *col = &s[c * 4];
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                uint8_t xr = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                col[0] ^= (uint8_t)(xr ^ xtime((uint8_t)(a0 ^ a1)));
                col[1] ^= (uint8_t)(xr ^ xtime((uint8_t)(a1 ^ a2)));
                col[2] ^= (uint8_t)(xr ^ xtime((uint8_t)(a2 ^ a3)));
                col[3] ^= (uint8_t)(xr ^ xtime((uint8_t)(a3 ^ a0)));
            }
        }

        const uint8_t *k = &rk[round * 16];
        for (int i = 0; i < 16; ++i) s[i] ^= k[i];
    }
    memcpy(out, s, 16);
}

bool crypto_aes_ecb(const uint8_t *key, size_t key_len, const uint8_t *in, uint8_t *out,
                    size_t len, bool is_encrypt)
{
    if (!is_encrypt || key_len != 32 || (len % 16) != 0) {
        return false;
    }
    uint8_t rk[240];
    aes256_expand_key(key, rk);
    for (size_t off = 0; off < len; off += 16) {
        aes256_encrypt_block(rk, in + off, out + off);
    }
    return true;
}

/* ---------------- Portable FIPS-180-4 SHA-256 ---------------- */

static const uint32_t SHA256_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static uint32_t ror32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

static void sha256_compress(uint32_t h[8], const uint8_t block[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[4 * i] << 24) | ((uint32_t)block[4 * i + 1] << 16) |
               ((uint32_t)block[4 * i + 2] << 8) | (uint32_t)block[4 * i + 3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

bool crypto_sha256(const uint8_t *msg, size_t msg_len, uint8_t out[32])
{
    uint32_t h[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    uint8_t buf[64];
    size_t off = 0;
    while (msg_len - off >= 64) {
        sha256_compress(h, msg + off);
        off += 64;
    }
    size_t rem = msg_len - off;
    memset(buf, 0, sizeof(buf));
    if (rem > 0) memcpy(buf, msg + off, rem);
    buf[rem++] = 0x80;
    if (rem > 56) {
        sha256_compress(h, buf);
        memset(buf, 0, sizeof(buf));
    }
    uint64_t bits = (uint64_t)msg_len * 8ULL;
    for (int i = 0; i < 8; ++i) {
        buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    sha256_compress(h, buf);
    for (int i = 0; i < 8; ++i) {
        out[4 * i + 0] = (uint8_t)(h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(h[i] >> 8);
        out[4 * i + 3] = (uint8_t)(h[i]);
    }
    return true;
}

bool crypto_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg,
                        size_t msg_len, uint8_t out[32])
{
    (void)key; (void)key_len; (void)msg; (void)msg_len; (void)out;
    return false;
}

/* ---------------- Tests ---------------- */

static uint8_t g_last_ring_state = 0xFF;
static uint8_t g_last_ring_components = 0;
static uint16_t g_last_ring_rem = 0;

static void ring_cb(uint8_t state, uint8_t components, uint16_t rem_ds)
{
    g_last_ring_state = state;
    g_last_ring_components = components;
    g_last_ring_rem = rem_ds;
}

int main(void)
{
    /* 1. Direct secp160r1_multiply_base_point test against Python r_dash -> (r, eid). */
    static const uint8_t r_dash[32] = {
        0x8d,0xcd,0x53,0x7a,0xe5,0xf9,0xdb,0x2a,0xca,0xe9,0xe2,0x8d,0xf5,0xfa,0x0c,0x52,
        0x13,0xd8,0xe0,0x30,0xe8,0xd1,0x91,0xe4,0x7d,0xb7,0x46,0xf4,0x5d,0xbf,0x6e,0x01
    };
    static const uint8_t expected_r[20] = {
        0x9c,0x82,0x19,0xd1,0x48,0x0e,0xc6,0xdf,0xb8,0xf5,
        0x2f,0x38,0x9c,0x75,0xb7,0x63,0x5f,0xa5,0x43,0x12
    };
    static const uint8_t expected_eid1[20] = {
        0xe2,0x21,0x35,0x5b,0x8b,0xa1,0xd8,0xfe,0xa8,0xa2,
        0x04,0x48,0xcb,0x05,0x5e,0x7d,0xf6,0x32,0xe4,0x9f
    };
    static const uint8_t expected_eid2[20] = {
        0x73,0x7b,0xd7,0x1a,0xfb,0xc4,0x61,0xbd,0xf2,0xa4,
        0x18,0x0a,0x68,0x67,0xb7,0x6a,0x33,0x65,0x29,0x74
    };
    static const uint8_t expected_ring_key[8] = {
        0x57,0x28,0x70,0x52,0x14,0x32,0x61,0x74
    };
    static const uint8_t expected_utp_key[8] = {
        0x94,0x4c,0x53,0x38,0x76,0xf9,0xde,0x37
    };

    uint8_t scalar[20], point_x[20];
    assert(secp160r1_multiply_base_point(r_dash, scalar, point_x) == 1);
    assert(memcmp(scalar, expected_r, 20) == 0);
    assert(memcmp(point_x, expected_eid1, 20) == 0);
    printf("PASS: secp160r1_multiply_base_point exact scalar & x-coord\n");

    /* 2. Full fmdn_check_eid_vector() (AES-256-ECB + secp160r1 + SHA-256). */
    fmdn_init();
    assert(!fmdn_is_provisioned());
    assert(fmdn_get_pair_date() == 0);
    assert(fmdn_check_eid_vector());
    printf("PASS: fmdn_check_eid_vector (eid + r_hash_lsb=0xf6)\n");

    /* 3. Rotation window boundaries. */
    uint8_t eik[32], acct[16];
    for (int i = 0; i < 32; ++i) eik[i] = (uint8_t)i;
    for (int i = 0; i < 16; ++i) acct[i] = (uint8_t)(0xA0 + i);

    uint8_t eid_a[20], eid_b[20], eid_c[20];
    uint8_t lsb_a = 0, lsb_b = 0, lsb_c = 0;
    fmdn_compute_eid(eik, 0x12345678U, eid_a, &lsb_a);
    fmdn_compute_eid(eik, 0x12345678U & ~1023U, eid_b, &lsb_b);
    fmdn_compute_eid(eik, (0x12345678U & ~1023U) + 1024U, eid_c, &lsb_c);
    assert(memcmp(eid_a, expected_eid1, 20) == 0 && lsb_a == 0xf6);
    assert(memcmp(eid_a, eid_b, 20) == 0 && lsb_a == lsb_b);
    assert(memcmp(eid_c, expected_eid2, 20) == 0 && lsb_c == 0x38);
    assert(memcmp(eid_a, eid_c, 20) != 0);
    printf("PASS: EID rotation window boundaries (0x12345678, 0x12345400, 0x12345800)\n");

    /* 4. Provisioning, pair_date persistence, subkey derivation, adv frame layout (0x40 & 0x41). */
    assert(fmdn_set_provisioning(eik, acct, 0x12345678U));
    assert(fmdn_is_provisioned() && fmdn_has_account_key());

    assert(fmdn_set_pair_date(1735000000U));
    assert(fmdn_get_pair_date() == 1735000000U);
    assert(g_nvs.has_pair_date && g_nvs.pair_date == 1735000000U);

    /* Simulate reboot reload via fmdn_init(). */
    fmdn_init();
    assert(fmdn_is_provisioned() && fmdn_has_account_key());
    assert(fmdn_get_pair_date() == 1735000000U);
    assert(fmdn_set_pair_date(0));
    assert(fmdn_get_pair_date() == 0 && !g_nvs.has_pair_date);
    assert(fmdn_set_pair_date(1735123456U));
    assert(fmdn_get_pair_date() == 1735123456U);
    printf("PASS: pair_date set / get / reboot reload / zero-erase\n");

    uint8_t sub[8];
    fmdn_derive_subkey(FMDN_KEY_SUFFIX_RING, sub);
    assert(memcmp(sub, expected_ring_key, 8) == 0);
    fmdn_derive_subkey(FMDN_KEY_SUFFIX_UTP, sub);
    assert(memcmp(sub, expected_utp_key, 8) == 0);
    printf("PASS: subkey derivation (ringKey, utpKey)\n");

    uint8_t adv[31];
    size_t adv_len = fmdn_build_adv(adv);
    const uint8_t hdr[7] = {0x02, 0x01, 0x06, 0x19, 0x16, 0xAA, 0xFE};
    assert(adv_len == 29);
    assert(memcmp(adv, hdr, 7) == 0);
    assert(adv[7] == 0x40);
    assert(memcmp(&adv[8], expected_eid1, 20) == 0);
    assert(adv[28] == (uint8_t)(0x02 ^ 0xf6));

    fmdn_set_tracking_protection(true, true);
    assert(fmdn_is_tracking_protection_active() && fmdn_is_skip_ring_auth());
    adv_len = fmdn_build_adv(adv);
    assert(adv_len == 29 && adv[7] == 0x41);
    assert(adv[28] == (uint8_t)(0x03 ^ 0xf6));
    printf("PASS: fmdn_build_adv normal (0x40) and UTP (0x41)\n");

    /* 5. Ring timeout state machine. */
    fmdn_set_ring_state_cb(ring_cb);
    fmdn_start_ringing(FMDN_RING_COMPONENTS_ALL, 50, 2);
    assert(fmdn_is_ringing() && g_last_ring_state == FMDN_RING_STATE_STARTED);
    assert(g_last_ring_components == FMDN_RING_COMPONENTS_ALL && g_last_ring_rem == 50);
    g_fake_time_us += 2000000LL; /* 2 s = 20 ds */
    assert(fmdn_get_ring_remaining_ds() == 30);
    g_fake_time_us += 3000000LL; /* reach 5 s timeout */
    fmdn_tick();
    assert(!fmdn_is_ringing() && g_last_ring_state == FMDN_RING_STATE_STOPPED_TIMEOUT);
    printf("PASS: ringing start / remaining_ds / timeout\n");

    /* 6. Clear provisioning (must also clear pair_date). */
    fmdn_clear_provisioning();
    assert(!fmdn_is_provisioned() && !fmdn_has_account_key());
    assert(fmdn_get_pair_date() == 0 && !g_nvs.has_pair_date);
    printf("ALL FMDN CORE TESTS PASSED\n");
    return 0;
}
