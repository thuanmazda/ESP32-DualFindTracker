/*
 * Host unit tests for ESP32FirmwareV2 Apple Find My / OpenHaystack (apple_findmy.c).
 *
 * Build & run:
 *   gcc -std=c11 -Wall -Wextra -Werror -Itest/fakes -Imain \
 *     test/test_apple_findmy.c main/apple_findmy.c -o test_apple_findmy.exe && .\test_apple_findmy.exe
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "host/ble_hs.h"

#ifndef BLE_ADDR_RANDOM
#define BLE_ADDR_RANDOM (0x01)
typedef struct {
    uint8_t type;
    uint8_t val[6];
} ble_addr_t;
#endif

#include "apple_findmy.h"
#include "main.h"

/* ---------------- Minimal fake NVS implementation ---------------- */

nvs_handle_t g_fmdn_nvs = 1;

typedef struct {
    bool has_cnt;
    uint8_t cnt;
    bool has_keys;
    uint8_t keys[APPLE_FINDMY_MAX_KEYS * APPLE_FINDMY_PUBKEY_LEN];
    size_t keys_len;
    bool fail_next_write;
    int commit_count;
} fake_nvs_t;

static fake_nvs_t g_nvs;

static void fake_nvs_reset(void)
{
    memset(&g_nvs, 0, sizeof(g_nvs));
}

esp_err_t nvs_open(const char *ns, nvs_open_mode_t mode, nvs_handle_t *out)
{
    (void)ns;
    (void)mode;
    *out = 1;
    return ESP_OK;
}

esp_err_t nvs_get_u8(nvs_handle_t h, const char *key, uint8_t *out)
{
    (void)h;
    if (strcmp(key, "apl_cnt") == 0 && g_nvs.has_cnt) {
        *out = g_nvs.cnt;
        return ESP_OK;
    }
    return ESP_ERR_NVS_NOT_FOUND;
}

esp_err_t nvs_set_u8(nvs_handle_t h, const char *key, uint8_t val)
{
    (void)h;
    if (g_nvs.fail_next_write) {
        g_nvs.fail_next_write = false;
        return ESP_FAIL;
    }
    if (strcmp(key, "apl_cnt") == 0) {
        g_nvs.cnt = val;
        g_nvs.has_cnt = true;
        return ESP_OK;
    }
    return ESP_FAIL;
}

esp_err_t nvs_get_blob(nvs_handle_t h, const char *key, void *out, size_t *len)
{
    (void)h;
    if (strcmp(key, "apl_keys") == 0 && g_nvs.has_keys) {
        if (*len < g_nvs.keys_len) {
            return ESP_FAIL;
        }
        memcpy(out, g_nvs.keys, g_nvs.keys_len);
        *len = g_nvs.keys_len;
        return ESP_OK;
    }
    return ESP_ERR_NVS_NOT_FOUND;
}

esp_err_t nvs_set_blob(nvs_handle_t h, const char *key, const void *val, size_t len)
{
    (void)h;
    if (g_nvs.fail_next_write) {
        g_nvs.fail_next_write = false;
        return ESP_FAIL;
    }
    if (strcmp(key, "apl_keys") == 0 && len <= sizeof(g_nvs.keys)) {
        memcpy(g_nvs.keys, val, len);
        g_nvs.keys_len = len;
        g_nvs.has_keys = true;
        return ESP_OK;
    }
    return ESP_FAIL;
}

esp_err_t nvs_erase_key(nvs_handle_t h, const char *key)
{
    (void)h;
    if (strcmp(key, "apl_cnt") == 0) {
        g_nvs.has_cnt = false;
        g_nvs.cnt = 0;
        return ESP_OK;
    }
    if (strcmp(key, "apl_keys") == 0) {
        g_nvs.has_keys = false;
        g_nvs.keys_len = 0;
        memset(g_nvs.keys, 0, sizeof(g_nvs.keys));
        return ESP_OK;
    }
    return ESP_ERR_NVS_NOT_FOUND;
}

esp_err_t nvs_commit(nvs_handle_t h)
{
    (void)h;
    g_nvs.commit_count++;
    return ESP_OK;
}

/* Unused NVS declarations from fake header */
esp_err_t nvs_get_u32(nvs_handle_t h, const char *key, uint32_t *out)
{
    (void)h; (void)key; (void)out;
    return ESP_ERR_NVS_NOT_FOUND;
}

esp_err_t nvs_set_u32(nvs_handle_t h, const char *key, uint32_t val)
{
    (void)h; (void)key; (void)val;
    return ESP_FAIL;
}

esp_err_t nvs_erase_all(nvs_handle_t h)
{
    (void)h;
    fake_nvs_reset();
    return ESP_OK;
}

void nvs_close(nvs_handle_t h)
{
    (void)h;
}

/* ---------------- Helper: reconstruct 28B key from NimBLE LE addr + 31B adv ---------------- */

static void reconstruct_pubkey_from_nimble(const ble_addr_t *addr,
                                           const uint8_t adv[APPLE_FINDMY_ADV_LEN],
                                           uint8_t out_key[APPLE_FINDMY_PUBKEY_LEN])
{
    assert(addr->type == BLE_ADDR_RANDOM);
    assert((addr->val[5] & 0xC0U) == 0xC0U);
    assert(adv[0] == 0x1EU);
    assert(adv[1] == 0xFFU);
    assert(adv[2] == 0x4CU);
    assert(adv[3] == 0x00U);
    assert(adv[4] == 0x12U);
    assert(adv[5] == 0x19U);
    assert(adv[29] <= 0x03U);
    assert(adv[30] == 0x00U);

    out_key[0] = (uint8_t)((addr->val[5] & 0x3FU) | ((adv[29] & 0x03U) << 6));
    out_key[1] = addr->val[4];
    out_key[2] = addr->val[3];
    out_key[3] = addr->val[2];
    out_key[4] = addr->val[1];
    out_key[5] = addr->val[0];
    memcpy(&out_key[6], &adv[7], 22);
}

/* ---------------- Test cases ---------------- */

static void test_nist_p224_generator_exact_frame(void)
{
    /* SECP224r1 generator point G_x (d = 1): cross-checked with Python tests */
    const uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN] = {
        0xb7, 0x0e, 0x0c, 0xbd, 0x6b, 0xb4, 0xbf, 0x7f,
        0x32, 0x13, 0x90, 0xb9, 0x4a, 0x03, 0xc1, 0xd3,
        0x56, 0xc2, 0x11, 0x22, 0x34, 0x32, 0x80, 0xd6,
        0x11, 0x5c, 0x1d, 0x21
    };

    const uint8_t expected_adv[APPLE_FINDMY_ADV_LEN] = {
        0x1e, 0xff, 0x4c, 0x00, 0x12, 0x19, 0x00,
        0xbf, 0x7f, 0x32, 0x13, 0x90, 0xb9, 0x4a, 0x03,
        0xc1, 0xd3, 0x56, 0xc2, 0x11, 0x22, 0x34, 0x32,
        0x80, 0xd6, 0x11, 0x5c, 0x1d, 0x21,
        0x02, 0x00
    };

    ble_addr_t addr;
    memset(&addr, 0, sizeof(addr));
    assert(apple_findmy_build_addr(pubkey, &addr));
    assert(addr.type == BLE_ADDR_RANDOM);
    assert((addr.val[5] & 0xC0U) == 0xC0U);
    /* Over-the-air BE MAC: f7:0e:0c:bd:6b:b4 -> NimBLE LE: {b4, 6b, bd, 0c, 0e, f7} */
    const uint8_t expected_le_mac[6] = {0xb4, 0x6b, 0xbd, 0x0c, 0x0e, 0xf7};
    assert(memcmp(addr.val, expected_le_mac, 6) == 0);

    char mac_str[18];
    apple_findmy_format_mac(pubkey, mac_str);
    assert(strcmp(mac_str, "f7:0e:0c:bd:6b:b4") == 0);

    uint8_t adv[APPLE_FINDMY_ADV_LEN];
    size_t adv_len = apple_findmy_build_adv(pubkey, 0x00, adv);
    assert(adv_len == APPLE_FINDMY_ADV_LEN);
    assert(memcmp(adv, expected_adv, APPLE_FINDMY_ADV_LEN) == 0);

    uint8_t recovered[APPLE_FINDMY_PUBKEY_LEN];
    reconstruct_pubkey_from_nimble(&addr, adv, recovered);
    assert(memcmp(recovered, pubkey, APPLE_FINDMY_PUBKEY_LEN) == 0);
}

static void test_all_top_two_bit_patterns_and_status(void)
{
    const uint8_t lead_bytes[4] = {0x00, 0x5A, 0x9E, 0xFF};
    const uint8_t expected_top[4] = {0x00, 0x01, 0x02, 0x03};
    const uint8_t expected_msb[4] = {0xC0, 0xDA, 0xDE, 0xFF};
    const uint8_t statuses[4] = {0x00, 0x10, 0x40, 0xFF};

    for (size_t i = 0; i < 4; i++) {
        uint8_t key[APPLE_FINDMY_PUBKEY_LEN];
        key[0] = lead_bytes[i];
        for (size_t j = 1; j < APPLE_FINDMY_PUBKEY_LEN; j++) {
            key[j] = (uint8_t)(i * 37U + j);
        }

        ble_addr_t addr;
        assert(apple_findmy_build_addr(key, &addr));
        assert(addr.type == BLE_ADDR_RANDOM);
        assert((addr.val[5] & 0xC0U) == 0xC0U);
        assert(addr.val[5] == expected_msb[i]);
        assert(addr.val[4] == key[1]);
        assert(addr.val[3] == key[2]);
        assert(addr.val[2] == key[3]);
        assert(addr.val[1] == key[4]);
        assert(addr.val[0] == key[5]);

        uint8_t adv[APPLE_FINDMY_ADV_LEN];
        assert(apple_findmy_build_adv(key, statuses[i], adv) == APPLE_FINDMY_ADV_LEN);
        assert(adv[6] == statuses[i]);
        assert(adv[29] == expected_top[i]);
        assert(adv[30] == 0x00U);

        uint8_t recovered[APPLE_FINDMY_PUBKEY_LEN];
        reconstruct_pubkey_from_nimble(&addr, adv, recovered);
        assert(memcmp(recovered, key, APPLE_FINDMY_PUBKEY_LEN) == 0);
    }

    /* Null safety */
    ble_addr_t addr;
    uint8_t adv[APPLE_FINDMY_ADV_LEN];
    assert(!apple_findmy_build_addr(NULL, &addr));
    assert(!apple_findmy_build_addr(adv, NULL));
    assert(apple_findmy_build_adv(NULL, 0, adv) == 0);
    assert(apple_findmy_build_adv(adv, 0, NULL) == 0);
}

static void test_nvs_persistence_and_single_key(void)
{
    fake_nvs_reset();
    apple_findmy_init();
    assert(!apple_findmy_is_enabled());
    assert(apple_findmy_key_count() == 0);
    assert(apple_findmy_current_index() == 0);

    uint8_t out[APPLE_FINDMY_PUBKEY_LEN];
    assert(!apple_findmy_get_current_pubkey(out));

    uint8_t key0[APPLE_FINDMY_PUBKEY_LEN];
    for (size_t i = 0; i < APPLE_FINDMY_PUBKEY_LEN; i++) {
        key0[i] = (uint8_t)(0x10U + i);
    }

    assert(apple_findmy_set_single_key(key0));
    assert(apple_findmy_is_enabled());
    assert(apple_findmy_key_count() == 1);
    assert(apple_findmy_current_index() == 0);
    assert(g_nvs.has_cnt && g_nvs.cnt == 1);
    assert(g_nvs.has_keys && g_nvs.keys_len == APPLE_FINDMY_PUBKEY_LEN);
    assert(apple_findmy_get_current_pubkey(out));
    assert(memcmp(out, key0, APPLE_FINDMY_PUBKEY_LEN) == 0);

    /* Reboot simulation: re-init from persisted NVS */
    apple_findmy_init();
    assert(apple_findmy_is_enabled());
    assert(apple_findmy_key_count() == 1);
    assert(apple_findmy_current_index() == 0);
    memset(out, 0, sizeof(out));
    assert(apple_findmy_get_current_pubkey(out));
    assert(memcmp(out, key0, APPLE_FINDMY_PUBKEY_LEN) == 0);

    /* Single key never rotates */
    assert(!apple_findmy_select_key_for_clock(0, 900));
    assert(!apple_findmy_select_key_for_clock(900, 900));
    assert(!apple_findmy_select_key_for_clock(1800, 900));
    assert(apple_findmy_current_index() == 0);
}

static void test_multi_key_rotation_overflow_and_clear(void)
{
    fake_nvs_reset();
    apple_findmy_init();

    uint8_t keys[APPLE_FINDMY_MAX_KEYS + 1][APPLE_FINDMY_PUBKEY_LEN];
    for (size_t k = 0; k <= APPLE_FINDMY_MAX_KEYS; k++) {
        for (size_t i = 0; i < APPLE_FINDMY_PUBKEY_LEN; i++) {
            keys[k][i] = (uint8_t)((k << 4) ^ i ^ 0xA5U);
        }
    }

    /* Add 1..16 keys */
    for (size_t k = 0; k < APPLE_FINDMY_MAX_KEYS; k++) {
        assert(apple_findmy_add_key(keys[k]));
        assert(apple_findmy_key_count() == k + 1);
        assert(apple_findmy_is_enabled());
    }

    /* 17th key rejected cleanly */
    assert(!apple_findmy_add_key(keys[APPLE_FINDMY_MAX_KEYS]));
    assert(apple_findmy_key_count() == APPLE_FINDMY_MAX_KEYS);
    assert(g_nvs.cnt == APPLE_FINDMY_MAX_KEYS);
    assert(g_nvs.keys_len == APPLE_FINDMY_MAX_KEYS * APPLE_FINDMY_PUBKEY_LEN);

    /* Reboot simulation with 16 keys */
    apple_findmy_init();
    assert(apple_findmy_key_count() == APPLE_FINDMY_MAX_KEYS);
    assert(apple_findmy_current_index() == 0);

    /* Rotation with period = 0 is a no-op */
    assert(!apple_findmy_select_key_for_clock(900, 0));
    assert(apple_findmy_current_index() == 0);

    /* Step through all 16 slots and wrap around */
    uint8_t cur[APPLE_FINDMY_PUBKEY_LEN];
    const uint32_t period = 900U;
    assert(!apple_findmy_select_key_for_clock(0, period)); /* already at 0 */
    assert(apple_findmy_get_current_pubkey(cur));
    assert(memcmp(cur, keys[0], APPLE_FINDMY_PUBKEY_LEN) == 0);

    for (uint32_t slot = 1; slot < APPLE_FINDMY_MAX_KEYS; slot++) {
        assert(apple_findmy_select_key_for_clock(slot * period, period));
        assert(apple_findmy_current_index() == slot);
        /* Same slot again returns false */
        assert(!apple_findmy_select_key_for_clock(slot * period + 123U, period));
        assert(apple_findmy_get_current_pubkey(cur));
        assert(memcmp(cur, keys[slot], APPLE_FINDMY_PUBKEY_LEN) == 0);
    }

    /* Wrap back to 0 */
    assert(apple_findmy_select_key_for_clock(APPLE_FINDMY_MAX_KEYS * period, period));
    assert(apple_findmy_current_index() == 0);
    assert(apple_findmy_get_current_pubkey(cur));
    assert(memcmp(cur, keys[0], APPLE_FINDMY_PUBKEY_LEN) == 0);

    /* set_single_key replaces all 16 keys with 1 */
    assert(apple_findmy_set_single_key(keys[5]));
    assert(apple_findmy_key_count() == 1);
    assert(apple_findmy_current_index() == 0);
    assert(apple_findmy_get_current_pubkey(cur));
    assert(memcmp(cur, keys[5], APPLE_FINDMY_PUBKEY_LEN) == 0);

    /* Clear keys wipes RAM and NVS */
    apple_findmy_clear_keys();
    assert(!apple_findmy_is_enabled());
    assert(apple_findmy_key_count() == 0);
    assert(apple_findmy_current_index() == 0);
    assert(!apple_findmy_get_current_pubkey(cur));
    assert(!g_nvs.has_cnt && !g_nvs.has_keys);

    /* Re-init stays disabled */
    apple_findmy_init();
    assert(!apple_findmy_is_enabled());
    assert(apple_findmy_key_count() == 0);
}

static void test_corrupt_nvs_and_write_error(void)
{
    /* Corrupt count > max keys */
    fake_nvs_reset();
    g_nvs.has_cnt = true;
    g_nvs.cnt = APPLE_FINDMY_MAX_KEYS + 1;
    apple_findmy_init();
    assert(!apple_findmy_is_enabled());
    assert(apple_findmy_key_count() == 0);

    /* Truncated blob */
    fake_nvs_reset();
    g_nvs.has_cnt = true;
    g_nvs.cnt = 2;
    g_nvs.has_keys = true;
    g_nvs.keys_len = APPLE_FINDMY_PUBKEY_LEN; /* mismatch: 28 != 56 */
    apple_findmy_init();
    assert(!apple_findmy_is_enabled());
    assert(apple_findmy_key_count() == 0);

    /* NVS write failure keeps RAM intact */
    fake_nvs_reset();
    apple_findmy_init();
    uint8_t k[APPLE_FINDMY_PUBKEY_LEN];
    memset(k, 0x42, sizeof(k));
    g_nvs.fail_next_write = true;
    assert(!apple_findmy_set_single_key(k));
    assert(!apple_findmy_is_enabled());
    assert(apple_findmy_key_count() == 0);
}

int main(void)
{
    test_nist_p224_generator_exact_frame();
    test_all_top_two_bit_patterns_and_status();
    test_nvs_persistence_and_single_key();
    test_multi_key_rotation_overflow_and_clear();
    test_corrupt_nvs_and_write_error();

    printf("test_apple_findmy: ALL PASSED\n");
    return 0;
}
