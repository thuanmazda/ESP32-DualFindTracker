#include "apple_findmy.h"

#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "main.h"
#include "nvs.h"

#ifndef ESP_PLATFORM
esp_err_t nvs_erase_key(nvs_handle_t handle, const char *key);
#endif

static const char *TAG = "apple_findmy";

#define NVS_KEY_APPLE_CNT  "apl_cnt"
#define NVS_KEY_APPLE_KEYS "apl_keys"

static uint8_t s_keys[APPLE_FINDMY_MAX_KEYS][APPLE_FINDMY_PUBKEY_LEN];
static size_t s_key_count = 0;
static size_t s_cur_idx = 0;

void apple_findmy_init(void)
{
    memset(s_keys, 0, sizeof(s_keys));
    s_key_count = 0;
    s_cur_idx = 0;

    if (g_fmdn_nvs == 0) {
        ESP_LOGW(TAG, "NVS handle not open during apple_findmy_init");
        return;
    }

    uint8_t cnt = 0;
    esp_err_t err = nvs_get_u8(g_fmdn_nvs, NVS_KEY_APPLE_CNT, &cnt);
    if (err != ESP_OK) {
        ESP_LOGI(TAG, "Apple Find My disabled (no keys stored)");
        return;
    }

    if (cnt == 0 || cnt > APPLE_FINDMY_MAX_KEYS) {
        ESP_LOGW(TAG, "Invalid stored Apple key count: %u", (unsigned)cnt);
        return;
    }

    size_t expected_len = (size_t)cnt * APPLE_FINDMY_PUBKEY_LEN;
    size_t blob_len = sizeof(s_keys);
    err = nvs_get_blob(g_fmdn_nvs, NVS_KEY_APPLE_KEYS, s_keys, &blob_len);
    if (err != ESP_OK || blob_len != expected_len) {
        memset(s_keys, 0, sizeof(s_keys));
        ESP_LOGW(TAG, "Failed to load Apple keys blob (err=%d, len=%u, expected=%u)",
                 (int)err, (unsigned)blob_len, (unsigned)expected_len);
        return;
    }

    s_key_count = (size_t)cnt;
    s_cur_idx = 0;
    ESP_LOGI(TAG, "Loaded %u Apple Find My public key(s)", (unsigned)s_key_count);
}

bool apple_findmy_is_enabled(void)
{
    return s_key_count > 0;
}

size_t apple_findmy_key_count(void)
{
    return s_key_count;
}

size_t apple_findmy_current_index(void)
{
    return s_cur_idx;
}

bool apple_findmy_set_single_key(const uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN])
{
    if (!pubkey || g_fmdn_nvs == 0) {
        return false;
    }

    esp_err_t err = nvs_set_blob(g_fmdn_nvs, NVS_KEY_APPLE_KEYS, pubkey, APPLE_FINDMY_PUBKEY_LEN);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to write Apple key to NVS (err=%d)", (int)err);
        return false;
    }

    err = nvs_set_u8(g_fmdn_nvs, NVS_KEY_APPLE_CNT, 1U);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to write Apple key count to NVS (err=%d)", (int)err);
        return false;
    }

    err = nvs_commit(g_fmdn_nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to commit Apple key to NVS (err=%d)", (int)err);
        return false;
    }

    memset(s_keys, 0, sizeof(s_keys));
    memcpy(s_keys[0], pubkey, APPLE_FINDMY_PUBKEY_LEN);
    s_key_count = 1;
    s_cur_idx = 0;
    ESP_LOGI(TAG, "Configured single Apple Find My public key");
    return true;
}

bool apple_findmy_add_key(const uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN])
{
    if (!pubkey || g_fmdn_nvs == 0 || s_key_count >= APPLE_FINDMY_MAX_KEYS) {
        return false;
    }

    size_t new_count = s_key_count + 1U;
    memcpy(s_keys[s_key_count], pubkey, APPLE_FINDMY_PUBKEY_LEN);

    esp_err_t err = nvs_set_blob(g_fmdn_nvs, NVS_KEY_APPLE_KEYS,
                                 s_keys, new_count * APPLE_FINDMY_PUBKEY_LEN);
    if (err != ESP_OK) {
        memset(s_keys[s_key_count], 0, APPLE_FINDMY_PUBKEY_LEN);
        ESP_LOGE(TAG, "Failed to write Apple keys blob to NVS (err=%d)", (int)err);
        return false;
    }

    err = nvs_set_u8(g_fmdn_nvs, NVS_KEY_APPLE_CNT, (uint8_t)new_count);
    if (err != ESP_OK) {
        memset(s_keys[s_key_count], 0, APPLE_FINDMY_PUBKEY_LEN);
        ESP_LOGE(TAG, "Failed to write Apple key count to NVS (err=%d)", (int)err);
        return false;
    }

    err = nvs_commit(g_fmdn_nvs);
    if (err != ESP_OK) {
        memset(s_keys[s_key_count], 0, APPLE_FINDMY_PUBKEY_LEN);
        ESP_LOGE(TAG, "Failed to commit Apple keys to NVS (err=%d)", (int)err);
        return false;
    }

    s_key_count = new_count;
    if (s_cur_idx >= s_key_count) {
        s_cur_idx = 0;
    }
    ESP_LOGI(TAG, "Added Apple Find My public key (total=%u)", (unsigned)s_key_count);
    return true;
}

void apple_findmy_clear_keys(void)
{
    memset(s_keys, 0, sizeof(s_keys));
    s_key_count = 0;
    s_cur_idx = 0;

    if (g_fmdn_nvs != 0) {
        nvs_erase_key(g_fmdn_nvs, NVS_KEY_APPLE_CNT);
        nvs_erase_key(g_fmdn_nvs, NVS_KEY_APPLE_KEYS);
        nvs_commit(g_fmdn_nvs);
    }
    ESP_LOGI(TAG, "Cleared all Apple Find My keys");
}

bool apple_findmy_select_key_for_clock(uint32_t clock_s, uint32_t rotation_period_s)
{
    if (s_key_count <= 1 || rotation_period_s == 0) {
        return false;
    }

    size_t new_idx = (size_t)((clock_s / rotation_period_s) % (uint32_t)s_key_count);
    if (new_idx != s_cur_idx) {
        s_cur_idx = new_idx;
        return true;
    }
    return false;
}

bool apple_findmy_get_current_pubkey(uint8_t out[APPLE_FINDMY_PUBKEY_LEN])
{
    if (!out || s_key_count == 0 || s_cur_idx >= s_key_count) {
        return false;
    }
    memcpy(out, s_keys[s_cur_idx], APPLE_FINDMY_PUBKEY_LEN);
    return true;
}

bool apple_findmy_build_addr(const uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN], ble_addr_t *out_addr)
{
    if (!pubkey || !out_addr) {
        return false;
    }

    /* NimBLE ble_addr_t stores BLE address bytes little-endian (LSB at val[0], MSB at val[5]). */
    out_addr->type = BLE_ADDR_RANDOM;
    out_addr->val[5] = (uint8_t)(pubkey[0] | 0xC0U);
    out_addr->val[4] = pubkey[1];
    out_addr->val[3] = pubkey[2];
    out_addr->val[2] = pubkey[3];
    out_addr->val[1] = pubkey[4];
    out_addr->val[0] = pubkey[5];
    return true;
}

size_t apple_findmy_build_adv(const uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN],
                              uint8_t status_byte,
                              uint8_t adv[APPLE_FINDMY_ADV_LEN])
{
    if (!pubkey || !adv) {
        return 0;
    }

    adv[0] = 0x1EU;                         /* Length = 30 */
    adv[1] = 0xFFU;                         /* AD Type: Manufacturer Specific Data */
    adv[2] = 0x4CU;                         /* Apple Inc. Company ID LSB (0x004C) */
    adv[3] = 0x00U;                         /* Apple Inc. Company ID MSB */
    adv[4] = 0x12U;                         /* Offline Finding type */
    adv[5] = 0x19U;                         /* Offline Finding length = 25 */
    adv[6] = status_byte;                   /* Status byte */
    memcpy(&adv[7], &pubkey[6], 22);        /* pubkey[6..27] (22 bytes) */
    adv[29] = (uint8_t)(pubkey[0] >> 6);    /* Top 2 bits masked in static random MAC */
    adv[30] = 0x00U;                        /* Hint */
    return APPLE_FINDMY_ADV_LEN;
}

void apple_findmy_format_mac(const uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN], char out[18])
{
    if (!out) {
        return;
    }
    if (!pubkey) {
        out[0] = '\0';
        return;
    }
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             (unsigned)((pubkey[0] | 0xC0U) & 0xFFU),
             (unsigned)(pubkey[1] & 0xFFU),
             (unsigned)(pubkey[2] & 0xFFU),
             (unsigned)(pubkey[3] & 0xFFU),
             (unsigned)(pubkey[4] & 0xFFU),
             (unsigned)(pubkey[5] & 0xFFU));
}
