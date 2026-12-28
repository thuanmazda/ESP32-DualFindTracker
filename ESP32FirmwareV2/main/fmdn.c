#include "fmdn.h"

#include <string.h>

#include "crypto_compat.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "main.h"
#include "nvs.h"
#include "secp160r1.h"

#ifndef ESP_PLATFORM
esp_err_t nvs_erase_key(nvs_handle_t handle, const char *key);
#endif

static const char *TAG = "fmdn";

#define NVS_KEY_PROV      "prov"
#define NVS_KEY_EIK       "eik"
#define NVS_KEY_ACCT_KEY  "acct_key"
#define NVS_KEY_CLOCK     "clock"
#define NVS_KEY_PAIR_DATE "pair_date"

/* Normal battery level bits (0b10 = normal). */
#define FMDN_FLAG_BATTERY_NORMAL 0x02U
#define FMDN_FLAG_UTP_ACTIVE     0x01U

static bool s_provisioned = false;
static bool s_has_account_key = false;
static bool s_clock_synced = false;
static bool s_utp_active = false;
static bool s_skip_ring_auth = false;

static uint8_t s_eik[FMDN_EIK_LEN];
static uint8_t s_account_key[FMDN_ACCOUNT_KEY_LEN];
static uint8_t s_current_eid[FMDN_EID_LEN];
static uint8_t s_current_r_hash_lsb = 0;
static uint8_t s_current_hashed_flags = 0;

static uint32_t s_clock_base_s = 0;
static int64_t s_clock_base_us = 0;
static uint32_t s_pair_date = 0;

static bool s_ringing = false;
static uint8_t s_ring_components = 0;
static uint8_t s_ring_volume = 0;
static int64_t s_ring_end_us = 0;
static fmdn_ring_state_cb_t s_ring_cb = NULL;

static void recompute_hashed_flags(void)
{
    uint8_t flags = FMDN_FLAG_BATTERY_NORMAL;
    if (s_utp_active) {
        flags |= FMDN_FLAG_UTP_ACTIVE;
    }
    s_current_hashed_flags = (uint8_t)(flags ^ s_current_r_hash_lsb);
}

void fmdn_init(void)
{
    memset(s_eik, 0, sizeof(s_eik));
    memset(s_account_key, 0, sizeof(s_account_key));
    memset(s_current_eid, 0, sizeof(s_current_eid));
    s_provisioned = false;
    s_has_account_key = false;
    s_clock_synced = false;
    s_utp_active = false;
    s_skip_ring_auth = false;
    s_current_r_hash_lsb = 0;
    s_current_hashed_flags = 0;
    s_clock_base_s = 0;
    s_clock_base_us = esp_timer_get_time();
    s_pair_date = 0;
    s_ringing = false;
    s_ring_components = 0;
    s_ring_volume = 0;
    s_ring_end_us = 0;

    if (g_fmdn_nvs == 0) {
        ESP_LOGW(TAG, "NVS handle not open during fmdn_init");
        return;
    }

    uint32_t saved_pair_date = 0;
    if (nvs_get_u32(g_fmdn_nvs, NVS_KEY_PAIR_DATE, &saved_pair_date) == ESP_OK) {
        s_pair_date = saved_pair_date;
    }

    uint8_t prov_flag = 0;
    size_t len = sizeof(s_eik);
    if (nvs_get_u8(g_fmdn_nvs, NVS_KEY_PROV, &prov_flag) == ESP_OK && prov_flag == 1 &&
        nvs_get_blob(g_fmdn_nvs, NVS_KEY_EIK, s_eik, &len) == ESP_OK && len == sizeof(s_eik)) {
        s_provisioned = true;

        size_t acct_len = sizeof(s_account_key);
        if (nvs_get_blob(g_fmdn_nvs, NVS_KEY_ACCT_KEY, s_account_key, &acct_len) == ESP_OK &&
            acct_len == sizeof(s_account_key)) {
            s_has_account_key = true;
        }

        uint32_t saved_clock = 0;
        if (nvs_get_u32(g_fmdn_nvs, NVS_KEY_CLOCK, &saved_clock) == ESP_OK) {
            s_clock_base_s = saved_clock;
            s_clock_base_us = esp_timer_get_time();
            s_clock_synced = true;
        }

        fmdn_update_eid();
        ESP_LOGI(TAG, "Loaded provisioned state (clock=%lu, pair_date=%lu, acct_key=%d)",
                 (unsigned long)s_clock_base_s, (unsigned long)s_pair_date, (int)s_has_account_key);
    } else {
        ESP_LOGI(TAG, "Device is unprovisioned");
    }
}

void fmdn_set_ring_state_cb(fmdn_ring_state_cb_t cb)
{
    s_ring_cb = cb;
}

bool fmdn_is_provisioned(void)
{
    return s_provisioned;
}

bool fmdn_has_account_key(void)
{
    return s_has_account_key;
}

const uint8_t *fmdn_get_account_key(void)
{
    return s_has_account_key ? s_account_key : NULL;
}

const uint8_t *fmdn_get_eik(void)
{
    return s_provisioned ? s_eik : NULL;
}

const uint8_t *fmdn_get_current_eid(void)
{
    return s_current_eid;
}

uint8_t fmdn_get_current_hashed_flags(void)
{
    return s_current_hashed_flags;
}

bool fmdn_is_clock_synced(void)
{
    return s_clock_synced;
}

void fmdn_set_clock_synced(bool synced)
{
    s_clock_synced = synced;
}

uint32_t fmdn_get_clock(void)
{
    int64_t elapsed_us = esp_timer_get_time() - s_clock_base_us;
    if (elapsed_us < 0) {
        elapsed_us = 0;
    }
    return s_clock_base_s + (uint32_t)(elapsed_us / 1000000LL);
}

void fmdn_set_clock(uint32_t clock_s)
{
    s_clock_base_s = clock_s;
    s_clock_base_us = esp_timer_get_time();
    s_clock_synced = true;
}

void fmdn_save_clock(void)
{
    if (g_fmdn_nvs == 0 || (!s_provisioned && !s_clock_synced)) {
        return;
    }
    uint32_t now_s = fmdn_get_clock();
    if (nvs_set_u32(g_fmdn_nvs, NVS_KEY_CLOCK, now_s) == ESP_OK) {
        nvs_commit(g_fmdn_nvs);
    }
}

uint32_t fmdn_get_pair_date(void)
{
    return s_pair_date;
}

bool fmdn_set_pair_date(uint32_t pair_date)
{
    if (g_fmdn_nvs == 0) {
        return false;
    }

    esp_err_t err;
    if (pair_date == 0) {
        err = nvs_erase_key(g_fmdn_nvs, NVS_KEY_PAIR_DATE);
        if (err != ESP_OK && err != ESP_ERR_NVS_NOT_FOUND) {
            ESP_LOGE(TAG, "Failed to erase pair_date from NVS: %s", esp_err_to_name(err));
            return false;
        }
    } else {
        err = nvs_set_u32(g_fmdn_nvs, NVS_KEY_PAIR_DATE, pair_date);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to write pair_date to NVS: %s", esp_err_to_name(err));
            return false;
        }
    }

    err = nvs_commit(g_fmdn_nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "NVS commit failed for pair_date: %s", esp_err_to_name(err));
        return false;
    }

    s_pair_date = pair_date;
    return true;
}

bool fmdn_set_provisioning(const uint8_t eik[32], const uint8_t account_key[16], uint32_t clock_s)
{
    if (!eik || g_fmdn_nvs == 0) {
        return false;
    }

    esp_err_t err = nvs_set_blob(g_fmdn_nvs, NVS_KEY_EIK, eik, FMDN_EIK_LEN);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to write EIK to NVS: %s", esp_err_to_name(err));
        return false;
    }

    if (account_key) {
        err = nvs_set_blob(g_fmdn_nvs, NVS_KEY_ACCT_KEY, account_key, FMDN_ACCOUNT_KEY_LEN);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to write account key to NVS: %s", esp_err_to_name(err));
            return false;
        }
    } else {
        nvs_erase_key(g_fmdn_nvs, NVS_KEY_ACCT_KEY);
    }

    err = nvs_set_u32(g_fmdn_nvs, NVS_KEY_CLOCK, clock_s);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to write clock to NVS: %s", esp_err_to_name(err));
        return false;
    }

    err = nvs_set_u8(g_fmdn_nvs, NVS_KEY_PROV, 1);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to write prov flag to NVS: %s", esp_err_to_name(err));
        return false;
    }

    err = nvs_commit(g_fmdn_nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "NVS commit failed: %s", esp_err_to_name(err));
        return false;
    }

    memcpy(s_eik, eik, FMDN_EIK_LEN);
    if (account_key) {
        memcpy(s_account_key, account_key, FMDN_ACCOUNT_KEY_LEN);
        s_has_account_key = true;
    } else {
        memset(s_account_key, 0, sizeof(s_account_key));
        s_has_account_key = false;
    }

    s_provisioned = true;
    s_utp_active = false;
    s_skip_ring_auth = false;
    fmdn_set_clock(clock_s);
    fmdn_update_eid();
    return true;
}

void fmdn_clear_provisioning(void)
{
    if (s_ringing) {
        fmdn_stop_ringing(FMDN_RING_STATE_STOPPED_BUTTON);
    }

    memset(s_eik, 0, sizeof(s_eik));
    memset(s_account_key, 0, sizeof(s_account_key));
    memset(s_current_eid, 0, sizeof(s_current_eid));
    s_provisioned = false;
    s_has_account_key = false;
    s_clock_synced = false;
    s_utp_active = false;
    s_skip_ring_auth = false;
    s_current_r_hash_lsb = 0;
    s_current_hashed_flags = 0;
    s_clock_base_s = 0;
    s_clock_base_us = esp_timer_get_time();
    s_pair_date = 0;

    if (g_fmdn_nvs != 0) {
        nvs_erase_key(g_fmdn_nvs, NVS_KEY_PROV);
        nvs_erase_key(g_fmdn_nvs, NVS_KEY_EIK);
        nvs_erase_key(g_fmdn_nvs, NVS_KEY_ACCT_KEY);
        nvs_erase_key(g_fmdn_nvs, NVS_KEY_CLOCK);
        nvs_erase_key(g_fmdn_nvs, NVS_KEY_PAIR_DATE);
        nvs_commit(g_fmdn_nvs);
    }
}

void fmdn_compute_eid(const uint8_t eik[32], uint32_t clock_s, uint8_t eid[20], uint8_t *r_hash_lsb)
{
    if (!eik || !eid) {
        return;
    }

    const uint32_t masked = clock_s & ~((uint32_t)FMDN_ROTATION_PERIOD_S - 1U);
    uint8_t data[32];
    memset(data, 0xFF, 11);
    data[11] = FMDN_ROTATION_EXPONENT;
    data[12] = (uint8_t)((masked >> 24) & 0xFF);
    data[13] = (uint8_t)((masked >> 16) & 0xFF);
    data[14] = (uint8_t)((masked >> 8) & 0xFF);
    data[15] = (uint8_t)(masked & 0xFF);

    memset(&data[16], 0x00, 11);
    data[27] = FMDN_ROTATION_EXPONENT;
    data[28] = data[12];
    data[29] = data[13];
    data[30] = data[14];
    data[31] = data[15];

    uint8_t r_dash[32];
    uint8_t scalar[SECP160R1_COORDINATE_LEN];
    uint8_t hash[32];
    memset(r_dash, 0, sizeof(r_dash));
    memset(scalar, 0, sizeof(scalar));
    memset(hash, 0, sizeof(hash));

    if (!crypto_aes_ecb(eik, FMDN_EIK_LEN, data, r_dash, sizeof(data), true)) {
        ESP_LOGE(TAG, "AES-256-ECB failed during EID generation");
        memset(eid, 0, FMDN_EID_LEN);
        if (r_hash_lsb) {
            *r_hash_lsb = 0;
        }
        goto cleanup;
    }

    if (!secp160r1_multiply_base_point(r_dash, scalar, eid)) {
        ESP_LOGE(TAG, "secp160r1 multiplication failed during EID generation");
        memset(eid, 0, FMDN_EID_LEN);
        if (r_hash_lsb) {
            *r_hash_lsb = 0;
        }
        goto cleanup;
    }

    if (r_hash_lsb) {
        if (crypto_sha256(scalar, sizeof(scalar), hash)) {
            *r_hash_lsb = hash[31];
        } else {
            ESP_LOGE(TAG, "SHA-256 failed during r_hash computation");
            *r_hash_lsb = 0;
        }
    }

cleanup:
    memset(data, 0, sizeof(data));
    memset(r_dash, 0, sizeof(r_dash));
    memset(scalar, 0, sizeof(scalar));
    memset(hash, 0, sizeof(hash));
}

void fmdn_derive_subkey(uint8_t suffix, uint8_t out[8])
{
    if (!out) {
        return;
    }
    if (!s_provisioned) {
        memset(out, 0, FMDN_DERIVED_KEY_LEN);
        return;
    }

    uint8_t buf[FMDN_EIK_LEN + 1];
    uint8_t hash[32];
    memcpy(buf, s_eik, FMDN_EIK_LEN);
    buf[FMDN_EIK_LEN] = suffix;

    if (crypto_sha256(buf, sizeof(buf), hash)) {
        memcpy(out, hash, FMDN_DERIVED_KEY_LEN);
    } else {
        memset(out, 0, FMDN_DERIVED_KEY_LEN);
    }

    memset(buf, 0, sizeof(buf));
    memset(hash, 0, sizeof(hash));
}

void fmdn_update_eid(void)
{
    if (!s_provisioned) {
        memset(s_current_eid, 0, sizeof(s_current_eid));
        s_current_r_hash_lsb = 0;
        s_current_hashed_flags = 0;
        return;
    }

    uint32_t clock_s = fmdn_get_clock();
    fmdn_compute_eid(s_eik, clock_s, s_current_eid, &s_current_r_hash_lsb);
    recompute_hashed_flags();
}

size_t fmdn_build_adv(uint8_t adv[31])
{
    if (!adv) {
        return 0;
    }
    memset(adv, 0, 31);
    adv[0] = 0x02;
    adv[1] = 0x01;
    adv[2] = 0x06;
    adv[3] = 0x19;
    adv[4] = 0x16;
    adv[5] = 0xAA;
    adv[6] = 0xFE;
    adv[7] = s_utp_active ? 0x41 : 0x40;
    memcpy(&adv[8], s_current_eid, FMDN_EID_LEN);
    adv[28] = s_current_hashed_flags;
    return 29;
}

bool fmdn_is_ringing(void)
{
    return s_ringing;
}

void fmdn_start_ringing(uint8_t components, uint16_t timeout_ds, uint8_t volume)
{
    if (timeout_ds == 0 || components == 0) {
        fmdn_stop_ringing(FMDN_RING_STATE_STOPPED_GATT);
        return;
    }
    if (timeout_ds > FMDN_RING_MAX_TIMEOUT_DS) {
        timeout_ds = FMDN_RING_MAX_TIMEOUT_DS;
    }

    s_ringing = true;
    s_ring_components = components;
    s_ring_volume = volume;
    s_ring_end_us = esp_timer_get_time() + ((int64_t)timeout_ds * 100000LL);

    ESP_LOGI(TAG, "Ringing started (components=0x%02x, timeout_ds=%u, volume=%u)",
             s_ring_components, (unsigned)timeout_ds, (unsigned)s_ring_volume);

    if (s_ring_cb) {
        s_ring_cb(FMDN_RING_STATE_STARTED, s_ring_components, timeout_ds);
    }
}

void fmdn_stop_ringing(uint8_t reason)
{
    if (!s_ringing) {
        return;
    }
    uint8_t components = s_ring_components;
    s_ringing = false;
    s_ring_components = 0;
    s_ring_volume = 0;
    s_ring_end_us = 0;

    ESP_LOGI(TAG, "Ringing stopped (reason=0x%02x)", reason);

    if (s_ring_cb) {
        s_ring_cb(reason, components, 0);
    }
}

uint8_t fmdn_get_ringing_components(void)
{
    return s_ringing ? s_ring_components : 0;
}

uint16_t fmdn_get_ring_remaining_ds(void)
{
    if (!s_ringing) {
        return 0;
    }
    int64_t rem_us = s_ring_end_us - esp_timer_get_time();
    if (rem_us <= 0) {
        return 0;
    }
    int64_t rem_ds = rem_us / 100000LL;
    if (rem_ds > FMDN_RING_MAX_TIMEOUT_DS) {
        rem_ds = FMDN_RING_MAX_TIMEOUT_DS;
    }
    return (uint16_t)rem_ds;
}

bool fmdn_is_tracking_protection_active(void)
{
    return s_utp_active;
}

bool fmdn_is_skip_ring_auth(void)
{
    return s_skip_ring_auth;
}

void fmdn_set_tracking_protection(bool active, bool skip_ring_auth)
{
    s_utp_active = active;
    s_skip_ring_auth = active ? skip_ring_auth : false;
    recompute_hashed_flags();
}

void fmdn_tick(void)
{
    if (s_ringing && esp_timer_get_time() >= s_ring_end_us) {
        fmdn_stop_ringing(FMDN_RING_STATE_STOPPED_TIMEOUT);
    }
}

bool fmdn_check_eid_vector(void)
{
    static const uint8_t expected_eid[FMDN_EID_LEN] = {
        0xe2, 0x21, 0x35, 0x5b, 0x8b, 0xa1, 0xd8, 0xfe, 0xa8, 0xa2,
        0x04, 0x48, 0xcb, 0x05, 0x5e, 0x7d, 0xf6, 0x32, 0xe4, 0x9f
    };
    static const uint8_t expected_r_hash_lsb = 0xf6;

    uint8_t test_eik[FMDN_EIK_LEN];
    for (size_t i = 0; i < sizeof(test_eik); ++i) {
        test_eik[i] = (uint8_t)i;
    }

    uint8_t eid[FMDN_EID_LEN];
    uint8_t r_hash_lsb = 0;
    fmdn_compute_eid(test_eik, 0x12345678U, eid, &r_hash_lsb);

    bool ok = (memcmp(eid, expected_eid, sizeof(expected_eid)) == 0) &&
              (r_hash_lsb == expected_r_hash_lsb);
    if (!ok) {
        ESP_LOGE(TAG, "SECP160r1 EID self-test FAILED (r_hash_lsb=0x%02x)", r_hash_lsb);
    } else {
        ESP_LOGI(TAG, "SECP160r1 EID self-test PASSED");
    }
    return ok;
}
