#include "main.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "driver/gpio.h"
#include "driver/ledc.h"
#include "esp_bt.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "fmdn.h"
#include "host/ble_gap.h"
#include "host/ble_hs.h"
#include "host/ble_hs_id.h"
#include "nimble/ble.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "nvs_flash.h"
#include "os/os_mbuf.h"
#include "sdkconfig.h"
#include "serial_prov.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "wifi_sntp.h"

#if defined(CONFIG_PM_ENABLE) && CONFIG_PM_ENABLE
#include "esp_pm.h"
#include "soc/rtc.h"
#endif

#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
#include "apple_findmy.h"
#endif

#ifdef CONFIG_FMDN_ENABLE_GATT
#include "fmdn_gatt.h"
#endif

#ifdef CONFIG_FMDN_ENABLE_DULT
#include "dult.h"
#endif

#ifndef CONFIG_FMDN_SNTP_TIMEOUT_S
#define CONFIG_FMDN_SNTP_TIMEOUT_S 15
#endif

#ifndef CONFIG_FMDN_APPLE_ROTATION_S
#define CONFIG_FMDN_APPLE_ROTATION_S 1024
#endif

#ifndef CONFIG_FMDN_DUAL_GOOGLE_MS
#define CONFIG_FMDN_DUAL_GOOGLE_MS 6000
#endif

#ifndef CONFIG_FMDN_DUAL_APPLE_MS
#define CONFIG_FMDN_DUAL_APPLE_MS 4000
#endif

static const char *TAG = "fmdn_main";

#define UI_ACTIVE_TICK_MS          50U
#define UI_MAX_IDLE_SLEEP_MS       10000U
#define UI_MIN_TICK_MS             20U
#define CLOCK_SAVE_INTERVAL_US     (600LL * 1000000LL)
#define UTP_ADDR_HOLD_S            86400U
#define EID_ROTATION_MAX_JITTER_S  204U
#define BTN_DEBOUNCE_MS            30LL
#define BTN_HOLD_WARN_MS           10000LL
#define BTN_HOLD_RESET_MS          13000LL
#define ADV_INSTANCE_GOOGLE        0
#define ADV_INSTANCE_APPLE         1

#define BUZZER_LEDC_TIMER          LEDC_TIMER_0
#define BUZZER_LEDC_MODE           LEDC_LOW_SPEED_MODE
#define BUZZER_LEDC_CHANNEL        LEDC_CHANNEL_0
#define BUZZER_FREQ_HZ             2730U
#define BUZZER_DUTY_ON             128U /* 50% of 8-bit resolution */

nvs_handle_t g_fmdn_nvs = 0;

static bool s_crypto_ok = false;
static bool s_ble_synced = false;
static bool s_adv_paused = false;
static bool s_adv_addr_valid = false;
static ble_addr_t s_adv_addr;
static uint32_t s_addr_rot_s = 0;
static uint32_t s_last_window = 0;
static uint32_t s_next_rot_clock_s = 0;
static bool s_rotation_scheduled = false;
static bool s_utp_prev = false;

static int s_active_conns = 0;

#if !(defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV)
typedef enum {
    LEGACY_SLOT_GOOGLE = 0,
    LEGACY_SLOT_APPLE  = 1,
} legacy_slot_t;

static legacy_slot_t s_legacy_slot = LEGACY_SLOT_GOOGLE;
static int64_t s_legacy_slot_end_us = 0;
#endif

static int64_t s_last_clock_save_us = 0;
static bool s_reset_pending = false;
static int64_t s_reset_at_us = 0;

static bool s_btn_pressed = false;
static int64_t s_btn_press_start_us = 0;
static bool s_reset_warning = false;
#if CONFIG_FMDN_BUZZER_GPIO >= 0
static bool s_buzzer_on = false;
#endif

#if defined(CONFIG_PM_ENABLE) && CONFIG_PM_ENABLE && !defined(CONFIG_IDF_TARGET_ESP32)
static esp_pm_lock_handle_t s_active_pm_lock = NULL;
static bool s_active_pm_held = false;
#endif

static struct ble_npl_callout s_ui_callout;
static struct ble_npl_event s_btn_irq_event;
static struct ble_npl_event s_prov_wake_event;
static bool s_host_events_ready = false;

static bool is_apple_active(void)
{
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
    return apple_findmy_is_enabled();
#else
    return false;
#endif
}

static esp_power_level_t dbm_to_esp_pwr_lvl(int dbm)
{
    if (dbm <= -12) return ESP_PWR_LVL_N12;
    if (dbm <= -9)  return ESP_PWR_LVL_N9;
    if (dbm <= -6)  return ESP_PWR_LVL_N6;
    if (dbm <= -3)  return ESP_PWR_LVL_N3;
    if (dbm <= 0)   return ESP_PWR_LVL_N0;
    if (dbm <= 3)   return ESP_PWR_LVL_P3;
    if (dbm <= 6)   return ESP_PWR_LVL_P6;
    return ESP_PWR_LVL_P9;
}

static uint32_t adv_interval_units(void)
{
    uint32_t units = ((uint32_t)CONFIG_FMDN_ADV_INTERVAL_MS * 1000U) / 625U;
    if (units < 0x20U) units = 0x20U;
    if (units > 0x4000U) units = 0x4000U;
    return units;
}

static void schedule_next_rotation(uint32_t clock_s)
{
    uint32_t window = clock_s / FMDN_ROTATION_PERIOD_S;
    uint32_t jitter_s = 1U + (esp_random() % EID_ROTATION_MAX_JITTER_S);
    s_last_window = window;
    s_next_rot_clock_s = (window + 1U) * FMDN_ROTATION_PERIOD_S + jitter_s;
    s_rotation_scheduled = true;
}

static bool should_rotate_addr(bool force_rotate)
{
    if (!s_adv_addr_valid) {
        return true;
    }
    if (fmdn_is_tracking_protection_active()) {
        uint32_t now_s = fmdn_get_clock();
        return ((now_s - s_addr_rot_s) >= UTP_ADDR_HOLD_S);
    }
    return force_rotate;
}

static void rotate_random_addr(void)
{
    int rc = ble_hs_id_gen_rnd(1, &s_adv_addr);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_hs_id_gen_rnd failed: %d", rc);
        return;
    }
    s_adv_addr_valid = true;
    s_addr_rot_s = fmdn_get_clock();
}

static size_t build_unprov_adv(uint8_t adv[31])
{
    const char *name = CONFIG_FMDN_MODEL_NAME;
    size_t name_len = strlen(name);
    if (name_len > 26) {
        name_len = 26;
    }
    adv[0] = 0x02;
    adv[1] = 0x01;
    adv[2] = 0x06;
    adv[3] = (uint8_t)(name_len + 1);
    adv[4] = 0x09; /* Complete Local Name */
    memcpy(&adv[5], name, name_len);
    return 5 + name_len;
}

static int ble_gap_event_cb(struct ble_gap_event *event, void *arg);

#if defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV

static void apply_google_ext_adv(bool force_rotate_addr)
{
    (void)ble_gap_ext_adv_stop(ADV_INSTANCE_GOOGLE);

    if (s_adv_paused || s_reset_pending || !s_ble_synced || !s_crypto_ok) {
        return;
    }

    const bool google_on = fmdn_is_provisioned();
    const bool apple_on = is_apple_active();
    if (!google_on && apple_on) {
        /* Apple-only mode: keep Instance 0 quiet. */
        return;
    }

    uint8_t adv_data[31];
    size_t adv_len = google_on ? fmdn_build_adv(adv_data) : build_unprov_adv(adv_data);

    const uint8_t rsp_data[3] = {
        0x02,
        0x0A, /* TX Power Level */
        (uint8_t)(int8_t)CONFIG_FMDN_CALIBRATED_TX_POWER
    };

    if (should_rotate_addr(force_rotate_addr)) {
        rotate_random_addr();
    }

    const uint32_t itvl = adv_interval_units();
    struct ble_gap_ext_adv_params params;
    memset(&params, 0, sizeof(params));
    params.connectable = 1;
    params.scannable = 1;
    params.legacy_pdu = 1;
    params.itvl_min = itvl;
    params.itvl_max = itvl;
    params.channel_map = 0x07;
    params.own_addr_type = BLE_OWN_ADDR_RANDOM;
    params.primary_phy = BLE_HCI_LE_PHY_1M;
    params.secondary_phy = BLE_HCI_LE_PHY_1M;
    params.tx_power = (int8_t)CONFIG_FMDN_TX_POWER_DBM;

    int rc = ble_gap_ext_adv_configure(ADV_INSTANCE_GOOGLE, &params, NULL, ble_gap_event_cb, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "google ext_adv_configure failed: %d", rc);
        return;
    }

    if (s_adv_addr_valid) {
        rc = ble_gap_ext_adv_set_addr(ADV_INSTANCE_GOOGLE, &s_adv_addr);
        if (rc != 0) {
            ESP_LOGE(TAG, "google ext_adv_set_addr failed: %d", rc);
            return;
        }
    }

    struct os_mbuf *adv_mbuf = os_msys_get_pkthdr((uint16_t)adv_len, 0);
    if (!adv_mbuf) {
        ESP_LOGE(TAG, "Failed to allocate google adv mbuf");
        return;
    }
    if (os_mbuf_append(adv_mbuf, adv_data, (uint16_t)adv_len) != 0) {
        os_mbuf_free_chain(adv_mbuf);
        return;
    }
    rc = ble_gap_ext_adv_set_data(ADV_INSTANCE_GOOGLE, adv_mbuf);
    if (rc != 0) {
        ESP_LOGE(TAG, "google ext_adv_set_data failed: %d", rc);
        return;
    }

    struct os_mbuf *rsp_mbuf = os_msys_get_pkthdr(sizeof(rsp_data), 0);
    if (rsp_mbuf) {
        if (os_mbuf_append(rsp_mbuf, rsp_data, sizeof(rsp_data)) == 0) {
            (void)ble_gap_ext_adv_rsp_set_data(ADV_INSTANCE_GOOGLE, rsp_mbuf);
        } else {
            os_mbuf_free_chain(rsp_mbuf);
        }
    }

    rc = ble_gap_ext_adv_start(ADV_INSTANCE_GOOGLE, 0, 0);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        ESP_LOGE(TAG, "google ext_adv_start failed: %d", rc);
    }
}

static void apply_apple_ext_adv(void)
{
    (void)ble_gap_ext_adv_stop(ADV_INSTANCE_APPLE);

#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
    if (s_adv_paused || s_reset_pending || !s_ble_synced || !apple_findmy_is_enabled()) {
        return;
    }

    uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN];
    if (!apple_findmy_get_current_pubkey(pubkey)) {
        return;
    }

    ble_addr_t apple_addr;
    if (!apple_findmy_build_addr(pubkey, &apple_addr)) {
        return;
    }

    uint8_t apple_adv[APPLE_FINDMY_ADV_LEN];
    size_t apple_len = apple_findmy_build_adv(pubkey, 0x00, apple_adv);
    if (apple_len == 0) {
        return;
    }

    const uint32_t itvl = adv_interval_units();
    struct ble_gap_ext_adv_params params;
    memset(&params, 0, sizeof(params));
    params.connectable = 0;
    params.scannable = 0;
    params.legacy_pdu = 1;
    params.itvl_min = itvl;
    params.itvl_max = itvl;
    params.channel_map = 0x07;
    params.own_addr_type = BLE_OWN_ADDR_RANDOM;
    params.primary_phy = BLE_HCI_LE_PHY_1M;
    params.secondary_phy = BLE_HCI_LE_PHY_1M;
    params.tx_power = (int8_t)CONFIG_FMDN_TX_POWER_DBM;

    int rc = ble_gap_ext_adv_configure(ADV_INSTANCE_APPLE, &params, NULL, ble_gap_event_cb, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "apple ext_adv_configure failed: %d", rc);
        return;
    }

    rc = ble_gap_ext_adv_set_addr(ADV_INSTANCE_APPLE, &apple_addr);
    if (rc != 0) {
        ESP_LOGE(TAG, "apple ext_adv_set_addr failed: %d", rc);
        return;
    }

    struct os_mbuf *adv_mbuf = os_msys_get_pkthdr((uint16_t)apple_len, 0);
    if (!adv_mbuf) {
        ESP_LOGE(TAG, "Failed to allocate apple adv mbuf");
        return;
    }
    if (os_mbuf_append(adv_mbuf, apple_adv, (uint16_t)apple_len) != 0) {
        os_mbuf_free_chain(adv_mbuf);
        return;
    }

    rc = ble_gap_ext_adv_set_data(ADV_INSTANCE_APPLE, adv_mbuf);
    if (rc != 0) {
        ESP_LOGE(TAG, "apple ext_adv_set_data failed: %d", rc);
        return;
    }

    rc = ble_gap_ext_adv_start(ADV_INSTANCE_APPLE, 0, 0);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        ESP_LOGE(TAG, "apple ext_adv_start failed: %d", rc);
    }
#endif
}

static void apply_advertising(bool force_rotate_addr)
{
    apply_google_ext_adv(force_rotate_addr);
    apply_apple_ext_adv();
}

#else /* BLE 4.2 Legacy Advertising (ESP32 Classic) */

static void apply_legacy_google_adv(bool force_rotate_addr)
{
    uint8_t adv_data[31];
    size_t adv_len = fmdn_is_provisioned() ? fmdn_build_adv(adv_data) : build_unprov_adv(adv_data);

    const uint8_t rsp_data[3] = {
        0x02,
        0x0A, /* TX Power Level */
        (uint8_t)(int8_t)CONFIG_FMDN_CALIBRATED_TX_POWER
    };

    if (should_rotate_addr(force_rotate_addr)) {
        rotate_random_addr();
    }
    if (s_adv_addr_valid && s_active_conns == 0) {
        int arc = ble_hs_id_set_rnd(s_adv_addr.val);
        if (arc != 0) {
            ESP_LOGE(TAG, "ble_hs_id_set_rnd (google) failed: %d", arc);
            return;
        }
    }

    int rc = ble_gap_adv_set_data(adv_data, (int)adv_len);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_gap_adv_set_data (google) failed: %d", rc);
        return;
    }
    (void)ble_gap_adv_rsp_set_data(rsp_data, (int)sizeof(rsp_data));

    const uint32_t itvl = adv_interval_units();
    struct ble_gap_adv_params adv_params;
    memset(&adv_params, 0, sizeof(adv_params));
    adv_params.conn_mode = BLE_GAP_CONN_MODE_UND;
    adv_params.disc_mode = BLE_GAP_DISC_MODE_GEN;
    adv_params.itvl_min = (uint16_t)itvl;
    adv_params.itvl_max = (uint16_t)itvl;

    rc = ble_gap_adv_start(BLE_OWN_ADDR_RANDOM, NULL, BLE_HS_FOREVER,
                           &adv_params, ble_gap_event_cb, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        ESP_LOGE(TAG, "ble_gap_adv_start (google) failed: %d", rc);
    }
}

#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
static void apply_legacy_apple_adv(void)
{
    uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN];
    if (!apple_findmy_get_current_pubkey(pubkey)) {
        return;
    }

    ble_addr_t apple_addr;
    if (!apple_findmy_build_addr(pubkey, &apple_addr)) {
        return;
    }

    uint8_t apple_adv[APPLE_FINDMY_ADV_LEN];
    size_t apple_len = apple_findmy_build_adv(pubkey, 0x00, apple_adv);
    if (apple_len == 0) {
        return;
    }

    int arc = ble_hs_id_set_rnd(apple_addr.val);
    if (arc != 0) {
        ESP_LOGE(TAG, "ble_hs_id_set_rnd (apple) failed: %d", arc);
        return;
    }

    int rc = ble_gap_adv_set_data(apple_adv, (int)apple_len);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_gap_adv_set_data (apple) failed: %d", rc);
        return;
    }

    const uint32_t itvl = adv_interval_units();
    struct ble_gap_adv_params adv_params;
    memset(&adv_params, 0, sizeof(adv_params));
    adv_params.conn_mode = BLE_GAP_CONN_MODE_NON;
    adv_params.disc_mode = BLE_GAP_DISC_MODE_NON;
    adv_params.itvl_min = (uint16_t)itvl;
    adv_params.itvl_max = (uint16_t)itvl;

    rc = ble_gap_adv_start(BLE_OWN_ADDR_RANDOM, NULL, BLE_HS_FOREVER,
                           &adv_params, ble_gap_event_cb, NULL);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        ESP_LOGE(TAG, "ble_gap_adv_start (apple) failed: %d", rc);
    }
}
#endif

static void apply_advertising(bool force_rotate_addr)
{
    (void)ble_gap_adv_stop();

    if (s_adv_paused || s_reset_pending || !s_ble_synced) {
        return;
    }

    const bool google_on = fmdn_is_provisioned() && s_crypto_ok;
    const bool apple_on = is_apple_active();
    const int64_t now_us = esp_timer_get_time();

    if (s_active_conns > 0) {
        s_legacy_slot = LEGACY_SLOT_GOOGLE;
        s_legacy_slot_end_us = 0;
        if (s_crypto_ok) {
            apply_legacy_google_adv(force_rotate_addr);
        }
        return;
    }

    if (google_on && apple_on) {
        if (s_legacy_slot == LEGACY_SLOT_APPLE) {
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
            apply_legacy_apple_adv();
            s_legacy_slot_end_us = now_us + ((int64_t)CONFIG_FMDN_DUAL_APPLE_MS * 1000LL);
#endif
        } else {
            apply_legacy_google_adv(force_rotate_addr);
            s_legacy_slot_end_us = now_us + ((int64_t)CONFIG_FMDN_DUAL_GOOGLE_MS * 1000LL);
        }
        return;
    }

    s_legacy_slot_end_us = 0;
    if (!google_on && apple_on) {
        s_legacy_slot = LEGACY_SLOT_APPLE;
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
        apply_legacy_apple_adv();
#endif
        return;
    }

    s_legacy_slot = LEGACY_SLOT_GOOGLE;
    if (s_crypto_ok) {
        apply_legacy_google_adv(force_rotate_addr);
    }
}

#endif /* CONFIG_BT_NIMBLE_EXT_ADV */

static int ble_gap_event_cb(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        ESP_LOGI(TAG, "BLE connect status=%d handle=%u",
                 event->connect.status, (unsigned)event->connect.conn_handle);
        if (event->connect.status == 0) {
            s_active_conns++;
        } else if (!s_adv_paused) {
#if defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV
            apply_google_ext_adv(false);
#else
            apply_advertising(false);
#endif
        }
        break;

    case BLE_GAP_EVENT_DISCONNECT:
        ESP_LOGI(TAG, "BLE disconnect handle=%u reason=%d",
                 (unsigned)event->disconnect.conn.conn_handle,
                 event->disconnect.reason);
        if (s_active_conns > 0) {
            s_active_conns--;
        }
#ifdef CONFIG_FMDN_ENABLE_GATT
        fmdn_gatt_handle_disconnect(event->disconnect.conn.conn_handle);
#endif
#ifdef CONFIG_FMDN_ENABLE_DULT
        dult_handle_disconnect(event->disconnect.conn.conn_handle);
#endif
        if (!s_adv_paused) {
#if defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV
            apply_google_ext_adv(false);
#else
            apply_advertising(false);
#endif
        }
        break;

    case BLE_GAP_EVENT_ADV_COMPLETE:
        if (!s_adv_paused) {
#if defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV
            if (event->adv_complete.instance == ADV_INSTANCE_APPLE) {
                apply_apple_ext_adv();
            } else {
                apply_google_ext_adv(false);
            }
#else
            apply_advertising(false);
#endif
        }
        break;

    default:
        break;
    }
    return 0;
}

static void on_reset(int reason)
{
    ESP_LOGW(TAG, "NimBLE host reset: reason=%d", reason);
    s_ble_synced = false;
    s_active_conns = 0;
}

static void on_sync(void)
{
    s_ble_synced = true;
    esp_power_level_t lvl = dbm_to_esp_pwr_lvl(CONFIG_FMDN_TX_POWER_DBM);
    (void)esp_ble_tx_power_set(ESP_BLE_PWR_TYPE_DEFAULT, lvl);
    (void)esp_ble_tx_power_set(ESP_BLE_PWR_TYPE_ADV, lvl);

    if (!s_crypto_ok && !is_apple_active()) {
        ESP_LOGE(TAG, "Crypto self-test failed; advertising halted");
        return;
    }

    const uint32_t clock_s = fmdn_get_clock();
    if (s_crypto_ok && fmdn_is_provisioned()) {
        fmdn_update_eid();
        schedule_next_rotation(clock_s);
    }
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
    if (apple_findmy_is_enabled() && apple_findmy_key_count() > 1) {
        (void)apple_findmy_select_key_for_clock(clock_s, CONFIG_FMDN_APPLE_ROTATION_S);
    }
#endif

    apply_advertising(true);
    ESP_LOGI(TAG, "BLE synced (google=%d, apple=%d, ext_adv=%d, itvl=%dms)",
             (int)fmdn_is_provisioned(),
             (int)is_apple_active(),
#if defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV
             1,
#else
             0,
#endif
             CONFIG_FMDN_ADV_INTERVAL_MS);
}

static void set_led(bool on)
{
#if CONFIG_FMDN_LED_GPIO >= 0
    int level = on ? 1 : 0;
#if defined(CONFIG_FMDN_LED_ACTIVE_LOW) && CONFIG_FMDN_LED_ACTIVE_LOW
    level = on ? 0 : 1;
#endif
    gpio_set_level((gpio_num_t)CONFIG_FMDN_LED_GPIO, level);
#else
    (void)on;
#endif
}

static void set_buzzer(bool on)
{
#if CONFIG_FMDN_BUZZER_GPIO >= 0
    if (on == s_buzzer_on) {
        return;
    }
    s_buzzer_on = on;
    ledc_set_duty(BUZZER_LEDC_MODE, BUZZER_LEDC_CHANNEL, on ? BUZZER_DUTY_ON : 0);
    ledc_update_duty(BUZZER_LEDC_MODE, BUZZER_LEDC_CHANNEL);
#else
    (void)on;
#endif
}

static void set_active_pm_lock(bool hold)
{
#if defined(CONFIG_PM_ENABLE) && CONFIG_PM_ENABLE && !defined(CONFIG_IDF_TARGET_ESP32)
    if (!s_active_pm_lock || hold == s_active_pm_held) {
        return;
    }
    if (hold) {
        if (esp_pm_lock_acquire(s_active_pm_lock) == ESP_OK) {
            s_active_pm_held = true;
        }
    } else {
        if (esp_pm_lock_release(s_active_pm_lock) == ESP_OK) {
            s_active_pm_held = false;
        }
    }
#else
    (void)hold;
#endif
}

static void configure_power_management(void)
{
#if defined(CONFIG_PM_ENABLE) && CONFIG_PM_ENABLE
    int xtal_mhz = (int)rtc_clk_xtal_freq_get();
    if (xtal_mhz <= 0) {
#if defined(CONFIG_IDF_TARGET_ESP32H2)
        xtal_mhz = 32;
#elif defined(CONFIG_IDF_TARGET_ESP32C2)
        xtal_mhz = 26;
#else
        xtal_mhz = 40;
#endif
    }
    int max_mhz = CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ;
    if (xtal_mhz > max_mhz) {
        xtal_mhz = max_mhz;
    }

    esp_pm_config_t pm_cfg = {
        .max_freq_mhz = max_mhz,
        .min_freq_mhz = xtal_mhz,
#if defined(CONFIG_IDF_TARGET_ESP32)
        /* ESP32 Classic without external 32.768 kHz crystal uses modem sleep + DFS + tickless idle. */
        .light_sleep_enable = false,
#else
        .light_sleep_enable = true,
#endif
    };

    esp_err_t err = esp_pm_configure(&pm_cfg);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "esp_pm_configure failed: %s", esp_err_to_name(err));
    } else {
        ESP_LOGI(TAG, "Power management enabled: max=%dMHz min=%dMHz light_sleep=%d",
                 pm_cfg.max_freq_mhz, pm_cfg.min_freq_mhz, (int)pm_cfg.light_sleep_enable);
    }

#if !defined(CONFIG_IDF_TARGET_ESP32)
    (void)esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP, 0, "fmdn_active", &s_active_pm_lock);
#endif
#endif
}

static void hw_init(void)
{
#if CONFIG_FMDN_LED_GPIO >= 0
    gpio_config_t led_cfg = {
        .pin_bit_mask = (1ULL << CONFIG_FMDN_LED_GPIO),
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&led_cfg);
    set_led(false);
#endif

#if CONFIG_FMDN_BUTTON_GPIO >= 0
    gpio_config_t btn_cfg = {
        .pin_bit_mask = (1ULL << CONFIG_FMDN_BUTTON_GPIO),
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_ANYEDGE,
    };
    gpio_config(&btn_cfg);
#endif

#if CONFIG_FMDN_BUZZER_GPIO >= 0
    ledc_timer_config_t timer_cfg = {
        .speed_mode = BUZZER_LEDC_MODE,
        .duty_resolution = LEDC_TIMER_8_BIT,
        .timer_num = BUZZER_LEDC_TIMER,
        .freq_hz = BUZZER_FREQ_HZ,
        .clk_cfg = LEDC_AUTO_CLK,
    };
    ledc_timer_config(&timer_cfg);

    ledc_channel_config_t ch_cfg = {
        .gpio_num = CONFIG_FMDN_BUZZER_GPIO,
        .speed_mode = BUZZER_LEDC_MODE,
        .channel = BUZZER_LEDC_CHANNEL,
        .intr_type = LEDC_INTR_DISABLE,
        .timer_sel = BUZZER_LEDC_TIMER,
        .duty = 0,
        .hpoint = 0,
    };
    ledc_channel_config(&ch_cfg);
#endif
}

#if CONFIG_FMDN_BUTTON_GPIO >= 0
static void button_isr_handler(void *arg)
{
    (void)arg;
    if (s_host_events_ready) {
        ble_npl_eventq_put(nimble_port_get_dflt_eventq(), &s_btn_irq_event);
    }
}

static void hw_init_button_isr(void)
{
    esp_err_t err = gpio_install_isr_service(0);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGW(TAG, "gpio_install_isr_service failed: %s", esp_err_to_name(err));
        return;
    }
    err = gpio_isr_handler_add((gpio_num_t)CONFIG_FMDN_BUTTON_GPIO, button_isr_handler, NULL);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "gpio_isr_handler_add failed: %s", esp_err_to_name(err));
    }
}
#endif

static void perform_factory_reset(void)
{
    ESP_LOGW(TAG, "Performing factory reset...");
    fmdn_clear_provisioning();
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
    apple_findmy_clear_keys();
#endif
    wifi_sntp_clear_credentials();
    set_buzzer(false);
    set_led(false);
    esp_restart();
}

static void poll_button(int64_t now_us)
{
#if CONFIG_FMDN_BUTTON_GPIO >= 0
    bool pressed = (gpio_get_level((gpio_num_t)CONFIG_FMDN_BUTTON_GPIO) == 0);
    if (pressed) {
        if (!s_btn_pressed) {
            s_btn_pressed = true;
            s_btn_press_start_us = now_us;
            s_reset_warning = false;
        } else {
            int64_t held_ms = (now_us - s_btn_press_start_us) / 1000LL;
            if (held_ms >= BTN_HOLD_RESET_MS) {
                perform_factory_reset();
                return;
            }
            if (held_ms >= BTN_HOLD_WARN_MS) {
                s_reset_warning = true;
            }
        }
    } else if (s_btn_pressed) {
        int64_t held_ms = (now_us - s_btn_press_start_us) / 1000LL;
        if (held_ms >= BTN_DEBOUNCE_MS && held_ms < BTN_HOLD_WARN_MS) {
            fmdn_stop_ringing(FMDN_RING_STATE_STOPPED_BUTTON);
#ifdef CONFIG_FMDN_ENABLE_DULT
            dult_stop_sound_by_button();
#endif
        }
        s_btn_pressed = false;
        s_btn_press_start_us = 0;
        s_reset_warning = false;
    }
#else
    (void)now_us;
#endif
}

static uint32_t update_led_and_buzzer(int64_t now_us, bool *out_active_mode)
{
    bool ringing = fmdn_is_ringing();
#ifdef CONFIG_FMDN_ENABLE_DULT
    if (dult_is_sounding()) {
        ringing = true;
    }
#endif

    const uint32_t now_ms = (uint32_t)(now_us / 1000LL);
    *out_active_mode = (s_reset_warning || ringing || s_btn_pressed || s_reset_pending);

    if (s_reset_warning) {
        set_led(((now_ms / 100U) & 1U) != 0U);
        set_buzzer(false);
        return UI_ACTIVE_TICK_MS;
    }

    if (ringing) {
        uint32_t phase_ms = now_ms % 1000U;
        bool on = (phase_ms < 100U) || (phase_ms >= 200U && phase_ms < 300U);
        set_led(on);
        set_buzzer(on);
        return UI_ACTIVE_TICK_MS;
    }

    set_buzzer(false);

#if (CONFIG_FMDN_LED_GPIO >= 0) && defined(CONFIG_FMDN_LED_HEARTBEAT) && CONFIG_FMDN_LED_HEARTBEAT
    if (fmdn_is_provisioned() || is_apple_active()) {
        uint32_t phase_ms = now_ms % 3000U;
        if (phase_ms < 50U) {
            set_led(true);
            return 50U - phase_ms;
        }
        if (phase_ms < 150U) {
            set_led(false);
            return 150U - phase_ms;
        }
        if (phase_ms < 200U) {
            set_led(true);
            return 200U - phase_ms;
        }
        set_led(false);
        return 3000U - phase_ms;
    } else {
        uint32_t phase_ms = now_ms % 1000U;
        if (phase_ms < 500U) {
            set_led(true);
            return 500U - phase_ms;
        }
        set_led(false);
        return 1000U - phase_ms;
    }
#else
    set_led(false);
    return UI_MAX_IDLE_SLEEP_MS;
#endif
}

static uint32_t clamp_delay_ms(uint32_t current_ms, int64_t remaining_us)
{
    if (remaining_us <= 0) {
        return UI_MIN_TICK_MS;
    }
    int64_t rem_ms = (remaining_us + 999LL) / 1000LL;
    if (rem_ms < (int64_t)UI_MIN_TICK_MS) {
        rem_ms = UI_MIN_TICK_MS;
    }
    if (rem_ms < (int64_t)current_ms) {
        return (uint32_t)rem_ms;
    }
    return current_ms;
}

static void ui_tick_step(void)
{
    const int64_t now_us = esp_timer_get_time();

    if (s_reset_pending && now_us >= s_reset_at_us) {
        perform_factory_reset();
        return;
    }

    serial_prov_poll();
    fmdn_tick();
#ifdef CONFIG_FMDN_ENABLE_DULT
    dult_tick();
#endif
    poll_button(now_us);

    bool active_mode = false;
    uint32_t next_ms = update_led_and_buzzer(now_us, &active_mode);
    set_active_pm_lock(active_mode);

    if (active_mode && next_ms > UI_ACTIVE_TICK_MS) {
        next_ms = UI_ACTIVE_TICK_MS;
    }

    const uint32_t clock_s = fmdn_get_clock();

    if (s_ble_synced && !s_adv_paused && s_crypto_ok && fmdn_is_provisioned()) {
        uint32_t window_start = s_last_window * FMDN_ROTATION_PERIOD_S;
        if (!s_rotation_scheduled || clock_s >= s_next_rot_clock_s || clock_s < window_start) {
            fmdn_update_eid();
            schedule_next_rotation(clock_s);
#if defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV
            apply_google_ext_adv(true);
#else
            apply_advertising(true);
#endif
            ESP_LOGI(TAG, "Rotated EID at clock=%lu (next=%lu, utp=%d)",
                     (unsigned long)clock_s,
                     (unsigned long)s_next_rot_clock_s,
                     (int)fmdn_is_tracking_protection_active());
        } else {
            int64_t rot_rem_us = (int64_t)(s_next_rot_clock_s - clock_s) * 1000000LL;
            next_ms = clamp_delay_ms(next_ms, rot_rem_us);
        }
    }

#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
    if (s_ble_synced && !s_adv_paused && apple_findmy_is_enabled() && apple_findmy_key_count() > 1) {
        if (apple_findmy_select_key_for_clock(clock_s, CONFIG_FMDN_APPLE_ROTATION_S)) {
#if defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV
            apply_apple_ext_adv();
#else
            apply_advertising(false);
#endif
            ESP_LOGI(TAG, "Rotated Apple Find My key idx=%u at clock=%lu",
                     (unsigned)apple_findmy_current_index(), (unsigned long)clock_s);
        }
        uint32_t period = (uint32_t)CONFIG_FMDN_APPLE_ROTATION_S;
        uint32_t rem_s = period - (clock_s % period);
        next_ms = clamp_delay_ms(next_ms, (int64_t)rem_s * 1000000LL);
    }
#endif

#if !(defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV)
    if (s_ble_synced && !s_adv_paused && s_active_conns == 0 &&
        s_crypto_ok && fmdn_is_provisioned() && is_apple_active()) {
        if (s_legacy_slot_end_us == 0 || now_us >= s_legacy_slot_end_us) {
            s_legacy_slot = (s_legacy_slot == LEGACY_SLOT_GOOGLE)
                                ? LEGACY_SLOT_APPLE
                                : LEGACY_SLOT_GOOGLE;
            apply_advertising(false);
        }
        if (s_legacy_slot_end_us > now_us) {
            next_ms = clamp_delay_ms(next_ms, s_legacy_slot_end_us - now_us);
        }
    }
#endif

    if ((now_us - s_last_clock_save_us) >= CLOCK_SAVE_INTERVAL_US) {
        s_last_clock_save_us = now_us;
        fmdn_save_clock();
    } else {
        next_ms = clamp_delay_ms(next_ms, CLOCK_SAVE_INTERVAL_US - (now_us - s_last_clock_save_us));
    }

    if (s_reset_pending) {
        next_ms = clamp_delay_ms(next_ms, s_reset_at_us - now_us);
    }

    if (next_ms < UI_MIN_TICK_MS) {
        next_ms = UI_MIN_TICK_MS;
    } else if (next_ms > UI_MAX_IDLE_SLEEP_MS) {
        next_ms = UI_MAX_IDLE_SLEEP_MS;
    }

    ble_npl_callout_reset(&s_ui_callout, ble_npl_time_ms_to_ticks32(next_ms));
}

static void ui_tick_cb(struct ble_npl_event *ev)
{
    (void)ev;
    ui_tick_step();
}

void tag_update_advertising(void)
{
    const uint32_t clock_s = fmdn_get_clock();
    if (s_crypto_ok && fmdn_is_provisioned()) {
        fmdn_update_eid();
        schedule_next_rotation(clock_s);
    }
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
    if (apple_findmy_is_enabled() && apple_findmy_key_count() > 1) {
        (void)apple_findmy_select_key_for_clock(clock_s, CONFIG_FMDN_APPLE_ROTATION_S);
    }
#endif
    apply_advertising(true);
}

void tag_handle_utp_changed(void)
{
    bool utp_now = fmdn_is_tracking_protection_active();
    bool rotate = (!utp_now && s_utp_prev);
    s_utp_prev = utp_now;
#if defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV
    apply_google_ext_adv(rotate);
#else
    apply_advertising(rotate);
#endif
}

void tag_schedule_factory_reset(uint32_t delay_ms)
{
    s_reset_pending = true;
    s_reset_at_us = esp_timer_get_time() + ((int64_t)delay_ms * 1000LL);
}

void tag_get_base_mac(uint8_t mac[6])
{
    if (!mac) {
        return;
    }
    if (esp_read_mac(mac, ESP_MAC_BT) != ESP_OK) {
        memset(mac, 0, 6);
    }
}

void tag_wake_host(void)
{
    if (s_host_events_ready) {
        ble_npl_eventq_put(nimble_port_get_dflt_eventq(), &s_prov_wake_event);
    }
}

void tag_pause_advertising(void)
{
    s_adv_paused = true;
    if (!s_ble_synced) {
        return;
    }
#if defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV
    (void)ble_gap_ext_adv_stop(ADV_INSTANCE_GOOGLE);
    (void)ble_gap_ext_adv_stop(ADV_INSTANCE_APPLE);
#else
    (void)ble_gap_adv_stop();
#endif
}

void tag_resume_advertising(void)
{
    s_adv_paused = false;
    tag_update_advertising();
}

static void ble_host_task(void *param)
{
    (void)param;
    ESP_LOGI(TAG, "NimBLE host task started");
    nimble_port_run();
    nimble_port_freertos_deinit();
}

void app_main(void)
{
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    ret = nvs_open("fmdn", NVS_READWRITE, &g_fmdn_nvs);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "nvs_open failed: %s", esp_err_to_name(ret));
        g_fmdn_nvs = 0;
    }

    configure_power_management();
    hw_init();
    fmdn_init();
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
    apple_findmy_init();
#endif
    wifi_sntp_init();
    s_utp_prev = fmdn_is_tracking_protection_active();
    s_crypto_ok = fmdn_check_eid_vector();

    /* Boot-time Wi-Fi SNTP sync runs BEFORE nimble_port_init() to avoid BT/Wi-Fi RAM contention. */
    if (fmdn_is_provisioned() && fmdn_get_pair_date() > 0 && wifi_sntp_has_credentials()) {
        uint32_t unix_s = 0;
        if (wifi_sntp_sync_once(CONFIG_FMDN_SNTP_TIMEOUT_S, &unix_s)) {
            uint32_t pair_date = fmdn_get_pair_date();
            if (unix_s >= pair_date) {
                uint32_t clock_s = unix_s - pair_date;
                fmdn_set_clock(clock_s);
                fmdn_save_clock();
                fmdn_update_eid();
                ESP_LOGI(TAG, "Boot SNTP clock applied: unix=%lu clock=%lu",
                         (unsigned long)unix_s, (unsigned long)clock_s);
            } else {
                ESP_LOGW(TAG, "Boot SNTP unix (%lu) < pair_date (%lu); ignored",
                         (unsigned long)unix_s, (unsigned long)pair_date);
            }
        }
    }

    s_last_clock_save_us = esp_timer_get_time();

    ESP_ERROR_CHECK(nimble_port_init());

    ble_npl_event_init(&s_btn_irq_event, ui_tick_cb, NULL);
    ble_npl_event_init(&s_prov_wake_event, ui_tick_cb, NULL);
    s_host_events_ready = true;

#if CONFIG_FMDN_BUTTON_GPIO >= 0
    hw_init_button_isr();
#endif

    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.sync_cb = on_sync;

    ble_svc_gap_init();
    ble_svc_gatt_init();
    (void)ble_svc_gap_device_name_set(CONFIG_FMDN_MODEL_NAME);

#ifdef CONFIG_FMDN_ENABLE_GATT
    fmdn_gatt_init();
    fmdn_set_ring_state_cb(fmdn_gatt_on_ring_state_changed);
#endif

#ifdef CONFIG_FMDN_ENABLE_DULT
    dult_init();
#endif

    serial_prov_init(s_crypto_ok);

    ble_npl_callout_init(&s_ui_callout, nimble_port_get_dflt_eventq(), ui_tick_cb, NULL);
    ble_npl_callout_reset(&s_ui_callout, ble_npl_time_ms_to_ticks32(UI_ACTIVE_TICK_MS));

    nimble_port_freertos_init(ble_host_task);
}
