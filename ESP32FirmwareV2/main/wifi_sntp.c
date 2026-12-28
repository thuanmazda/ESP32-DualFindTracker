#include "wifi_sntp.h"

#include "sdkconfig.h"

#if defined(CONFIG_SOC_WIFI_SUPPORTED) && CONFIG_SOC_WIFI_SUPPORTED && \
    defined(CONFIG_FMDN_ENABLE_WIFI_SNTP) && CONFIG_FMDN_ENABLE_WIFI_SNTP

#include <string.h>
#include <time.h>

#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"
#include "main.h"
#include "nvs.h"

static const char *TAG = "wifi_sntp";

#define NVS_KEY_WIFI_SSID    "wifi_ssid"
#define NVS_KEY_WIFI_PASS    "wifi_pass"

#define WIFI_CONNECTED_BIT   BIT0
#define WIFI_FAIL_BIT        BIT1
#define WIFI_MAX_RETRIES     3
#define SNTP_MIN_VALID_EPOCH 1700000000LL

typedef struct {
    EventGroupHandle_t evg;
    int retries;
} wifi_sync_ctx_t;

static bool s_has_creds = false;

static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                               int32_t event_id, void *event_data)
{
    (void)event_data;
    wifi_sync_ctx_t *ctx = (wifi_sync_ctx_t *)arg;
    if (!ctx || !ctx->evg) {
        return;
    }

    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        (void)esp_wifi_connect();
    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        if (ctx->retries < WIFI_MAX_RETRIES) {
            ctx->retries++;
            (void)esp_wifi_connect();
        } else {
            xEventGroupSetBits(ctx->evg, WIFI_FAIL_BIT);
        }
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        xEventGroupSetBits(ctx->evg, WIFI_CONNECTED_BIT);
    }
}

void wifi_sntp_init(void)
{
    s_has_creds = false;
    if (g_fmdn_nvs == 0) {
        return;
    }

    size_t len = 0;
    if (nvs_get_str(g_fmdn_nvs, NVS_KEY_WIFI_SSID, NULL, &len) == ESP_OK && len > 1) {
        s_has_creds = true;
    }
}

bool wifi_sntp_is_supported(void)
{
    return true;
}

bool wifi_sntp_has_credentials(void)
{
    return s_has_creds;
}

bool wifi_sntp_set_credentials(const char *ssid, const char *pass)
{
    if (g_fmdn_nvs == 0 || !ssid) {
        return false;
    }

    size_t ssid_len = strlen(ssid);
    if (ssid_len == 0 || ssid_len > WIFI_SNTP_SSID_MAX_LEN) {
        return false;
    }

    const char *safe_pass = pass ? pass : "";
    size_t pass_len = strlen(safe_pass);
    if (pass_len > WIFI_SNTP_PASS_MAX_LEN) {
        return false;
    }

    esp_err_t err = nvs_set_str(g_fmdn_nvs, NVS_KEY_WIFI_SSID, ssid);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Failed to store Wi-Fi SSID: %s", esp_err_to_name(err));
        return false;
    }

    if (pass_len > 0) {
        err = nvs_set_str(g_fmdn_nvs, NVS_KEY_WIFI_PASS, safe_pass);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to store Wi-Fi pass: %s", esp_err_to_name(err));
            return false;
        }
    } else {
        err = nvs_erase_key(g_fmdn_nvs, NVS_KEY_WIFI_PASS);
        if (err != ESP_OK && err != ESP_ERR_NVS_NOT_FOUND) {
            ESP_LOGE(TAG, "Failed to clear Wi-Fi pass: %s", esp_err_to_name(err));
            return false;
        }
    }

    err = nvs_commit(g_fmdn_nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "NVS commit failed for Wi-Fi creds: %s", esp_err_to_name(err));
        return false;
    }

    s_has_creds = true;
    ESP_LOGI(TAG, "Wi-Fi SNTP credentials saved");
    return true;
}

void wifi_sntp_clear_credentials(void)
{
    s_has_creds = false;
    if (g_fmdn_nvs == 0) {
        return;
    }
    (void)nvs_erase_key(g_fmdn_nvs, NVS_KEY_WIFI_SSID);
    (void)nvs_erase_key(g_fmdn_nvs, NVS_KEY_WIFI_PASS);
    (void)nvs_commit(g_fmdn_nvs);
    ESP_LOGI(TAG, "Wi-Fi SNTP credentials cleared");
}

bool wifi_sntp_sync_once(uint32_t timeout_s, uint32_t *out_unix_s)
{
    if (g_fmdn_nvs == 0 || !s_has_creds) {
        return false;
    }

    if (timeout_s < 5U) {
        timeout_s = 5U;
    } else if (timeout_s > 60U) {
        timeout_s = 60U;
    }

    char ssid[WIFI_SNTP_SSID_MAX_LEN + 1];
    char pass[WIFI_SNTP_PASS_MAX_LEN + 1];
    memset(ssid, 0, sizeof(ssid));
    memset(pass, 0, sizeof(pass));

    size_t ssid_buf_len = sizeof(ssid);
    if (nvs_get_str(g_fmdn_nvs, NVS_KEY_WIFI_SSID, ssid, &ssid_buf_len) != ESP_OK ||
        ssid[0] == '\0') {
        s_has_creds = false;
        return false;
    }

    size_t pass_buf_len = sizeof(pass);
    if (nvs_get_str(g_fmdn_nvs, NVS_KEY_WIFI_PASS, pass, &pass_buf_len) != ESP_OK) {
        pass[0] = '\0';
    }

    bool synced = false;
    bool wifi_inited = false;
    bool wifi_started = false;
    bool sntp_started = false;
    esp_netif_t *sta_netif = NULL;
    esp_event_handler_instance_t wifi_ev_inst = NULL;
    esp_event_handler_instance_t ip_ev_inst = NULL;
    wifi_sync_ctx_t ctx = {
        .evg = NULL,
        .retries = 0,
    };

    const int64_t deadline_us = esp_timer_get_time() + ((int64_t)timeout_s * 1000000LL);

    esp_err_t err = esp_netif_init();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "esp_netif_init failed: %s", esp_err_to_name(err));
        goto cleanup;
    }

    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "esp_event_loop_create_default failed: %s", esp_err_to_name(err));
        goto cleanup;
    }

    sta_netif = esp_netif_create_default_wifi_sta();
    if (!sta_netif) {
        ESP_LOGE(TAG, "Failed to create default Wi-Fi STA netif");
        goto cleanup;
    }

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    err = esp_wifi_init(&cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_wifi_init failed: %s", esp_err_to_name(err));
        goto cleanup;
    }
    wifi_inited = true;

    ctx.evg = xEventGroupCreate();
    if (!ctx.evg) {
        ESP_LOGE(TAG, "Failed to create Wi-Fi event group");
        goto cleanup;
    }

    err = esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                              wifi_event_handler, &ctx, &wifi_ev_inst);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Register WIFI_EVENT failed: %s", esp_err_to_name(err));
        goto cleanup;
    }

    err = esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                              wifi_event_handler, &ctx, &ip_ev_inst);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Register IP_EVENT failed: %s", esp_err_to_name(err));
        goto cleanup;
    }

    wifi_config_t wifi_cfg;
    memset(&wifi_cfg, 0, sizeof(wifi_cfg));
    const size_t ssid_len = strlen(ssid);
    const size_t pass_len = strlen(pass);
    memcpy(wifi_cfg.sta.ssid, ssid, ssid_len);
    if (pass_len > 0) {
        memcpy(wifi_cfg.sta.password, pass, pass_len);
        wifi_cfg.sta.threshold.authmode = WIFI_AUTH_WPA_PSK;
    } else {
        wifi_cfg.sta.threshold.authmode = WIFI_AUTH_OPEN;
    }
    wifi_cfg.sta.pmf_cfg.capable = true;
    wifi_cfg.sta.pmf_cfg.required = false;

    (void)esp_wifi_set_storage(WIFI_STORAGE_RAM);
    err = esp_wifi_set_mode(WIFI_MODE_STA);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_wifi_set_mode failed: %s", esp_err_to_name(err));
        memset(&wifi_cfg, 0, sizeof(wifi_cfg));
        goto cleanup;
    }

    err = esp_wifi_set_config(WIFI_IF_STA, &wifi_cfg);
    memset(&wifi_cfg, 0, sizeof(wifi_cfg));
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_wifi_set_config failed: %s", esp_err_to_name(err));
        goto cleanup;
    }

    err = esp_wifi_start();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_wifi_start failed: %s", esp_err_to_name(err));
        goto cleanup;
    }
    wifi_started = true;

    int64_t rem_us = deadline_us - esp_timer_get_time();
    if (rem_us <= 0) {
        goto cleanup;
    }

    EventBits_t bits = xEventGroupWaitBits(ctx.evg, WIFI_CONNECTED_BIT | WIFI_FAIL_BIT,
                                           pdFALSE, pdFALSE,
                                           pdMS_TO_TICKS((uint32_t)(rem_us / 1000LL)));
    if ((bits & WIFI_CONNECTED_BIT) == 0) {
        ESP_LOGW(TAG, "Wi-Fi STA failed to obtain IP within timeout");
        goto cleanup;
    }

    esp_sntp_set_sync_mode(SNTP_SYNC_MODE_IMMED);
    esp_sntp_set_sync_status(SNTP_SYNC_STATUS_RESET);
    esp_sntp_setoperatingmode(ESP_SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, "pool.ntp.org");
#if defined(CONFIG_LWIP_SNTP_MAX_SERVERS) && (CONFIG_LWIP_SNTP_MAX_SERVERS > 1)
    esp_sntp_setservername(1, "time.google.com");
#endif
    esp_sntp_init();
    sntp_started = true;

    while (esp_timer_get_time() < deadline_us) {
        if (esp_sntp_get_sync_status() == SNTP_SYNC_STATUS_COMPLETED) {
            time_t now = time(NULL);
            if ((int64_t)now > SNTP_MIN_VALID_EPOCH) {
                if (out_unix_s) {
                    *out_unix_s = (uint32_t)now;
                }
                synced = true;
                ESP_LOGI(TAG, "SNTP sync succeeded (unix=%lu)", (unsigned long)now);
                break;
            }
        }
        vTaskDelay(pdMS_TO_TICKS(100));
    }

    if (!synced) {
        ESP_LOGW(TAG, "SNTP sync timed out");
    }

cleanup:
    if (sntp_started) {
        esp_sntp_stop();
    }
    if (ip_ev_inst) {
        (void)esp_event_handler_instance_unregister(IP_EVENT, IP_EVENT_STA_GOT_IP, ip_ev_inst);
    }
    if (wifi_ev_inst) {
        (void)esp_event_handler_instance_unregister(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_ev_inst);
    }
    if (wifi_started) {
        (void)esp_wifi_disconnect();
        (void)esp_wifi_stop();
    }
    if (wifi_inited) {
        (void)esp_wifi_deinit();
    }
    if (sta_netif) {
        esp_netif_destroy_default_wifi(sta_netif);
    }
    if (ctx.evg) {
        vEventGroupDelete(ctx.evg);
    }

    memset(ssid, 0, sizeof(ssid));
    memset(pass, 0, sizeof(pass));
    return synced;
}

#else /* Wi-Fi not supported (e.g. ESP32-H2) or SNTP disabled */

void wifi_sntp_init(void)
{
}

bool wifi_sntp_is_supported(void)
{
    return false;
}

bool wifi_sntp_has_credentials(void)
{
    return false;
}

bool wifi_sntp_set_credentials(const char *ssid, const char *pass)
{
    (void)ssid;
    (void)pass;
    return false;
}

void wifi_sntp_clear_credentials(void)
{
}

bool wifi_sntp_sync_once(uint32_t timeout_s, uint32_t *out_unix_s)
{
    (void)timeout_s;
    (void)out_unix_s;
    return false;
}

#endif
