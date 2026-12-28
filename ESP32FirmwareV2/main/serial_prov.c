#include "serial_prov.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "fmdn.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "main.h"
#include "sdkconfig.h"
#include "wifi_sntp.h"

#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
#include "apple_findmy.h"
#endif

#if defined(CONFIG_ESP_CONSOLE_UART_DEFAULT) || defined(CONFIG_ESP_CONSOLE_UART_CUSTOM)
#include "driver/uart.h"
#if defined(CONFIG_PM_ENABLE) && CONFIG_PM_ENABLE
#include "esp_sleep.h"
#endif
#define PROV_USE_UART 1
#ifndef CONFIG_ESP_CONSOLE_UART_NUM
#define CONFIG_ESP_CONSOLE_UART_NUM UART_NUM_0
#endif
#elif defined(CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG)
#include "driver/usb_serial_jtag.h"
#define PROV_USE_USB_JTAG 1
#endif

#ifndef CONFIG_FMDN_SNTP_TIMEOUT_S
#define CONFIG_FMDN_SNTP_TIMEOUT_S 15
#endif

#ifndef CONFIG_FMDN_SERIAL_IDLE_TIMEOUT_S
#define CONFIG_FMDN_SERIAL_IDLE_TIMEOUT_S 0
#endif

#define PROV_LINE_MAX   320
#define PROV_TASK_STACK 6144
#define PROV_TASK_PRIO  3
#define APPLE_KEY_LEN   28

#if CONFIG_FMDN_SERIAL_IDLE_TIMEOUT_S > 0
static const char *TAG = "serial_prov";
#endif

typedef enum {
    PROV_CMD_NONE = 0,
    PROV_CMD_GET_STATUS,
    PROV_CMD_SET_PROV,
    PROV_CMD_SET_CLOCK,
    PROV_CMD_SET_PAIR_DATE,
    PROV_CMD_SET_WIFI,
    PROV_CMD_CLEAR_WIFI,
    PROV_CMD_BEGIN_NTP,
    PROV_CMD_END_NTP,
    PROV_CMD_SET_APPLE_KEY,
    PROV_CMD_ADD_APPLE_KEY,
    PROV_CMD_CLEAR_APPLE,
    PROV_CMD_GET_APPLE,
    PROV_CMD_FACTORY_RESET,
} prov_cmd_type_t;

typedef struct {
    prov_cmd_type_t type;
    uint8_t eik[FMDN_EIK_LEN];
    uint8_t account_key[FMDN_ACCOUNT_KEY_LEN];
    uint8_t apple_key[APPLE_KEY_LEN];
    char wifi_ssid[WIFI_SNTP_SSID_MAX_LEN + 1];
    char wifi_pass[WIFI_SNTP_PASS_MAX_LEN + 1];
    uint32_t clock_s;
    uint32_t pair_date;
    uint32_t ntp_unix_s;
    bool ntp_ok;

    bool ok;
    char err[32];
    int provisioned;
    int utp;
    int wifi_set;
    uint32_t resp_clock_s;
    uint32_t resp_pair_date;
    uint8_t resp_eid[FMDN_EID_LEN];
    int apple_enabled;
    unsigned int apple_count;
    unsigned int apple_idx;
    char apple_mac[18];
} prov_req_t;

static portMUX_TYPE s_req_lock = portMUX_INITIALIZER_UNLOCKED;
static prov_req_t s_req;
static SemaphoreHandle_t s_done_sem = NULL;
static bool s_crypto_ok = false;

static void prov_write(const char *msg)
{
    if (!msg) {
        return;
    }
    const size_t len = strlen(msg);
#if defined(PROV_USE_UART)
    uart_write_bytes(CONFIG_ESP_CONSOLE_UART_NUM, msg, len);
#elif defined(PROV_USE_USB_JTAG)
    usb_serial_jtag_write_bytes((const uint8_t *)msg, len, pdMS_TO_TICKS(100));
#else
    fputs(msg, stdout);
    fflush(stdout);
#endif
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[2 * i] = hex[(in[i] >> 4) & 0x0F];
        out[2 * i + 1] = hex[in[i] & 0x0F];
    }
    out[2 * len] = '\0';
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static bool parse_hex_exact(const char *hex, uint8_t *out, size_t out_len)
{
    if (!hex || strlen(hex) != out_len * 2) {
        return false;
    }
    for (size_t i = 0; i < out_len; ++i) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static bool parse_hex_string(const char *hex, char *out, size_t min_bytes, size_t max_bytes)
{
    if (!hex || !out) {
        return false;
    }
    size_t hex_len = strlen(hex);
    if ((hex_len & 1U) != 0U) {
        return false;
    }
    size_t byte_len = hex_len / 2U;
    if (byte_len < min_bytes || byte_len > max_bytes) {
        return false;
    }
    for (size_t i = 0; i < byte_len; ++i) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        uint8_t b = (uint8_t)((hi << 4) | lo);
        if (b == 0) {
            return false;
        }
        out[i] = (char)b;
    }
    out[byte_len] = '\0';
    return true;
}

static bool parse_u32_strict(const char *s, uint32_t *out)
{
    if (!s || *s == '\0') {
        return false;
    }
    for (const char *p = s; *p != '\0'; ++p) {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || val > 0xFFFFFFFFULL) {
        return false;
    }
    *out = (uint32_t)val;
    return true;
}

static bool submit_req(prov_req_t *local)
{
    if (!s_done_sem) {
        return false;
    }

    xSemaphoreTake(s_done_sem, 0);
    portENTER_CRITICAL(&s_req_lock);
    s_req = *local;
    portEXIT_CRITICAL(&s_req_lock);

    /* Immediately wake NimBLE host task out of tickless idle. */
    tag_wake_host();

    if (xSemaphoreTake(s_done_sem, pdMS_TO_TICKS(2000)) != pdTRUE) {
        portENTER_CRITICAL(&s_req_lock);
        memset(&s_req, 0, sizeof(s_req));
        portEXIT_CRITICAL(&s_req_lock);
        return false;
    }

    portENTER_CRITICAL(&s_req_lock);
    *local = s_req;
    memset(&s_req, 0, sizeof(s_req));
    portEXIT_CRITICAL(&s_req_lock);
    return true;
}

static void handle_line(char *line)
{
    while (*line == ' ' || *line == '\t') {
        line++;
    }
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == ' ' || line[len - 1] == '\t')) {
        line[--len] = '\0';
    }
    if (len == 0) {
        return;
    }

    char *tokens[6] = {0};
    int ntok = 0;
    char *saveptr = NULL;
    char *tok = strtok_r(line, " \t", &saveptr);
    while (tok && ntok < 6) {
        tokens[ntok++] = tok;
        tok = strtok_r(NULL, " \t", &saveptr);
    }

    if (ntok < 2 || strcmp(tokens[0], "PROV") != 0) {
        return;
    }

    char resp[256];
    if (strcmp(tokens[1], "PING") == 0 && ntok == 2) {
        snprintf(resp, sizeof(resp), "RESP PONG fw=%s\n", CONFIG_FMDN_FIRMWARE_REVISION);
        prov_write(resp);
        return;
    }

    if (strcmp(tokens[1], "GET_MAC") == 0 && ntok == 2) {
        uint8_t mac[6] = {0};
        tag_get_base_mac(mac);
        snprintf(resp, sizeof(resp), "RESP MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        prov_write(resp);
        return;
    }

    if (strcmp(tokens[1], "GET_STATUS") == 0 && ntok == 2) {
        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_GET_STATUS;
        if (!submit_req(&req)) {
            prov_write("RESP ERR timeout\n");
            return;
        }
        char eid_hex[FMDN_EID_LEN * 2 + 1];
        bytes_to_hex(req.resp_eid, FMDN_EID_LEN, eid_hex);
#if defined(CONFIG_BT_NIMBLE_EXT_ADV) && CONFIG_BT_NIMBLE_EXT_ADV
        const char *adv_mode = "ext";
#else
        const char *adv_mode = "legacy";
#endif
        snprintf(resp, sizeof(resp),
                 "RESP STATUS provisioned=%d clock=%lu eid=%s utp=%d adv_mode=%s fw=%s pair_date=%lu apple=%u wifi=%d\n",
                 req.provisioned, (unsigned long)req.resp_clock_s, eid_hex, req.utp,
                 adv_mode, CONFIG_FMDN_FIRMWARE_REVISION,
                 (unsigned long)req.resp_pair_date, req.apple_count, req.wifi_set);
        prov_write(resp);
        return;
    }

    if (strcmp(tokens[1], "SET_PROV") == 0) {
        if (ntok != 5) {
            prov_write("RESP ERR bad_args\n");
            return;
        }
        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_SET_PROV;
        if (!parse_hex_exact(tokens[2], req.eik, sizeof(req.eik)) ||
            !parse_hex_exact(tokens[3], req.account_key, sizeof(req.account_key)) ||
            !parse_u32_strict(tokens[4], &req.clock_s)) {
            memset(&req, 0, sizeof(req));
            prov_write("RESP ERR invalid_format\n");
            return;
        }

        if (!submit_req(&req)) {
            memset(&req, 0, sizeof(req));
            prov_write("RESP ERR timeout\n");
            return;
        }
        if (!req.ok) {
            snprintf(resp, sizeof(resp), "RESP ERR %s\n", req.err[0] ? req.err : "failed");
            memset(&req, 0, sizeof(req));
            prov_write(resp);
            return;
        }

        char eid_hex[FMDN_EID_LEN * 2 + 1];
        bytes_to_hex(req.resp_eid, FMDN_EID_LEN, eid_hex);
        snprintf(resp, sizeof(resp), "RESP OK clock=%lu eid=%s\n",
                 (unsigned long)req.resp_clock_s, eid_hex);
        memset(&req, 0, sizeof(req));
        prov_write(resp);
        return;
    }

    if (strcmp(tokens[1], "SET_CLOCK") == 0) {
        if (ntok != 3) {
            prov_write("RESP ERR bad_args\n");
            return;
        }
        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_SET_CLOCK;
        if (!parse_u32_strict(tokens[2], &req.clock_s)) {
            prov_write("RESP ERR invalid_clock\n");
            return;
        }
        if (!submit_req(&req)) {
            prov_write("RESP ERR timeout\n");
            return;
        }
        if (!req.ok) {
            snprintf(resp, sizeof(resp), "RESP ERR %s\n", req.err[0] ? req.err : "failed");
            prov_write(resp);
            return;
        }
        char eid_hex[FMDN_EID_LEN * 2 + 1];
        bytes_to_hex(req.resp_eid, FMDN_EID_LEN, eid_hex);
        snprintf(resp, sizeof(resp), "RESP OK clock=%lu eid=%s\n",
                 (unsigned long)req.resp_clock_s, eid_hex);
        prov_write(resp);
        return;
    }

    if (strcmp(tokens[1], "SET_PAIR_DATE") == 0) {
        if (ntok != 3) {
            prov_write("RESP ERR bad_args\n");
            return;
        }
        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_SET_PAIR_DATE;
        if (!parse_u32_strict(tokens[2], &req.pair_date)) {
            prov_write("RESP ERR invalid_pair_date\n");
            return;
        }
        if (!submit_req(&req)) {
            prov_write("RESP ERR timeout\n");
            return;
        }
        if (!req.ok) {
            snprintf(resp, sizeof(resp), "RESP ERR %s\n", req.err[0] ? req.err : "failed");
            prov_write(resp);
            return;
        }
        snprintf(resp, sizeof(resp), "RESP OK pair_date=%lu\n",
                 (unsigned long)req.resp_pair_date);
        prov_write(resp);
        return;
    }

    if (strcmp(tokens[1], "SET_WIFI") == 0) {
        if (!wifi_sntp_is_supported()) {
            prov_write("RESP ERR unsupported\n");
            return;
        }
        if (ntok != 4) {
            prov_write("RESP ERR bad_args\n");
            return;
        }
        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_SET_WIFI;
        bool ssid_ok = parse_hex_string(tokens[2], req.wifi_ssid, 1, WIFI_SNTP_SSID_MAX_LEN);
        bool pass_ok = false;
        if (strcmp(tokens[3], "-") == 0) {
            req.wifi_pass[0] = '\0';
            pass_ok = true;
        } else {
            pass_ok = parse_hex_string(tokens[3], req.wifi_pass, 0, WIFI_SNTP_PASS_MAX_LEN);
        }
        if (!ssid_ok || !pass_ok) {
            memset(&req, 0, sizeof(req));
            prov_write("RESP ERR invalid_format\n");
            return;
        }
        if (!submit_req(&req)) {
            memset(&req, 0, sizeof(req));
            prov_write("RESP ERR timeout\n");
            return;
        }
        if (!req.ok) {
            snprintf(resp, sizeof(resp), "RESP ERR %s\n", req.err[0] ? req.err : "failed");
            memset(&req, 0, sizeof(req));
            prov_write(resp);
            return;
        }
        memset(&req, 0, sizeof(req));
        prov_write("RESP OK wifi_set=1\n");
        return;
    }

    if (strcmp(tokens[1], "CLEAR_WIFI") == 0 && ntok == 2) {
        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_CLEAR_WIFI;
        if (!submit_req(&req)) {
            prov_write("RESP ERR timeout\n");
            return;
        }
        prov_write("RESP OK wifi_cleared=1\n");
        return;
    }

    if (strcmp(tokens[1], "SYNC_NTP") == 0 && ntok == 2) {
        if (!wifi_sntp_is_supported()) {
            prov_write("RESP ERR unsupported\n");
            return;
        }
        if (!wifi_sntp_has_credentials()) {
            prov_write("RESP ERR no_wifi\n");
            return;
        }

        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_BEGIN_NTP;
        if (!submit_req(&req)) {
            prov_write("RESP ERR timeout\n");
            return;
        }
        if (!req.ok) {
            snprintf(resp, sizeof(resp), "RESP ERR %s\n", req.err[0] ? req.err : "failed");
            prov_write(resp);
            return;
        }

        uint32_t unix_s = 0;
        bool synced = wifi_sntp_sync_once(CONFIG_FMDN_SNTP_TIMEOUT_S, &unix_s);

        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_END_NTP;
        req.ntp_ok = synced;
        req.ntp_unix_s = unix_s;
        if (!submit_req(&req)) {
            prov_write("RESP ERR timeout\n");
            return;
        }
        if (!req.ok) {
            snprintf(resp, sizeof(resp), "RESP ERR %s\n", req.err[0] ? req.err : "sync_failed");
            prov_write(resp);
            return;
        }
        char eid_hex[FMDN_EID_LEN * 2 + 1];
        bytes_to_hex(req.resp_eid, FMDN_EID_LEN, eid_hex);
        snprintf(resp, sizeof(resp), "RESP OK clock=%lu unix=%lu eid=%s\n",
                 (unsigned long)req.resp_clock_s, (unsigned long)unix_s, eid_hex);
        prov_write(resp);
        return;
    }

    if (strcmp(tokens[1], "SET_APPLE_KEY") == 0) {
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
        if (ntok != 3) {
            prov_write("RESP ERR bad_args\n");
            return;
        }
        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_SET_APPLE_KEY;
        if (!parse_hex_exact(tokens[2], req.apple_key, sizeof(req.apple_key))) {
            memset(&req, 0, sizeof(req));
            prov_write("RESP ERR invalid_format\n");
            return;
        }
        if (!submit_req(&req)) {
            memset(&req, 0, sizeof(req));
            prov_write("RESP ERR timeout\n");
            return;
        }
        if (!req.ok) {
            snprintf(resp, sizeof(resp), "RESP ERR %s\n", req.err[0] ? req.err : "failed");
            memset(&req, 0, sizeof(req));
            prov_write(resp);
            return;
        }
        snprintf(resp, sizeof(resp), "RESP OK apple_count=%u mac=%s\n",
                 req.apple_count, req.apple_mac);
        memset(&req, 0, sizeof(req));
        prov_write(resp);
#else
        prov_write("RESP ERR unsupported\n");
#endif
        return;
    }

    if (strcmp(tokens[1], "ADD_APPLE_KEY") == 0) {
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
        if (ntok != 3) {
            prov_write("RESP ERR bad_args\n");
            return;
        }
        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_ADD_APPLE_KEY;
        if (!parse_hex_exact(tokens[2], req.apple_key, sizeof(req.apple_key))) {
            memset(&req, 0, sizeof(req));
            prov_write("RESP ERR invalid_format\n");
            return;
        }
        if (!submit_req(&req)) {
            memset(&req, 0, sizeof(req));
            prov_write("RESP ERR timeout\n");
            return;
        }
        if (!req.ok) {
            snprintf(resp, sizeof(resp), "RESP ERR %s\n", req.err[0] ? req.err : "failed");
            memset(&req, 0, sizeof(req));
            prov_write(resp);
            return;
        }
        snprintf(resp, sizeof(resp), "RESP OK apple_count=%u\n", req.apple_count);
        memset(&req, 0, sizeof(req));
        prov_write(resp);
#else
        prov_write("RESP ERR unsupported\n");
#endif
        return;
    }

    if (strcmp(tokens[1], "CLEAR_APPLE") == 0 && ntok == 2) {
        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_CLEAR_APPLE;
        if (!submit_req(&req)) {
            prov_write("RESP ERR timeout\n");
            return;
        }
        prov_write("RESP OK apple_count=0\n");
        return;
    }

    if (strcmp(tokens[1], "GET_APPLE") == 0 && ntok == 2) {
        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_GET_APPLE;
        if (!submit_req(&req)) {
            prov_write("RESP ERR timeout\n");
            return;
        }
        snprintf(resp, sizeof(resp), "RESP APPLE enabled=%d count=%u idx=%u mac=%s\n",
                 req.apple_enabled, req.apple_count, req.apple_idx, req.apple_mac);
        prov_write(resp);
        return;
    }

    if (strcmp(tokens[1], "FACTORY_RESET") == 0 && ntok == 2) {
        prov_write("RESP OK reset=1\n");
        prov_req_t req;
        memset(&req, 0, sizeof(req));
        req.type = PROV_CMD_FACTORY_RESET;
        (void)submit_req(&req);
        return;
    }

    prov_write("RESP ERR unknown_cmd\n");
}

static void serial_prov_task(void *arg)
{
    (void)arg;
    char line[PROV_LINE_MAX];
    size_t pos = 0;
    bool overflow = false;
    uint8_t rx[64];

#if CONFIG_FMDN_SERIAL_IDLE_TIMEOUT_S > 0
    const TickType_t wait_ticks = pdMS_TO_TICKS((uint32_t)CONFIG_FMDN_SERIAL_IDLE_TIMEOUT_S * 1000U);
#else
    const TickType_t wait_ticks = portMAX_DELAY;
#endif

    for (;;) {
        int n = 0;
#if defined(PROV_USE_UART)
        n = uart_read_bytes(CONFIG_ESP_CONSOLE_UART_NUM, rx, 1, wait_ticks);
        if (n == 1) {
            int more = uart_read_bytes(CONFIG_ESP_CONSOLE_UART_NUM, rx + 1, sizeof(rx) - 1, 0);
            if (more > 0) {
                n += more;
            }
        }
#elif defined(PROV_USE_USB_JTAG)
        n = usb_serial_jtag_read_bytes(rx, sizeof(rx), wait_ticks);
#else
        int ch = fgetc(stdin);
        if (ch == EOF) {
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }
        rx[0] = (uint8_t)ch;
        n = 1;
#endif

#if CONFIG_FMDN_SERIAL_IDLE_TIMEOUT_S > 0
        if (n <= 0) {
            ESP_LOGI(TAG, "Serial provisioning idle timeout (%ds); suspending task",
                     CONFIG_FMDN_SERIAL_IDLE_TIMEOUT_S);
            vTaskSuspend(NULL);
            continue;
        }
#endif

        for (int i = 0; i < n; ++i) {
            char c = (char)rx[i];
            if (c == '\r' || c == '\n') {
                if (overflow) {
                    prov_write("RESP ERR line_too_long\n");
                    overflow = false;
                    pos = 0;
                    memset(line, 0, sizeof(line));
                } else if (pos > 0) {
                    line[pos] = '\0';
                    handle_line(line);
                    memset(line, 0, sizeof(line));
                    pos = 0;
                }
            } else if (pos < (PROV_LINE_MAX - 1)) {
                line[pos++] = c;
            } else {
                overflow = true;
            }
        }
    }
}

void serial_prov_init(bool crypto_ok)
{
    s_crypto_ok = crypto_ok;
    memset(&s_req, 0, sizeof(s_req));
    s_done_sem = xSemaphoreCreateBinary();
    if (!s_done_sem) {
        return;
    }

#if defined(PROV_USE_UART)
    if (!uart_is_driver_installed(CONFIG_ESP_CONSOLE_UART_NUM)) {
        (void)uart_driver_install(CONFIG_ESP_CONSOLE_UART_NUM, 512, 0, 0, NULL, 0);
    }
#if defined(CONFIG_PM_ENABLE) && CONFIG_PM_ENABLE
    (void)uart_set_wakeup_threshold(CONFIG_ESP_CONSOLE_UART_NUM, 3);
    (void)esp_sleep_enable_uart_wakeup(CONFIG_ESP_CONSOLE_UART_NUM);
#endif
#elif defined(PROV_USE_USB_JTAG)
    usb_serial_jtag_driver_config_t cfg = USB_SERIAL_JTAG_DRIVER_CONFIG_DEFAULT();
    cfg.rx_buffer_size = 512;
    cfg.tx_buffer_size = 512;
    (void)usb_serial_jtag_driver_install(&cfg);
#endif

    xTaskCreate(serial_prov_task, "serial_prov", PROV_TASK_STACK, NULL, PROV_TASK_PRIO, NULL);
}

void serial_prov_poll(void)
{
    prov_req_t local;
    portENTER_CRITICAL(&s_req_lock);
    if (s_req.type == PROV_CMD_NONE) {
        portEXIT_CRITICAL(&s_req_lock);
        return;
    }
    local = s_req;
    portEXIT_CRITICAL(&s_req_lock);

    local.ok = false;
    local.err[0] = '\0';

    switch (local.type) {
    case PROV_CMD_GET_STATUS:
        local.ok = true;
        local.provisioned = fmdn_is_provisioned() ? 1 : 0;
        local.utp = fmdn_is_tracking_protection_active() ? 1 : 0;
        local.resp_clock_s = fmdn_get_clock();
        local.resp_pair_date = fmdn_get_pair_date();
        local.wifi_set = wifi_sntp_has_credentials() ? 1 : 0;
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
        local.apple_count = (unsigned int)apple_findmy_key_count();
#else
        local.apple_count = 0;
#endif
        memcpy(local.resp_eid, fmdn_get_current_eid(), FMDN_EID_LEN);
        break;

    case PROV_CMD_SET_PROV:
        if (!s_crypto_ok) {
            strncpy(local.err, "crypto_self_test", sizeof(local.err) - 1);
        } else if (fmdn_set_provisioning(local.eik, local.account_key, local.clock_s)) {
            local.ok = true;
            local.resp_clock_s = fmdn_get_clock();
            memcpy(local.resp_eid, fmdn_get_current_eid(), FMDN_EID_LEN);
            tag_update_advertising();
        } else {
            strncpy(local.err, "nvs_write_failed", sizeof(local.err) - 1);
        }
        memset(local.eik, 0, sizeof(local.eik));
        memset(local.account_key, 0, sizeof(local.account_key));
        break;

    case PROV_CMD_SET_CLOCK:
        fmdn_set_clock(local.clock_s);
        fmdn_save_clock();
        if (fmdn_is_provisioned()) {
            fmdn_update_eid();
            tag_update_advertising();
        }
        local.ok = true;
        local.resp_clock_s = fmdn_get_clock();
        memcpy(local.resp_eid, fmdn_get_current_eid(), FMDN_EID_LEN);
        break;

    case PROV_CMD_SET_PAIR_DATE:
        if (fmdn_set_pair_date(local.pair_date)) {
            local.ok = true;
            local.resp_pair_date = fmdn_get_pair_date();
        } else {
            strncpy(local.err, "nvs_write_failed", sizeof(local.err) - 1);
        }
        break;

    case PROV_CMD_SET_WIFI:
        if (wifi_sntp_set_credentials(local.wifi_ssid, local.wifi_pass)) {
            local.ok = true;
        } else {
            strncpy(local.err, "wifi_save_failed", sizeof(local.err) - 1);
        }
        memset(local.wifi_ssid, 0, sizeof(local.wifi_ssid));
        memset(local.wifi_pass, 0, sizeof(local.wifi_pass));
        break;

    case PROV_CMD_CLEAR_WIFI:
        wifi_sntp_clear_credentials();
        local.ok = true;
        break;

    case PROV_CMD_BEGIN_NTP:
        if (fmdn_get_pair_date() == 0) {
            strncpy(local.err, "no_pair_date", sizeof(local.err) - 1);
        } else {
            tag_pause_advertising();
            local.ok = true;
        }
        break;

    case PROV_CMD_END_NTP:
        if (local.ntp_ok) {
            uint32_t pair_date = fmdn_get_pair_date();
            if (pair_date == 0) {
                strncpy(local.err, "no_pair_date", sizeof(local.err) - 1);
            } else if (local.ntp_unix_s < pair_date) {
                strncpy(local.err, "clock_before_pair", sizeof(local.err) - 1);
            } else {
                uint32_t new_clock = local.ntp_unix_s - pair_date;
                fmdn_set_clock(new_clock);
                fmdn_save_clock();
                if (fmdn_is_provisioned()) {
                    fmdn_update_eid();
                }
                local.ok = true;
                local.resp_clock_s = fmdn_get_clock();
                memcpy(local.resp_eid, fmdn_get_current_eid(), FMDN_EID_LEN);
            }
        } else {
            strncpy(local.err, "sync_failed", sizeof(local.err) - 1);
        }
        tag_resume_advertising();
        break;

    case PROV_CMD_SET_APPLE_KEY:
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
        if (apple_findmy_set_single_key(local.apple_key)) {
            local.ok = true;
            local.apple_count = (unsigned int)apple_findmy_key_count();
            apple_findmy_format_mac(local.apple_key, local.apple_mac);
            tag_update_advertising();
        } else {
            strncpy(local.err, "apple_save_failed", sizeof(local.err) - 1);
        }
#else
        strncpy(local.err, "unsupported", sizeof(local.err) - 1);
#endif
        memset(local.apple_key, 0, sizeof(local.apple_key));
        break;

    case PROV_CMD_ADD_APPLE_KEY:
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
        if (apple_findmy_add_key(local.apple_key)) {
            local.ok = true;
            local.apple_count = (unsigned int)apple_findmy_key_count();
            tag_update_advertising();
        } else {
            strncpy(local.err, "apple_add_failed", sizeof(local.err) - 1);
        }
#else
        strncpy(local.err, "unsupported", sizeof(local.err) - 1);
#endif
        memset(local.apple_key, 0, sizeof(local.apple_key));
        break;

    case PROV_CMD_CLEAR_APPLE:
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
        apple_findmy_clear_keys();
        tag_update_advertising();
#endif
        local.ok = true;
        local.apple_count = 0;
        break;

    case PROV_CMD_GET_APPLE:
        local.ok = true;
        strncpy(local.apple_mac, "00:00:00:00:00:00", sizeof(local.apple_mac) - 1);
#if defined(CONFIG_FMDN_ENABLE_APPLE_FINDMY) && CONFIG_FMDN_ENABLE_APPLE_FINDMY
        local.apple_enabled = apple_findmy_is_enabled() ? 1 : 0;
        local.apple_count = (unsigned int)apple_findmy_key_count();
        local.apple_idx = (unsigned int)apple_findmy_current_index();
        {
            uint8_t pk[APPLE_FINDMY_PUBKEY_LEN];
            if (apple_findmy_get_current_pubkey(pk)) {
                apple_findmy_format_mac(pk, local.apple_mac);
            }
            memset(pk, 0, sizeof(pk));
        }
#endif
        break;

    case PROV_CMD_FACTORY_RESET:
        local.ok = true;
        tag_schedule_factory_reset(200);
        break;

    default:
        break;
    }

    portENTER_CRITICAL(&s_req_lock);
    s_req = local;
    s_req.type = PROV_CMD_NONE;
    portEXIT_CRITICAL(&s_req_lock);
    memset(&local, 0, sizeof(local));

    if (s_done_sem) {
        xSemaphoreGive(s_done_sem);
    }
}
