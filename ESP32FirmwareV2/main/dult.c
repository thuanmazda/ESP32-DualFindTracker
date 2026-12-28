#include "dult.h"

#include <stdlib.h>
#include <string.h>

#include "crypto_compat.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "fmdn.h"
#include "host/ble_hs.h"
#include "main.h"
#include "sdkconfig.h"
#include "services/gatt/ble_svc_gatt.h"

#ifndef CONFIG_FMDN_MANUFACTURER_NAME
#define CONFIG_FMDN_MANUFACTURER_NAME "ESP32 DIY"
#endif

#ifndef CONFIG_FMDN_MODEL_NAME
#define CONFIG_FMDN_MODEL_NAME "FindTracker V2"
#endif

#ifndef CONFIG_FMDN_FIRMWARE_REVISION
#define CONFIG_FMDN_FIRMWARE_REVISION "2.0.0"
#endif

#define DULT_PRODUCT_DATA_LEN       8
#define DULT_CATEGORY_LOCATION_TAG  1U
#define DULT_PROTOCOL_VERSION_V1_0  0x00010000U
#define DULT_CAP_PLAY_SOUND         0x00000001U
#define DULT_NETWORK_ID_GOOGLE      0x02U
#define DULT_SOUND_DURATION_S       12
#define DULT_SOUND_DURATION_DS      (DULT_SOUND_DURATION_S * 10)
#define DULT_SOUND_DURATION_US      ((int64_t)DULT_SOUND_DURATION_S * 1000000LL)
#define DULT_SOUND_VOLUME_HIGH      0x03U
#define DULT_IDENTIFIER_TRUNC_LEN   10
#define DULT_MAX_CMD_LEN            16
#define DULT_MAX_IND_LEN            64

static const char *TAG = "dult";

static uint16_t s_dult_anos_handle = 0;
static bool s_sounding = false;
static uint16_t s_sound_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static int64_t s_sound_start_us = 0;

/* DULT ANOS Service UUID: 15190001-12F4-C226-88ED-2AC5579F2A85 */
static const ble_uuid128_t s_dult_anos_svc_uuid = BLE_UUID128_INIT(
    0x85, 0x2A, 0x9F, 0x57, 0xC5, 0x2A, 0xED, 0x88,
    0x26, 0xC2, 0xF4, 0x12, 0x01, 0x00, 0x19, 0x15);

/* DULT ANOS Characteristic UUID: 8E0C0001-1D68-FB92-BF61-48377421680E */
static const ble_uuid128_t s_dult_anos_chr_uuid = BLE_UUID128_INIT(
    0x0E, 0x68, 0x21, 0x74, 0x37, 0x48, 0x61, 0xBF,
    0x92, 0xFB, 0x68, 0x1D, 0x01, 0x00, 0x0C, 0x8E);

static const struct ble_gatt_chr_def s_dult_gatt_chrs[] = {
    {
        .uuid = &s_dult_anos_chr_uuid.u,
        .access_cb = dult_access_anos,
        .val_handle = &s_dult_anos_handle,
        .flags = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_INDICATE,
    },
    { 0 }
};

static const struct ble_gatt_svc_def s_dult_gatt_svcs[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_dult_anos_svc_uuid.u,
        .characteristics = s_dult_gatt_chrs,
    },
    { 0 }
};

static void dult_put_le16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFF);
    dst[1] = (uint8_t)((v >> 8) & 0xFF);
}

static void dult_put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFF);
    dst[1] = (uint8_t)((v >> 8) & 0xFF);
    dst[2] = (uint8_t)((v >> 16) & 0xFF);
    dst[3] = (uint8_t)((v >> 24) & 0xFF);
}

static uint32_t parse_fw_version(const char *rev) {
    unsigned int major = 0;
    unsigned int minor = 0;
    unsigned int patch = 0;
    if (rev != NULL) {
        char *end = NULL;
        major = (unsigned int)strtoul(rev, &end, 10);
        if (end != NULL && *end == '.') {
            const char *p = end + 1;
            minor = (unsigned int)strtoul(p, &end, 10);
            if (end != NULL && *end == '.') {
                patch = (unsigned int)strtoul(end + 1, NULL, 10);
            }
        }
    }
    return ((major & 0xFFFFU) << 16) | ((minor & 0xFFU) << 8) | (patch & 0xFFU);
}

static int send_indication(uint16_t conn_handle, uint16_t opcode,
                           const uint8_t *payload, size_t payload_len) {
    if (conn_handle == BLE_HS_CONN_HANDLE_NONE) {
        return BLE_HS_EINVAL;
    }
    if (payload_len > (DULT_MAX_IND_LEN - 2)) {
        return BLE_HS_EINVAL;
    }

    uint8_t pkt[DULT_MAX_IND_LEN];
    dult_put_le16(&pkt[0], opcode);
    if (payload_len > 0 && payload != NULL) {
        memcpy(&pkt[2], payload, payload_len);
    }

    struct os_mbuf *om = ble_hs_mbuf_from_flat(pkt, (uint16_t)(2 + payload_len));
    if (om == NULL) {
        ESP_LOGW(TAG, "Failed to allocate mbuf for DULT indication op=0x%04x", opcode);
        return BLE_HS_ENOMEM;
    }

    int rc = ble_gatts_indicate_custom(conn_handle, s_dult_anos_handle, om);
    if (rc != 0) {
        ESP_LOGW(TAG, "DULT indicate failed conn=%u op=0x%04x rc=%d", conn_handle, opcode, rc);
    }
    return rc;
}

static void send_cmd_response(uint16_t conn_handle, uint16_t req_opcode, uint16_t status) {
    uint8_t payload[4];
    dult_put_le16(&payload[0], req_opcode);
    dult_put_le16(&payload[2], status);
    (void)send_indication(conn_handle, DULT_OP_COMMAND_RESPONSE, payload, sizeof(payload));
}

static void compute_product_data(uint8_t out[DULT_PRODUCT_DATA_LEN]) {
    static const uint8_t prefix[] = "DULT-PROD";
    uint8_t mac[6] = { 0 };
    uint8_t buf[sizeof(prefix) - 1 + sizeof(mac)];
    uint8_t digest[32] = { 0 };

    tag_get_base_mac(mac);
    memcpy(buf, prefix, sizeof(prefix) - 1);
    memcpy(buf + sizeof(prefix) - 1, mac, sizeof(mac));
    if (crypto_sha256(buf, sizeof(buf), digest)) {
        memcpy(out, digest, DULT_PRODUCT_DATA_LEN);
    } else {
        memset(out, 0, DULT_PRODUCT_DATA_LEN);
        memcpy(out, mac, sizeof(mac));
    }
}

static void send_string_info(uint16_t conn_handle, uint16_t resp_opcode, const char *str) {
    size_t len = (str != NULL) ? strlen(str) : 0;
    if (len > (DULT_MAX_IND_LEN - 2)) {
        len = DULT_MAX_IND_LEN - 2;
    }
    (void)send_indication(conn_handle, resp_opcode, (const uint8_t *)str, len);
}

int dult_init(void) {
    s_dult_anos_handle = 0;
    s_sounding = false;
    s_sound_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    s_sound_start_us = 0;

    int rc = ble_gatts_count_cfg(s_dult_gatt_svcs);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_gatts_count_cfg failed: %d", rc);
        return rc;
    }

    rc = ble_gatts_add_svcs(s_dult_gatt_svcs);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_gatts_add_svcs failed: %d", rc);
        return rc;
    }

    ESP_LOGI(TAG, "Registered DULT ANOS service");
    return 0;
}

bool dult_is_sounding(void) {
    return s_sounding;
}

void dult_stop_sound_by_button(void) {
    if (!s_sounding) {
        return;
    }
    s_sounding = false;
    s_sound_start_us = 0;

    uint16_t target_conn = s_sound_conn_handle;
    s_sound_conn_handle = BLE_HS_CONN_HANDLE_NONE;

    if (fmdn_is_ringing()) {
        fmdn_stop_ringing(FMDN_RING_STATE_STOPPED_BUTTON);
    }
    if (target_conn != BLE_HS_CONN_HANDLE_NONE) {
        (void)send_indication(target_conn, DULT_OP_SOUND_COMPLETED, NULL, 0);
    }
}

void dult_handle_disconnect(uint16_t conn_handle) {
    if (s_sound_conn_handle == conn_handle) {
        s_sound_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    }
}

void dult_tick(void) {
    if (!s_sounding) {
        return;
    }
    int64_t elapsed_us = esp_timer_get_time() - s_sound_start_us;
    if (elapsed_us >= DULT_SOUND_DURATION_US) {
        s_sounding = false;
        s_sound_start_us = 0;
        uint16_t target_conn = s_sound_conn_handle;
        s_sound_conn_handle = BLE_HS_CONN_HANDLE_NONE;

        fmdn_stop_ringing(FMDN_RING_STATE_STOPPED_TIMEOUT);
        if (target_conn != BLE_HS_CONN_HANDLE_NONE) {
            (void)send_indication(target_conn, DULT_OP_SOUND_COMPLETED, NULL, 0);
        }
    }
}

int dult_access_anos(uint16_t conn_handle, uint16_t attr_handle,
                     struct ble_gatt_access_ctxt *ctxt, void *arg) {
    (void)attr_handle;
    (void)arg;

    if (ctxt == NULL || ctxt->om == NULL) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    if (ctxt->op != BLE_GATT_ACCESS_OP_WRITE_CHR) {
        return BLE_ATT_ERR_READ_NOT_PERMITTED;
    }

    uint16_t pkt_len = OS_MBUF_PKTLEN(ctxt->om);
    if (pkt_len < 2 || pkt_len > DULT_MAX_CMD_LEN) {
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }

    uint8_t cmd[DULT_MAX_CMD_LEN];
    uint16_t copied = 0;
    int rc = ble_hs_mbuf_to_flat(ctxt->om, cmd, sizeof(cmd), &copied);
    if (rc != 0 || copied != pkt_len) {
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }

    uint16_t opcode = (uint16_t)(cmd[0] | ((uint16_t)cmd[1] << 8));

    switch (opcode) {
        case DULT_OP_GET_PRODUCT_DATA: {
            if (pkt_len != 2) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_LENGTH);
                break;
            }
            uint8_t prod[DULT_PRODUCT_DATA_LEN];
            compute_product_data(prod);
            (void)send_indication(conn_handle, opcode | DULT_RESP_FLAG, prod, sizeof(prod));
            break;
        }

        case DULT_OP_GET_MANUFACTURER_NAME:
            if (pkt_len != 2) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_LENGTH);
                break;
            }
            send_string_info(conn_handle, opcode | DULT_RESP_FLAG, CONFIG_FMDN_MANUFACTURER_NAME);
            break;

        case DULT_OP_GET_MODEL_NAME:
            if (pkt_len != 2) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_LENGTH);
                break;
            }
            send_string_info(conn_handle, opcode | DULT_RESP_FLAG, CONFIG_FMDN_MODEL_NAME);
            break;

        case DULT_OP_GET_ACCESSORY_CATEGORY: {
            if (pkt_len != 2) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_LENGTH);
                break;
            }
            uint8_t buf[4];
            dult_put_le32(buf, DULT_CATEGORY_LOCATION_TAG);
            (void)send_indication(conn_handle, opcode | DULT_RESP_FLAG, buf, sizeof(buf));
            break;
        }

        case DULT_OP_GET_PROTOCOL_VERSION: {
            if (pkt_len != 2) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_LENGTH);
                break;
            }
            uint8_t buf[4];
            dult_put_le32(buf, DULT_PROTOCOL_VERSION_V1_0);
            (void)send_indication(conn_handle, opcode | DULT_RESP_FLAG, buf, sizeof(buf));
            break;
        }

        case DULT_OP_GET_ACCESSORY_CAPABILITIES: {
            if (pkt_len != 2) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_LENGTH);
                break;
            }
            uint8_t buf[4];
            dult_put_le32(buf, DULT_CAP_PLAY_SOUND);
            (void)send_indication(conn_handle, opcode | DULT_RESP_FLAG, buf, sizeof(buf));
            break;
        }

        case DULT_OP_GET_NETWORK_ID: {
            if (pkt_len != 2) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_LENGTH);
                break;
            }
            uint8_t net_id = DULT_NETWORK_ID_GOOGLE;
            (void)send_indication(conn_handle, opcode | DULT_RESP_FLAG, &net_id, 1);
            break;
        }

        case DULT_OP_GET_FIRMWARE_VERSION: {
            if (pkt_len != 2) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_LENGTH);
                break;
            }
            uint8_t buf[4];
            dult_put_le32(buf, parse_fw_version(CONFIG_FMDN_FIRMWARE_REVISION));
            (void)send_indication(conn_handle, opcode | DULT_RESP_FLAG, buf, sizeof(buf));
            break;
        }

        case DULT_OP_SOUND_START:
            if (pkt_len != 2) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_LENGTH);
                break;
            }
            if (!fmdn_is_tracking_protection_active()) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_STATE);
                break;
            }
            s_sounding = true;
            s_sound_conn_handle = conn_handle;
            s_sound_start_us = esp_timer_get_time();
            fmdn_start_ringing(FMDN_RING_COMPONENTS_ALL, DULT_SOUND_DURATION_DS, DULT_SOUND_VOLUME_HIGH);
            send_cmd_response(conn_handle, opcode, DULT_STATUS_SUCCESS);
            break;

        case DULT_OP_SOUND_STOP:
            if (pkt_len != 2) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_LENGTH);
                break;
            }
            if (!s_sounding) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_STATE);
                break;
            }
            s_sounding = false;
            s_sound_start_us = 0;
            s_sound_conn_handle = BLE_HS_CONN_HANDLE_NONE;
            fmdn_stop_ringing(FMDN_RING_STATE_STOPPED_GATT);
            send_cmd_response(conn_handle, opcode, DULT_STATUS_SUCCESS);
            (void)send_indication(conn_handle, DULT_OP_SOUND_COMPLETED, NULL, 0);
            break;

        case DULT_OP_GET_IDENTIFIER:
            if (pkt_len != 2) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_LENGTH);
                break;
            }
            if (!fmdn_is_tracking_protection_active() || !fmdn_is_provisioned()) {
                send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_STATE);
                break;
            }
            (void)send_indication(conn_handle, DULT_OP_GET_IDENTIFIER_RESPONSE,
                                  fmdn_get_current_eid(), DULT_IDENTIFIER_TRUNC_LEN);
            break;

        default:
            send_cmd_response(conn_handle, opcode, DULT_STATUS_INVALID_COMMAND);
            break;
    }

    return 0;
}
