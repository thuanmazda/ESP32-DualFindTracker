#include "fmdn_gatt.h"

#include <string.h>

#include "crypto_compat.h"
#include "esp_log.h"
#include "esp_random.h"
#include "fmdn.h"
#include "host/ble_hs.h"
#include "main.h"
#include "sdkconfig.h"
#include "services/gatt/ble_svc_gatt.h"

#ifndef CONFIG_BT_NIMBLE_MAX_CONNECTIONS
#define CONFIG_BT_NIMBLE_MAX_CONNECTIONS 3
#endif

#ifndef CONFIG_FMDN_CALIBRATED_TX_POWER
#define CONFIG_FMDN_CALIBRATED_TX_POWER (-10)
#endif

#define FMDN_PROTO_VERSION          0x01
#define FMDN_NONCE_LEN              8
#define FMDN_AUTH_LEN               8
#define FMDN_MAX_ADDITIONAL_LEN     40
#define FMDN_MIN_REQ_LEN            (2 + FMDN_AUTH_LEN)
#define FMDN_MAX_REQ_LEN            (FMDN_MIN_REQ_LEN + FMDN_MAX_ADDITIONAL_LEN)
#define FMDN_CLEAR_UTP_HASH_LEN     8
#define FMDN_CURVE_SECP160R1        0x00
#define FMDN_RING_COMPONENTS_COUNT  0x01
#define FMDN_VOLUME_SEL_SUPPORTED   0x01
#define FMDN_MAX_VOLUME             0x03
#define FMDN_FACTORY_RESET_DELAY_MS 2000

static const char *TAG = "fmdn_gatt";

uint16_t fmdn_beacon_actions_handle = 0;

/* Fast Pair Service UUID: 0xFE2C */
static const ble_uuid16_t s_fast_pair_svc_uuid = BLE_UUID16_INIT(0xFE2C);

/* Beacon Actions Characteristic UUID: FE2C1238-8366-4814-8EB0-01DE32100BEA */
static const ble_uuid128_t s_beacon_actions_chr_uuid = BLE_UUID128_INIT(
    0xEA, 0x0B, 0x10, 0x32, 0xDE, 0x01, 0xB0, 0x8E,
    0x14, 0x48, 0x66, 0x83, 0x38, 0x12, 0x2C, 0xFE);

static const struct ble_gatt_chr_def s_fmdn_gatt_chrs[] = {
    {
        .uuid = &s_beacon_actions_chr_uuid.u,
        .access_cb = fmdn_gatt_access_beacon_actions,
        .val_handle = &fmdn_beacon_actions_handle,
        .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_NOTIFY,
    },
    { 0 }
};

static const struct ble_gatt_svc_def s_fmdn_gatt_svcs[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &s_fast_pair_svc_uuid.u,
        .characteristics = s_fmdn_gatt_chrs,
    },
    { 0 }
};

typedef struct {
    bool in_use;
    uint16_t conn_handle;
    bool nonce_valid;
    uint8_t nonce[FMDN_NONCE_LEN];
    bool authenticated;
    uint32_t touch_seq;
} fmdn_conn_state_t;

static fmdn_conn_state_t s_conns[CONFIG_BT_NIMBLE_MAX_CONNECTIONS];
static uint32_t s_touch_counter = 0;

static uint16_t s_ring_conn_handle = BLE_HS_CONN_HANDLE_NONE;
static uint8_t s_ring_nonce[FMDN_NONCE_LEN];
static bool s_ring_notified_this_cmd = false;

static bool ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static fmdn_conn_state_t *find_conn(uint16_t conn_handle) {
    for (int i = 0; i < CONFIG_BT_NIMBLE_MAX_CONNECTIONS; i++) {
        if (s_conns[i].in_use && s_conns[i].conn_handle == conn_handle) {
            return &s_conns[i];
        }
    }
    return NULL;
}

static fmdn_conn_state_t *get_or_alloc_conn(uint16_t conn_handle) {
    fmdn_conn_state_t *slot = find_conn(conn_handle);
    if (slot != NULL) {
        slot->touch_seq = ++s_touch_counter;
        return slot;
    }

    for (int i = 0; i < CONFIG_BT_NIMBLE_MAX_CONNECTIONS; i++) {
        if (!s_conns[i].in_use) {
            memset(&s_conns[i], 0, sizeof(s_conns[i]));
            s_conns[i].in_use = true;
            s_conns[i].conn_handle = conn_handle;
            s_conns[i].touch_seq = ++s_touch_counter;
            return &s_conns[i];
        }
    }

    /* Evict oldest non-ringing slot if table is full */
    int victim = -1;
    uint32_t oldest_seq = UINT32_MAX;
    for (int i = 0; i < CONFIG_BT_NIMBLE_MAX_CONNECTIONS; i++) {
        if (s_conns[i].conn_handle == s_ring_conn_handle) {
            continue;
        }
        if (s_conns[i].touch_seq <= oldest_seq) {
            oldest_seq = s_conns[i].touch_seq;
            victim = i;
        }
    }
    if (victim < 0) {
        victim = 0;
    }
    memset(&s_conns[victim], 0, sizeof(s_conns[victim]));
    s_conns[victim].in_use = true;
    s_conns[victim].conn_handle = conn_handle;
    s_conns[victim].touch_seq = ++s_touch_counter;
    return &s_conns[victim];
}

static bool compute_auth_segment(const uint8_t *key, size_t key_len,
                                 const uint8_t nonce[FMDN_NONCE_LEN],
                                 uint8_t data_id,
                                 const uint8_t *additional, size_t additional_len,
                                 bool is_response,
                                 uint8_t out[FMDN_AUTH_LEN]) {
    if (additional_len > FMDN_MAX_ADDITIONAL_LEN) {
        return false;
    }
    uint8_t msg[1 + FMDN_NONCE_LEN + 2 + FMDN_MAX_ADDITIONAL_LEN + 1];
    size_t pos = 0;

    msg[pos++] = FMDN_PROTO_VERSION;
    memcpy(&msg[pos], nonce, FMDN_NONCE_LEN);
    pos += FMDN_NONCE_LEN;
    msg[pos++] = data_id;
    msg[pos++] = (uint8_t)(FMDN_AUTH_LEN + additional_len);
    if (additional_len > 0) {
        memcpy(&msg[pos], additional, additional_len);
        pos += additional_len;
    }
    if (is_response) {
        msg[pos++] = 0x01;
    }

    uint8_t hmac[32];
    if (!crypto_hmac_sha256(key, key_len, msg, pos, hmac)) {
        return false;
    }
    memcpy(out, hmac, FMDN_AUTH_LEN);
    memset(hmac, 0, sizeof(hmac));
    return true;
}

static bool verify_eik_nonce_hash(const uint8_t nonce[FMDN_NONCE_LEN],
                                  const uint8_t provided[FMDN_CLEAR_UTP_HASH_LEN]) {
    if (!fmdn_is_provisioned()) {
        return false;
    }
    uint8_t buf[FMDN_EIK_LEN + FMDN_NONCE_LEN];
    uint8_t digest[32];
    memcpy(buf, fmdn_get_eik(), FMDN_EIK_LEN);
    memcpy(buf + FMDN_EIK_LEN, nonce, FMDN_NONCE_LEN);
    bool ok = crypto_sha256(buf, sizeof(buf), digest);
    memset(buf, 0, sizeof(buf));
    if (!ok) {
        return false;
    }
    bool match = ct_memeq(digest, provided, FMDN_CLEAR_UTP_HASH_LEN);
    memset(digest, 0, sizeof(digest));
    return match;
}

static int send_notification(uint16_t conn_handle,
                             const uint8_t nonce[FMDN_NONCE_LEN],
                             uint8_t data_id,
                             const uint8_t *auth_key, size_t auth_key_len,
                             const uint8_t *additional, size_t additional_len) {
    if (conn_handle == BLE_HS_CONN_HANDLE_NONE || additional_len > FMDN_MAX_ADDITIONAL_LEN) {
        return BLE_HS_EINVAL;
    }

    uint8_t pkt[2 + FMDN_AUTH_LEN + FMDN_MAX_ADDITIONAL_LEN];
    pkt[0] = data_id;
    pkt[1] = (uint8_t)(FMDN_AUTH_LEN + additional_len);

    if (auth_key != NULL && auth_key_len > 0) {
        if (!compute_auth_segment(auth_key, auth_key_len, nonce, data_id,
                                  additional, additional_len, true, &pkt[2])) {
            return BLE_ATT_ERR_UNLIKELY;
        }
    } else {
        memset(&pkt[2], 0, FMDN_AUTH_LEN);
    }

    if (additional_len > 0) {
        memcpy(&pkt[2 + FMDN_AUTH_LEN], additional, additional_len);
    }

    size_t pkt_len = 2 + FMDN_AUTH_LEN + additional_len;
    struct os_mbuf *om = ble_hs_mbuf_from_flat(pkt, (uint16_t)pkt_len);
    if (om == NULL) {
        ESP_LOGW(TAG, "Failed to allocate mbuf for notify data_id=0x%02x", data_id);
        return BLE_HS_ENOMEM;
    }

    int rc = ble_gatts_notify_custom(conn_handle, fmdn_beacon_actions_handle, om);
    if (rc != 0) {
        ESP_LOGW(TAG, "Notify failed conn=%u data_id=0x%02x rc=%d", conn_handle, data_id, rc);
    }
    return rc;
}

static void send_ring_notification(uint16_t conn_handle,
                                   const uint8_t nonce[FMDN_NONCE_LEN],
                                   uint8_t state,
                                   uint8_t components,
                                   uint16_t remaining_ds) {
    uint8_t add[4] = {
        state,
        components,
        (uint8_t)((remaining_ds >> 8) & 0xFF),
        (uint8_t)(remaining_ds & 0xFF),
    };
    uint8_t ring_key[FMDN_DERIVED_KEY_LEN];
    const uint8_t *key_ptr = NULL;
    size_t key_len = 0;

    if (fmdn_is_provisioned()) {
        fmdn_derive_subkey(FMDN_KEY_SUFFIX_RING, ring_key);
        key_ptr = ring_key;
        key_len = sizeof(ring_key);
    }

    (void)send_notification(conn_handle, nonce, FMDN_DATA_ID_RING,
                            key_ptr, key_len, add, sizeof(add));
    memset(ring_key, 0, sizeof(ring_key));
}

int fmdn_gatt_init(void) {
    memset(s_conns, 0, sizeof(s_conns));
    s_touch_counter = 0;
    s_ring_conn_handle = BLE_HS_CONN_HANDLE_NONE;
    memset(s_ring_nonce, 0, sizeof(s_ring_nonce));
    s_ring_notified_this_cmd = false;
    fmdn_beacon_actions_handle = 0;

    int rc = ble_gatts_count_cfg(s_fmdn_gatt_svcs);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_gatts_count_cfg failed: %d", rc);
        return rc;
    }

    rc = ble_gatts_add_svcs(s_fmdn_gatt_svcs);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_gatts_add_svcs failed: %d", rc);
        return rc;
    }

    ESP_LOGI(TAG, "Registered Fast Pair 0xFE2C Beacon Actions service");
    return 0;
}

bool fmdn_gatt_is_conn_authenticated(uint16_t conn_handle) {
    fmdn_conn_state_t *slot = find_conn(conn_handle);
    return (slot != NULL) && slot->authenticated;
}

void fmdn_gatt_handle_disconnect(uint16_t conn_handle) {
    fmdn_conn_state_t *slot = find_conn(conn_handle);
    if (slot != NULL) {
        memset(slot, 0, sizeof(*slot));
    }
    if (s_ring_conn_handle == conn_handle) {
        s_ring_conn_handle = BLE_HS_CONN_HANDLE_NONE;
        memset(s_ring_nonce, 0, sizeof(s_ring_nonce));
    }
}

void fmdn_gatt_on_ring_state_changed(uint8_t state, uint8_t components, uint16_t remaining_ds) {
    if (s_ring_conn_handle == BLE_HS_CONN_HANDLE_NONE) {
        return;
    }
    s_ring_notified_this_cmd = true;
    uint16_t target_conn = s_ring_conn_handle;
    uint8_t target_nonce[FMDN_NONCE_LEN];
    memcpy(target_nonce, s_ring_nonce, sizeof(target_nonce));

    if (state != FMDN_RING_STATE_STARTED) {
        s_ring_conn_handle = BLE_HS_CONN_HANDLE_NONE;
        memset(s_ring_nonce, 0, sizeof(s_ring_nonce));
    }

    send_ring_notification(target_conn, target_nonce, state, components, remaining_ds);
    memset(target_nonce, 0, sizeof(target_nonce));
}

static int handle_read(uint16_t conn_handle, struct ble_gatt_access_ctxt *ctxt) {
    fmdn_conn_state_t *slot = get_or_alloc_conn(conn_handle);
    esp_fill_random(slot->nonce, sizeof(slot->nonce));
    slot->nonce_valid = true;

    uint8_t resp[1 + FMDN_NONCE_LEN];
    resp[0] = FMDN_PROTO_VERSION;
    memcpy(&resp[1], slot->nonce, FMDN_NONCE_LEN);

    int rc = os_mbuf_append(ctxt->om, resp, sizeof(resp));
    return (rc == 0) ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

static int verify_request_auth(fmdn_conn_state_t *slot,
                               const uint8_t nonce[FMDN_NONCE_LEN],
                               uint8_t data_id,
                               const uint8_t *req_auth,
                               const uint8_t *additional,
                               size_t additional_len,
                               const uint8_t *key,
                               size_t key_len) {
    uint8_t expected[FMDN_AUTH_LEN];
    if (!compute_auth_segment(key, key_len, nonce, data_id,
                              additional, additional_len, false, expected)) {
        return FMDN_ATT_ERR_UNAUTHENTICATED;
    }
    bool ok = ct_memeq(expected, req_auth, FMDN_AUTH_LEN);
    memset(expected, 0, sizeof(expected));
    if (!ok) {
        return FMDN_ATT_ERR_UNAUTHENTICATED;
    }
    slot->authenticated = true;
    return 0;
}

static int handle_write(uint16_t conn_handle, struct ble_gatt_access_ctxt *ctxt) {
    fmdn_conn_state_t *slot = find_conn(conn_handle);
    if (slot == NULL || !slot->nonce_valid) {
        return FMDN_ATT_ERR_UNAUTHENTICATED;
    }

    /* Consume nonce unconditionally on write attempt to prevent replay */
    uint8_t nonce[FMDN_NONCE_LEN];
    memcpy(nonce, slot->nonce, sizeof(nonce));
    memset(slot->nonce, 0, sizeof(slot->nonce));
    slot->nonce_valid = false;
    slot->touch_seq = ++s_touch_counter;

    uint16_t pkt_len = OS_MBUF_PKTLEN(ctxt->om);
    if (pkt_len < FMDN_MIN_REQ_LEN || pkt_len > FMDN_MAX_REQ_LEN) {
        memset(nonce, 0, sizeof(nonce));
        return FMDN_ATT_ERR_INVALID_VALUE;
    }

    uint8_t req[FMDN_MAX_REQ_LEN];
    uint16_t copied = 0;
    int rc = ble_hs_mbuf_to_flat(ctxt->om, req, sizeof(req), &copied);
    if (rc != 0 || copied != pkt_len) {
        memset(nonce, 0, sizeof(nonce));
        return FMDN_ATT_ERR_INVALID_VALUE;
    }

    uint8_t data_id = req[0];
    uint8_t data_len = req[1];
    if (data_len != (uint8_t)(pkt_len - 2) || data_len < FMDN_AUTH_LEN) {
        memset(nonce, 0, sizeof(nonce));
        return FMDN_ATT_ERR_INVALID_VALUE;
    }

    const uint8_t *req_auth = &req[2];
    const uint8_t *additional = &req[FMDN_MIN_REQ_LEN];
    size_t additional_len = (size_t)(data_len - FMDN_AUTH_LEN);
    int err = 0;

    switch (data_id) {
        case FMDN_DATA_ID_READ_PARAMETERS: {
            if (!fmdn_has_account_key()) {
                err = FMDN_ATT_ERR_UNAUTHENTICATED;
                break;
            }
            const uint8_t *acct_key = fmdn_get_account_key();
            err = verify_request_auth(slot, nonce, data_id, req_auth,
                                      additional, additional_len,
                                      acct_key, FMDN_ACCOUNT_KEY_LEN);
            if (err != 0) {
                break;
            }
            if (additional_len != 0) {
                err = FMDN_ATT_ERR_INVALID_VALUE;
                break;
            }

            uint32_t clock_s = fmdn_get_clock();
            uint8_t plain[16];
            uint8_t enc[16];
            memset(plain, 0, sizeof(plain));
            plain[0] = (uint8_t)((int8_t)CONFIG_FMDN_CALIBRATED_TX_POWER);
            plain[1] = (uint8_t)((clock_s >> 24) & 0xFF);
            plain[2] = (uint8_t)((clock_s >> 16) & 0xFF);
            plain[3] = (uint8_t)((clock_s >> 8) & 0xFF);
            plain[4] = (uint8_t)(clock_s & 0xFF);
            plain[5] = FMDN_CURVE_SECP160R1;
            plain[6] = FMDN_RING_COMPONENTS_COUNT;
            plain[7] = FMDN_VOLUME_SEL_SUPPORTED;

            if (!crypto_aes_ecb(acct_key, FMDN_ACCOUNT_KEY_LEN, plain, enc, sizeof(plain), true)) {
                err = BLE_ATT_ERR_UNLIKELY;
                break;
            }

            (void)send_notification(conn_handle, nonce, data_id,
                                    acct_key, FMDN_ACCOUNT_KEY_LEN,
                                    enc, sizeof(enc));
            fmdn_set_clock_synced(true);
            tag_update_advertising();
            break;
        }

        case FMDN_DATA_ID_READ_PROVISIONING_STATE: {
            if (!fmdn_has_account_key()) {
                err = FMDN_ATT_ERR_UNAUTHENTICATED;
                break;
            }
            const uint8_t *acct_key = fmdn_get_account_key();
            err = verify_request_auth(slot, nonce, data_id, req_auth,
                                      additional, additional_len,
                                      acct_key, FMDN_ACCOUNT_KEY_LEN);
            if (err != 0) {
                break;
            }
            if (additional_len != 0) {
                err = FMDN_ATT_ERR_INVALID_VALUE;
                break;
            }

            bool provisioned = fmdn_is_provisioned();
            uint8_t resp_add[1 + FMDN_EID_LEN];
            resp_add[0] = (uint8_t)(0x02 | (provisioned ? 0x01 : 0x00));
            size_t resp_len = 1;
            if (provisioned) {
                memcpy(&resp_add[1], fmdn_get_current_eid(), FMDN_EID_LEN);
                resp_len += FMDN_EID_LEN;
            }
            (void)send_notification(conn_handle, nonce, data_id,
                                    acct_key, FMDN_ACCOUNT_KEY_LEN,
                                    resp_add, resp_len);
            break;
        }

        case FMDN_DATA_ID_SET_EIK:
        case FMDN_DATA_ID_READ_EIK: {
            if (!fmdn_has_account_key()) {
                err = FMDN_ATT_ERR_UNAUTHENTICATED;
                break;
            }
            const uint8_t *acct_key = fmdn_get_account_key();
            err = verify_request_auth(slot, nonce, data_id, req_auth,
                                      additional, additional_len,
                                      acct_key, FMDN_ACCOUNT_KEY_LEN);
            if (err != 0) {
                break;
            }
            /* Option A provisions/rotates EIK strictly over Serial UART */
            err = FMDN_ATT_ERR_NO_USER_CONSENT;
            break;
        }

        case FMDN_DATA_ID_CLEAR_EIK: {
            if (!fmdn_has_account_key()) {
                err = FMDN_ATT_ERR_UNAUTHENTICATED;
                break;
            }
            const uint8_t *acct_key = fmdn_get_account_key();
            err = verify_request_auth(slot, nonce, data_id, req_auth,
                                      additional, additional_len,
                                      acct_key, FMDN_ACCOUNT_KEY_LEN);
            if (err != 0) {
                break;
            }
            if (!fmdn_is_provisioned()) {
                err = FMDN_ATT_ERR_INVALID_VALUE;
                break;
            }
            if (additional_len != FMDN_CLEAR_UTP_HASH_LEN) {
                err = FMDN_ATT_ERR_INVALID_VALUE;
                break;
            }
            if (!verify_eik_nonce_hash(nonce, additional)) {
                err = FMDN_ATT_ERR_UNAUTHENTICATED;
                break;
            }

            (void)send_notification(conn_handle, nonce, data_id,
                                    acct_key, FMDN_ACCOUNT_KEY_LEN,
                                    NULL, 0);
            tag_schedule_factory_reset(FMDN_FACTORY_RESET_DELAY_MS);
            break;
        }

        case FMDN_DATA_ID_RING: {
            bool skip_auth = fmdn_is_tracking_protection_active() && fmdn_is_skip_ring_auth();
            uint8_t ring_key[FMDN_DERIVED_KEY_LEN] = { 0 };

            if (!skip_auth) {
                if (!fmdn_is_provisioned()) {
                    err = FMDN_ATT_ERR_UNAUTHENTICATED;
                    break;
                }
                fmdn_derive_subkey(FMDN_KEY_SUFFIX_RING, ring_key);
                err = verify_request_auth(slot, nonce, data_id, req_auth,
                                          additional, additional_len,
                                          ring_key, sizeof(ring_key));
                if (err != 0) {
                    memset(ring_key, 0, sizeof(ring_key));
                    break;
                }
            }

            if (additional_len != 4) {
                memset(ring_key, 0, sizeof(ring_key));
                err = FMDN_ATT_ERR_INVALID_VALUE;
                break;
            }

            uint8_t ring_request = additional[0];
            uint16_t timeout_ds = (uint16_t)(((uint16_t)additional[1] << 8) | additional[2]);
            uint8_t volume = additional[3];

            if ((ring_request & ~FMDN_RING_COMPONENTS_ALL) != 0 || volume > FMDN_MAX_VOLUME) {
                memset(ring_key, 0, sizeof(ring_key));
                err = FMDN_ATT_ERR_INVALID_VALUE;
                break;
            }

            if (ring_request == 0) {
                s_ring_conn_handle = conn_handle;
                memcpy(s_ring_nonce, nonce, sizeof(s_ring_nonce));
                s_ring_notified_this_cmd = false;

                fmdn_stop_ringing(FMDN_RING_STATE_STOPPED_GATT);

                if (!s_ring_notified_this_cmd) {
                    s_ring_conn_handle = BLE_HS_CONN_HANDLE_NONE;
                    memset(s_ring_nonce, 0, sizeof(s_ring_nonce));
                    send_ring_notification(conn_handle, nonce,
                                           FMDN_RING_STATE_STOPPED_GATT, 0, 0);
                }
            } else {
                if (timeout_ds == 0 || timeout_ds > FMDN_RING_MAX_TIMEOUT_DS) {
                    memset(ring_key, 0, sizeof(ring_key));
                    err = FMDN_ATT_ERR_INVALID_VALUE;
                    break;
                }

                s_ring_conn_handle = conn_handle;
                memcpy(s_ring_nonce, nonce, sizeof(s_ring_nonce));
                s_ring_notified_this_cmd = false;

                /* fmdn_start_ringing notifies via fmdn_gatt_on_ring_state_changed */
                fmdn_start_ringing(ring_request, timeout_ds, volume);
            }

            memset(ring_key, 0, sizeof(ring_key));
            break;
        }

        case FMDN_DATA_ID_READ_RINGING_STATE: {
            bool skip_auth = fmdn_is_tracking_protection_active() && fmdn_is_skip_ring_auth();
            uint8_t ring_key[FMDN_DERIVED_KEY_LEN];
            const uint8_t *key_ptr = NULL;
            size_t key_len = 0;

            if (fmdn_is_provisioned()) {
                fmdn_derive_subkey(FMDN_KEY_SUFFIX_RING, ring_key);
                key_ptr = ring_key;
                key_len = sizeof(ring_key);
            }

            if (!skip_auth) {
                if (key_ptr == NULL) {
                    err = FMDN_ATT_ERR_UNAUTHENTICATED;
                    break;
                }
                err = verify_request_auth(slot, nonce, data_id, req_auth,
                                          additional, additional_len,
                                          key_ptr, key_len);
                if (err != 0) {
                    memset(ring_key, 0, sizeof(ring_key));
                    break;
                }
            }

            if (additional_len != 0) {
                memset(ring_key, 0, sizeof(ring_key));
                err = FMDN_ATT_ERR_INVALID_VALUE;
                break;
            }

            uint8_t components = fmdn_is_ringing() ? fmdn_get_ringing_components() : 0;
            uint16_t remaining_ds = fmdn_is_ringing() ? fmdn_get_ring_remaining_ds() : 0;
            uint8_t resp_add[3] = {
                components,
                (uint8_t)((remaining_ds >> 8) & 0xFF),
                (uint8_t)(remaining_ds & 0xFF),
            };
            (void)send_notification(conn_handle, nonce, data_id,
                                    key_ptr, key_len, resp_add, sizeof(resp_add));
            memset(ring_key, 0, sizeof(ring_key));
            break;
        }

        case FMDN_DATA_ID_ACTIVATE_UTP: {
            if (!fmdn_is_provisioned()) {
                err = FMDN_ATT_ERR_UNAUTHENTICATED;
                break;
            }
            uint8_t utp_key[FMDN_DERIVED_KEY_LEN];
            fmdn_derive_subkey(FMDN_KEY_SUFFIX_UTP, utp_key);
            err = verify_request_auth(slot, nonce, data_id, req_auth,
                                      additional, additional_len,
                                      utp_key, sizeof(utp_key));
            if (err != 0) {
                memset(utp_key, 0, sizeof(utp_key));
                break;
            }
            if (additional_len > 1) {
                memset(utp_key, 0, sizeof(utp_key));
                err = FMDN_ATT_ERR_INVALID_VALUE;
                break;
            }

            bool skip_ring_auth = (additional_len == 1) && ((additional[0] & 0x01) != 0);
            fmdn_set_tracking_protection(true, skip_ring_auth);
            (void)send_notification(conn_handle, nonce, data_id,
                                    utp_key, sizeof(utp_key), NULL, 0);
            memset(utp_key, 0, sizeof(utp_key));
            fmdn_update_eid();
            tag_handle_utp_changed();
            break;
        }

        case FMDN_DATA_ID_DEACTIVATE_UTP: {
            if (!fmdn_is_provisioned()) {
                err = FMDN_ATT_ERR_UNAUTHENTICATED;
                break;
            }
            uint8_t utp_key[FMDN_DERIVED_KEY_LEN];
            fmdn_derive_subkey(FMDN_KEY_SUFFIX_UTP, utp_key);
            err = verify_request_auth(slot, nonce, data_id, req_auth,
                                      additional, additional_len,
                                      utp_key, sizeof(utp_key));
            if (err != 0) {
                memset(utp_key, 0, sizeof(utp_key));
                break;
            }
            if (additional_len != FMDN_CLEAR_UTP_HASH_LEN) {
                memset(utp_key, 0, sizeof(utp_key));
                err = FMDN_ATT_ERR_INVALID_VALUE;
                break;
            }
            if (!verify_eik_nonce_hash(nonce, additional)) {
                memset(utp_key, 0, sizeof(utp_key));
                err = FMDN_ATT_ERR_UNAUTHENTICATED;
                break;
            }

            fmdn_set_tracking_protection(false, false);
            (void)send_notification(conn_handle, nonce, data_id,
                                    utp_key, sizeof(utp_key), NULL, 0);
            memset(utp_key, 0, sizeof(utp_key));
            fmdn_update_eid();
            tag_handle_utp_changed();
            break;
        }

        default:
            err = FMDN_ATT_ERR_INVALID_VALUE;
            break;
    }

    memset(nonce, 0, sizeof(nonce));
    return err;
}

int fmdn_gatt_access_beacon_actions(uint16_t conn_handle, uint16_t attr_handle,
                                    struct ble_gatt_access_ctxt *ctxt, void *arg) {
    (void)attr_handle;
    (void)arg;

    if (ctxt == NULL || ctxt->om == NULL) {
        return BLE_ATT_ERR_UNLIKELY;
    }

    switch (ctxt->op) {
        case BLE_GATT_ACCESS_OP_READ_CHR:
            return handle_read(conn_handle, ctxt);
        case BLE_GATT_ACCESS_OP_WRITE_CHR:
            return handle_write(conn_handle, ctxt);
        default:
            return BLE_ATT_ERR_UNLIKELY;
    }
}
