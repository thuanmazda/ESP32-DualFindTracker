#pragma once

#include <stdint.h>

#include "host/ble_uuid.h"
#include "os/os_mbuf.h"

#define BLE_GATT_SVC_TYPE_END       0
#define BLE_GATT_SVC_TYPE_PRIMARY   1
#define BLE_GATT_SVC_TYPE_SECONDARY 2

#define BLE_GATT_CHR_F_READ         0x0002
#define BLE_GATT_CHR_F_WRITE        0x0008
#define BLE_GATT_CHR_F_NOTIFY       0x0010
#define BLE_GATT_CHR_F_INDICATE     0x0020

#define BLE_GATT_ACCESS_OP_READ_CHR  0
#define BLE_GATT_ACCESS_OP_WRITE_CHR 1

struct ble_gatt_chr_def;

struct ble_gatt_access_ctxt {
    uint8_t op;
    struct os_mbuf *om;
    union {
        const struct ble_gatt_chr_def *chr;
        const void *dsc;
    };
};

typedef int ble_gatt_access_fn(uint16_t conn_handle, uint16_t attr_handle,
                               struct ble_gatt_access_ctxt *ctxt, void *arg);

struct ble_gatt_chr_def {
    const ble_uuid_t *uuid;
    ble_gatt_access_fn *access_cb;
    void *arg;
    const void *descriptors;
    uint16_t flags;
    uint8_t min_key_size;
    uint16_t *val_handle;
};

struct ble_gatt_svc_def {
    uint8_t type;
    const ble_uuid_t *uuid;
    const struct ble_gatt_svc_def **includes;
    const struct ble_gatt_chr_def *characteristics;
};

int ble_gatts_count_cfg(const struct ble_gatt_svc_def *defs);
int ble_gatts_add_svcs(const struct ble_gatt_svc_def *svcs);
int ble_gatts_notify_custom(uint16_t conn_handle, uint16_t att_handle, struct os_mbuf *om);
int ble_gatts_indicate_custom(uint16_t conn_handle, uint16_t att_handle, struct os_mbuf *om);
