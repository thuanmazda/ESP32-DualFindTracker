#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "host/ble_gatt.h"

#ifdef __cplusplus
extern "C" {
#endif

/* DULT Accessory Information opcodes (little-endian 16-bit) */
#define DULT_OP_GET_PRODUCT_DATA          0x0003
#define DULT_OP_GET_MANUFACTURER_NAME     0x0004
#define DULT_OP_GET_MODEL_NAME            0x0005
#define DULT_OP_GET_ACCESSORY_CATEGORY    0x0006
#define DULT_OP_GET_PROTOCOL_VERSION      0x0007
#define DULT_OP_GET_ACCESSORY_CAPABILITIES 0x0008
#define DULT_OP_GET_NETWORK_ID            0x0009
#define DULT_OP_GET_FIRMWARE_VERSION      0x000A

#define DULT_RESP_FLAG                    0x0800

/* DULT Non-owner Control opcodes */
#define DULT_OP_SOUND_START               0x0300
#define DULT_OP_SOUND_STOP                0x0301
#define DULT_OP_COMMAND_RESPONSE          0x0302
#define DULT_OP_SOUND_COMPLETED           0x0303
#define DULT_OP_GET_IDENTIFIER            0x0404
#define DULT_OP_GET_IDENTIFIER_RESPONSE   0x0405

/* DULT command response status codes */
#define DULT_STATUS_SUCCESS               0x0000
#define DULT_STATUS_INVALID_STATE         0x0001
#define DULT_STATUS_INVALID_CONFIG        0x0002
#define DULT_STATUS_INVALID_LENGTH        0x0003
#define DULT_STATUS_INVALID_PARAM         0x0004
#define DULT_STATUS_INVALID_COMMAND       0x0005

int dult_init(void);
bool dult_is_sounding(void);
void dult_stop_sound_by_button(void);
void dult_handle_disconnect(uint16_t conn_handle);
void dult_tick(void);
int dult_access_anos(uint16_t conn_handle, uint16_t attr_handle,
                     struct ble_gatt_access_ctxt *ctxt, void *arg);

#ifdef __cplusplus
}
#endif
