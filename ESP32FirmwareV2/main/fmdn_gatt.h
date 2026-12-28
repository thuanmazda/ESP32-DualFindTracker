#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "host/ble_gatt.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Fast Pair / FHN Beacon Actions GATT application error codes */
#define FMDN_ATT_ERR_UNAUTHENTICATED  0x80
#define FMDN_ATT_ERR_INVALID_VALUE    0x81
#define FMDN_ATT_ERR_NO_USER_CONSENT  0x82

/* FHN v1.3 Beacon Actions Data IDs */
#define FMDN_DATA_ID_READ_PARAMETERS         0x00
#define FMDN_DATA_ID_READ_PROVISIONING_STATE 0x01
#define FMDN_DATA_ID_SET_EIK                 0x02
#define FMDN_DATA_ID_CLEAR_EIK               0x03
#define FMDN_DATA_ID_READ_EIK                0x04
#define FMDN_DATA_ID_RING                    0x05
#define FMDN_DATA_ID_READ_RINGING_STATE      0x06
#define FMDN_DATA_ID_ACTIVATE_UTP            0x07
#define FMDN_DATA_ID_DEACTIVATE_UTP          0x08

extern uint16_t fmdn_beacon_actions_handle;

int fmdn_gatt_init(void);
bool fmdn_gatt_is_conn_authenticated(uint16_t conn_handle);
void fmdn_gatt_handle_disconnect(uint16_t conn_handle);
void fmdn_gatt_on_ring_state_changed(uint8_t state, uint8_t components, uint16_t remaining_ds);
int fmdn_gatt_access_beacon_actions(uint16_t conn_handle, uint16_t attr_handle,
                                    struct ble_gatt_access_ctxt *ctxt, void *arg);

#ifdef __cplusplus
}
#endif
