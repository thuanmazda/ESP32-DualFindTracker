#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "host/ble_hs.h"

#if !defined(ESP_PLATFORM) && !defined(BLE_ADDR_RANDOM)
#define BLE_ADDR_RANDOM (0x01)
typedef struct {
    uint8_t type;
    uint8_t val[6];
} ble_addr_t;
#endif

#define APPLE_FINDMY_PUBKEY_LEN 28
#define APPLE_FINDMY_ADV_LEN    31
#define APPLE_FINDMY_MAX_KEYS   16

#ifdef __cplusplus
extern "C" {
#endif

void apple_findmy_init(void);
bool apple_findmy_is_enabled(void);
size_t apple_findmy_key_count(void);
size_t apple_findmy_current_index(void);
bool apple_findmy_set_single_key(const uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN]);
bool apple_findmy_add_key(const uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN]);
void apple_findmy_clear_keys(void);
bool apple_findmy_select_key_for_clock(uint32_t clock_s, uint32_t rotation_period_s);
bool apple_findmy_get_current_pubkey(uint8_t out[APPLE_FINDMY_PUBKEY_LEN]);
bool apple_findmy_build_addr(const uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN], ble_addr_t *out_addr);
size_t apple_findmy_build_adv(const uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN], uint8_t status_byte, uint8_t adv[APPLE_FINDMY_ADV_LEN]);
void apple_findmy_format_mac(const uint8_t pubkey[APPLE_FINDMY_PUBKEY_LEN], char out[18]);

#ifdef __cplusplus
}
#endif
