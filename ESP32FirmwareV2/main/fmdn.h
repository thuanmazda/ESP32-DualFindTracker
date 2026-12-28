#ifndef FMDN_H
#define FMDN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FMDN_ROTATION_PERIOD_S         1024
#define FMDN_ROTATION_EXPONENT         10
#define FMDN_EIK_LEN                   32
#define FMDN_ACCOUNT_KEY_LEN           16
#define FMDN_EID_LEN                   20
#define FMDN_DERIVED_KEY_LEN           8

#define FMDN_KEY_SUFFIX_RECOVERY       0x01
#define FMDN_KEY_SUFFIX_RING           0x02
#define FMDN_KEY_SUFFIX_UTP            0x03

#define FMDN_RING_STATE_STARTED         0x00
#define FMDN_RING_STATE_STOPPED_TIMEOUT 0x02
#define FMDN_RING_STATE_STOPPED_BUTTON  0x03
#define FMDN_RING_STATE_STOPPED_GATT    0x04

#define FMDN_RING_COMPONENTS_ALL       0x07
#define FMDN_RING_MAX_TIMEOUT_DS       6000

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*fmdn_ring_state_cb_t)(uint8_t state, uint8_t components, uint16_t remaining_ds);

void fmdn_init(void);
void fmdn_set_ring_state_cb(fmdn_ring_state_cb_t cb);

bool fmdn_is_provisioned(void);
bool fmdn_has_account_key(void);
const uint8_t *fmdn_get_account_key(void);
const uint8_t *fmdn_get_eik(void);
const uint8_t *fmdn_get_current_eid(void);
uint8_t fmdn_get_current_hashed_flags(void);

bool fmdn_is_clock_synced(void);
void fmdn_set_clock_synced(bool synced);
uint32_t fmdn_get_clock(void);
void fmdn_set_clock(uint32_t clock_s);
void fmdn_save_clock(void);

uint32_t fmdn_get_pair_date(void);
bool fmdn_set_pair_date(uint32_t pair_date);

bool fmdn_set_provisioning(const uint8_t eik[32], const uint8_t account_key[16], uint32_t clock_s);
void fmdn_clear_provisioning(void);

void fmdn_compute_eid(const uint8_t eik[32], uint32_t clock_s, uint8_t eid[20], uint8_t *r_hash_lsb);
void fmdn_derive_subkey(uint8_t suffix, uint8_t out[8]);
void fmdn_update_eid(void);
size_t fmdn_build_adv(uint8_t adv[31]);

bool fmdn_is_ringing(void);
void fmdn_start_ringing(uint8_t components, uint16_t timeout_ds, uint8_t volume);
void fmdn_stop_ringing(uint8_t reason);
uint8_t fmdn_get_ringing_components(void);
uint16_t fmdn_get_ring_remaining_ds(void);

bool fmdn_is_tracking_protection_active(void);
bool fmdn_is_skip_ring_auth(void);
void fmdn_set_tracking_protection(bool active, bool skip_ring_auth);

void fmdn_tick(void);
bool fmdn_check_eid_vector(void);

#ifdef __cplusplus
}
#endif

#endif /* FMDN_H */
