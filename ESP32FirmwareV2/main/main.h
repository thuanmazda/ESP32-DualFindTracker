#ifndef MAIN_H
#define MAIN_H

#include <stdbool.h>
#include <stdint.h>

#include "nvs.h"

#ifdef __cplusplus
extern "C" {
#endif

extern nvs_handle_t g_fmdn_nvs;

void tag_update_advertising(void);
void tag_handle_utp_changed(void);
void tag_schedule_factory_reset(uint32_t delay_ms);
void tag_get_base_mac(uint8_t mac[6]);
void tag_wake_host(void);
void tag_pause_advertising(void);
void tag_resume_advertising(void);

#ifdef __cplusplus
}
#endif

#endif /* MAIN_H */
