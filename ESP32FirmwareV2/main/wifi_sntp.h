#ifndef WIFI_SNTP_H
#define WIFI_SNTP_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WIFI_SNTP_SSID_MAX_LEN 32
#define WIFI_SNTP_PASS_MAX_LEN 64

void wifi_sntp_init(void);
bool wifi_sntp_is_supported(void);
bool wifi_sntp_has_credentials(void);
bool wifi_sntp_set_credentials(const char *ssid, const char *pass);
void wifi_sntp_clear_credentials(void);
bool wifi_sntp_sync_once(uint32_t timeout_s, uint32_t *out_unix_s);

#ifdef __cplusplus
}
#endif

#endif /* WIFI_SNTP_H */
