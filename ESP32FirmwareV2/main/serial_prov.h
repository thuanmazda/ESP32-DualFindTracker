#ifndef SERIAL_PROV_H
#define SERIAL_PROV_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Start the UART/USB-Serial-JTAG provisioning task.
 * Must be called after fmdn_init() and nimble_port_init().
 */
void serial_prov_init(bool crypto_ok);

/**
 * Process any queued provisioning command on the NimBLE host task.
 * Triggered immediately via tag_wake_host() or periodic UI ticks.
 */
void serial_prov_poll(void);

#ifdef __cplusplus
}
#endif

#endif /* SERIAL_PROV_H */
