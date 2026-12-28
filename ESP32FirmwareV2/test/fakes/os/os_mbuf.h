#pragma once

#include <stdbool.h>
#include <stdint.h>

#define FAKE_OS_MBUF_CAP 256

struct os_mbuf {
    uint8_t om_data[FAKE_OS_MBUF_CAP];
    uint16_t om_len;
    bool om_heap;
};

#define OS_MBUF_PKTLEN(om) ((uint16_t)((om)->om_len))

int os_mbuf_append(struct os_mbuf *om, const void *data, uint16_t len);
int os_mbuf_free_chain(struct os_mbuf *om);
