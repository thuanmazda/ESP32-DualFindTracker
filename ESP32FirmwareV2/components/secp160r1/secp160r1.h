#ifndef SECP160R1_H
#define SECP160R1_H

#include <stdint.h>

#define SECP160R1_COORDINATE_LEN 20

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Reduce a 32-byte big-endian integer modulo the secp160r1 curve order n,
 * then multiply the base point G by that scalar.
 *
 * @param number  32-byte big-endian input value (e.g. AES-256-ECB output).
 * @param scalar  Output 20-byte big-endian scalar (low 20 bytes of r mod n).
 * @param point_x Output 20-byte big-endian x-coordinate of (scalar * G).
 * @return 1 on success, 0 on failure.
 */
int secp160r1_multiply_base_point(const uint8_t number[32],
                                  uint8_t scalar[SECP160R1_COORDINATE_LEN],
                                  uint8_t point_x[SECP160R1_COORDINATE_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* SECP160R1_H */
