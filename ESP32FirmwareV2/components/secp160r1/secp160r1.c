#include "secp160r1.h"

#include <stddef.h>
#include <string.h>

#define uECC_SUPPORTS_secp160r1 1
#define uECC_SUPPORTS_secp192r1 0
#define uECC_SUPPORTS_secp224r1 0
#define uECC_SUPPORTS_secp256r1 0
#define uECC_SUPPORTS_secp256k1 0
#define uECC_SUPPORT_COMPRESSED_POINT 0
#define uECC_ENABLE_VLI_API 0
#define uECC_VLI_NATIVE_LITTLE_ENDIAN 0

/* Namespace micro-ecc public symbols to avoid colliding with ESP-IDF libbt tinycrypt (uECC_*). */
#define uECC_compute_public_key     secp160_uECC_compute_public_key
#define uECC_curve_private_key_size secp160_uECC_curve_private_key_size
#define uECC_curve_public_key_size  secp160_uECC_curve_public_key_size
#define uECC_get_rng                secp160_uECC_get_rng
#define uECC_make_key               secp160_uECC_make_key
#define uECC_secp160r1              secp160_uECC_secp160r1
#define uECC_set_rng                secp160_uECC_set_rng
#define uECC_shared_secret          secp160_uECC_shared_secret
#define uECC_sign                   secp160_uECC_sign
#define uECC_sign_deterministic     secp160_uECC_sign_deterministic
#define uECC_sign_with_k            secp160_uECC_sign_with_k
#define uECC_valid_public_key       secp160_uECC_valid_public_key
#define uECC_verify                 secp160_uECC_verify
#define uECC_compress               secp160_uECC_compress
#define uECC_decompress             secp160_uECC_decompress

/* Include micro-ecc directly so VLI helpers stay static to this unit. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunknown-pragmas"
#include "uECC.c"
#pragma GCC diagnostic pop

int secp160r1_multiply_base_point(const uint8_t number[32],
                                  uint8_t scalar[SECP160R1_COORDINATE_LEN],
                                  uint8_t point_x[SECP160R1_COORDINATE_LEN])
{
    if (!number || !scalar || !point_x) {
        return 0;
    }

    uECC_Curve curve = uECC_secp160r1();
    const wordcount_t num_n_words = BITS_TO_WORDS(curve->num_n_bits);
    const int num_n_bytes = BITS_TO_BYTES(curve->num_n_bits); /* 21 for secp160r1 */

    /* Zero-extend 32-byte big-endian input to 2 * num_n_words words. */
    uint8_t padded[2 * uECC_MAX_WORDS * uECC_WORD_SIZE];
    const size_t padded_len = (size_t)(2 * num_n_words * uECC_WORD_SIZE);
    if (padded_len < 32 || num_n_bytes > 24) {
        return 0;
    }

    memset(padded, 0, sizeof(padded));
    memcpy(padded + padded_len - 32, number, 32);

    uECC_word_t product[2 * uECC_MAX_WORDS];
    uECC_word_t reduced[uECC_MAX_WORDS];
    uECC_vli_bytesToNative(product, padded, (int)padded_len);
    uECC_vli_mmod(reduced, product, curve->n, num_n_words);

    uint8_t scalar_bytes[24];
    memset(scalar_bytes, 0, sizeof(scalar_bytes));
    uECC_vli_nativeToBytes(&scalar_bytes[sizeof(scalar_bytes) - (size_t)num_n_bytes],
                           num_n_bytes,
                           reduced);

    uint8_t public_key[2 * SECP160R1_COORDINATE_LEN];
    const int ok = uECC_compute_public_key(
        &scalar_bytes[sizeof(scalar_bytes) - (size_t)num_n_bytes],
        public_key,
        curve);

    if (ok) {
        memcpy(scalar,
               &scalar_bytes[sizeof(scalar_bytes) - SECP160R1_COORDINATE_LEN],
               SECP160R1_COORDINATE_LEN);
        memcpy(point_x, public_key, SECP160R1_COORDINATE_LEN);
    }

    memset(padded, 0, sizeof(padded));
    memset(product, 0, sizeof(product));
    memset(reduced, 0, sizeof(reduced));
    memset(scalar_bytes, 0, sizeof(scalar_bytes));
    memset(public_key, 0, sizeof(public_key));
    return ok ? 1 : 0;
}
