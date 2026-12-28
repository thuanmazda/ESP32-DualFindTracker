#ifndef CRYPTO_COMPAT_H
#define CRYPTO_COMPAT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * AES-ECB encrypt or decrypt a buffer whose length is a multiple of 16 bytes.
 * key_len must be 16 or 32 bytes.
 */
bool crypto_aes_ecb(const uint8_t *key,
                    size_t key_len,
                    const uint8_t *input,
                    uint8_t *output,
                    size_t len,
                    bool is_encrypt);

/**
 * Compute SHA-256 digest of msg (msg_len bytes) into out (32 bytes).
 */
bool crypto_sha256(const uint8_t *msg, size_t msg_len, uint8_t out[32]);

/**
 * Compute HMAC-SHA256 digest using key (key_len bytes) over msg (msg_len bytes).
 */
bool crypto_hmac_sha256(const uint8_t *key,
                        size_t key_len,
                        const uint8_t *msg,
                        size_t msg_len,
                        uint8_t out[32]);

#ifdef __cplusplus
}
#endif

#endif /* CRYPTO_COMPAT_H */
