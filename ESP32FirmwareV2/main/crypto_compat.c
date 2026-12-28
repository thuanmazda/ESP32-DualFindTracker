#include "crypto_compat.h"

#if defined(__has_include) && __has_include("esp_idf_version.h")
#include "esp_idf_version.h"
#endif

#if defined(ESP_IDF_VERSION_MAJOR) && (ESP_IDF_VERSION_MAJOR >= 6)

#include "psa/crypto.h"

static bool ensure_psa_init(void)
{
    static bool s_psa_ready = false;
    if (s_psa_ready) {
        return true;
    }
    if (psa_crypto_init() == PSA_SUCCESS) {
        s_psa_ready = true;
        return true;
    }
    return false;
}

bool crypto_aes_ecb(const uint8_t *key,
                    size_t key_len,
                    const uint8_t *input,
                    uint8_t *output,
                    size_t len,
                    bool is_encrypt)
{
    if (!key || !input || !output || (key_len != 16 && key_len != 32) || (len % 16) != 0) {
        return false;
    }
    if (len == 0) {
        return true;
    }
    if (!ensure_psa_init()) {
        return false;
    }

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, key_len * 8);
    psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);
    psa_set_key_usage_flags(&attr, is_encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);

    psa_key_id_t key_id = 0;
    psa_status_t st = psa_import_key(&attr, key, key_len, &key_id);
    psa_reset_key_attributes(&attr);
    if (st != PSA_SUCCESS) {
        return false;
    }

    psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
    st = is_encrypt ? psa_cipher_encrypt_setup(&op, key_id, PSA_ALG_ECB_NO_PADDING)
                    : psa_cipher_decrypt_setup(&op, key_id, PSA_ALG_ECB_NO_PADDING);
    if (st == PSA_SUCCESS) {
        size_t out_len = 0;
        size_t finish_len = 0;
        st = psa_cipher_update(&op, input, len, output, len, &out_len);
        if (st == PSA_SUCCESS) {
            st = psa_cipher_finish(&op, output + out_len, len - out_len, &finish_len);
        }
        if (st != PSA_SUCCESS || (out_len + finish_len) != len) {
            psa_cipher_abort(&op);
            if (st == PSA_SUCCESS) {
                st = PSA_ERROR_GENERIC_ERROR;
            }
        }
    }

    psa_destroy_key(key_id);
    return (st == PSA_SUCCESS);
}

bool crypto_sha256(const uint8_t *msg, size_t msg_len, uint8_t out[32])
{
    if (!out || (!msg && msg_len > 0)) {
        return false;
    }
    if (!ensure_psa_init()) {
        return false;
    }

    static const uint8_t empty = 0;
    size_t out_len = 0;
    psa_status_t st = psa_hash_compute(PSA_ALG_SHA_256,
                                       msg ? msg : &empty,
                                       msg_len,
                                       out,
                                       32,
                                       &out_len);
    return (st == PSA_SUCCESS && out_len == 32);
}

bool crypto_hmac_sha256(const uint8_t *key,
                        size_t key_len,
                        const uint8_t *msg,
                        size_t msg_len,
                        uint8_t out[32])
{
    if (!key || key_len == 0 || !out || (!msg && msg_len > 0)) {
        return false;
    }
    if (!ensure_psa_init()) {
        return false;
    }

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&attr, key_len * 8);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);

    psa_key_id_t key_id = 0;
    psa_status_t st = psa_import_key(&attr, key, key_len, &key_id);
    psa_reset_key_attributes(&attr);
    if (st != PSA_SUCCESS) {
        return false;
    }

    static const uint8_t empty = 0;
    size_t out_len = 0;
    st = psa_mac_compute(key_id,
                         PSA_ALG_HMAC(PSA_ALG_SHA_256),
                         msg ? msg : &empty,
                         msg_len,
                         out,
                         32,
                         &out_len);
    psa_destroy_key(key_id);
    return (st == PSA_SUCCESS && out_len == 32);
}

#else /* ESP-IDF v5.x (mbedtls legacy API) */

#include "mbedtls/aes.h"
#include "mbedtls/md.h"

bool crypto_aes_ecb(const uint8_t *key,
                    size_t key_len,
                    const uint8_t *input,
                    uint8_t *output,
                    size_t len,
                    bool is_encrypt)
{
    if (!key || !input || !output || (key_len != 16 && key_len != 32) || (len % 16) != 0) {
        return false;
    }
    if (len == 0) {
        return true;
    }

    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);

    int rc = is_encrypt ? mbedtls_aes_setkey_enc(&ctx, key, (unsigned int)(key_len * 8))
                        : mbedtls_aes_setkey_dec(&ctx, key, (unsigned int)(key_len * 8));
    if (rc == 0) {
        const int mode = is_encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT;
        for (size_t off = 0; off < len; off += 16) {
            rc = mbedtls_aes_crypt_ecb(&ctx, mode, input + off, output + off);
            if (rc != 0) {
                break;
            }
        }
    }

    mbedtls_aes_free(&ctx);
    return (rc == 0);
}

bool crypto_sha256(const uint8_t *msg, size_t msg_len, uint8_t out[32])
{
    if (!out || (!msg && msg_len > 0)) {
        return false;
    }

    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!info) {
        return false;
    }

    static const uint8_t empty = 0;
    return (mbedtls_md(info, msg ? msg : &empty, msg_len, out) == 0);
}

bool crypto_hmac_sha256(const uint8_t *key,
                        size_t key_len,
                        const uint8_t *msg,
                        size_t msg_len,
                        uint8_t out[32])
{
    if (!key || key_len == 0 || !out || (!msg && msg_len > 0)) {
        return false;
    }

    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!info) {
        return false;
    }

    static const uint8_t empty = 0;
    return (mbedtls_md_hmac(info, key, key_len, msg ? msg : &empty, msg_len, out) == 0);
}

#endif
