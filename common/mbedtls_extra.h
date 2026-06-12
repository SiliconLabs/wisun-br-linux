/*
 * SPDX-License-Identifier: LicenseRef-MSLA
 * Copyright (c) 2021-2023 Silicon Laboratories Inc. (www.silabs.com)
 *
 * The licensor of this software is Silicon Laboratories Inc. Your use of this
 * software is governed by the terms of the Silicon Labs Master Software License
 * Agreement (MSLA) available at [1].  This software is distributed to you in
 * Object Code format and/or Source Code format and is governed by the sections
 * of the MSLA applicable to Object Code, Source Code and Modified Open Source
 * Code. By using this software, you agree to the terms of the MSLA.
 *
 * [1]: https://www.silabs.com/about-us/legal/master-software-license-agreement
 */
#ifndef MBEDTLS_EXTRA_H
#define MBEDTLS_EXTRA_H

/*
 * Provides some functions that may not be available depending on mbedtls
 * version and configuration.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#ifdef HAVE_MBEDTLS
#include "common/log.h"

#include <mbedtls/build_info.h>
#include <mbedtls/md5.h>
#include <mbedtls/pem.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ssl.h>
#include <psa/crypto.h>

static inline const mbedtls_pk_context *mbedtls_x509_crt_pk(const mbedtls_x509_crt *crt)
{
#if MBEDTLS_VERSION_NUMBER >= 0x03010000
    return &crt->pk;
#else
    return &crt->MBEDTLS_PRIVATE(pk);
#endif
}

#if MBEDTLS_VERSION_NUMBER < 0x03020000
static inline bool mbedtls_ssl_is_handshake_over(struct mbedtls_ssl_context *ssl_ctx) {
    return ssl_ctx->private_state == MBEDTLS_SSL_HANDSHAKE_OVER;
}

static inline const unsigned char *mbedtls_pem_get_buffer(mbedtls_pem_context *ctx, size_t *buflen)
{
    *buflen = ctx->MBEDTLS_PRIVATE(buflen);
    return ctx->MBEDTLS_PRIVATE(buf);
}

typedef enum {
    MBEDTLS_SSL_VERSION_UNKNOWN,
    MBEDTLS_SSL_VERSION_TLS1_2 = 0x0303,
    MBEDTLS_SSL_VERSION_TLS1_3 = 0x0304,
} mbedtls_ssl_protocol_version;

static inline void mbedtls_ssl_conf_min_tls_version(mbedtls_ssl_config *conf,
                                                    mbedtls_ssl_protocol_version tls_version)
{
    mbedtls_ssl_conf_min_version(conf, tls_version >> 8, tls_version & 0xff);
}

static inline void mbedtls_ssl_conf_max_tls_version(mbedtls_ssl_config *conf,
                                                    mbedtls_ssl_protocol_version tls_version)
{
    mbedtls_ssl_conf_max_version(conf, tls_version >> 8, tls_version & 0xff);
}
#endif // MBEDTLS_VERSION_NUMBER < 0x03020000

#define XMBEDTLS(func, ...) do {                     \
    int ret;                                         \
                                                     \
    ret = mbedtls_##func(__VA_ARGS__);               \
    FATAL_ON(ret < 0, 2, "%s: mbedtls_%s: %s",       \
             __func__, #func, tr_mbedtls_err(-ret)); \
} while (0)

#define xmbedtls_md5_starts(ctx)                                    XMBEDTLS(md5_starts, ctx)
#define xmbedtls_md5_update(ctx, input, ilen)                       XMBEDTLS(md5_update, ctx, input, ilen)
#define xmbedtls_md5_finish(ctx, output)                            XMBEDTLS(md5_finish, ctx, output)
#define xmbedtls_sha256_starts(ctx, is224)                          XMBEDTLS(sha256_starts, ctx, is224)
#define xmbedtls_sha256_update(ctx, input, ilen)                    XMBEDTLS(sha256_update, ctx, input, ilen)
#define xmbedtls_sha256_finish(ctx, output)                         XMBEDTLS(sha256_finish, ctx, output)
#define xmbedtls_sha256(input, ilen, output, is224)                 XMBEDTLS(sha256, input, ilen, output, is224)
#define xmbedtls_entropy_add_source(ctx, f, p, threshold, strong)   XMBEDTLS(entropy_add_source, ctx, f, p, threshold, strong)

#define XPSA(func, ...) do { \
    psa_status_t ret; \
    \
    ret = psa_##func(__VA_ARGS__); \
    FATAL_ON(ret < 0, 2, "%s: psa_%s: %i", \
             __func__, #func, ret); \
} while (0)

#define xpsa_import_key(attrs, key, klen, key_id)                  XPSA(import_key, attrs, key, klen, key_id)
#define xpsa_destroy_key(key_id)                                   XPSA(destroy_key, key_id)
#define xpsa_mac_sign_setup(op, key_id, alg)                       XPSA(mac_sign_setup, op, key_id, alg)
#define xpsa_mac_sign_finish(op, out, olen, retlen)                XPSA(mac_sign_finish, op, out, olen, retlen)
#define xpsa_mac_update(op, in, ilen)                              XPSA(mac_update, op, in, ilen)
#define xpsa_mac_compute(key_id, alg, in, ilen, out, olen, retlen) XPSA(mac_compute, key_id, alg, in, ilen, out, olen, retlen)

static inline mbedtls_svc_key_id_t psa_import_key_hmac(const uint8_t *key, size_t key_len,
                                                       psa_algorithm_t hash_alg)
{
    mbedtls_svc_key_id_t key_id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;

    psa_set_key_type(&attrs, PSA_KEY_TYPE_HMAC);
    psa_set_key_algorithm(&attrs, PSA_ALG_HMAC(hash_alg));
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_HASH);
    xpsa_import_key(&attrs, key, key_len, &key_id);
    return key_id;
}

#endif

#ifdef MBEDTLS_ERROR_C
#include <mbedtls/error.h>
#else
static inline void mbedtls_strerror(int err, char *out, size_t out_len)
{
    snprintf(out, out_len, "-0x%04x", -err);
}
#endif

#endif
