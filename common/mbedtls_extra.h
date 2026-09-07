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
#include <mbedtls/oid.h>
#include <mbedtls/pem.h>
#include <mbedtls/ssl.h>
#include <psa/crypto.h>

#define XPSA(func, ...) do { \
    psa_status_t ret; \
    \
    ret = psa_##func(__VA_ARGS__); \
    FATAL_ON(ret < 0, 2, "%s: psa_%s: %i", \
             __func__, #func, ret); \
} while (0)

#define xpsa_hash_compute(alg, in, ilen, out, olen, retlen)        XPSA(hash_compute, alg, in, ilen, out, olen, retlen)
#define xpsa_hash_setup(op, alg)                                   XPSA(hash_setup, op, alg)
#define xpsa_hash_update(op, in, ilen)                             XPSA(hash_update, op, in, ilen)
#define xpsa_hash_finish(op, out, olen, retlen)                    XPSA(hash_finish, op, out, olen, retlen)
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
