/*
 * SPDX-License-Identifier: LicenseRef-MSLA
 * Copyright (c) 2021-2024 Silicon Laboratories Inc. (www.silabs.com)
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
#include <mbedtls/build_info.h>
#if MBEDTLS_VERSION_NUMBER < 0x04000000
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#endif
#include <mbedtls/debug.h>
#include <mbedtls/oid.h>

#include "common/rand.h"
#include "common/mbedtls_extra.h"
#include "common/time_extra.h"
#include "common/mathutils.h"
#include "common/log.h"

#include "tls.h"

const struct option_struct tls_opts[] = {
    { "key",         offsetof(struct tls_cfg, key),     conf_set_pem, NULL },
    { "certificate", offsetof(struct tls_cfg, cert),    conf_set_pem, NULL },
    { "authority",   offsetof(struct tls_cfg, ca_cert), conf_set_pem, NULL },
    { }
};

int tls_send(void *ctx, const unsigned char *buf, size_t len)
{
    struct tls_client_ctx *tls_client = ctx;

    pktbuf_push_tail(&tls_client->io_tx, buf, len);
    return len;
}

int tls_recv(void *ctx, unsigned char *buf, size_t len)
{
    int ret = MBEDTLS_ERR_SSL_WANT_READ;
    struct tls_client_ctx *tls_client = ctx;

    if (!pktbuf_len(&tls_client->io_rx))
        return ret;

    ret = MIN(pktbuf_len(&tls_client->io_rx), len);
    pktbuf_pop_head(&tls_client->io_rx, buf, ret);

    if (!pktbuf_len(&tls_client->io_rx))
        pktbuf_free(&tls_client->io_rx);
    return ret;
}

void tls_free_client(struct tls_client_ctx *tls_client)
{
    mbedtls_ssl_free(&tls_client->ssl_ctx);
    pktbuf_free(&tls_client->io_rx);
    pktbuf_free(&tls_client->io_tx);
    memset(tls_client, 0, sizeof(struct tls_client_ctx));
}

void tls_init_client(struct tls_ctx *tls, struct tls_client_ctx *tls_client,
                     mbedtls_ssl_export_keys_t *f_export_keys,
                     void *p_export_keys)
{
    int ret;

    mbedtls_ssl_init(&tls_client->ssl_ctx);
    ret = mbedtls_ssl_setup(&tls_client->ssl_ctx, &tls->ssl_config);
    BUG_ON(ret);

    mbedtls_ssl_set_bio(&tls_client->ssl_ctx, tls_client, tls_send, tls_recv, NULL);
    mbedtls_ssl_set_export_keys_cb(&tls_client->ssl_ctx, f_export_keys, p_export_keys);
    mbedtls_ssl_set_hostname(&tls_client->ssl_ctx, NULL);
}

void tls_debug(void *ctx, int level, const char *file, int line, const char *string)
{
    if (string[0] == '\0')
        return;
    // Strip trailing \n
    TRACE(TR_MBEDTLS, "mbedtls: %.*s", (int)strlen(string) - 1, string);
}

static int tls_validate_cert_ext(void *ctx, mbedtls_x509_crt const *crt, mbedtls_x509_buf const *oid,
                                              int critical, const unsigned char *p, const unsigned char *end)
{
    if (!MBEDTLS_OID_CMP(MBEDTLS_OID_CERTIFICATE_POLICIES, oid))
        return 0;
    return -1;
}

// Wi-SUN FAN 1.1v12 6.5.1.1 Wi-SUN IDevID Construction
static int tls_validate_idevid(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    mbedtls_x509_subject_alternative_name san;

    if (depth)
        return 0;

    // AuthorityKeyIdentifier MUST contain only the keyIdentifier field
    if (!crt->authority_key_id.keyIdentifier.p ||
        crt->authority_key_id.authorityCertIssuer.buf.p ||
        crt->authority_key_id.authorityCertSerialNumber.p)
        WARN("unexpected AuthorityKeyIdentifier in client certificate");

    /*
     * KeyUsage MUST have digitalSignature bit set
     *
     * NOTE: Checked by MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8.
     */

    /*
     * SubjectAlternativeName MUST contain one and only one alternative name of
     * type OtherName of type id-on-hardwareModule
     */
    if (crt->subject_alt_names.next ||
        mbedtls_x509_parse_subject_alt_name(&crt->subject_alt_names.buf, &san) ||
        san.type != MBEDTLS_X509_SAN_OTHER_NAME ||
        MBEDTLS_OID_CMP(MBEDTLS_OID_ON_HW_MODULE_NAME, &san.san.other_name.type_id))
        WARN("unexpected SubjectAlternativeName in client certificate");

    // ExtendedKeyUsage MUST contain the object identifier id-kp-wisun-fan-device
    if (!mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE) ||
        mbedtls_x509_crt_check_extended_key_usage(crt, MBEDTLS_OID_WISUN_FAN,
                                                  MBEDTLS_OID_SIZE(MBEDTLS_OID_WISUN_FAN)))
        WARN("missing id-kp-wisun-fan-device in client certificate");

    /*
     * ExtendedKeyUsage MUST contain the object identifier id-kp-clientAuth
     *
     * NOTE: Checked by MBEDTLS_SSL_IS_SERVER.
     */

    return 0;
}

int tls_load_pem(struct mbedtls_x509_crt *cert, const uint8_t *buf, size_t buf_len)
{
    mbedtls_pem_context pem;
    size_t consumed_len = 0;
    const void *parsed_buf;
    size_t parsed_buf_len;
    int loaded_certs = 0;
    size_t used_len = 0;
    int ret = 0;

    mbedtls_pem_init(&pem);

    while (true) {
        ret = mbedtls_pem_read_buffer(&pem, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----",
                                      buf + consumed_len, NULL, 0, &used_len);
        if (ret == MBEDTLS_ERR_PEM_NO_HEADER_FOOTER_PRESENT)
            break; // No more PEM certificates
        FATAL_ON(ret, 1, "%s: mbedtls_pem_read_buffer: %s", __func__, tr_mbedtls_err(ret));
        parsed_buf = mbedtls_pem_get_buffer(&pem, &parsed_buf_len);
        consumed_len += used_len;
        ret = mbedtls_x509_crt_parse_der_with_ext_cb(cert, parsed_buf, parsed_buf_len, true,
                                                     tls_validate_cert_ext, NULL);
        FATAL_ON(ret, 1, "%s: mbedtls_x509_crt_parse_der_with_ext_cb: %s", __func__, tr_mbedtls_err(ret));
        mbedtls_pem_free(&pem);
        loaded_certs++;
    }
    WARN_ON(consumed_len != buf_len - 1, "%s: trailing bytes in certificate", __func__);
    mbedtls_pem_free(&pem);
    return loaded_certs;
}

#if MBEDTLS_VERSION_NUMBER < 0x04000000
static int tls_rand(void *ctx, unsigned char *output, size_t len, size_t *olen)
{
    rand_get_n_bytes_random(output, len);
    *olen = len;
    return 0;
}
#endif

void tls_init(struct tls_ctx *tls, int endpoint, const struct tls_cfg *cfg)
{
    /*
     * Note: mbedtls expects the given configuration variables to always be
     * accessible at the given address.
     * Therefore, these variables must remain static.
     */
    static const mbedtls_x509_crt_profile certificate_profile = {
        .allowed_mds    = MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA256),
        .allowed_pks    = 0xffffffff,
        .allowed_curves = MBEDTLS_X509_ID_FLAG(MBEDTLS_ECP_DP_SECP256R1),
        .rsa_min_bitlen = 0,
    };
    /*
     *   Wi-SUN FAN 1.1v08 - 6.5.2.1 EAPOL Over 802.15.4
     * FAN nodes MUST support the EAP-TLS method with the
     * TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 cipher suite [RFC7251].
     */
    static const int tls_ciphersuites[] = {
        MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
        0,
    };
    /*
     *   Wi-SUN FAN 1.1v08 - 6.5.1 Public Key Infrastructure
     * All Wi-SUN certificates (device, root, and intermediate CA) must contain
     * only an EC P-256 public key in uncompressed format.
     */
    static const uint16_t tls_curves[] = {
        MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1,
        MBEDTLS_SSL_IANA_TLS_GROUP_NONE,
    };
    /*
     *   Wi-SUN FAN 1.1v08 - 6.5.1 Public Key Infrastructure
     * All Wi-SUN certificates MUST only be signed with SHA256withECDSA.
     */
    static const uint16_t tls_sig_hashes[] = {
        (MBEDTLS_SSL_HASH_SHA256 << 8) | MBEDTLS_SSL_SIG_ECDSA,
        MBEDTLS_TLS1_3_SIG_NONE,
    };
#if MBEDTLS_VERSION_NUMBER < 0x04000000
    static mbedtls_ctr_drbg_context ctr_drbg;
    static mbedtls_entropy_context entropy;
#endif
    int ret;

    FATAL_ON(!cfg->key.iov_base, 1, "missing \"key\" parameter");
    FATAL_ON(!cfg->cert.iov_base, 1, "missing \"certificate\" parameter");
    FATAL_ON(!cfg->ca_cert.iov_base, 1, "missing \"authority\" parameter");

#if MBEDTLS_VERSION_NUMBER < 0x04000000
    mbedtls_entropy_init(&entropy);
    /*
     * The default MbedTLS entropy source uses syscall(SYS_getrandom, ...),
     * which is difficult to stub for fuzzing or simulation. Replace with
     * xgetrandom().
     */
    entropy.MBEDTLS_PRIVATE(source_count) = 0;
    ret = mbedtls_entropy_add_source(&entropy, tls_rand, NULL, 0,
                                     MBEDTLS_ENTROPY_SOURCE_STRONG);
    FATAL_ON(ret, 2, "mbedtls_ctr_drbg_seed: %s", tr_mbedtls_err(ret));

    mbedtls_ctr_drbg_init(&ctr_drbg);
    ret = mbedtls_ctr_drbg_seed(&ctr_drbg , mbedtls_entropy_func,
                                &entropy, NULL, 0);
    FATAL_ON(ret, 2, "mbedtls_ctr_drbg_seed: %s", tr_mbedtls_err(ret));
#endif

    mbedtls_x509_crt_init(&tls->ca_cert);
    mbedtls_x509_crt_init(&tls->cert);
    mbedtls_pk_init(&tls->key);
    ret = tls_load_pem(&tls->ca_cert, cfg->ca_cert.iov_base, cfg->ca_cert.iov_len);
    FATAL_ON(!ret, 1, "%s: tls_load_pem: CA certificate not found", __func__);
    ret = tls_load_pem(&tls->cert, cfg->cert.iov_base, cfg->cert.iov_len);
    FATAL_ON(!ret, 1, "%s: tls_load_pem: own certificate not found", __func__);
#if MBEDTLS_VERSION_NUMBER >= 0x04000000
    ret = mbedtls_pk_parse_key(&tls->key, cfg->key.iov_base, cfg->key.iov_len, NULL, 0);
    FATAL_ON(ret, 1, "mbedtls_pk_parse_key: %s", tr_mbedtls_err(ret));
    ret = mbedtls_pk_check_pair(&tls->cert.pk, &tls->key);
    FATAL_ON(ret < 0, 1, "certificate/key mismatch");
#else
    ret = mbedtls_pk_parse_key(&tls->key, cfg->key.iov_base, cfg->key.iov_len, NULL, 0,
                               mbedtls_ctr_drbg_random, &ctr_drbg);
    FATAL_ON(ret, 1, "mbedtls_pk_parse_key: %s", tr_mbedtls_err(ret));
    ret = mbedtls_pk_check_pair(&tls->cert.pk, &tls->key,
                                mbedtls_ctr_drbg_random, &ctr_drbg);
    FATAL_ON(ret < 0, 1, "certificate/key mismatch");
#endif

    mbedtls_ssl_config_init(&tls->ssl_config);
    ret = mbedtls_ssl_config_defaults(&tls->ssl_config, endpoint, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    BUG_ON(ret);
#if MBEDTLS_VERSION_NUMBER < 0x04000000
    mbedtls_ssl_conf_rng(&tls->ssl_config, mbedtls_ctr_drbg_random, &ctr_drbg);
#endif
    ret = mbedtls_ssl_conf_own_cert(&tls->ssl_config, &tls->cert, &tls->key);
    BUG_ON(ret);
    mbedtls_ssl_conf_cert_profile(&tls->ssl_config, &certificate_profile);
    mbedtls_ssl_conf_ca_chain(&tls->ssl_config, &tls->ca_cert, NULL);
    mbedtls_ssl_conf_authmode(&tls->ssl_config, MBEDTLS_SSL_VERIFY_REQUIRED);
    if (endpoint == MBEDTLS_SSL_IS_SERVER)
        mbedtls_ssl_conf_verify(&tls->ssl_config, tls_validate_idevid, NULL);

    mbedtls_ssl_conf_ciphersuites(&tls->ssl_config, tls_ciphersuites);
    mbedtls_ssl_conf_groups(&tls->ssl_config, tls_curves);
    mbedtls_ssl_conf_sig_algs(&tls->ssl_config, tls_sig_hashes);

    if (g_enabled_traces & TR_MBEDTLS) {
        mbedtls_ssl_conf_dbg(&tls->ssl_config, tls_debug, NULL);
        mbedtls_debug_set_threshold(4);
    }

    // TLS v1.2 only
    mbedtls_ssl_conf_min_tls_version(&tls->ssl_config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&tls->ssl_config, MBEDTLS_SSL_VERSION_TLS1_2);
}
