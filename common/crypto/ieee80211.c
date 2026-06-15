/*
 * Copyright (c) 2016-2020, Pelion and affiliates.
 * Copyright (c) 2021-2023 Silicon Laboratories Inc. (www.silabs.com)
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include <string.h>
#include <stdint.h>
#include <endian.h>
#include <mbedtls/md.h>
#include "common/specs/ieee80211.h"
#include "common/specs/eapol.h"
#include "common/time_extra.h"
#include "common/rand.h"
#include "common/log.h"
#include "common/mathutils.h"
#include "common/mbedtls_extra.h"
#include "common/eapol.h"

#include "ieee80211.h"

bool ieee80211_is_mic_valid(const uint8_t ptk[48], const struct eapol_key_frame *frame,
                            const uint8_t *data, size_t data_len)
{
    struct eapol_hdr eapol = {
        .protocol_version   = EAPOL_PROTOCOL_VERSION,
        .packet_type        = EAPOL_PACKET_TYPE_KEY,
        .packet_body_length = htobe16(sizeof(*frame) + data_len),
    };
    uint8_t hmac[PSA_HASH_LENGTH(PSA_ALG_SHA_1)] = { };
    psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
    mbedtls_svc_key_id_t key_id;

    key_id = psa_import_key_hmac(ieee80211_kck(ptk), IEEE80211_AKM_1_KCK_LEN_BYTES, PSA_ALG_SHA_1);
    xpsa_mac_sign_setup(&op, key_id, PSA_ALG_HMAC(PSA_ALG_SHA_1));
    xpsa_mac_update(&op, (uint8_t *)&eapol, sizeof(eapol));
    xpsa_mac_update(&op, (uint8_t *)frame, offsetof(struct eapol_key_frame, mic));
    xpsa_mac_update(&op, hmac, sizeof(frame->mic));
    xpsa_mac_update(&op, (uint8_t *)frame + offsetof(struct eapol_key_frame, mic) + sizeof(frame->mic),
                    sizeof(*frame) - offsetof(struct eapol_key_frame, mic) - sizeof(frame->mic));
    xpsa_mac_update(&op, data, data_len);
    xpsa_mac_sign_finish(&op, hmac, sizeof(hmac), (size_t[1]){ });
    xpsa_destroy_key(key_id);
    return !memcmp(hmac, frame->mic, sizeof(frame->mic));
}

void ieee80211_prf(const uint8_t *key, size_t key_len, const char *label,
                   const uint8_t *data, size_t data_len,
                   uint8_t *result, size_t result_size)
{
    // Original algorithm works on block of 160 bits. This implementation refers
    // to 20 bytes instead.
    psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
    uint8_t hmac[PSA_HASH_LENGTH(PSA_ALG_SHA_1)];
    mbedtls_svc_key_id_t key_id;

    key_id = psa_import_key_hmac(key, key_len, PSA_ALG_SHA_1);
    for (uint8_t i = 0; i < divup(result_size, 20); i++) {
        xpsa_mac_sign_setup(&op, key_id, PSA_ALG_HMAC(PSA_ALG_SHA_1));
        xpsa_mac_update(&op, (uint8_t *)label, strlen(label) + 1); // A + Y
        xpsa_mac_update(&op, data, data_len);                      // B
        xpsa_mac_update(&op, &i, 1);                               // X
        xpsa_mac_sign_finish(&op, hmac, sizeof(hmac), (size_t[1]){ });
        memcpy(result + i * 20, hmac, MIN(20, result_size - i * 20));
    }
    xpsa_destroy_key(key_id);
}

void ieee80211_generate_nonce(const uint8_t eui64[8], uint8_t nonce_out[32])
{
    struct {
        uint8_t  eui64[8];
        uint64_t now;
    } data = {
        .now = time_now_ms(CLOCK_REALTIME),
    };
    uint8_t random[32];

    memcpy(data.eui64, eui64, sizeof(data.eui64));
    rand_get_n_bytes_random(random, sizeof(random));
    ieee80211_prf(random, sizeof(random), "Init Counter", (const uint8_t *)&data, sizeof(data), nonce_out, 32);
}

void ieee80211_derive_ptk384(const uint8_t pmk[32], const uint8_t auth_eui64[8], const uint8_t supp_eui64[8],
                             const uint8_t auth_nonce[32], const uint8_t supp_nonce[32], uint8_t ptk[48])
{
    struct {
        uint8_t min_eui64[8];
        uint8_t max_eui64[8];
        uint8_t min_nonce[32];
        uint8_t max_nonce[32];
    } data;

    memcpy(data.min_eui64, auth_eui64, sizeof(data.min_eui64));
    memcpy(data.max_eui64, supp_eui64, sizeof(data.max_eui64));
    memcpy(data.min_nonce, auth_nonce, sizeof(data.min_nonce));
    memcpy(data.max_nonce, supp_nonce, sizeof(data.max_nonce));

    if (memcmp(auth_eui64, supp_eui64, 8) > 0) {
        memcpy(data.min_eui64, supp_eui64, sizeof(data.min_eui64));
        memcpy(data.max_eui64, auth_eui64, sizeof(data.max_eui64));
    }
    if (memcmp(auth_nonce, supp_nonce, 32) > 0) {
        memcpy(data.min_nonce, supp_nonce, sizeof(data.min_nonce));
        memcpy(data.max_nonce, auth_nonce, sizeof(data.max_nonce));
    }
    ieee80211_prf(pmk, 32, "Pairwise key expansion", (const uint8_t *)&data, sizeof(data), ptk, 48);
}

void ieee80211_derive_pmkid(const uint8_t pmk[32], const uint8_t auth_eui64[8], const uint8_t supp_eui64[8],
                            uint8_t pmkid[16])
{
    static const char *label = "PMK Name";
    psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
    uint8_t hmac[PSA_HASH_LENGTH(PSA_ALG_SHA_1)];
    mbedtls_svc_key_id_t key_id;

    key_id = psa_import_key_hmac(pmk, 32, PSA_ALG_SHA_1);
    xpsa_mac_sign_setup(&op, key_id, PSA_ALG_HMAC(PSA_ALG_SHA_1));
    xpsa_mac_update(&op, (const uint8_t *)label, strlen(label));
    xpsa_mac_update(&op, auth_eui64, 8);
    xpsa_mac_update(&op, supp_eui64, 8);
    xpsa_mac_sign_finish(&op, hmac, sizeof(hmac), (size_t[1]){ });
    xpsa_destroy_key(key_id);
    memcpy(pmkid, hmac, 16);
}

void ieee80211_install_pmk(struct ieee80211_keys *keys, const uint8_t pmk[32])
{
    // Prevent Key Reinstallation Attacks (https://www.krackattacks.com)
    if (!memcmp(keys->pmk.key, pmk, sizeof(keys->pmk.key))) {
        WARN("sec: ignore reinstallation of pmk");
        return;
    }

    // PTK is derived from the PMK so invalidating the PMK invalidates the PTK.
    ieee80211_wipe_keys(keys);

    memcpy(keys->pmk.key, pmk, sizeof(keys->pmk.key));
    keys->pmk.installation_s = time_now_s(CLOCK_MONOTONIC);

    /*
     *   IEEE 802.11-2020, 12.7.2 EAPOL-Key frames
     * d) Key Replay Counter. This field is represented as an unsigned integer,
     *    and is initialized to 0 when the PMK is established.
     */
    keys->pmk.replay_counter = 0;

    TRACE(TR_SECURITY, "sec: install pmk=%s",
          tr_key(keys->pmk.key, sizeof(keys->pmk.key)));
}

/*
 *   RFC 5216 2.3. Key Hierarchy
 * Key_Material = TLS-PRF-128(master_secret, "client EAP encryption",
 *                            client.random || server.random)
 * MSK          = Key_Material(0,63)
 * Enc-RECV-Key = MSK(0,31) = Peer to Authenticator Encryption Key
 *                (MS-MPPE-Recv-Key in [RFC2548]). Also known as the
 *                PMK in [IEEE-802.11].
 */
void ieee80211_install_pmk_from_eap_tls(void *ctx, mbedtls_ssl_key_export_type type,
                                        const uint8_t *secret, size_t secret_len,
                                        const uint8_t client_random[32],
                                        const uint8_t server_random[32],
                                        mbedtls_tls_prf_types tls_prf_type)
{
    struct ieee80211_keys *keys = ctx;
    uint8_t random[64];
    uint8_t msk[128];
    int ret;

    memcpy(random, client_random, 32);
    memcpy(random + 32, server_random, 32);
    ret = mbedtls_ssl_tls_prf(tls_prf_type, secret, secret_len,
                              "client EAP encryption",
                              random, sizeof(random),
                              msk, sizeof(msk));
    FATAL_ON(ret, 2, "mbedtls_ssl_tls_prf: %s", tr_mbedtls_err(ret));

    ieee80211_install_pmk(keys, msk);
}

void ieee80211_wipe_keys(struct ieee80211_keys *keys)
{
    keys->pmk.installation_s = 0;
    /*
     * NOTE: Randomize bits instead of zeroing: extra safety to avoid storing a
     * predictable value in case other code reads the key field without
     * checking installation_s.
     */
    rand_get_n_bytes_random(keys->pmk.key, sizeof(keys->pmk.key));

    ieee80211_wipe_ptk(&keys->ptk);
    ieee80211_wipe_ptk(&keys->tptk);
}

void ieee80211_wipe_ptk(struct ieee80211_ptk *ptk)
{
    ptk->installation_s = 0;
    rand_get_n_bytes_random(ptk->key, sizeof(ptk->key));
}
