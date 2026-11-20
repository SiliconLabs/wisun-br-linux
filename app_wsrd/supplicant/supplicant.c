/*
 * SPDX-License-Identifier: LicenseRef-MSLA
 * Copyright (c) 2024 Silicon Laboratories Inc. (www.silabs.com)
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
#include <endian.h>
#include <stddef.h>

#include <mbedtls/debug.h>

#include "common/specs/ieee802159.h"
#include "common/specs/ieee80211.h"
#include "common/specs/eapol.h"
#include "common/specs/eap.h"
#include "common/specs/ws.h"
#include "common/crypto/ieee80211.h"
#include "common/crypto/ws_keys.h"
#include "common/mbedtls_extra.h"
#include "common/string_extra.h"
#include "common/time_extra.h"
#include "common/mathutils.h"
#include "common/memutils.h"
#include "common/eapol.h"
#include "common/eui64.h"
#include "common/iobuf.h"
#include "common/bits.h"
#include "common/rand.h"
#include "common/kde.h"

#include "supplicant_storage.h"
#include "supplicant_eap.h"
#include "supplicant_key.h"

#include "supplicant.h"

void supp_update_frame_counter(struct supp_ctx *supp, int key_index, uint32_t frame_counter)
{
    if (!ws_gtk_installed(&supp->gtks[key_index - 1]))
        return;
    supp->gtks[key_index - 1].frame_counter = frame_counter;
    supp_storage_store(supp, false);
}

void supp_send_eapol(struct supp_ctx *supp, uint8_t kmp_id, const void *buf, size_t buf_len)
{
    struct eui64 dst = supp->get_target(supp);
    const struct eapol_hdr *hdr;

    BUG_ON(buf_len < sizeof(*hdr));
    hdr = buf;

    if (eui64_is_bc(&dst)) {
        TRACE(TR_DROP, "drop %-9s: no eapol target available", "eapol");
        return;
    }

    TRACE(TR_SECURITY, "sec: %-8s type=%s length=%u", "tx-eapol",
          val_to_str(hdr->packet_type, eapol_frames, "[UNK]"), be16toh(hdr->packet_body_length));
    supp->sendto_mac(supp, kmp_id, buf, buf_len, &dst);
}

static void supp_failure_key_request(struct rfc8415_txalg *txalg)
{
    struct supp_ctx *supp = container_of(txalg, struct supp_ctx, key_request_txalg);

    TRACE(TR_SECURITY, "sec: no valid response to key request after %d retries", supp->key_request_txalg.mrc);
    supp->on_failure(supp);
}

static void supp_timeout_key_request(struct rfc8415_txalg *txalg)
{
    struct supp_ctx *supp = container_of(txalg, struct supp_ctx, key_request_txalg);
    struct eapol_key_frame frame = {
        .descriptor_type = EAPOL_IEEE80211_KEY_DESCRIPTOR_TYPE,
        .information = htobe16(FIELD_PREP(IEEE80211_MASK_KEY_INFO_VERSION, IEEE80211_KEY_INFO_VERSION) |
                               FIELD_PREP(IEEE80211_MASK_KEY_INFO_REQ, true)),
        .replay_counter = htobe64(supp->keys.pmk.replay_counter),
    };
    struct pktbuf buf = { };
    uint8_t pmkid[16];
    uint8_t ptkid[16];
    uint8_t lgtkl = 0;
    uint8_t gtkl = 0;

    ieee80211_derive_pmkid(supp->keys.pmk.key, supp->auth_eui64.u8, supp->cfg->eui64.u8, pmkid);
    ws_derive_ptkid(supp->keys.ptk.key, supp->auth_eui64.u8, supp->cfg->eui64.u8, ptkid);

    gtkl = ws_gtkl(supp->gtks, WS_GTK_COUNT);
    lgtkl = ws_gtkl(&supp->gtks[WS_GTK_COUNT], WS_LGTK_COUNT);

    if (supp->keys.pmk.installation_s)
        kde_write_pmkid(&buf, pmkid);
    if (supp->keys.ptk.installation_s)
        kde_write_ptkid(&buf, ptkid);
    kde_write_gtkl(&buf, gtkl);
    kde_write_lgtkl(&buf, lgtkl);
    kde_write_nr(&buf, WS_NR_ROLE_ROUTER);
    frame.data_length = htobe16(pktbuf_len(&buf));
    pktbuf_push_head(&buf, &frame, sizeof(frame));
    eapol_write_hdr_head(&buf, EAPOL_PACKET_TYPE_KEY);
    supp_send_eapol(supp, IEEE802159_KMP_ID_8021X, pktbuf_head(&buf), pktbuf_len(&buf));
    pktbuf_free(&buf);
}

void supp_on_eap_success(struct supp_ctx *supp)
{
    // Store PMK
    supp_storage_store(supp, true);
    // Wait for 4-Way Handshake message 1
    timer_start_rel(NULL, &supp->failure_timer, supp->cfg->timeout_ms);
}

static void supp_failure_timer_timeout(struct timer_group *group, struct timer_entry *timer)
{
    struct supp_ctx *supp = container_of(timer, struct supp_ctx, failure_timer);

    /*
     *   IEEE 802.1X-2020, 8.8 Supplicant PAE counters
     * See "suppAuthTimeoutsWhileAuthenticating".
     *
     * Note: considering Wi-SUN adds the notion of EAPOL target, we consider a
     * such timeout as a failure and fallback to EAPOL Target selection.
     */
    TRACE(TR_SECURITY, "sec: next eapol packet timeout");
    supp->on_failure(supp);
}

void supp_recv_eapol(struct supp_ctx *supp, uint8_t kmp_id,
                     const uint8_t *buf, size_t buf_len)
{
    const struct eapol_hdr *eapol_hdr;
    struct iobuf_read iobuf = {
        .data_size = buf_len,
        .data = buf,
    };

    if (!supp->running) {
        TRACE(TR_DROP, "drop %-9s: supplicant not runnning", "eapol");
        return;
    }

    eapol_hdr = iobuf_pop_data_ptr(&iobuf, sizeof(*eapol_hdr));
    if (!eapol_hdr) {
        TRACE(TR_DROP, "drop %-9s: invalid eapol header", "eapol");
        return;
    }
    if (eapol_hdr->protocol_version != EAPOL_PROTOCOL_VERSION) {
        TRACE(TR_DROP, "drop %-9s: unsupported eapol protocol version %d", "eapol", eapol_hdr->protocol_version);
        return;
    }

    if ((kmp_id == IEEE802159_KMP_ID_8021X && eapol_hdr->packet_type != EAPOL_PACKET_TYPE_EAP) ||
        (kmp_id == IEEE802159_KMP_ID_80211_4WH && eapol_hdr->packet_type != EAPOL_PACKET_TYPE_KEY) ||
        (kmp_id == IEEE802159_KMP_ID_80211_GKH && eapol_hdr->packet_type != EAPOL_PACKET_TYPE_KEY)) {
        TRACE(TR_DROP, "drop %-9s: invalid eapol packet type %s for KMP ID %d", "eapol",
              val_to_str(eapol_hdr->packet_type, eapol_frames, "[UNK]"), kmp_id);
        return;
    }

    TRACE(TR_SECURITY, "sec: %-8s type=%s length=%d", "rx-eapol",
          val_to_str(eapol_hdr->packet_type, eapol_frames, "[UNK]"), ntohs(eapol_hdr->packet_body_length));

    /*
     *   RFC3748 - 4.2. Success and Failure
     * Because the Success and Failure packets are not
     * acknowledged, they are not retransmitted by the authenticator, and
     * may be potentially lost. A peer MUST allow for this circumstance as
     * described in this note.
     */
    if (mbedtls_ssl_is_handshake_over(&supp->tls_client.ssl_ctx) &&
        eapol_hdr->packet_type != EAPOL_PACKET_TYPE_EAP && !timer_stopped(&supp->failure_timer))
        supp_on_eap_success(supp);

    switch (eapol_hdr->packet_type) {
    case EAPOL_PACKET_TYPE_EAP:
        supp_eap_recv(supp, &iobuf);
        break;
    case EAPOL_PACKET_TYPE_KEY:
        supp_key_recv(supp, &iobuf);
        break;
    default:
        TRACE(TR_DROP, "drop %-9s: unsupported eapol packet type %d", "eapol", eapol_hdr->packet_type);
        break;
    }
}

/*
 *   Wi-SUN FAN 1.1v08, 6.3.4.6.3.2.5 FFN Join State 5: Operational
 * A previously installed GTK[X] expires. At the expiry time, the GTK is
 * removed both from the Border Router and PAN FFNs (all setting their local
 * hash value to 0).
 */
static void supp_gtk_expiration_timer_timeout(struct timer_group *group, struct timer_entry *timer)
{
    struct supp_ctx *supp = container_of(group, struct supp_ctx, timer_group);
    struct ws_gtk *gtk = container_of(timer, struct ws_gtk, expiration_timer);
    const int slot = (int)(gtk - supp->gtks);
    const int count = slot >= WS_GTK_COUNT ? WS_LGTK_COUNT : WS_GTK_COUNT;
    const int offset = slot >= WS_GTK_COUNT ? WS_GTK_COUNT : 0;

    TRACE(TR_SECURITY, "sec: %s expired", tr_gtkname(slot));
    supp->on_gtk_change(supp, NULL, 0, slot + 1);
    ws_gtk_clear(group, gtk);
    supp_storage_store(supp, true);
    for (int i = 0; i < count; i++)
        if (ws_gtk_installed(&supp->gtks[i + offset]))
            return;
    TRACE(TR_SECURITY, "sec: no more %s installed", slot >= WS_GTK_COUNT ? "LGTK" : "GTK");
    // TODO: remove when LFNs are supported
    if (slot >= WS_GTK_COUNT)
        return;
    supp->on_failure(supp);
}

void supp_revoke_gtk(struct supp_ctx *supp, uint8_t slot)
{
    BUG_ON(slot >= ARRAY_SIZE(supp->gtks) || timer_stopped(&supp->gtks[slot].expiration_timer));
    TRACE(TR_SECURITY, "sec: %s revoked", tr_gtkname(slot));
    timer_stop(&supp->timer_group, &supp->gtks[slot].expiration_timer);
    if (supp->gtks[slot].expiration_timer.callback)
        supp->gtks[slot].expiration_timer.callback(&supp->timer_group, &supp->gtks[slot].expiration_timer);
}

bool supp_gtkhash_mismatch(struct supp_ctx *supp, const uint8_t gtkhash[8], uint8_t gtkhash_index)
{
    uint8_t hash[PSA_HASH_LENGTH(PSA_ALG_SHA_256)] = { };
    bool mismatch;

    if (!supp->running)
        return true;

    if (timer_stopped(&supp->gtks[gtkhash_index - 1].expiration_timer)) {
        mismatch = memzcmp(gtkhash, 8);
    } else {
        xpsa_hash_compute(PSA_ALG_SHA_256, supp->gtks[gtkhash_index - 1].key, 16,
                          hash, sizeof(hash), (size_t[1]){ });
        mismatch = memcmp(hash + 24, gtkhash, 8);
    }
    if (mismatch)
        TRACE(TR_SECURITY, "sec: %sgtkhash[%u] mismatch cur=%s new=%s",
              gtkhash_index < WS_GTK_COUNT ? "" : "l",
              gtkhash_index < WS_GTK_COUNT ? gtkhash_index - 1 :
                                             gtkhash_index - 1 - WS_GTK_COUNT,
              tr_key(hash + 24, 8), tr_key(gtkhash, 8));
    return mismatch;
}

void supp_start_key_request(struct supp_ctx *supp,
                            const uint8_t gtkhash[WS_GTK_COUNT + WS_LGTK_COUNT][8])
{
    if (!rfc8415_txalg_stopped(&supp->key_request_txalg) || !timer_stopped(&supp->failure_timer))
        return;

    // NOTE: Accelerate key request for the first (L)GTK
    if (!ws_gtkl(supp->gtks, WS_GTK_COUNT) ||
        (gtkhash && memzcmp(gtkhash + WS_GTK_COUNT, 8 * WS_LGTK_COUNT) &&
         !ws_gtkl(supp->gtks + WS_GTK_COUNT, WS_LGTK_COUNT)))
        supp->key_request_txalg.max_delay_s = 30; // Unspecified
    else
        supp->key_request_txalg.max_delay_s = supp->cfg->gtk_max_mismatch_s;

    rfc8415_txalg_start(&supp->key_request_txalg);
    supp->running = true;
    TRACE(TR_SECURITY, "sec: %-8s tx=%"PRIu64"ms", "eapol-key",
          timer_duration_ms(&supp->key_request_txalg.timer_delay));
}

void supp_reset(struct supp_ctx *supp)
{
    supp->running = false;
    rfc8415_txalg_stop(&supp->key_request_txalg);
    timer_stop(NULL, &supp->failure_timer);
    supp_eap_tls_reset(supp);
    for (uint8_t i = 0; i < ARRAY_SIZE(supp->gtks); i++) {
        if (ws_gtk_installed(&supp->gtks[i])) {
            ws_gtk_counter_store(&supp->gtks[i]);
            supp->on_gtk_change(supp, NULL, 0, i + 1);
        }
        ws_gtk_clear(&supp->timer_group, &supp->gtks[i]);
    }
    supp->auth_gtkl = 0;
}

void supp_init(struct supp_ctx *supp)
{
    BUG_ON(!supp->sendto_mac);
    BUG_ON(!supp->get_target);
    BUG_ON(!supp->on_gtk_change);
    BUG_ON(!supp->on_failure);

    timer_group_init(&supp->timer_group);
    supp->failure_timer.callback = supp_failure_timer_timeout;
    supp->key_request_txalg.tx = supp_timeout_key_request;
    supp->key_request_txalg.fail = supp_failure_key_request;
    for (int i = 0; i < ARRAY_SIZE(supp->gtks); i++)
        supp->gtks[i].expiration_timer.callback = supp_gtk_expiration_timer_timeout;
    rfc8415_txalg_init(&supp->key_request_txalg);

    tls_init(&supp->tls, MBEDTLS_SSL_IS_CLIENT, &supp->cfg->tls);
    tls_init_client(&supp->tls, &supp->tls_client,
                    ieee80211_install_pmk_from_eap_tls, &supp->keys);
    ieee80211_wipe_keys(&supp->keys);
}
