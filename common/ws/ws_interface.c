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
#include <errno.h>

#include "common/specs/ieee802154.h"
#include "common/specs/ieee802159.h"
#include "common/specs/ws.h"
#include "common/ws/ws_ewma.h"
#include "common/sys_queue_extra.h"
#include "common/ieee802154_ie.h"
#include "common/string_extra.h"
#include "common/duty_cycle.h"
#include "common/mathutils.h"
#include "common/memutils.h"
#include "common/version.h"
#include "common/sl_ws.h"
#include "common/dbus.h"
#include "common/mpx.h"

#include "ws_interface.h"

static const struct name_value ws_frames[] = {
    { "adv",       WS_FT_PA },
    { "adv-sol",   WS_FT_PAS },
    { "cfg",       WS_FT_PC },
    { "cfg-sol",   WS_FT_PCS },
    { "data",      WS_FT_DATA },
    { "ack",       WS_FT_ACK },
    { "eapol",     WS_FT_EAPOL },
    { "l-adv",     WS_FT_LPA },
    { "l-adv-sol", WS_FT_LPAS },
    { "l-cfg",     WS_FT_LPC },
    { "l-cfg-sol", WS_FT_LPCS },
    { "l-tsync",   WS_FT_LTS },
    { "dc-sol",    SL_FT_DCS },
    { "dc-adv",    SL_FT_DCA },
    { "dc-id",     SL_FT_DCI },
    { "dc-id-sol", SL_FT_DCIS },
    { NULL },
};

const char *tr_ws_frame(uint8_t type)
{
    return val_to_str(type, ws_frames, "unknown");
}

static void ws_print_ind(const struct ws_ind *ind, uint8_t type, uint16_t pan_version)
{
    unsigned int tr_domain;

    if (type == WS_FT_DATA || type == WS_FT_ACK || type == WS_FT_EAPOL)
        tr_domain = TR_15_4_DATA;
    else
        tr_domain = TR_15_4_MNGT;

    if (ind->hdr.pan_id != UINT16_MAX) {
        if (type == WS_FT_PC)
            TRACE(tr_domain, "rx-15.4 %-9s src:%s panid:0x%04x panver:%u (%ddBm)",
                  tr_ws_frame(type), tr_eui64(ind->hdr.src.u8),
                  ind->hdr.pan_id, pan_version, ind->hif->rx_power_dbm);
        else
            TRACE(tr_domain, "rx-15.4 %-9s src:%s panid:0x%04x (%ddBm)",
                  tr_ws_frame(type), tr_eui64(ind->hdr.src.u8),
                  ind->hdr.pan_id, ind->hif->rx_power_dbm);
    } else {
        TRACE(tr_domain, "rx-15.4 %-9s src:%s (%ddBm)",
              tr_ws_frame(type), tr_eui64(ind->hdr.src.u8),
              ind->hif->rx_power_dbm);
    }
}

static void ws_write_ies(struct ws_ctx *ws, struct iobuf_write *iobuf, uint8_t frame_type,
                         struct wh_ie_list *wh_ies, struct wp_ie_list *wp_ies, uint16_t multiplex_id)
{
    bool has_ie_wp = false;
    struct ws_ie *ie;
    int offset;

    BUG_ON(wh_ies->utt && wh_ies->sl_utt);

    if (wh_ies->utt)
        ws_wh_utt_write(iobuf, frame_type);
    if (wh_ies->bt) {
        BUG_ON(!ws->fhss.bc_interval);
        ws_wh_bt_write(iobuf);
    }
    if (wh_ies->sl_utt)
        ws_wh_sl_utt_write(iobuf, frame_type);
    if (wh_ies->sl_dc_id)
        ws_wh_sl_dc_id_write(iobuf, wh_ies->sl_dc_id);
    if (wh_ies->ea)
        ws_wh_ea_write(iobuf, wh_ies->ea);
    SLIST_FOREACH(ie, &ws->ie_list, link) {
        if (!(ie->frame_type_mask & BIT(frame_type)))
            continue;
        if (ie->ie_type == WS_IE_TYPE_HEADER)
            iobuf_push_data(iobuf, ie->buf.data, ie->buf.len);
        else
            has_ie_wp = true;
    }
    // TODO: remaning WH-IEs
    if (!memzcmp(wp_ies, sizeof(struct wp_ie_list)) && !multiplex_id && !has_ie_wp)
        return;

    ieee802154_ie_push_header(iobuf, IEEE802154_IE_ID_HT1);

    offset = ieee802154_ie_push_payload(iobuf, IEEE802154_IE_ID_WP);
    if (wp_ies->us)
        ws_wp_nested_us_write(iobuf, &ws->fhss);
    if (wp_ies->bs)
        ws_wp_nested_bs_write(iobuf, &ws->fhss);
    if (wp_ies->pan)
        ws_wp_nested_pan_write(iobuf, wp_ies->pan->pan_size, wp_ies->pan->routing_cost, wp_ies->pan->use_parent_bs_ie,
                               wp_ies->pan->routing_method, wp_ies->pan->lfn_window_style, wp_ies->pan->fan_tps_version);
    if (wp_ies->panver)
        ws_wp_nested_panver_write(iobuf, (uint16_t)ws->pan_version);
    if (wp_ies->gtkhash)
        ws_wp_nested_gtkhash_write(iobuf, ws->gtkhash);
    if (wp_ies->netname)
        ws_wp_nested_netname_write(iobuf, ws->netname);
    if (wp_ies->jm)
        ws_wp_nested_jm_write(iobuf, &ws->jm);
    if (wp_ies->pom)
        ws_wp_nested_pom_write(iobuf, ws->phy.phy_op_modes, true);
    SLIST_FOREACH(ie, &ws->ie_list, link)
        if (ie->frame_type_mask & BIT(frame_type) &&
            ie->ie_type != WS_IE_TYPE_HEADER)
            iobuf_push_data(iobuf, ie->buf.data, ie->buf.len);
    // TODO: remaning WP-IEs
    ieee802154_ie_fill_len_payload(iobuf, offset);
}

// Returns true if the rates do not use the default values
static bool ws_fill_rates(struct ws_ctx *ws, struct ws_neigh *neigh,
                          struct rcp_rate_info rates[4])
{
    memset(rates, 0, sizeof(struct rcp_rate_info) * 4);
    rates[0].phy_mode_id = ws->phy.params->phy_mode_id;
    rates[0].tx_attempts = ws->phy.tx_attempts;
    rates[0].tx_power_dbm = ws->phy.tx_power_dbm;

    if (ws->phy.enable_apc && neigh)
        rates[0].tx_power_dbm = ws->phy.params->modulation == MODULATION_OFDM ?
                                neigh->apc.txpow_dbm_ofdm :
                                neigh->apc.txpow_dbm_fsk;

    // TODO: mode switch
    return rates[0].tx_power_dbm != ws->phy.tx_power_dbm;
}

static struct rcp_rate_info *ws_get_rate(struct rcp_rate_info rates[4], int tx_count)
{
    for (int i = 0; i < 4; i++) {
        if (tx_count <= rates[i].tx_attempts)
            return &rates[i];
        tx_count -= rates[i].tx_attempts;
    }
    FATAL(3, "unexpected tx-count=%i", tx_count);
}

void ws_if_recv_ind(struct rcp *rcp, const struct rcp_rx_ind *hif_ind)
{
    struct ws_ctx *ws = container_of(rcp, struct ws_ctx, rcp);
    struct ws_ind ind = { .hif = hif_ind };
    struct iobuf_read ie_payload;
    struct ws_utt_ie ie_utt;
    struct ws_bt_ie ie_bt;
    struct ws_fc_ie ie_fc;
    uint16_t pan_version;
    bool has_bt_ie;
    int ret;

    ret = ieee802154_frame_parse(hif_ind->frame, hif_ind->frame_len,
                                 &ind.hdr, &ind.ie_hdr, &ie_payload);
    if (ret < 0)
        return;
    if (!ws_wh_sl_utt_read(ind.ie_hdr.data, ind.ie_hdr.data_size, &ie_utt) &&
        !ws_wh_utt_read(ind.ie_hdr.data, ind.ie_hdr.data_size, &ie_utt)) {
        TRACE(TR_DROP, "drop %-9s: missing UTT-IE", "15.4");
        return;
    }
    has_bt_ie = ws_wh_bt_read(ind.ie_hdr.data, ind.ie_hdr.data_size, &ie_bt);
    // HACK: In FAN 1.0 the source address is elided in EDFE response frames
    if (ws_wh_fc_read(ind.ie_hdr.data, ind.ie_hdr.data_size, &ie_fc)) {
        if (!eui64_is_bc(&ind.hdr.src))
            ws->edfe_src = ind.hdr.src;
        else
            ind.hdr.src = ws->edfe_src;
    }

    ieee802154_ie_find_payload(ie_payload.data, ie_payload.data_size,
                               IEEE802154_IE_ID_WP, &ind.ie_wp);
    ieee802154_ie_find_payload(ie_payload.data, ie_payload.data_size,
                               IEEE802154_IE_ID_MPX, &ind.ie_mpx);

    ind.neigh = ws_neigh_get(&ws->neigh_table, &ind.hdr.src);
    if (!ind.neigh)
        ind.neigh = ws_neigh_add(&ws->neigh_table, &ind.hdr.src,
                                 WS_NR_ROLE_ROUTER, ws->phy.tx_power_dbm);
    else
        ws_neigh_refresh(&ws->neigh_table, ind.neigh, ind.neigh->lifetime_s);

    if (ind.hdr.key_index) {
        if (ind.hdr.sec_level != IEEE802154_SEC_LEVEL_ENC_MIC64) {
            TRACE(TR_DROP, "drop %-9s: unsupported security level", "15.4");
            return;
        }
        FATAL_ON(ind.hdr.key_index < 1 || ind.hdr.key_index > HIF_KEY_COUNT, 3);
        if (ind.neigh->frame_counter_min[ind.hdr.key_index - 1] > ind.hdr.frame_counter ||
            ind.neigh->frame_counter_min[ind.hdr.key_index - 1] == UINT32_MAX) {
            TRACE(TR_DROP, "drop %-9s: frame cnt=%u < cnt-min=%u for key-idx=%u src=%s",
                  "15.4", ind.hdr.frame_counter,
                  ind.neigh->frame_counter_min[ind.hdr.key_index - 1],
                  ind.hdr.key_index,
                  tr_eui64(ind.neigh->eui64.u8));
            return;
        }
        ind.neigh->frame_counter_min[ind.hdr.key_index - 1] = add32sat(ind.hdr.frame_counter, 1);
    }

    ws_neigh_ut_update(&ind.neigh->fhss, ie_utt.ufsi,
                       ind.hif->timestamp_us, &ind.hdr.src);
    if (has_bt_ie)
        ws_neigh_bt_update(&ind.neigh->fhss, ie_bt.broadcast_slot_number,
                           ie_bt.broadcast_interval_offset, ind.hif->timestamp_us);
    ind.neigh->rsl_in_dbm_unsecured = ws_ewma_next(ind.neigh->rsl_in_dbm_unsecured,
                                                         hif_ind->rx_power_dbm, WS_EWMA_SF);

    if (ind.hdr.key_index)
        ind.neigh->rsl_in_dbm = ws_ewma_next(ind.neigh->rsl_in_dbm,
                                                   hif_ind->rx_power_dbm, WS_EWMA_SF);

    if (ind.hdr.seqno >= 0 && !ws_neigh_duplicate_packet_check(ind.neigh, ind.hdr.seqno, ind.hif->timestamp_us)) {
        TRACE(TR_DROP, "drop %-9s: duplicated frame seqno=%d", "15.4", ind.hdr.seqno);
        return;
    }

    ws_wp_nested_panver_read(ind.ie_wp.data, ind.ie_wp.data_size, &pan_version);
    ws_print_ind(&ind, ie_utt.message_type, pan_version);
    if (ws->on_recv_ind)
        ws->on_recv_ind(ws, &ind);
}

size_t ws_if_active_tx_count(struct ws_ctx *ws)
{
    return SLIST_SIZE(&ws->frame_ctx_list, link);
}

static struct ws_frame_ctx *ws_if_frame_ctx_new(struct ws_ctx *ws, uint8_t type, uint8_t key_index)
{
    struct ws_frame_ctx *cur, *new;

    if (type == SL_FT_DCS &&
        SLIST_FIND(cur, &ws->frame_ctx_list, link, cur->type == type)) {
        WARN("%s tx overlap, consider increasing disc_period_s", tr_ws_frame(type));
        TRACE(TR_TX_ABORT, "tx-abort %-9s: tx already in progress", tr_ws_frame(type));
        return NULL;
    }
    if ((type == WS_FT_PAS || type == WS_FT_PA || type == WS_FT_PCS || type == WS_FT_PC) &&
        SLIST_FIND(cur, &ws->frame_ctx_list, link, cur->type == type)) {
        WARN("%s tx overlap, consider increasing trickle Imin", tr_ws_frame(type));
        TRACE(TR_TX_ABORT, "tx-abort %-9s: tx already in progress", tr_ws_frame(type));
        return NULL;
    }
    if (ws_if_active_tx_count(ws) >= WS_IF_FRAME_MAX) {
        TRACE(TR_TX_ABORT, "tx-abort %-9s: no handle available", tr_ws_frame(type));
        return NULL;
    }

    new = zalloc(sizeof(*new));
    new->handle = ws->handle_next++;
    new->type = type;
    new->key_index = key_index;
    // If next handle is already in use (unlikely), use the next available one.
    while (SLIST_FIND(cur, &ws->frame_ctx_list, link,
                      cur->handle == new->handle))
        new->handle = ws->handle_next++;
    SLIST_INSERT_HEAD(&ws->frame_ctx_list, new, link);
    return new;
}

static struct ws_frame_ctx *ws_if_frame_ctx_pop(struct ws_ctx *ws, uint8_t handle)
{
    struct ws_frame_ctx *cur;

    cur = SLIST_FIND(cur, &ws->frame_ctx_list, link, cur->handle == handle);
    if (cur)
        SLIST_REMOVE(&ws->frame_ctx_list, cur, ws_frame_ctx, link);
    return cur;
}

static void ws_if_update_duty_cycle(struct ws_ctx *ws, uint32_t tx_duration_ms)
{
    int old_level, new_level, chan_count;

    if (ws->duty_cycle_cfg) {
        chan_count = ws_chan_mask_count(ws->fhss.uc_chan_mask);
        old_level = duty_cycle_level(ws->duty_cycle_cfg, ws->tx_duration_ms, chan_count);
        new_level = duty_cycle_level(ws->duty_cycle_cfg, tx_duration_ms, chan_count);
        if (new_level != old_level)
            dbus_emit_change("DutyCycleLevel");
    }
    ws->tx_duration_ms = tx_duration_ms;
}

void ws_if_recv_cnf(struct rcp *rcp, const struct rcp_tx_cnf *hif_cnf)
{
    struct ws_ctx *ws = container_of(rcp, struct ws_ctx, rcp);
    struct ws_cnf cnf = { .hif = hif_cnf };
    const struct rcp_rate_info *rate;
    struct ws_frame_ctx *frame_ctx;
    struct iobuf_read ie_payload;
    struct ws_utt_ie ie_utt;
    struct ws_bt_ie ie_bt;
    int ret, rsl;

    if (hif_cnf->status != HIF_STATUS_SUCCESS)
        TRACE(TR_TX_ABORT, "tx-abort 15.4: status %s", hif_status_str(hif_cnf->status));

    if (!version_older_than(ws->rcp.version_api, 2, 11, 0))
        ws_if_update_duty_cycle(ws, hif_cnf->tx_duration_ms);

    frame_ctx = ws_if_frame_ctx_pop(ws, hif_cnf->handle);
    if (!frame_ctx) {
        ERROR("unknown frame handle: %u", hif_cnf->handle);
        return;
    }
    cnf.frame_ctx = *frame_ctx;
    free(frame_ctx);

    // DCS are async unicast packets to the chosen target
    if (cnf.frame_ctx.type != SL_FT_DCS && !eui64_is_bc(&cnf.frame_ctx.dst)) {
        cnf.neigh = ws_neigh_get(&ws->neigh_table, &cnf.frame_ctx.dst);
        if (!cnf.neigh) {
            WARN("%s: neighbor expired", __func__);
            cnf.neigh = ws_neigh_add(&ws->neigh_table, &cnf.frame_ctx.dst,
                                     WS_NR_ROLE_ROUTER, ws->phy.tx_power_dbm);
        }
    }

    if (cnf.neigh && hif_cnf->frame_len) {
        ret = ieee802154_frame_parse(hif_cnf->frame, hif_cnf->frame_len,
                                     &cnf.hdr, &cnf.ie_hdr, &ie_payload);
        if (ret < 0) {
            WARN("%s: malformed frame", __func__);
            return;
        }
        if (cnf.hdr.key_index) {
            if (cnf.hdr.sec_level != IEEE802154_SEC_LEVEL_ENC_MIC64) {
                TRACE(TR_DROP, "drop %-9s: unsupported security level", "15.4-ack");
                return;
            }
            FATAL_ON(cnf.hdr.key_index < 1 || cnf.hdr.key_index > HIF_KEY_COUNT, 3);
            if (cnf.neigh->frame_counter_min[cnf.hdr.key_index - 1] > cnf.hdr.frame_counter ||
                cnf.neigh->frame_counter_min[cnf.hdr.key_index - 1] == UINT32_MAX) {
                TRACE(TR_TX_ABORT, "tx-abort %-9s: frame cnt=%u < cnt-min=%u for key-idx=%u src=%s",
                      "15.4", cnf.hdr.frame_counter,
                      cnf.neigh->frame_counter_min[cnf.hdr.key_index - 1],
                      cnf.hdr.key_index,
                      tr_eui64(cnf.neigh->eui64.u8));
                return;
            } else {
                cnf.neigh->frame_counter_min[cnf.hdr.key_index - 1] = add32sat(cnf.hdr.frame_counter, 1);
            }
        }
        ws_neigh_refresh(&ws->neigh_table, cnf.neigh, cnf.neigh->lifetime_s);
        cnf.neigh->rsl_in_dbm_unsecured = ws_ewma_next(cnf.neigh->rsl_in_dbm_unsecured,
                                                        hif_cnf->rx_power_dbm, WS_EWMA_SF);
        if (cnf.hdr.key_index)
            cnf.neigh->rsl_in_dbm = ws_ewma_next(cnf.neigh->rsl_in_dbm, hif_cnf->rx_power_dbm, WS_EWMA_SF);
        if (ws_wh_rsl_read(cnf.ie_hdr.data, cnf.ie_hdr.data_size, &rsl)) {
            cnf.neigh->rsl_out_dbm = ws_ewma_next(cnf.neigh->rsl_out_dbm, rsl, WS_EWMA_SF);
            if (ws->phy.enable_apc) {
                rate = ws_get_rate(cnf.frame_ctx.rates, hif_cnf->tx_retries + 1);
                etsi_apc_update(&cnf.neigh->apc, rate->phy_mode_id,
                                rate->tx_power_dbm, rsl, ws->phy.tx_power_dbm);
            }
        }
        if (ws_wh_utt_read(cnf.ie_hdr.data, cnf.ie_hdr.data_size, &ie_utt))
            ws_neigh_ut_update(&cnf.neigh->fhss, ie_utt.ufsi,
                               hif_cnf->timestamp_us, &cnf.neigh->eui64);
        if (ws_wh_bt_read(cnf.ie_hdr.data, cnf.ie_hdr.data_size, &ie_bt))
            ws_neigh_bt_update(&cnf.neigh->fhss, ie_bt.broadcast_slot_number,
                               ie_bt.broadcast_interval_offset, hif_cnf->timestamp_us);
    }
    if (cnf.neigh)
        ws_etx_update(&ws->neigh_table.ws_etx_ctx, &cnf.neigh->ws_etx,
                      hif_cnf->tx_retries + 1, hif_cnf->status == HIF_STATUS_SUCCESS);
    if (ws->on_recv_cnf)
        ws->on_recv_cnf(ws, &cnf);
}

int ws_if_send_data(struct ws_ctx *ws, const void *pkt, size_t pkt_len, const struct eui64 *dst)
{
    struct ws_neigh *neigh = ws_neigh_get(&ws->neigh_table, dst);
    struct ieee802154_hdr hdr = {
        .frame_type = IEEE802154_FRAME_TYPE_DATA,
        .ack_req    = neigh,
        .dst        = *dst,
        .src        = ws->rcp.eui64,
        .pan_id     = neigh ? UINT16_MAX : ws->pan_id,
        .seqno      = ws->seqno++, // TODO: think more about how seqno should be handled
        .sec_level  = IEEE802154_SEC_LEVEL_ENC_MIC64,
        .key_index  = ws->gak_index,
    };
    struct mpx_ie ie_mpx = {
        .transfer_type = MPX_FT_FULL_FRAME,
        .multiplex_id  = MPX_ID_6LOWPAN,
    };
    struct wh_ie_list wh_ies = {
        .utt = true,
        .bt  = ws->fhss.bc_interval != 0,
        // TODO: LBT-IE
    };
    struct wp_ie_list wp_ies = {
        .us  = true, // TODO: only include US-IE if 1st unicast frame to neighbor
        .pom = ws->phy.phy_op_modes[0] != 0,
        // TODO: JM-IE
    };
    struct ws_frame_ctx *frame_ctx;
    struct iobuf_write iobuf = { };
    bool has_rates = false;
    int offset;

    if (!ws->gak_index) {
        TRACE(TR_TX_ABORT, "tx-abort %-9s: security not ready", "15.4");
        return -EAGAIN;
    }
    if (!eui64_is_bc(dst) && !neigh) {
        TRACE(TR_TX_ABORT, "tx-abort %-9s: unknown neighbor %s", "15.4", tr_eui64(dst->u8));
        return -ETIMEDOUT;
    }
    if (neigh && !ws_neigh_has_us(&neigh->fhss)) {
        TRACE(TR_TX_ABORT, "tx-abort %-9s: unknown unicast schedule for %s", "15.4", tr_eui64(dst->u8));
        return -EINVAL;
    }

    frame_ctx = ws_if_frame_ctx_new(ws, WS_FT_DATA, hdr.key_index);
    if (!frame_ctx)
        return -ENOMEM;
    frame_ctx->dst = hdr.dst;
    if (hdr.ack_req)
        has_rates = ws_fill_rates(ws, neigh, frame_ctx->rates);

    ieee802154_frame_write_hdr(&iobuf, &hdr);

    ws_write_ies(ws, &iobuf, WS_FT_DATA, &wh_ies, &wp_ies, ie_mpx.multiplex_id);

    offset = ieee802154_ie_push_payload(&iobuf, IEEE802154_IE_ID_MPX);
    mpx_ie_write(&iobuf, &ie_mpx);
    iobuf_push_data(&iobuf, pkt, pkt_len);
    ieee802154_ie_fill_len_payload(&iobuf, offset);

    ieee802154_reserve_mic(&iobuf, &hdr);

    TRACE(TR_15_4_DATA, "tx-15.4 %-9s dst:%s", tr_ws_frame(WS_FT_DATA), tr_eui64(hdr.dst.u8));
    rcp_req_data_tx(&ws->rcp,
                    iobuf.data, iobuf.len,
                    frame_ctx->handle,
                    neigh ? HIF_FHSS_TYPE_FFN_UC : HIF_FHSS_TYPE_FFN_BC,
                    neigh ? &neigh->fhss : NULL,
                    neigh ? neigh->frame_counter_min : NULL,
                    has_rates ? frame_ctx->rates: NULL, 0);
    iobuf_free(&iobuf);
    return frame_ctx->handle;
}

void ws_if_send_eapol(struct ws_ctx *ws, uint8_t kmp_id,
                      const void *pkt, size_t pkt_len,
                      const struct eui64 *dst,
                      const struct eui64 *ea)
{
    struct ieee802154_hdr hdr = {
        .frame_type = IEEE802154_FRAME_TYPE_DATA,
        .ack_req    = true,
        .dst        = *dst,
        .src        = ws->rcp.eui64,
        .seqno      = ws->seqno++, // TODO: think more about how seqno should be handled
        .pan_id     = UINT16_MAX,
    };
    struct mpx_ie ie_mpx = {
        .transfer_type = MPX_FT_FULL_FRAME,
        .multiplex_id  = MPX_ID_KMP,
    };
    struct wh_ie_list wh_ies = {
        .utt = true,
        .bt  = ws->fhss.bc_interval != 0,
        .ea  = ea,
        // TODO: LBT-IE
    };
    struct wp_ie_list wp_ies = {
        .us  = true, // TODO: only include US-IE if 1st unicast frame to neighbor
        .pom = ws->phy.phy_op_modes[0] != 0,
    };
    struct ws_frame_ctx *frame_ctx;
    struct iobuf_write iobuf = { };
    struct ws_neigh *neigh;
    bool has_rates;
    int offset;

    neigh = ws_neigh_get(&ws->neigh_table, dst);
    if (!neigh) {
        TRACE(TR_TX_ABORT, "tx-abort %-9s: unknown neighbor %s", "15.4", tr_eui64(dst->u8));
        return;
    }

    frame_ctx = ws_if_frame_ctx_new(ws, WS_FT_EAPOL, hdr.key_index);
    if (!frame_ctx)
        return;
    frame_ctx->dst = hdr.dst;
    has_rates = ws_fill_rates(ws, neigh, frame_ctx->rates);

    ieee802154_frame_write_hdr(&iobuf, &hdr);

    ws_write_ies(ws, &iobuf, WS_FT_EAPOL, &wh_ies, &wp_ies, MPX_ID_KMP);

    offset = ieee802154_ie_push_payload(&iobuf, IEEE802154_IE_ID_MPX);
    mpx_ie_write(&iobuf, &ie_mpx);
    iobuf_push_u8(&iobuf, kmp_id);
    iobuf_push_data(&iobuf, pkt, pkt_len);
    ieee802154_ie_fill_len_payload(&iobuf, offset);

    TRACE(TR_15_4_DATA, "tx-15.4 %-9s dst:%s", tr_ws_frame(WS_FT_EAPOL), tr_eui64(dst->u8));
    rcp_req_data_tx(&ws->rcp,
                    iobuf.data, iobuf.len,
                    frame_ctx->handle,
                    HIF_FHSS_TYPE_FFN_UC,
                    &neigh->fhss,
                    neigh->frame_counter_min,
                    has_rates ? frame_ctx->rates : NULL, 0);
    iobuf_free(&iobuf);
}

void ws_if_send_pas(struct ws_ctx *ws)
{
    struct ieee802154_hdr hdr = {
        .frame_type   = IEEE802154_FRAME_TYPE_DATA,
        .seqno        = -1,
        .pan_id       = UINT16_MAX,
        .dst          = EUI64_BC,
        .src          = ws->rcp.eui64,
    };
    struct wh_ie_list wh_ies = {
        .utt = true,
    };
    struct wp_ie_list wp_ies = {
        .us      = true,
        .netname = true,
        .pom     = ws->phy.phy_op_modes[0] != 0,
    };
    struct ws_frame_ctx *frame_ctx;
    struct iobuf_write iobuf = { };

    frame_ctx = ws_if_frame_ctx_new(ws, WS_FT_PAS, hdr.key_index);
    if (!frame_ctx)
        return;
    frame_ctx->dst = hdr.dst;

    ieee802154_frame_write_hdr(&iobuf, &hdr);

    ws_write_ies(ws, &iobuf, WS_FT_PAS, &wh_ies, &wp_ies, 0);

    TRACE(TR_15_4_MNGT, "tx-15.4 %-9s", tr_ws_frame(WS_FT_PAS));
    rcp_req_data_tx(&ws->rcp,
                    iobuf.data, iobuf.len,
                    frame_ctx->handle,
                    HIF_FHSS_TYPE_ASYNC,
                    NULL, 0,
                    NULL, 0);
    iobuf_free(&iobuf);
}

void ws_if_send_pa(struct ws_ctx *ws, uint16_t pan_size, uint16_t routing_cost)
{
    struct ieee802154_hdr hdr = {
        .frame_type = IEEE802154_FRAME_TYPE_DATA,
        .seqno      = -1,
        .pan_id     = ws->pan_id,
        .dst        = EUI64_BC,
        .src        = ws->rcp.eui64,
    };
    struct wh_ie_list wh_ies = {
        .utt = true,
    };
    struct wp_ie_list wp_ies = {
        .us  = true,
        .pan = &(struct ws_pan_ie) {
            .pan_size         = pan_size,
            .routing_cost     = routing_cost,
            .use_parent_bs_ie = 1,
            .routing_method   = 1,
            .lfn_window_style = 0,
            // Reserved
            .fan_tps_version  = WS_FAN_VERSION_1_1,
        },
        .netname = true,
        .jm      = ws->has_jm,
        .pom     = ws->phy.phy_op_modes[0] != 0,
    };
    struct ws_frame_ctx *frame_ctx;
    struct iobuf_write iobuf = { };
    uint8_t frame_type = WS_FT_PA;

    frame_ctx = ws_if_frame_ctx_new(ws, frame_type, hdr.key_index);
    if (!frame_ctx)
        return;
    frame_ctx->dst = hdr.dst;

    ieee802154_frame_write_hdr(&iobuf, &hdr);

    ws_write_ies(ws, &iobuf, frame_type, &wh_ies, &wp_ies, 0);

    TRACE(TR_15_4_MNGT, "tx-15.4 %-9s", tr_ws_frame(frame_type));
    rcp_req_data_tx(&ws->rcp,
                    iobuf.data, iobuf.len,
                    frame_ctx->handle,
                    HIF_FHSS_TYPE_ASYNC,
                    NULL, 0,
                    NULL, 0);
    iobuf_free(&iobuf);
}

void ws_if_send_pcs(struct ws_ctx *ws, uint16_t pan_id)
{
    struct ieee802154_hdr hdr = {
        .frame_type   = IEEE802154_FRAME_TYPE_DATA,
        .seqno        = -1,
        .pan_id       = pan_id,
        .dst          = EUI64_BC,
        .src          = ws->rcp.eui64,
    };
    struct wh_ie_list wh_ies = {
        .utt = true,
    };
    struct wp_ie_list wp_ies = {
        .us      = true,
        .netname = true,
    };
    struct ws_frame_ctx *frame_ctx;
    struct iobuf_write iobuf = { };

    frame_ctx = ws_if_frame_ctx_new(ws, WS_FT_PCS, hdr.key_index);
    if (!frame_ctx)
        return;
    frame_ctx->dst = hdr.dst;

    ieee802154_frame_write_hdr(&iobuf, &hdr);

    ws_write_ies(ws, &iobuf, WS_FT_PCS, &wh_ies, &wp_ies, 0);

    TRACE(TR_15_4_MNGT, "tx-15.4 %-9s panid:0x%x", tr_ws_frame(WS_FT_PCS), hdr.pan_id);
    rcp_req_data_tx(&ws->rcp,
                    iobuf.data, iobuf.len,
                    frame_ctx->handle,
                    HIF_FHSS_TYPE_ASYNC,
                    NULL, 0,
                    NULL, 0);
    iobuf_free(&iobuf);
}

void ws_if_send_pc(struct ws_ctx *ws)
{
    struct ieee802154_hdr hdr = {
        .frame_type = IEEE802154_FRAME_TYPE_DATA,
        .seqno      = -1,
        .pan_id     = ws->pan_id,
        .dst        = EUI64_BC,
        .src        = ws->rcp.eui64,
        .sec_level  = IEEE802154_SEC_LEVEL_ENC_MIC64,
        .key_index  = ws->gak_index,
    };
    struct wh_ie_list wh_ies = {
        .utt = true,
        .bt  = true,
    };
    struct wp_ie_list wp_ies = {
        .us      = true,
        .bs      = true,
        .panver  = true,
        .gtkhash = true,
    };
    struct ws_frame_ctx *frame_ctx;
    struct iobuf_write iobuf = { };
    uint8_t frame_type = WS_FT_PC;

    if (!ws->gak_index) {
        TRACE(TR_TX_ABORT, "tx-abort %-9s: security not ready", "15.4");
        return;
    }

    frame_ctx = ws_if_frame_ctx_new(ws, frame_type, hdr.key_index);
    if (!frame_ctx)
        return;
    frame_ctx->dst = hdr.dst;

    ieee802154_frame_write_hdr(&iobuf, &hdr);

    ws_write_ies(ws, &iobuf, frame_type, &wh_ies, &wp_ies, 0);

    ieee802154_reserve_mic(&iobuf, &hdr);

    TRACE(TR_15_4_MNGT, "tx-15.4 %-9s", tr_ws_frame(frame_type));
    rcp_req_data_tx(&ws->rcp,
                    iobuf.data, iobuf.len,
                    frame_ctx->handle,
                    HIF_FHSS_TYPE_ASYNC,
                    NULL, 0,
                    NULL, 0);
    iobuf_free(&iobuf);
}

int ws_if_send(struct ws_ctx *ws, struct ws_req *req)
{
    struct ieee802154_hdr hdr = {
        .frame_type   = IEEE802154_FRAME_TYPE_DATA,
        .seqno        = req->pkt ? ws->seqno++ : -1,
        .pan_id       = req->pan_id,
        .ack_req      = req->ack_req,
        .sec_level    = req->sec_level,
        .key_index    = req->sec_level ? ws->gak_index : 0,
        .src          = ws->rcp.eui64,
        .dst          = req->dst,
    };
    struct mpx_ie ie_mpx = {
        .transfer_type = MPX_FT_FULL_FRAME,
        .multiplex_id  = req->multiplex_id,
    };
    struct ws_frame_ctx *frame_ctx;
    struct iobuf_write iobuf = { };
    struct ws_neigh *neigh;
    bool has_rates = false;
    int offset, tr_group;

    if (req->sec_level && !ws->gak_index) {
        TRACE(TR_TX_ABORT, "tx-abort %-9s: security not ready", tr_ws_frame(req->frame_type));
        return -ENOKEY;
    }

    switch (req->fhss_type) {
    case HIF_FHSS_TYPE_FFN_UC:
    case HIF_FHSS_TYPE_LFN_UC:
    case HIF_FHSS_TYPE_LFN_PA:
        neigh = ws_neigh_get(&ws->neigh_table, &req->dst);
        if (!neigh) {
            TRACE(TR_TX_ABORT, "tx-abort %-9s: unknown neighbor %s",
                  tr_ws_frame(req->frame_type), tr_eui64(req->dst.u8));
            return -ENODEV;
        }
        if (!ws_neigh_has_us(&neigh->fhss)) {
            TRACE(TR_TX_ABORT, "tx-abort %-9s: unknown unicast schedule for %s",
                  tr_ws_frame(req->frame_type), tr_eui64(req->dst.u8));
            return -ENOLINK;
        }
        break;
    case HIF_FHSS_TYPE_FFN_BC:
    case HIF_FHSS_TYPE_LFN_BC:
    case HIF_FHSS_TYPE_ASYNC:
        BUG_ON(req->ack_req);
        neigh = NULL;
        break;
    }

    frame_ctx = ws_if_frame_ctx_new(ws, req->frame_type, hdr.key_index);
    if (!frame_ctx)
        return -ENOMEM;
    frame_ctx->dst =  hdr.dst;
    if (hdr.ack_req)
        has_rates = ws_fill_rates(ws, neigh, frame_ctx->rates);

    ieee802154_frame_write_hdr(&iobuf, &hdr);

    ws_write_ies(ws, &iobuf, req->frame_type, &req->wh_ies, &req->wp_ies, req->multiplex_id);

    if (req->multiplex_id) {
        offset = ieee802154_ie_push_payload(&iobuf, IEEE802154_IE_ID_MPX);
        mpx_ie_write(&iobuf, &ie_mpx);
        if (req->kmp_id)
            iobuf_push_u8(&iobuf, req->kmp_id);
        iobuf_push_data(&iobuf, req->pkt, req->pkt_len);
        ieee802154_ie_fill_len_payload(&iobuf, offset);
    }

    ieee802154_reserve_mic(&iobuf, &hdr);

    if (req->frame_type == WS_FT_DATA || req->frame_type == WS_FT_EAPOL)
        tr_group = TR_15_4_DATA;
    else
        tr_group = TR_15_4_MNGT;
    TRACE(tr_group, "tx-15.4 %-9s dst=%s panid=0x%04x",
          tr_ws_frame(req->frame_type), tr_eui64(req->dst.u8), req->pan_id);

    rcp_req_data_tx(&ws->rcp,
                    iobuf.data, iobuf.len,
                    frame_ctx->handle,
                    req->fhss_type,
                    neigh ? &neigh->fhss : NULL,
                    neigh ? neigh->frame_counter_min : NULL,
                    has_rates ? frame_ctx->rates : NULL, 0);
    iobuf_free(&iobuf);
    return 0;
}
