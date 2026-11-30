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
#include "common/ws/ws_lto.h"
#include "common/ws/ws_ewma.h"
#include "common/ws/ws_mode_switch.h"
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

static void ws_print_req(const struct ws_frame_ctx *frame_ctx,
                         const char *queue_op)
{
    const bool is_data = (frame_ctx->type == WS_FT_DATA ||
                          frame_ctx->type == WS_FT_EAPOL);

    if (queue_op)
        TRACE(is_data ? TR_15_4_DATA : TR_15_4_MNGT,
              "tx-15.4 %-9s dst=%s (%s=0x%02x)",
              tr_ws_frame(frame_ctx->type), tr_eui64(frame_ctx->dst.u8),
              queue_op, frame_ctx->handle);
    else
        TRACE(is_data ? TR_15_4_DATA : TR_15_4_MNGT,
              "tx-15.4 %-9s dst=%s",
              tr_ws_frame(frame_ctx->type), tr_eui64(frame_ctx->dst.u8));
}

static void ws_write_ies(struct ws_ctx *ws, struct iobuf_write *iobuf,
                         const struct wh_ie_list *wh_ies,
                         const struct wp_ie_list *wp_ies,
                         const struct ws_neigh *neigh,
                         uint8_t frame_type, uint16_t multiplex_id)
{
    bool has_ie_wp = false;
    uint24_t interval_ms;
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
    if (wh_ies->lbt)
        ws_wh_lbt_write(iobuf);
    if (wh_ies->nr)
        ws_wh_nr_write(iobuf, WS_NR_ROLE_ROUTER);
    BUG_ON(wh_ies->flus != wp_ies->lcp_flus);
    if (wh_ies->flus)
        ws_wh_flus_write(iobuf, ws->fhss.uc_dwell_interval, WS_LCP_TAG_FLUS);
    BUG_ON(wh_ies->lbs != wp_ies->lcp_lbs);
    if (wh_ies->lbs)
        // HACK: Re-use unicast LCP-IE for LFN broadcast.
        ws_wh_lbs_write(iobuf, ws->fhss.lfn_bc_interval, ws->fhss.bsi,
                        WS_LCP_TAG_FLUS, ws->fhss.lfn_bc_sync_period);
    if (wh_ies->panid)
        ws_wh_panid_write(iobuf, ws->pan_id);
    if (wh_ies->lto) {
        interval_ms = ws_lto_calc_interval(neigh->fhss.lfn.uc_listen_interval_ms,
                                           ws->fhss.lfn_bc_interval,
                                           neigh->lto_info.uc_interval_min_ms,
                                           neigh->lto_info.uc_interval_max_ms);
        ws_wh_lto_write(iobuf,
                        ws_lto_calc_offset(interval_ms, ws->fhss.lfn_bc_interval),
                        interval_ms);
    }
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
    if (wp_ies->lcp_flus || wp_ies->lcp_lbs)
        // HACK: Re-use unicast LCP-IE for LFN broadcast.
        ws_wp_nested_lcp_write(iobuf, WS_LCP_TAG_FLUS, &ws->fhss);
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
    const struct phy_params *phy;
    BUG_ON(!neigh);

    memset(rates, 0, sizeof(struct rcp_rate_info) * 4);
    rates[0].phy_mode_id = ws_mode_switch_get(&ws->phy, neigh) ? :
                           ws->phy.params->phy_mode_id;
    rates[0].tx_attempts = ws->phy.tx_attempts;
    rates[0].tx_power_dbm = ws->phy.tx_power_dbm;

    if (ws->phy.enable_apc) {
        phy = ws_regdb_phy_params(rates[0].phy_mode_id, 0);
        rates[0].tx_power_dbm = phy && phy->modulation == MODULATION_OFDM ?
                                neigh->apc.txpow_dbm_ofdm :
                                neigh->apc.txpow_dbm_fsk;
    }

    return rates[0].phy_mode_id != ws->phy.params->phy_mode_id ||
           rates[0].tx_power_dbm != ws->phy.tx_power_dbm;
}

static const struct rcp_rate_info *ws_get_rate(const struct rcp_rate_info rates[4], int tx_count)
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
    struct ws_lutt_ie ie_lutt;
    struct ws_utt_ie ie_utt;
    bool has_lutt, has_utt;
    struct ws_bt_ie ie_bt;
    struct ws_fc_ie ie_fc;
    uint16_t pan_version;
    int ret;

    ret = ieee802154_frame_parse(hif_ind->frame, hif_ind->frame_len,
                                 &ind.hdr, &ind.ie_hdr, &ie_payload);
    if (ret < 0)
        return;

    has_utt = ws_wh_sl_utt_read(ind.ie_hdr.data, ind.ie_hdr.data_size, &ie_utt) ||
              ws_wh_utt_read(ind.ie_hdr.data, ind.ie_hdr.data_size, &ie_utt);
    has_lutt = ws_wh_lutt_read(ind.ie_hdr.data, ind.ie_hdr.data_size, &ie_lutt);
    if (!has_utt && !has_lutt) {
        TRACE(TR_DROP, "drop %-9s: missing (L)UTT-IE", "15.4");
        return;
    }
    if (has_lutt && ws->lfn_version < 0) {
        TRACE(TR_DROP, "drop %-9s: LFN support disabled", "15.4");
        return;
    }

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
    if (ind.neigh && ((ind.neigh->node_role == WS_NR_ROLE_LFN && has_utt) ||
                      (ind.neigh->node_role != WS_NR_ROLE_LFN && has_lutt))) {
        WARN("node role change");
        ws_neigh_del(&ws->neigh_table, &ind.neigh->eui64);
        ind.neigh = NULL;
    }
    if (!ind.neigh)
        ind.neigh = ws_neigh_add(&ws->neigh_table, &ind.hdr.src,
                                 has_utt ? WS_NR_ROLE_ROUTER : WS_NR_ROLE_LFN,
                                 ws->phy.tx_power_dbm);
    else
        ws_neigh_refresh(&ws->neigh_table, ind.neigh,
                         timer_duration_ms(&ind.neigh->timer));

    if (ind.hdr.key_index) {
        if (ind.hdr.sec_level != IEEE802154_SEC_LEVEL_ENC_MIC64) {
            TRACE(TR_DROP, "drop %-9s: unsupported security level", "15.4");
            return;
        }
        FATAL_ON(ind.hdr.key_index < 1 || ind.hdr.key_index > HIF_KEY_COUNT, 3);
        if ((ind.hdr.key_index > WS_GTK_COUNT &&
             ind.hdr.key_index <= WS_GTK_COUNT + WS_LGTK_COUNT) != has_lutt) {
            TRACE(TR_DROP, "drop %-9s: invalid key index", "15.4");
            return;
        }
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

    if (has_utt)
        ws_neigh_ut_update(&ind.neigh->fhss, ie_utt.ufsi,
                           ind.hif->timestamp_us, &ind.hdr.src);
    else
        ws_neigh_lut_update(&ind.neigh->fhss,
                            ie_lutt.slot_number,
                            ie_lutt.interval_offset,
                            ind.hif->timestamp_us);

    if (ws_wh_bt_read(ind.ie_hdr.data, ind.ie_hdr.data_size, &ie_bt))
        ws_neigh_bt_update(&ind.neigh->fhss, ie_bt.broadcast_slot_number,
                           ie_bt.broadcast_interval_offset, ind.hif->timestamp_us);
    ind.neigh->rsl_in_dbm_unsecured = ws_ewma_next(ind.neigh->rsl_in_dbm_unsecured,
                                                         hif_ind->rx_power_dbm, WS_EWMA_SF);

    if (ind.hdr.key_index)
        ind.neigh->rsl_in_dbm = ws_ewma_next(ind.neigh->rsl_in_dbm,
                                                   hif_ind->rx_power_dbm, WS_EWMA_SF);

    if (ind.hdr.seqno >= 0 && !eui64_is_bc(&ind.hdr.dst) &&
        !ws_neigh_duplicate_packet_check(ind.neigh, ind.hdr.seqno, ind.hif->timestamp_us)) {
        TRACE(TR_DROP, "drop %-9s: duplicated frame seqno=%d", "15.4", ind.hdr.seqno);
        return;
    }

    ws_wp_nested_panver_read(ind.ie_wp.data, ind.ie_wp.data_size, &pan_version);
    ws_print_ind(&ind, has_utt ? ie_utt.message_type : ie_lutt.message_type, pan_version);
    if (ws->on_recv_ind)
        ws->on_recv_ind(ws, &ind);
}

size_t ws_if_active_tx_count(struct ws_ctx *ws)
{
    struct ws_frame_ctx *cur;
    int c = 0;

    STAILQ_FOREACH(cur, &ws->frame_ctx_list, link)
        if (ws_if_is_active_tx(cur))
            c++;
    return c;
}

static struct ws_frame_ctx *ws_if_frame_ctx_new(struct ws_ctx *ws, uint8_t type, uint8_t key_index)
{
    struct ws_frame_ctx *cur, *new;

    if (type == SL_FT_DCS &&
        STAILQ_FIND(cur, &ws->frame_ctx_list, link, cur->type == type)) {
        WARN("%s tx overlap, consider increasing disc_period_s", tr_ws_frame(type));
        TRACE(TR_TX_ABORT, "tx-abort %-9s: tx already in progress", tr_ws_frame(type));
        return NULL;
    }
    if ((type == WS_FT_PAS || type == WS_FT_PA || type == WS_FT_PCS || type == WS_FT_PC) &&
        STAILQ_FIND(cur, &ws->frame_ctx_list, link, cur->type == type)) {
        WARN("%s tx overlap, consider increasing trickle Imin", tr_ws_frame(type));
        TRACE(TR_TX_ABORT, "tx-abort %-9s: tx already in progress", tr_ws_frame(type));
        return NULL;
    }
    if (STAILQ_SIZE(&ws->frame_ctx_list, link) > UINT8_MAX) {
        TRACE(TR_TX_ABORT, "tx-abort %-9s: no handle available", tr_ws_frame(type));
        return NULL;
    }

    new = zalloc(sizeof(*new));
    new->handle = ws->handle_next++;
    new->type = type;
    new->key_index = key_index;
    // If next handle is already in use (unlikely), use the next available one.
    while (STAILQ_FIND(cur, &ws->frame_ctx_list, link,
                       cur->handle == new->handle))
        new->handle = ws->handle_next++;
    STAILQ_INSERT_TAIL_SAFE(&ws->frame_ctx_list, new, link);
    return new;
}

static struct ws_frame_ctx *ws_if_frame_ctx_pop(struct ws_ctx *ws, uint8_t handle)
{
    struct ws_frame_ctx *cur;

    cur = STAILQ_FIND(cur, &ws->frame_ctx_list, link, cur->handle == handle);
    if (cur)
        STAILQ_REMOVE(&ws->frame_ctx_list, cur, ws_frame_ctx, link);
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

struct ws_if_send_fail_arg {
    struct ws_ctx *ws;
    uint8_t handle;
};

static void __ws_if_send_fail(void *_arg)
{
    struct ws_if_send_fail_arg *arg = _arg;
    struct rcp_tx_cnf cnf = {
        .status = HIF_STATUS_ABORTED,
        .handle = arg->handle,
        .tx_duration_ms = arg->ws->tx_duration_ms,
    };

    ws_if_recv_cnf(&arg->ws->rcp, &cnf);
}

static void ws_if_send_fail(struct ws_ctx *ws, uint8_t handle)
{
    struct ws_if_send_fail_arg arg = { ws, handle };

    // NOTE: ws_if_send() must return before ws_if_recv_cnf() is called.
    timer_call_later(__ws_if_send_fail, &arg, sizeof(arg));
}

static void ws_if_do_send(struct ws_ctx *ws, struct ws_frame_ctx *frame_ctx)
{
    const bool is_uc = (frame_ctx->fhss_type == HIF_FHSS_TYPE_FFN_UC ||
                        frame_ctx->fhss_type == HIF_FHSS_TYPE_LFN_UC ||
                        frame_ctx->fhss_type == HIF_FHSS_TYPE_LFN_PA);
    const bool is_data = (frame_ctx->type == WS_FT_DATA ||
                          frame_ctx->type == WS_FT_EAPOL);
    struct ws_neigh *neigh = NULL;
    bool has_rates = false;

    if (is_uc) {
        neigh = ws_neigh_get(&ws->neigh_table, &frame_ctx->dst);
        if (!neigh) {
            TRACE(TR_TX_ABORT, "tx-abort %-9s: unknown neighbor %s",
                  tr_ws_frame(frame_ctx->type), tr_eui64(frame_ctx->dst.u8));
            iobuf_free(&frame_ctx->frame);
            ws_if_send_fail(ws, frame_ctx->handle);
            return;
        }
        if (!ws_neigh_has_us(&neigh->fhss)) {
            TRACE(TR_TX_ABORT, "tx-abort %-9s: unknown unicast schedule for %s",
                  tr_ws_frame(frame_ctx->type), tr_eui64(frame_ctx->dst.u8));
            iobuf_free(&frame_ctx->frame);
            ws_if_send_fail(ws, frame_ctx->handle);
            return;
        }
        if (is_data)
            has_rates = ws_fill_rates(ws, neigh, frame_ctx->rates);
    }

    rcp_req_data_tx(&ws->rcp,
                    frame_ctx->frame.data, frame_ctx->frame.len,
                    frame_ctx->handle,
                    frame_ctx->fhss_type,
                    neigh ? &neigh->fhss : NULL,
                    neigh ? neigh->frame_counter_min : NULL,
                    has_rates ? frame_ctx->rates : NULL, 0);
    iobuf_free(&frame_ctx->frame);
}

static int ws_if_recv_ack(struct ws_ctx *ws, const struct ws_cnf *cnf)
{
    const struct rcp_rate_info *rate;
    struct iobuf_read ie_payload;
    struct ieee802154_hdr hdr;
    struct iobuf_read ie_hdr;
    struct ws_utt_ie ie_utt;
    struct ws_bt_ie ie_bt;
    int ret, rsl;

    ret = ieee802154_frame_parse(cnf->hif->frame, cnf->hif->frame_len,
                                 &hdr, &ie_hdr, &ie_payload);
    if (ret < 0) {
        WARN("%s: malformed frame", __func__);
        return -EINVAL;
    }
    if (hdr.key_index) {
        if (hdr.sec_level != IEEE802154_SEC_LEVEL_ENC_MIC64) {
            TRACE(TR_DROP, "drop %-9s: unsupported security level", "15.4-ack");
            return -EPERM;
        }
        FATAL_ON(hdr.key_index < 1 || hdr.key_index > HIF_KEY_COUNT, 3);
        if (cnf->neigh->frame_counter_min[hdr.key_index - 1] > hdr.frame_counter ||
            cnf->neigh->frame_counter_min[hdr.key_index - 1] == UINT32_MAX) {
            TRACE(TR_TX_ABORT, "tx-abort %-9s: frame cnt=%u < cnt-min=%u for key-idx=%u src=%s",
                  "15.4", hdr.frame_counter,
                  cnf->neigh->frame_counter_min[hdr.key_index - 1],
                  hdr.key_index,
                  tr_eui64(cnf->neigh->eui64.u8));
            return -EPERM;
        } else {
            cnf->neigh->frame_counter_min[hdr.key_index - 1] = add32sat(hdr.frame_counter, 1);
        }
    }
    ws_neigh_refresh(&ws->neigh_table, cnf->neigh,
                     timer_duration_ms(&cnf->neigh->timer));
    cnf->neigh->rsl_in_dbm_unsecured = ws_ewma_next(cnf->neigh->rsl_in_dbm_unsecured,
                                                    cnf->hif->rx_power_dbm, WS_EWMA_SF);
    if (hdr.key_index)
        cnf->neigh->rsl_in_dbm = ws_ewma_next(cnf->neigh->rsl_in_dbm, cnf->hif->rx_power_dbm, WS_EWMA_SF);
    if (ws_wh_rsl_read(ie_hdr.data, ie_hdr.data_size, &rsl)) {
        cnf->neigh->rsl_out_dbm = ws_ewma_next(cnf->neigh->rsl_out_dbm, rsl, WS_EWMA_SF);
        if (ws->phy.enable_apc) {
            rate = ws_get_rate(cnf->frame_ctx.rates, cnf->hif->tx_retries + 1);
            etsi_apc_update(&cnf->neigh->apc, rate->phy_mode_id,
                            rate->tx_power_dbm, rsl, ws->phy.tx_power_dbm);
        }
    }
    if (ws_wh_utt_read(ie_hdr.data, ie_hdr.data_size, &ie_utt))
        ws_neigh_ut_update(&cnf->neigh->fhss, ie_utt.ufsi,
                           cnf->hif->timestamp_us, &cnf->neigh->eui64);
    if (ws_wh_bt_read(ie_hdr.data, ie_hdr.data_size, &ie_bt))
        ws_neigh_bt_update(&cnf->neigh->fhss, ie_bt.broadcast_slot_number,
                           ie_bt.broadcast_interval_offset, cnf->hif->timestamp_us);
    return 0;
}

void ws_if_recv_cnf(struct rcp *rcp, const struct rcp_tx_cnf *hif_cnf)
{
    struct ws_ctx *ws = container_of(rcp, struct ws_ctx, rcp);
    struct ws_cnf cnf = { .hif = hif_cnf };
    struct rcp_tx_cnf hif_cnf_noack;
    struct ws_frame_ctx *frame_ctx;
    int ret;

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
        WARN_ON(!cnf.neigh, "%s: neighbor expired", __func__);
        if (!cnf.neigh && hif_cnf->status == HIF_STATUS_SUCCESS)
            cnf.neigh = ws_neigh_add(&ws->neigh_table, &cnf.frame_ctx.dst,
                                     WS_NR_ROLE_ROUTER, ws->phy.tx_power_dbm);
    }

    if (cnf.neigh && hif_cnf->frame_len) {
        ret = ws_if_recv_ack(ws, &cnf);
        if (ret < 0) {
            // NOTE: Overwrite HIF status to inform higher layers about failure.
            hif_cnf_noack = *hif_cnf;
            hif_cnf_noack.status = HIF_STATUS_NOACK;
            cnf.hif = &hif_cnf_noack;
        }
    }

    if (cnf.neigh) {
        ws_etx_update(&ws->neigh_table.ws_etx_ctx, &cnf.neigh->ws_etx,
                      cnf.hif->tx_retries + 1, cnf.hif->status == HIF_STATUS_SUCCESS);
        if (cnf.frame_ctx.rates[0].tx_attempts)
            ws_mode_switch_update(&ws->phy, cnf.neigh, cnf.frame_ctx.rates,
                                  cnf.hif->tx_retries + 1,
                                  cnf.hif->status == HIF_STATUS_SUCCESS);
    }

    /*
     * NOTE: Dequeue next TX request after updating neighbor data, but before
     * signaling upper layer which may itself queue more frames.
     */
    frame_ctx = STAILQ_FIND(frame_ctx, &ws->frame_ctx_list, link,
                            !ws_if_is_active_tx(frame_ctx));
    if (frame_ctx) {
        ws_print_req(frame_ctx, "dequeue");
        ws_if_do_send(ws, frame_ctx);
    }

    if (ws->on_recv_cnf)
        ws->on_recv_cnf(ws, &cnf);
}

int ws_if_send_data(struct ws_ctx *ws, const void *pkt, size_t pkt_len, const struct eui64 *dst)
{
    struct ws_neigh *neigh = ws_neigh_get(&ws->neigh_table, dst);
    const bool is_lfn = neigh && neigh->node_role == WS_NR_ROLE_LFN;
    struct ws_req req = {
        // Wi-SUN FAN 1.1v11 6.3.2.1.6 Upper Layer Application Data Frame
        .ack_req      = !eui64_is_bc(dst),
        .dst          = *dst,
        .pan_id       = eui64_is_bc(dst) ? ws->pan_id : UINT16_MAX,
        .sec_level    = IEEE802154_SEC_LEVEL_ENC_MIC64,
        // Wi-SUN FAN 1.1v11 6.3.2.3.5.3 Frames for General Purpose Messaging
        .wh_ies.utt   = true,
        .wh_ies.bt    = ws->fhss.bc_interval != 0,
        .wh_ies.lbt   = is_lfn,
        .wh_ies.lto   = neigh && neigh->lto_info.needs_lto,
        .wp_ies.us    = true, // TODO: only include US-IE if 1st unicast frame to neighbor
        .wp_ies.pom   = ws->phy.phy_op_modes[0] != 0,
        // TODO: JM-IE
        .multiplex_id = MPX_ID_6LOWPAN,
        .pkt          = pkt,
        .pkt_len      = pkt_len,
        .frame_type   = WS_FT_DATA,
        .fhss_type    = eui64_is_bc(dst) ?
                        (is_lfn ? HIF_FHSS_TYPE_LFN_BC : HIF_FHSS_TYPE_FFN_BC) :
                        (is_lfn ? HIF_FHSS_TYPE_LFN_UC : HIF_FHSS_TYPE_FFN_UC),
    };

    return ws_if_send(ws, &req);
}

void ws_if_send_eapol(struct ws_ctx *ws, uint8_t kmp_id,
                      const void *pkt, size_t pkt_len,
                      const struct eui64 *dst,
                      const struct eui64 *ea)
{
    const struct ws_neigh *neigh = ws_neigh_get(&ws->neigh_table, dst);
    const bool is_lfn = neigh && neigh->node_role == WS_NR_ROLE_LFN;
    struct ws_req req = {
        .ack_req      = true,
        .dst          = *dst,
        .pan_id       = UINT16_MAX,
        .wh_ies.utt   = true,
        .wh_ies.bt    = ws->fhss.bc_interval != 0,
        .wh_ies.ea    = ea,
        .wh_ies.lbt   = is_lfn,
        .wh_ies.lto   = neigh && neigh->lto_info.needs_lto,
        .wp_ies.us    = true, // TODO: only include US-IE if 1st unicast frame to neighbor
        .wp_ies.pom   = ws->phy.phy_op_modes[0] != 0,
        .multiplex_id = MPX_ID_KMP,
        .kmp_id       = kmp_id,
        .pkt          = pkt,
        .pkt_len      = pkt_len,
        .frame_type   = WS_FT_EAPOL,
        .fhss_type    = is_lfn ? HIF_FHSS_TYPE_LFN_UC : HIF_FHSS_TYPE_FFN_UC,
    };

    ws_if_send(ws, &req);
}

void ws_if_send_pas(struct ws_ctx *ws)
{
    struct ws_req req = {
        .dst            = EUI64_BC,
        .pan_id         = UINT16_MAX,
        .wh_ies.utt     = true,
        .wp_ies.us      = true,
        .wp_ies.netname = true,
        .wp_ies.pom     = ws->phy.phy_op_modes[0] != 0,
        .frame_type     = WS_FT_PAS,
        .fhss_type      = HIF_FHSS_TYPE_ASYNC,
    };

    ws_if_send(ws, &req);
}

void ws_if_send_pa(struct ws_ctx *ws, const struct eui64 *dst,
                   uint16_t pan_size, uint16_t routing_cost)
{
    struct ws_req req = {
        .dst            = *dst,
        .pan_id         = eui64_is_bc(dst) ? ws->pan_id : UINT16_MAX,
        .wh_ies.utt     = true,
        .wp_ies.us      = true,
        .wp_ies.pan = &(struct ws_pan_ie) {
            .pan_size         = pan_size,
            .routing_cost     = routing_cost,
            .use_parent_bs_ie = 1,
            .routing_method   = 1,
            .lfn_window_style = 0,
            // Reserved
            .fan_tps_version  = WS_FAN_VERSION_1_1,
        },
        .wp_ies.netname = true,
        .wp_ies.jm      = ws->has_jm,
        .wp_ies.pom     = ws->phy.phy_op_modes[0] != 0,
        .frame_type     = WS_FT_PA,
        // NOTE: PA are normally async, allow unicast to accelerate some steps
        .fhss_type      = eui64_is_bc(dst) ? HIF_FHSS_TYPE_ASYNC : HIF_FHSS_TYPE_FFN_UC,
    };

    ws_if_send(ws, &req);
}

void ws_if_send_pcs(struct ws_ctx *ws, uint16_t pan_id)
{
    struct ws_req req = {
        .dst            = EUI64_BC,
        .pan_id         = pan_id,
        .wh_ies.utt     = true,
        .wp_ies.us      = true,
        .wp_ies.netname = true,
        .frame_type     = WS_FT_PCS,
        .fhss_type      = HIF_FHSS_TYPE_ASYNC,
    };

    ws_if_send(ws, &req);
}

void ws_if_send_pc(struct ws_ctx *ws)
{
    struct ws_req req = {
        .dst            = EUI64_BC,
        .pan_id         = ws->pan_id,
        .sec_level      = IEEE802154_SEC_LEVEL_ENC_MIC64,
        .wh_ies.utt     = true,
        .wh_ies.bt      = true,
        .wp_ies.us      = true,
        .wp_ies.bs      = true,
        .wp_ies.panver  = true,
        .wp_ies.gtkhash = true,
        .frame_type     = WS_FT_PC,
        .fhss_type      = HIF_FHSS_TYPE_ASYNC,
    };

    ws_if_send(ws, &req);
}

void ws_if_send_lpa(struct ws_ctx *ws, struct eui64 *dst,
                    uint16_t pan_size, uint16_t routing_cost)
{
    const struct ws_neigh *neigh = ws_neigh_get(&ws->neigh_table, dst);
    struct ws_req req = {
        // Wi-SUN FAN 1.1v11 6.3.2.1.9 LFN PAN Advertisement Frame
        .dst            = *dst,
        .pan_id         = UINT16_MAX,
        // Wi-SUN FAN 1.1v11 6.3.2.3.5.2 Frames for FFN-LFN Messaging
        .wh_ies.utt     = true,
        .wh_ies.bt      = true,
        .wh_ies.lbt     = true,
        .wh_ies.nr      = true,
        .wh_ies.flus    = true,
        .wh_ies.lbs     = true,
        .wh_ies.panid   = true,
        .wh_ies.lto     = neigh && neigh->lto_info.needs_lto,
        .wp_ies.bs      = true,
        .wp_ies.pan = &(struct ws_pan_ie){
            .pan_size         = pan_size,
            .routing_cost     = routing_cost,
            .use_parent_bs_ie = 1,
            .routing_method   = 1,
            .lfn_window_style = 0,
            .fan_tps_version  = WS_FAN_VERSION_1_1,
        },
        .wp_ies.netname = true,
        .wp_ies.lcp_flus = true,
        .wp_ies.lcp_lbs  = true,
        .wp_ies.jm      = ws->has_jm,
        .frame_type     = WS_FT_LPA,
        .fhss_type      = HIF_FHSS_TYPE_LFN_PA,
    };

    ws_if_send(ws, &req);
}

void ws_if_send_lpc(struct ws_ctx *ws, struct eui64 *dst)
{
    const struct ws_neigh *neigh = ws_neigh_get(&ws->neigh_table, dst);
    struct ws_req req = {
        // Wi-SUN FAN 1.1v11 6.3.2.1.11 LFN PAN Configuration Frame
        .dst        = *dst,
        .pan_id     = eui64_is_bc(dst) ? ws->pan_id : UINT16_MAX,
        .sec_level  = IEEE802154_SEC_LEVEL_ENC_MIC64,
        // Wi-SUN FAN 1.1v11 6.3.2.3.5.2 Frames for FFN-LFN Messaging
        .wh_ies.utt = true,
        .wh_ies.lbt = true,
        .wh_ies.bt  = true,
        .wh_ies.lto = neigh && neigh->lto_info.needs_lto,
        .frame_type = WS_FT_LPC,
        .fhss_type  = eui64_is_bc(dst) ? HIF_FHSS_TYPE_LFN_BC : HIF_FHSS_TYPE_LFN_UC,
    };

    ws_if_send(ws, &req);
}

void ws_if_send_lts(struct ws_ctx *ws)
{
    struct ws_req req = {
        // Wi-SUN FAN 1.1v11 6.3.2.1.13 LFN Time Sync Frame
        .dst        = EUI64_BC,
        .pan_id     = UINT16_MAX,
        .sec_level  = IEEE802154_SEC_LEVEL_ENC_MIC64,
        // Wi-SUN FAN 1.1v11 6.3.2.3.5.2 Frames for FFN-LFN Messaging
        .wh_ies.utt = true,
        .wh_ies.lbt = true,
        .wh_ies.bt  = true,
        .frame_type = WS_FT_LTS,
        .fhss_type  = HIF_FHSS_TYPE_LFN_BC,
    };

    ws_if_send(ws, &req);
}

int ws_if_send(struct ws_ctx *ws, struct ws_req *req)
{
    const bool is_lfn = (req->fhss_type == HIF_FHSS_TYPE_LFN_UC ||
                         req->fhss_type == HIF_FHSS_TYPE_LFN_BC ||
                         req->fhss_type == HIF_FHSS_TYPE_LFN_PA);
    struct ieee802154_hdr hdr = {
        .frame_type   = IEEE802154_FRAME_TYPE_DATA,
        .seqno        = req->pkt ? ws->seqno++ : -1,
        .pan_id       = req->pan_id,
        .ack_req      = req->ack_req,
        .sec_level    = req->sec_level,
        .key_index    = req->sec_level ? (is_lfn ? ws->lgak_index : ws->gak_index) : 0,
        .src          = ws->rcp.eui64,
        .dst          = req->dst,
    };
    struct mpx_ie ie_mpx = {
        .transfer_type = MPX_FT_FULL_FRAME,
        .multiplex_id  = req->multiplex_id,
    };
    struct ws_frame_ctx *frame_ctx;
    struct ws_neigh *neigh;
    int offset;

    if (req->sec_level && !hdr.key_index) {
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
        break;
    case HIF_FHSS_TYPE_FFN_BC:
    case HIF_FHSS_TYPE_LFN_BC:
    case HIF_FHSS_TYPE_ASYNC:
        BUG_ON(req->ack_req);
        neigh = NULL;
        break;
    default:
        BUG();
    }

    frame_ctx = ws_if_frame_ctx_new(ws, req->frame_type, hdr.key_index);
    if (!frame_ctx)
        return -ENOMEM;
    frame_ctx->dst =  hdr.dst;
    frame_ctx->fhss_type = req->fhss_type;

    ieee802154_frame_write_hdr(&frame_ctx->frame, &hdr);

    ws_write_ies(ws, &frame_ctx->frame, &req->wh_ies, &req->wp_ies, neigh,
                 req->frame_type, req->multiplex_id);

    if (req->multiplex_id) {
        offset = ieee802154_ie_push_payload(&frame_ctx->frame, IEEE802154_IE_ID_MPX);
        mpx_ie_write(&frame_ctx->frame, &ie_mpx);
        if (req->kmp_id)
            iobuf_push_u8(&frame_ctx->frame, req->kmp_id);
        iobuf_push_data(&frame_ctx->frame, req->pkt, req->pkt_len);
        ieee802154_ie_fill_len_payload(&frame_ctx->frame, offset);
    }

    ieee802154_reserve_mic(&frame_ctx->frame, &hdr);

    if (ws_if_active_tx_count(ws) < WS_IF_FRAME_MAX) {
        ws_print_req(frame_ctx, NULL);
        ws_if_do_send(ws, frame_ctx);
    } else {
        ws_print_req(frame_ctx, "enqueue");
    }

    return frame_ctx->handle;
}

void ws_if_update_lfn_timing(struct ws_ctx *ws, const struct ws_neigh *neigh)
{
    struct ws_frame_ctx *frame_ctx;
    uint8_t *handle_list = NULL;
    uint8_t handle_count = 0;

    STAILQ_FOREACH(frame_ctx, &ws->frame_ctx_list, link) {
        if (!ws_if_is_active_tx(frame_ctx))
            continue;
        if (frame_ctx->type == WS_FT_LPA)
            continue;
        if (!eui64_eq(&frame_ctx->dst, &neigh->eui64))
            continue;
        handle_list = realloc(handle_list, ++handle_count);
        FATAL_ON(!handle_list, 2, "%s: realloc: %m", __func__);
        handle_list[handle_count - 1] = frame_ctx->handle;
    }
    if (handle_count) {
        if (version_older_than(ws->rcp.version_api, 2, 9, 0))
            WARN("efficient lfn timing update requires RCP API >= 2.9");
        else
            rcp_set_fhss_lfn_uc(&ws->rcp, handle_list, handle_count, &neigh->fhss);
    }
    free(handle_list);
}
