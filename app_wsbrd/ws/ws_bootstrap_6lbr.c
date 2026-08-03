/*
 * Copyright (c) 2021, Pelion and affiliates.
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
#include <stdlib.h>
#include "common/ws/ws_ie.h"
#include "common/ws/ws_neigh.h"
#include "common/ws/ws_regdb.h"
#include "common/log.h"
#include "common/bits.h"
#include "common/rand.h"
#include "common/mathutils.h"
#include "common/named_values.h"
#include "common/endian.h"
#include "common/version.h"
#include "common/specs/ws.h"
#include "common/specs/ipv6.h"
#include "common/specs/ieee802154.h"
#include "common/specs/ip.h"
#include "common/random_early_detection.h"
#include "common/rail_config.h"
#include "common/string_extra.h"
#include "common/memutils.h"

#include "app/rcp_api_legacy.h"
#include "app/commandline_values.h"
#include "app/wsbrd.h"
#include "net/protocol.h"
#include "ipv6/ipv6_neigh_storage.h"
#include "ipv6/ipv6_routing_table.h"
#include "ipv6/nd_router_object.h"
#include "6lowpan/lowpan_adaptation_interface.h"
#include "6lowpan/bootstraps/protocol_6lowpan.h"
#include "6lowpan/mac/mac_helper.h"
#include "6lowpan/mac/mpx_api.h"

#include "ws/ws_common.h"
#include "ws/ws_bootstrap.h"
#include "ws/ws_llc.h"
#include "ws/ws_mngt.h"

static int8_t ws_bootstrap_6lbr_fhss_configure(struct net_if *cur)
{
    struct ws_ms_chan_mask ms_chan_mask[FIELD_MAX(WS_MASK_POM_COUNT) + 1] = { 0 };
    struct wsbr_ctxt *ctxt = container_of(cur, struct wsbr_ctxt, net_if);
    const struct ws_fhss_config *fhss = &cur->ws_info.fhss_config;
    uint8_t chan_mask_async[WS_CHAN_MASK_LEN] = { };
    int chan_fixed;

    rail_fill_ms_chan_masks(cur->ws_info.rcp, fhss, &cur->ws_info.phy_config, ms_chan_mask);
    rcp_set_fhss_uc(cur->ws_info.rcp,
                    fhss->uc_dwell_interval,
                    fhss->uc_chan_mask,
                    ms_chan_mask);
    rcp_set_fhss_ffn_bc(cur->ws_info.rcp,
                        fhss->bc_interval,
                        fhss->bsi,
                        fhss->bc_dwell_interval,
                        fhss->bc_chan_mask,
                        0, 0, 0, NULL, NULL);

    /*
     *   Wi-SUN FAN 1.1v10 6.3.4.6.2 Join Usage of Asynchronous Frame Transmission
     * When operating in fixed channel mode on a specific channel, ChannelList
     * MUST contain a single entry for that specific channel.
     *   Wi-SUN FAN 1.1v10 6.3.4.6.2.1 FFN Usage of MLME-WS-ASYNC-FRAME
     * The MLME-WS-ASYNC-FRAME.request mechanism MUST be performed over All
     * Regulatory Channels.
     */
    BUG_ON(!fhss->chan_params);
    chan_fixed = ws_chan_mask_get_fixed(fhss->uc_chan_mask);
    if (chan_fixed >= 0) {
        bitset(chan_mask_async, chan_fixed);
    } else {
        ws_chan_mask_calc_reg(chan_mask_async, fhss->chan_params);
        if (memzcmp(ctxt->config.ws_custom_allowed_channels, sizeof(ctxt->config.ws_custom_allowed_channels)))
            bitand(chan_mask_async, ctxt->config.ws_custom_allowed_channels, 256);
        if (!memzcmp(chan_mask_async, sizeof(chan_mask_async)))
            FATAL(1, "regulatory/custom_allowed_channels constraints results in no valid channel (see --list-rf-configs)");
    }
    rcp_set_fhss_async(cur->ws_info.rcp, fhss->async_frag_duration_ms, chan_mask_async);

    return 0;
}

static const char *tr_channel_mask(const uint8_t *chan_mask, int num_chans)
{
    int num_bytes = divup(num_chans, 8);
    uint8_t tmp[WS_CHAN_MASK_LEN] = { };
    int i;

    bitcpy(tmp, chan_mask, num_chans);
    for (i = 0; i < num_bytes; i++)
        tmp[i] ^= 0xFF;
    return tr_bytes(tmp, num_bytes, NULL, 96, DELIM_COLON);
}

static const char *tr_excl_channel_mask(const uint8_t *chan_mask, int num_chans)
{
    int num_bytes = divup(num_chans, 8);

    if (bitcmp0(chan_mask, num_chans))
        return "--";
    return tr_bytes(chan_mask, num_bytes, NULL, 96, DELIM_COLON);
}

static void ws_bootstrap_6lbr_print_config(struct net_if *cur)
{
    struct ws_phy_config *phy_config = &cur->ws_info.phy_config;
    const struct ws_fhss_config *fhss_config = &cur->ws_info.fhss_config;
    uint8_t chan_mask_excl[WS_CHAN_MASK_LEN];
    uint8_t chan_mask_reg[WS_CHAN_MASK_LEN];
    uint8_t chan_func;
    int fixed_channel;
    int length;

    BUG_ON(!phy_config->params);
    BUG_ON(!fhss_config->chan_params);
    if (fhss_config->chan_params->reg_domain == REG_DOMAIN_UNDEF)
        INFO("  domain: custom");
    else
        INFO("  domain: %s", val_to_str(fhss_config->chan_params->reg_domain, valid_ws_domains, "??"));

    if (fhss_config->chan_params->chan_plan_id && fhss_config->chan_params->chan_plan_id != 255)
        INFO("  channel plan id: %d", fhss_config->chan_params->chan_plan_id);
    else
        INFO("  class: 0x%x", fhss_config->chan_params->op_class);

    if (phy_config->params->phy_mode_id && phy_config->params->phy_mode_id != 255)
        INFO("  phy mode id: 0x%02x", phy_config->params->phy_mode_id);
    else
        INFO("  mode: 0x%x", phy_config->params->op_mode);

    if (!phy_config->phy_op_modes[0])
        INFO("  phy operating modes: disabled");
    else
        INFO("  phy operating modes: %s", tr_bytes(phy_config->phy_op_modes,
                                                   strlen((char *)phy_config->phy_op_modes),
                                                   NULL, 80, FMT_DEC | DELIM_COMMA | ELLIPSIS_ABRT));
    if (phy_config->rcp_rail_config_index < 0)
        INFO("  RCP configuration index: not supported");
    else
        INFO("  RCP configuration index: %d", phy_config->rcp_rail_config_index);

    ws_chan_mask_calc_reg(chan_mask_reg, fhss_config->chan_params);

    INFO("  channel 0 frequency: %.1fMHz", fhss_config->chan_params->chan0_freq / 1000000.);
    INFO("  channel spacing: %dkHz", fhss_config->chan_params->chan_spacing / 1000);
    INFO("  channel count: %d", ws_chan_mask_count(chan_mask_reg));
    INFO("  channel masks:");

    length = -divup(fhss_config->chan_params->chan_count, 8) * 3;
    INFO("               %*s %*s", length, "advertised", length, "effective");

    fixed_channel = ws_chan_mask_get_fixed(fhss_config->uc_chan_mask);
    chan_func = (fixed_channel < 0) ? WS_CHAN_FUNC_DH1CF : WS_CHAN_FUNC_FIXED;
    if (!chan_func) {
        BUG_ON(fixed_channel < 0);
        INFO("     unicast   %*s BIT(%d)", length, "--", fixed_channel);
        INFO("     async     %*s BIT(%d)", length, "--", fixed_channel);
    } else {
        ws_chan_mask_calc_excl(chan_mask_excl, chan_mask_reg, fhss_config->uc_chan_mask);
        INFO("     unicast   %*s %*s",
             length, tr_excl_channel_mask(chan_mask_excl, fhss_config->chan_params->chan_count),
             length, tr_channel_mask(fhss_config->uc_chan_mask, fhss_config->chan_params->chan_count));
        INFO("     async     %*s %*s", length, "--",
             length, tr_channel_mask(chan_mask_reg, fhss_config->chan_params->chan_count));
    }

    fixed_channel = ws_chan_mask_get_fixed(fhss_config->bc_chan_mask);
    chan_func = (fixed_channel < 0) ? WS_CHAN_FUNC_DH1CF : WS_CHAN_FUNC_FIXED;
    if (!chan_func) {
        BUG_ON(fixed_channel < 0);
        INFO("     broadcast %*s BIT(%d)", length, "--", fixed_channel);
    } else {
        ws_chan_mask_calc_excl(chan_mask_excl, chan_mask_reg, fhss_config->bc_chan_mask);
        INFO("     broadcast %*s %*s",
             length, tr_excl_channel_mask(chan_mask_excl, fhss_config->chan_params->chan_count),
             length, tr_channel_mask(fhss_config->bc_chan_mask, fhss_config->chan_params->chan_count));
    }
}

static void ws_bootstrap_6lbr_print_interop(struct net_if *cur)
{
    uint8_t chan_plan_id;
    char ffn10[7], lfn[7];
    int i;

    INFO("Nodes join ability:");
    INFO("  rank    FFN1.0    FFN1.1    LFN");

    chan_plan_id = cur->ws_info.fhss_config.chan_params->chan_plan_id;
    if (chan_plan_id && chan_plan_id != 255) {
        sprintf(ffn10, "no");
        sprintf(lfn, cur->ws_info.enable_lfn ? "yes" : "no");
    } else {
        sprintf(ffn10, cur->ws_info.enable_ffn10 ? "yes" : "no");
        sprintf(lfn, "no");
    }
    INFO("    1     %-6s    %-6s    %-6s", ffn10, "yes", lfn);

    i = 1;
    if (cur->ws_info.enable_ffn10)
        sprintf(ffn10, "can[%i]", i++);
    else
        sprintf(ffn10, "no");
    if (cur->ws_info.enable_lfn)
        sprintf(lfn, "can[%i]", i++);
    else
        sprintf(lfn, "no");
    INFO("   >1     %-6s    %-6s    %-6s", ffn10, "yes", lfn);

    i = 1;
    if (cur->ws_info.enable_ffn10) {
        INFO("  [%i]: neighboring routers must use a channel plan 0 (reg. domain & op. class)", i++);
        INFO("       or 1 (custom)");
    }
    if (cur->ws_info.enable_lfn) {
        INFO("  [%i]: neighboring routers must use a channel plan 2 (reg. domain & ChanPlanId)", i);
        if (cur->ws_info.enable_ffn10) {
            INFO("       FFN1.0 prevent propagation of LFN IEs, and compromise network security");
        }
    }
}

static void ws_on_bc_resync(struct timer_group *group, struct timer_entry *timer)
{
    struct net_if *net_if = container_of(timer, struct net_if, ws_info.bc_resync_timer);

    trickle_start(&net_if->ws_info.mngt.trickle_pc, NULL);
    ws_mngt_pc_send(&net_if->ws_info.mngt.trickle_pc, NULL);

    if (!ns_list_is_empty(&net_if->ipv6_neighbour_cache.list))
        nd_ncr_start(net_if);
}

void ws_bootstrap_6lbr_init(struct net_if *cur)
{
    struct wsbr_ctxt *ctxt = container_of(cur, struct wsbr_ctxt, net_if);

    ws_llc_reset(cur);
    lowpan_adaptation_interface_reset(cur->id);

    //Init Packet congestion
    ws_bootstrap_packet_congestion_init(cur);

    cur->ws_info.pan_information.routing_cost = 0;

    // Set default parameters for FHSS when starting a discovery
    ws_bootstrap_6lbr_fhss_configure(cur);
    ws_bootstrap_set_domain_rf_config(cur);
    ws_bootstrap_fhss_activate(cur);

    ws_bootstrap_6lbr_print_config(cur);
    INFO("");
    ws_bootstrap_6lbr_print_interop(cur);
    INFO("");

    addr_add_router_groups(cur);

    trickle_start(&cur->ws_info.mngt.trickle_pa, NULL);
    ws_mngt_pan_version_increase(&cur->ws_info);
    ipv6_neigh_storage_load(&cur->ipv6_neighbour_cache);
    ws_mngt_update_jm_ie(&cur->ws_info, auth_supp_count(&ctxt->auth));

    /*
     * On reboot, attempt to re-synchronize the broadcast schedule with an
     * existing neighbor in order to re-enable broadcast communication faster.
     * On fallback, all neighbors need to receive a frame indicating the new
     * broadcast timings.
     */
    cur->ws_info.bc_resync_timer.callback = ws_on_bc_resync;
    if (ns_list_is_empty(&cur->ipv6_neighbour_cache.list)) {
        timer_start_rel(NULL, &cur->ws_info.bc_resync_timer, 0);
    } else {
        ws_mngt_pcs_send(&cur->ws_info);
        timer_start_rel(NULL, &cur->ws_info.bc_resync_timer,
                        cur->ws_info.mngt.disc_cfg.Imin_ms);
    }

    /*
     * NOTE: We send a PA upon (re)boot to get back to an operational network
     * faster. PC is sent from ws_on_bc_resync() to allow re-synchronizing on
     * the broadcast schedule upon reboot.
     */
    ws_mngt_pa_send(&cur->ws_info.mngt.trickle_pa, NULL);
}
