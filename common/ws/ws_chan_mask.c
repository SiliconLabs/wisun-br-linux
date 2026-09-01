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

#include "common/ws/ws_regdb.h"
#include "common/ws/ws_ie.h"
#include "common/mathutils.h"
#include "common/endian.h"
#include "common/bits.h"
#include "common/log.h"
#include "common/hif.h"
#include "common/parsers.h"

#include "ws_chan_mask.h"

int ws_chan_mask_count(const uint8_t chan_mask[WS_CHAN_MASK_LEN])
{
    int cnt = 0;

    for (int i = 0; i < WS_CHAN_MASK_LEN; i++)
        cnt += __builtin_popcount(chan_mask[i]);
    return cnt;
}

int ws_chan_mask_get_fixed(const uint8_t chan_mask[WS_CHAN_MASK_LEN])
{
    int val = -EINVAL;

    for (int i = 0; i < 8 * WS_CHAN_MASK_LEN; i++) {
        if (bittest(chan_mask, i)) {
            if (val >= 0)
                return -EINVAL;
            val = i;
        }
    }
    return val;
}

int ws_chan_mask_width(const uint8_t chan_mask[WS_CHAN_MASK_LEN])
{
    for (int i = WS_CHAN_MASK_LEN - 1; i >= 0; i--)
        if (chan_mask[i])
            return i + 1;
    return 0;
}

void ws_chan_mask_calc_reg(uint8_t  chan_mask[WS_CHAN_MASK_LEN],
                           const struct chan_params *chan_params)
{
    memset(chan_mask, 0xFF, 32);
    if (chan_params->chan_allowed)
        parse_bitmask(chan_mask, 32, chan_params->chan_allowed);
    bitfill(chan_mask, false, chan_params->chan_count, 255);
}

void ws_chan_mask_calc_excl(uint8_t chan_mask_excl[WS_CHAN_MASK_LEN],
                            const uint8_t chan_mask_reg[WS_CHAN_MASK_LEN],
                            const uint8_t chan_mask_custom[WS_CHAN_MASK_LEN])
{
    /*
     *   Wi-SUN FAN 1.1v08 6.3.2.3.2.1.3 Field Definitions
     * The Excluded Channel Control field MUST be set to 0 when the Channel
     * Function field is set to zero.
     */
    if (ws_chan_mask_get_fixed(chan_mask_custom) >= 0) {
        memset(chan_mask_excl, 0, WS_CHAN_MASK_LEN);
    } else {
        for (int i = 0; i < WS_CHAN_MASK_LEN; i++)
            chan_mask_excl[i] = chan_mask_reg[i] & ~chan_mask_custom[i];
    }
}

int ws_chan_mask_ranges(const uint8_t chan_mask[WS_CHAN_MASK_LEN])
{
    bool in_range = false;
    int cnt = 0;

    for (int i = 0; i < 8 * WS_CHAN_MASK_LEN; i++) {
        if (in_range != bittest(chan_mask, i)) {
            in_range = !in_range;
            cnt += in_range;
        }
    }
    return cnt;
}

int ws_chan_mask_get_num(const uint8_t chan_mask[WS_CHAN_MASK_LEN], uint16_t num_skip_holes)
{
    for (int i = 0; i < 8 * WS_CHAN_MASK_LEN; i++) {
        if (!bittest(chan_mask, i))
            continue;
        if (!num_skip_holes)
            return i;
        num_skip_holes--;
    }
    return -ERANGE;
}

static void ws_chan_mask_exclude_ranges(uint8_t chan_mask[WS_CHAN_MASK_LEN],
                                        const struct ws_excluded_channel_range *excl_ranges)
{
    const uint8_t *range_ptr = excl_ranges->range_start;
    uint16_t range_start, range_stop;

    for (int i = 0; i < excl_ranges->number_of_range; i++) {
        range_start = read_le16(range_ptr);
        range_ptr += 2;
        range_stop = MIN(read_le16(range_ptr), WS_CHAN_MASK_LEN * 8 - 1);
        range_ptr += 2;
        bitfill(chan_mask, false, range_start, range_stop);
    }
}

static void ws_chan_mask_exclude_mask(uint8_t chan_mask[WS_CHAN_MASK_LEN],
                                      const struct ws_excluded_channel_mask *excl_mask)
{
    for (int i = 0; i < MIN(excl_mask->mask_len_inline, WS_CHAN_MASK_LEN); i++)
        chan_mask[i] &= ~excl_mask->channel_mask[i];
}

void ws_chan_mask_from_ie(uint8_t chan_mask[WS_CHAN_MASK_LEN],
                          const struct ws_generic_channel_info *ie)
{
    struct chan_params params_custom = {
        .reg_domain = REG_DOMAIN_UNDEF,
        .chan0_freq = ie->plan.one.ch0 * 1000,
        .chan_count = ie->plan.one.number_of_channel,
    };
    const struct chan_params *params = NULL;

    if (ie->channel_function == WS_CHAN_FUNC_FIXED) {
        BUG_ON(ie->function.zero.fixed_channel >= WS_CHAN_MASK_LEN * 8);
        memset(chan_mask, 0, WS_CHAN_MASK_LEN);
        bitset(chan_mask, ie->function.zero.fixed_channel);
        return;
    }

    switch (ie->channel_plan) {
    case 0:
        params = ws_regdb_chan_params(ie->plan.zero.regulatory_domain, 0,
                                      ie->plan.zero.operating_class);
        BUG_ON(!params);
        break;
    case 1:
        params_custom.chan_spacing = ws_regdb_chan_spacing_from_id(ie->plan.one.channel_spacing),
        params = &params_custom;
        break;
    case 2:
        params = ws_regdb_chan_params(ie->plan.two.regulatory_domain,
                                      ie->plan.two.channel_plan_id, 0);
        BUG_ON(!params);
        break;
    default:
        BUG("unsupported channel plan: %d", ie->channel_plan);
    }

    ws_chan_mask_calc_reg(chan_mask, params);
    if (ie->excluded_channel_ctrl == WS_EXC_CHAN_CTRL_RANGE)
        ws_chan_mask_exclude_ranges(chan_mask, &ie->excluded_channels.range);
    if (ie->excluded_channel_ctrl == WS_EXC_CHAN_CTRL_BITMASK)
        ws_chan_mask_exclude_mask(chan_mask, &ie->excluded_channels.mask);
}
