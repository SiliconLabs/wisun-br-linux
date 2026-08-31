/*
 * SPDX-License-Identifier: LicenseRef-MSLA
 * Copyright (c) 2026 Silicon Laboratories Inc. (www.silabs.com)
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

#include "common/ws/ws_neigh.h"
#include "common/ws/ws_types.h"
#include "common/mathutils.h"
#include "common/rcp_api.h"
#include "common/log.h"

#include "ws_mode_switch.h"

int ws_mode_switch_set(struct ws_phy_config *phy,
                       struct ws_neigh *neigh,
                       enum ws_mode_switch_mode mode,
                       uint8_t phy_mode_id)
{
    const char *tr_default = "";
    int i;

    switch (mode) {
    case WS_MODE_SWITCH_DEFAULT:
        if (!neigh || phy_mode_id)
            return -EINVAL;
        break;
    case WS_MODE_SWITCH_DISABLED:
        break;
    case WS_MODE_SWITCH_PHY:
    case WS_MODE_SWITCH_MAC:
        for (i = 0; phy->phy_op_modes[i]; i++)
            if (phy_mode_id == phy->phy_op_modes[i])
                break;
        if (!phy->phy_op_modes[i])
            return -ENOTSUP;
        break;
    default:
        return -EINVAL;
    }

    if (!neigh) {
        phy->phy_mode_id_ms_tx = phy_mode_id;
        phy->ms_mode = mode;
    } else {
        if (mode == WS_MODE_SWITCH_PHY || mode == WS_MODE_SWITCH_MAC) {
            for (i = 0; i < neigh->pom_ie.phy_op_mode_number; i++)
                if (phy_mode_id == neigh->pom_ie.phy_op_mode_id[i])
                    break;
            if (i == neigh->pom_ie.phy_op_mode_number)
                return -ENOTSUP;
        }

        neigh->ms_phy_mode_id = phy_mode_id;
        neigh->ms_mode = mode;
        neigh->ms_tx_success = 0;
        neigh->ms_tx_attempts = 0;
    }

    if (mode == WS_MODE_SWITCH_DEFAULT) {
        tr_default = " (default)";
        mode = phy->ms_mode;
        phy_mode_id = phy->phy_mode_id_ms_tx;
    }
    if (mode == WS_MODE_SWITCH_DISABLED) {
        TRACE(TR_NEIGH_15_4, "neigh-15.4 set %s mode switch none%s",
              neigh ? tr_eui64(neigh->eui64.u8) : "default", tr_default);
    } else {
        TRACE(TR_NEIGH_15_4, "neigh-15.4 set %s mode switch %s phy=0x%02x%s",
              neigh ? tr_eui64(neigh->eui64.u8) : "default",
              mode == WS_MODE_SWITCH_PHY ? "phr" : "cmd",
              phy_mode_id, tr_default);
    }

    return 0;
}

uint8_t ws_mode_switch_get(const struct ws_phy_config *phy,
                           const struct ws_neigh *neigh)
{
    uint8_t phy_mode_id;

    if (neigh->ms_mode == WS_MODE_SWITCH_DISABLED)
        return 0;

    if (neigh->ms_mode == WS_MODE_SWITCH_DEFAULT) {
        if (phy->ms_mode == WS_MODE_SWITCH_DISABLED)
            return 0;
        phy_mode_id = phy->phy_mode_id_ms_tx;
    } else {
        phy_mode_id = neigh->ms_phy_mode_id;
    }

    for (int i = 0; i < neigh->pom_ie.phy_op_mode_number; i++)
        if (neigh->pom_ie.phy_op_mode_id[i] == phy_mode_id)
            return phy_mode_id;
    return 0;
}

void ws_mode_switch_update(const struct ws_phy_config *phy,
                           struct ws_neigh *neigh,
                           const struct rcp_rate_info *rates,
                           uint8_t tx_count, bool success)
{
    int c;

    /*
     * NOTE: "rates" comes from the TX request and as such may include more
     * entries than there are transmissions.
     */
    for (int i = 0; i < 4; i++) {
        c = MIN(rates[i].tx_attempts, tx_count);
        tx_count -= c;

        if (rates[i].phy_mode_id != phy->params->phy_mode_id) {
            neigh->ms_tx_attempts += c;
            if (success && !tx_count)
                neigh->ms_tx_success++;
            break;
        }
    }
    ERROR_ON(tx_count);

    // NOTE: Arbitrary failure thresholds to disable mode switch
    if (neigh->ms_tx_attempts > 50 &&
        neigh->ms_tx_attempts - neigh->ms_tx_success > 4 * neigh->ms_tx_success) {
        neigh->ms_mode = WS_MODE_SWITCH_DISABLED;
        neigh->ms_tx_success = 0;
        neigh->ms_tx_attempts = 0;
        TRACE(TR_NEIGH_15_4, "neigh-15.4 set %s mode switch none (fallback)",
              tr_eui64(neigh->eui64.u8));
    }

    // NOTE: Arbitrary threshold to wipe old statistics
    if (neigh->ms_tx_attempts > 1000) {
        neigh->ms_tx_attempts = 0;
        neigh->ms_tx_success = 0;
    }
}
