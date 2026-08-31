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
#ifndef WS_MODE_SWITCH_H
#define WS_MODE_SWITCH_H
#include <stdbool.h>
#include <stdint.h>

struct rcp_rate_info;
struct ws_phy_config;
struct ws_neigh;

enum ws_mode_switch_mode {
    WS_MODE_SWITCH_DEFAULT  = 0,
    WS_MODE_SWITCH_DISABLED = 1,
    WS_MODE_SWITCH_PHY      = 2,
    WS_MODE_SWITCH_MAC      = 3,
};

/*
 * Configure the PhyModeId and mode switch type to use for transmission.
 * - If neigh != NULL, configure a specific neighbor.
 * - If neigh == NULL, set the global configuration used by all neighbors with
 *   mode == WS_MODE_SWITCH_DEFAULT.
 */
int ws_mode_switch_set(struct ws_phy_config *phy,
                       struct ws_neigh *neigh,
                       enum ws_mode_switch_mode mode,
                       uint8_t phy_mode_id);

// Return the new PhyModeId to use for the neighbor or 0.
uint8_t ws_mode_switch_get(const struct ws_phy_config *phy,
                           const struct ws_neigh *neigh);

/*
 * On TX confirmation, update mode switch statistics for a neighbor. If too
 * many failure are observed, disable mode switch for that neighbor. "rates"
 * contains the requested PHYs passed to the MAC.
 */
void ws_mode_switch_update(const struct ws_phy_config *phy,
                           struct ws_neigh *neigh,
                           const struct rcp_rate_info *rates,
                           uint8_t tx_count, bool success);

#endif
