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
#ifndef WS_LTO_H
#define WS_LTO_H
#include "common/int24.h"

/*
 * LFN Timing Offset (LTO) is a mechanism used to adjust the unicast schedule
 * of LFN children in order to avoid overlap with the broadcast schedule and
 * other LFN devices.
 */

/*
 * Compute a unicast interval value which plays nicely with the LFN broadcast
 * interval and approaches the current LFN interval.
 */
uint24_t ws_lto_calc_interval(uint24_t uc_interval, uint24_t bc_interval,
                              uint24_t uc_interval_min, uint24_t uc_interval_max);

/*
 * Compute an offset relative to the start of the LFN broadcast schedule. When
 * transmitting a packet with LTO-IE, the RCP computes the real offset value to
 * include in the frame, relative to the LFN unicast schedule.
 */
uint24_t ws_lto_calc_offset(uint24_t uc_interval, uint32_t bc_interval);

#endif
