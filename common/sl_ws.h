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
#ifndef SL_WS_H
#define SL_WS_H

#include <stdint.h>

// Silicon Labs Wi-SUN Frame Types
enum {
    SL_FT_DCS  = 0xf0,
    SL_FT_DCA  = 0xf1,
    SL_FT_DCI  = 0xf2,
    SL_FT_DCIS = 0xf3,
};

// Silicon Labs Wi-SUN Header Information Element Sub-IDs
enum {
    SL_WHIE_UTT   = 0,
    SL_WHIE_DC_ID = 1,
    SL_WHIE_LFN_SESSION = 2,
    SL_WHIE_CHILD_METRICS = 3,
};

#define SL_DC_ID_LEN 32

/*
 * Silicon Labs Child Metrics IE
 *
 * child_count:
 * - in UC DIO from a parent: actual child_count = child_count + 1
 *   The parent removes us from the child count because we could still be
 *   occupying a slot from EAPOL.
 * - in MC DIO: the actual child_count is sent
 */
struct sl_ws_child_metrics_ie {
    uint8_t child_count;
    uint8_t max_child_count;
};

#endif
