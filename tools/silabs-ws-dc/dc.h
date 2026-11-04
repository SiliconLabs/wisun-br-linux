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
#ifndef DC_H
#define DC_H
#include <stdbool.h>
#include <netinet/in.h>

#include "common/ipv6/6lowpan_frag.h"
#include "common/ws/ws_interface.h"
#include "common/tun.h"

#include "commandline.h"

struct dc {
    struct dc_cfg cfg;

    struct auth_ctx auth_ctx;
    struct ws_ctx ws;
    struct timer_entry disc_timer;
    struct timer_entry probe_timer;
    int probe_handle;
    int probe_count;

    struct tun_ctx tun;
    struct lowpan_frag_ctx lowpan_frag;
    struct in6_addr addr_linklocal;

    bool running;
};

extern struct dc g_dc;

int dc_main(int argc, char *argv[]);

#endif
