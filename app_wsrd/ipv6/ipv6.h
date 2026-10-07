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
#ifndef WSRD_IPV6_H
#define WSRD_IPV6_H

#include "app_wsrd/ipv6/ndp.h"
#include "app_wsrd/ipv6/rpl.h"
#include "common/ipv6/6lowpan_frag.h"
#include "common/ipv6/icmpv6_err.h"
#include "common/ipv6/mpl.h"
#include "common/dhcp_client.h"
#include "common/eui64.h"
#include "common/timer.h"
#include "common/tun.h"

struct in6_addr;
struct pktbuf;

struct ipv6_ctx {
    struct tun_ctx tun;
    struct dhcp_client dhcp;

    int reach_base_ms;  // BaseReachableTime
    int probe_delay_ms; // RetransDelay
    uint64_t aro_lifetime_ms;
    void (*on_aro_set)(struct ipv6_ctx *ipv6, struct ipv6_neigh *nce);
    uint64_t ncr_resp_window_ms;
    int ncr_req_retries;
    struct timer_entry ncr_req_timer;
    struct ipv6_neigh_cache neigh_cache;
    struct eui64 eui64;

    struct timer_group timer_group;
    struct rpl_ctx rpl;
    struct mpl_ctx mpl;
    struct icmpv6_err_ctx icmp_err;

    struct lowpan_frag_ctx lowpan_frag;

    int (*sendto_mac)(struct ipv6_ctx *ipv6, struct pktbuf *pktbuf, const struct eui64 *dst);
    void (*on_recv)(struct ipv6_ctx *ipv6, const struct in6_addr *src);
};

void ipv6_recvfrom_mac(struct ipv6_ctx *ipv6, struct pktbuf *pktbuf, const struct eui64 *src_eui64);
void ipv6_recvfrom_tun(struct ipv6_ctx *ipv6);
void ipv6_flush_tun(struct ipv6_ctx *ipv6, uint64_t timeout_ms);
void ipv6_confirm(struct ipv6_ctx *ipv6, const struct eui64 *dst, int handle, bool success);

void ipv6_push_hdr(struct pktbuf *pktbuf,
                   uint8_t ipproto, uint8_t hlim,
                   const struct in6_addr *src,
                   const struct in6_addr *dst);
int ipv6_sendto_mac(struct ipv6_ctx *ipv6, struct pktbuf *pktbuf,
                    const struct rpl_rpi *rpi);

#endif
