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
#ifndef WSRD_NDP_H
#define WSRD_NDP_H

struct in6_addr;
struct ipv6_ctx;

#include <netinet/in.h>
#include <sys/queue.h>
#include <stdbool.h>

#include "common/eui64.h"
#include "common/timer.h"

struct ipv6_ctx;
struct ndp_opt_earo;

/*
 * Neighbor Discovery Protocol (NDP) is defined in:
 *   - RFC 4861: Neighbor Discovery for IP version 6 (IPv6)
 *   - RFC 6775: Neighbor Discovery Optimization for IPv6 over Low-Power
 *     Wireless Personal Area Networks (6LoWPANs)
 *   - RFC 8505: Registration Extensions for IPv6 over Low-Power Wireless
 *     Personal Area Network (6LoWPAN) Neighbor Discovery
 *   - RFC 9685: Listener Subscription for IPv6 Neighbor Discovery Multicast
 *     and Anycast Addresses
 *   - Wi-SUN FAN 1.1v11 6.2.3.1.4.1 FFN Neighbor Discovery
 */

// RFC 4861 7.3.2. Neighbor Cache Entry States
enum {
    IPV6_NUD_UNDEF,
    IPV6_NUD_INCOMPLETE, // Unused (no multicast NS as per RFC 6775)
    IPV6_NUD_REACHABLE,
    IPV6_NUD_STALE,
    IPV6_NUD_DELAY,
    IPV6_NUD_PROBE,
    IPV6_NUD_UNREACHABLE,
};

struct ipv6_earo_mc {
    struct in6_addr addr;
    int64_t expire_ms;
};

/*
 *   RFC 4861 5.1 Conceptual Data Structures
 * Neighbor Cache: A set of entries about individual neighbors to which traffic
 * has been sent recently. Entries are keyed on the neighbor's on-link unicast
 * IP address and contain such information as its link-layer address, a flag
 * indicating whether the neighbor is a router or a host, a pointer to any
 * queued packets waiting for address resolution to complete, etc. A Neighbor
 * Cache entry also contains information used by the Neighbor Unreachability
 * Detection algorithm, including the reachability state, the number of
 * unanswered probes, and the time the next Neighbor Unreachability Detection
 * event is scheduled to take place.
 */
struct ipv6_neigh {
    struct eui64 eui64;  // Link-layer address (EUI-64)
    struct in6_addr gua; // Global Unicast Address (IPv6)
    struct timer_entry aro_lifetime;
    struct ipv6_earo_mc *earo_mc_list;
    int earo_mc_count;

    int  nud_state;
    int  nud_probe_count;
    struct timer_entry nud_timer;
    struct timer_entry own_aro_timer;
    struct timer_entry ncr_timer;
    uint64_t ncr_timestamp_ms;

    int  aro_refresh_handle; // -1 if not set
    int  ns_handle;
    bool ns_has_aro;

    int tid; // -1 if not set
    bool dao_ack_pending;
    bool na_earo_pending;

    struct rpl_neigh *rpl;

    SLIST_ENTRY(ipv6_neigh) link;
};

// Declare struct ipv6_neigh_cache
SLIST_HEAD(ipv6_neigh_cache, ipv6_neigh);

struct ipv6_neigh *ipv6_neigh_get_from_eui64(const struct ipv6_ctx *ipv6,
                                             const struct eui64 *eui64);
struct ipv6_neigh *ipv6_neigh_get_from_gua(const struct ipv6_ctx *ipv6,
                                           const struct in6_addr *gua);
struct ipv6_neigh *ipv6_neigh_fetch(struct ipv6_ctx *ipv6,
                                    const struct in6_addr *gua,
                                    const struct eui64 *eui64);
void ipv6_neigh_del(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh);
void ipv6_neigh_clean(struct ipv6_ctx *ipv6);

void ipv6_nud_set_state(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh, int state);

int ipv6_own_aro_unregister(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh);
void ipv6_earo_unregister_all(struct ipv6_ctx *ipv6);
void ipv6_recv_ns(struct ipv6_ctx *ipv6,
                  const void *buf, size_t buf_len,
                  const struct in6_addr *src);
void ipv6_recv_na(struct ipv6_ctx *ipv6, const void *buf, size_t buf_len, const struct in6_addr *src);
void ipv6_send_na_aro(struct ipv6_ctx *ipv6,
                      const struct in6_addr *target,
                      const struct ndp_opt_earo *aro);

/*
 * Verify that a neighbor has subscribed to a multicast group using a NS(EARO).
 * This function also deletes expired subscriptions. Returns 0 on success, or
 * negative errno on failure.
 */
int ipv6_earo_mc_check(struct ipv6_neigh *neigh, const struct in6_addr *addr);

/*
 * Neighbor Cache Refresh: send multicast NA(EARO) to request previous children
 * to re-register their IPv6 address by sending a NS(ARO).
 */
void ipv6_ncr_start(struct ipv6_ctx *ipv6);

/*
 *   Wi-SUN FAN 1.1v08 6.2.3.1.4.1 FFN Neighbor Discovery
 * Neighbor Advertisement MUST NOT be transmitted in response to successful
 * Neighbor Solicitation (address registrations or NUD).
 *
 * NOTE: This function can be called from the link-layer as a replacement for
 * reception of a NA packet. This is typically called on reception of an ACK
 * frame for a previously sent NS packet.
 */
void ipv6_nud_confirm_ns(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh, int handle, bool success);

/*
 *   Wi-SUN FAN 1.1v09 6.2.3.1.4.1 FFN Neighbor Discovery
 * An FFN that receives unicast IP traffic MUST refresh the lifetime of the
 * registered address in its Neighbor Cache to the original lifetime requested
 * by the neighbor when the inner or outer IPv6 header’s source address and MAC
 * Source Address match their respective fields in the Neighbor Cache entry for
 * the registered address.
 */
void ipv6_neigh_aro_refresh(struct ipv6_ctx *ipv6,
                            const struct eui64 *src_eui64,
                            const struct in6_addr *src);

void ipv6_nud_own_aro_timer_start(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh);

static inline bool ipv6_neigh_is_child(const struct ipv6_neigh *nce)
{
    return !timer_stopped(&nce->aro_lifetime);
}

#endif
