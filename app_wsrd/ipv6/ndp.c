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
#include <netinet/icmp6.h>
#include <errno.h>

#include "common/ipv6/ipv6_cksum.h"
#include "common/ipv6/ipv6_addr.h"
#include "common/bits.h"
#include "common/iobuf.h"
#include "common/mathutils.h"
#include "common/memutils.h"
#include "common/named_values.h"
#include "common/netinet_in_extra.h"
#include "common/pktbuf.h"
#include "common/rand.h"
#include "common/sys_queue_extra.h"
#include "common/specs/icmpv6.h"
#include "common/specs/ndp.h"
#include "app_wsrd/ipv6/ipv6.h"
#include "app_wsrd/ipv6/ndp.h"
#include "app_wsrd/ipv6/rpl.h"
#include "app_wsrd/app/join_state.h"

#include "ndp.h"

static const char *tr_nud_state(int state)
{
    static const struct name_value table[] = {
#define ENTRY(name) { #name, IPV6_NUD_##name }
        ENTRY(INCOMPLETE),
        ENTRY(REACHABLE),
        ENTRY(STALE),
        ENTRY(DELAY),
        ENTRY(PROBE),
        ENTRY(UNREACHABLE),
#undef ENTRY
        { }
    };

    return val_to_str(state, table, "UNKNOWN");
}

static void ndp_opt_push(struct pktbuf *pktbuf, uint8_t type,
                         const void *buf, size_t buf_len)
{
    struct nd_opt_hdr opt = {
        .nd_opt_type = type,
        .nd_opt_len  = (sizeof(opt) + buf_len) / 8,
    };

    BUG_ON((sizeof(opt) + buf_len) % 8);
    pktbuf_push_tail(pktbuf, &opt, sizeof(opt));
    pktbuf_push_tail(pktbuf, buf, buf_len);
}

static const struct nd_opt_hdr *ndp_opt_find(const void *opts, size_t opts_len, uint8_t type)
{
    const struct nd_opt_hdr *hdr;
    struct iobuf_read iobuf = {
        .data = opts,
        .data_size = opts_len,
    };

    while (iobuf_remaining_size(&iobuf) >= sizeof(struct nd_opt_hdr)) {
        hdr = (const struct nd_opt_hdr *)iobuf_ptr(&iobuf);
        if (!hdr->nd_opt_len)
            return NULL;
        if (!iobuf_pop_data_ptr(&iobuf, hdr->nd_opt_len * 8))
            return NULL;
        if (hdr->nd_opt_type == type)
            return hdr;
    }
    return NULL;
}

static void ipv6_earo_mc_expire(struct ipv6_neigh *neigh)
{
    const int64_t now_ms = time_now_ms(CLOCK_MONOTONIC);

    for (int i = 0; i < neigh->earo_mc_count; i++) {
        if (neigh->earo_mc_list[i].expire_ms > now_ms)
            continue;
        TRACE(TR_NEIGH_IPV6, "neigh-ipv6 aro %s expire eui64=%s",
              tr_ipv6(neigh->earo_mc_list[i].addr.s6_addr), tr_eui64(neigh->eui64.u8));
        memmove(&neigh->earo_mc_list[i],
                &neigh->earo_mc_list[i + 1],
                (neigh->earo_mc_count - i - 1) * sizeof(struct ipv6_earo_mc));
        neigh->earo_mc_count--;
        i--;
    }
}

int ipv6_earo_mc_check(struct ipv6_neigh *neigh, const struct in6_addr *addr)
{
    ipv6_earo_mc_expire(neigh);
    for (int i = 0; i < neigh->earo_mc_count; i++)
        if (IN6_ARE_ADDR_EQUAL(&neigh->earo_mc_list[i].addr, addr))
            return 0;
    return -EADDRNOTAVAIL;
}

static void ipv6_earo_mc_set(struct ipv6_neigh *neigh,
                             const struct in6_addr *addr,
                             int64_t lifetime_ms)
{
    const int64_t now_ms = time_now_ms(CLOCK_MONOTONIC);
    int i;

    BUG_ON(!IN6_IS_ADDR_MULTICAST(addr));
    for (i = 0; i < neigh->earo_mc_count; i++)
        if (IN6_ARE_ADDR_EQUAL(&neigh->earo_mc_list[i].addr, addr))
            break;
    if (i == neigh->earo_mc_count) {
        if (!lifetime_ms)
            return;
        neigh->earo_mc_count++;
        neigh->earo_mc_list = reallocarray(neigh->earo_mc_list,
                                           neigh->earo_mc_count,
                                           sizeof(struct ipv6_earo_mc));
        FATAL_ON(!neigh->earo_mc_list, 2, "%s: reallocarray: %m", __func__);
        neigh->earo_mc_list[i].addr = *addr;
    }
    neigh->earo_mc_list[i].expire_ms = now_ms + lifetime_ms;
    ipv6_earo_mc_expire(neigh);
}

void ipv6_send_na_aro(struct ipv6_ctx *ipv6,
                      const struct in6_addr *target,
                      const struct ndp_opt_earo *aro)
{
    struct in6_addr src = ipv6_prefix_linklocal;
    struct in6_addr dst = ipv6_prefix_linklocal;
    struct nd_neighbor_advert *na;
    struct pktbuf pktbuf = { };

    ipv6_addr_conv_iid_eui64(src.s6_addr + 8, ipv6->eui64.u8);
    ipv6_addr_conv_iid_eui64(dst.s6_addr + 8, (const uint8_t *)&aro->eui64);

    na = pktbuf_push_tail(&pktbuf, NULL, sizeof(struct nd_neighbor_advert));
    na->nd_na_type = ND_NEIGHBOR_ADVERT;
    na->nd_na_target = *target;
    na->nd_na_flags_reserved = ND_NA_FLAG_SOLICITED | ND_NA_FLAG_OVERRIDE;

    ndp_opt_push(&pktbuf, NDP_OPT_ARO, aro, sizeof(struct ndp_opt_earo));

    na = (struct nd_neighbor_advert *)pktbuf_head(&pktbuf);
    na->nd_na_cksum = ipv6_cksum(&src, &dst, IPPROTO_ICMPV6,
                                 pktbuf_head(&pktbuf), pktbuf_len(&pktbuf));

    TRACE(TR_ICMP, "tx-icmp %-9s dst=%s status=%u",
          ndp_is_earo(aro) ? "na(earo)" : "na(aro)",
          tr_ipv6(dst.s6_addr), aro->status);
    ipv6_push_hdr(&pktbuf, IPPROTO_ICMPV6, 255, &src, &dst);
    ipv6_sendto_mac(ipv6, &pktbuf, NULL);
    pktbuf_free(&pktbuf);
}

static void ipv6_send_na_aro_err(struct ipv6_ctx *ipv6,
                                 const struct in6_addr *target,
                                 const struct ndp_opt_earo *ns_aro,
                                 uint8_t status)
{
    struct ndp_opt_earo na_aro;

    na_aro = *ns_aro;
    na_aro.lifetime_minutes = htons(0);
    na_aro.status = status;
    ipv6_send_na_aro(ipv6, target, &na_aro);
}

static int ipv6_send_ns_aro(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh, uint16_t lifetime_minutes)
{
    struct in6_addr dst = ipv6_prefix_linklocal;
    struct nd_neighbor_solicit *ns;
    struct pktbuf pktbuf = { };
    struct in6_addr src;
    struct ndp_opt_earo aro;
    int handle;

    BUG_ON(IN6_IS_ADDR_UNSPECIFIED(&ipv6->dhcp.iaaddr.ipv6));

    //   RFC 6775 4.1. Address Registration Option
    // [...] the address that is to be registered MUST be the IPv6 source
    // address of the NS message.
    src = ipv6->dhcp.iaaddr.ipv6;
    /*
     *   Wi-SUN FAN 1.1v12 6.2.3.1.4.1 FFN Neighbor Discovery
     * FFNs MUST transmit Neighbor Solicitations to the link-local IPv6 address
     * of the solicited neighbor
     */
    ipv6_addr_conv_iid_eui64(dst.s6_addr + 8, neigh->eui64.u8);

    ns = pktbuf_push_tail(&pktbuf, NULL, sizeof(*ns));
    ns->nd_ns_type   = ND_NEIGHBOR_SOLICIT;
    ns->nd_ns_target = dst;

    memset(&aro, 0, sizeof(aro));
    aro.lifetime_minutes = htobe16(lifetime_minutes);
    aro.eui64 = ipv6->eui64.be64;
    ndp_opt_push(&pktbuf, NDP_OPT_ARO, &aro, sizeof(aro));

    ns = (struct nd_neighbor_solicit *)pktbuf_head(&pktbuf);
    ns->nd_ns_cksum = ipv6_cksum(&src, &dst, IPPROTO_ICMPV6,
                                 pktbuf_head(&pktbuf), pktbuf_len(&pktbuf));

    TRACE(TR_ICMP, "tx-icmp %-9s dst=%s lifetime=%ds", "ns(aro)", tr_ipv6(dst.s6_addr), lifetime_minutes * 60);
    ipv6_push_hdr(&pktbuf, IPPROTO_ICMPV6, 255, &src, &dst);
    handle = ipv6_sendto_mac(ipv6, &pktbuf, NULL);
    pktbuf_free(&pktbuf);
    return handle;
}

static int ipv6_own_aro_register(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh)
{
    if (neigh->ns_handle >= 0) {
        TRACE(TR_TX_ABORT, "tx-abort %-9s: ns already in progress for %s",
              "ns(aro)", tr_ipv6(neigh->gua.s6_addr));
        return -EAGAIN;
    }
    return ipv6_send_ns_aro(ipv6, neigh, ipv6->aro_lifetime_ms / 1000 / 60);
}

int ipv6_own_aro_unregister(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh)
{
    /*
     * NOTES:
     * - we unregister with a 1 minute lifetime to allow traffic in transit
     *   to reach its destination.
     * - we send a NS(ARO) regardless of whether a NS(ARO) is already in
     *   progress or not.
     */
    timer_stop(&ipv6->timer_group, &neigh->own_aro_timer);
    timer_stop(&ipv6->timer_group, &neigh->ncr_timer);
    return ipv6_send_ns_aro(ipv6, neigh, 1);
}

void ipv6_earo_unregister_all(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *nce, *tmp;
    struct ndp_opt_earo earo = {
        .status = NDP_ARO_STATUS_NOMEM,
        .flags  = NDP_MASK_ARO_T,
        .lifetime_minutes = htons(0),
    };

    SLIST_FOREACH_SAFE(nce, &ipv6->neigh_cache, link, tmp) {
        if (nce->tid < 0)
            continue;
        earo.tid = nce->tid;
        earo.eui64 = nce->eui64.be64;
        ipv6_send_na_aro(ipv6, &nce->gua, &earo);
        ipv6_neigh_del(ipv6, nce);
    }
}

static int ipv6_send_ns(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh)
{
    struct nd_neighbor_solicit *ns;
    struct pktbuf pktbuf = { };
    struct in6_addr src, dst;
    int handle;

    if (neigh->ns_handle >= 0) {
        TRACE(TR_TX_ABORT, "tx-abort %-9s: ns already in progress for %s",
              "ns", tr_ipv6(neigh->gua.s6_addr));
        return -EAGAIN;
    }

    src = ipv6_prefix_linklocal;
    ipv6_addr_conv_iid_eui64(src.s6_addr + 8, ipv6->eui64.u8);
    dst = ipv6_prefix_linklocal;
    ipv6_addr_conv_iid_eui64(dst.s6_addr + 8, neigh->eui64.u8);

    ns = pktbuf_push_tail(&pktbuf, NULL, sizeof(*ns));
    ns->nd_ns_type   = ND_NEIGHBOR_SOLICIT;
    ns->nd_ns_target = dst;
    ns->nd_ns_cksum  = ipv6_cksum(&src, &dst, IPPROTO_ICMPV6,
                                  pktbuf_head(&pktbuf), pktbuf_len(&pktbuf));

    TRACE(TR_ICMP, "tx-icmp %-9s dst=%s", "ns", tr_ipv6(dst.s6_addr));
    ipv6_push_hdr(&pktbuf, IPPROTO_ICMPV6, 255, &src, &dst);
    handle = ipv6_sendto_mac(ipv6, &pktbuf, NULL);
    pktbuf_free(&pktbuf);
    return handle;
}

static inline bool ipv6_neigh_has_pending_aro(struct ipv6_neigh *neigh)
{
    if (neigh->ns_handle < 0)
        return false;
    if (rpl_is_parent(neigh) && !timer_stopped(&neigh->own_aro_timer))
        return true;
    return neigh->ns_has_aro;
}

bool ipv6_has_pending_ns_aro(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *neigh;

    return SLIST_FIND(neigh, &ipv6->neigh_cache, link, ipv6_neigh_has_pending_aro(neigh)) != NULL;
}

void ipv6_nud_own_aro_timer_start(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh)
{
    TRACE(TR_NEIGH_IPV6, "neigh-ipv6 aro %s set lifetime=%umin eui64=%s (own%s)",
          tr_ipv6(neigh->gua.s6_addr), (int)(ipv6->aro_lifetime_ms / 1000 / 60),
          tr_eui64(neigh->eui64.u8), timer_stopped(&neigh->own_aro_timer) ? "" : " refresh");
    WARN_ON(!timer_stopped(&neigh->aro_lifetime));
    timer_start_rel(&ipv6->timer_group, &neigh->own_aro_timer,
                    ipv6->aro_lifetime_ms * 9 / 10);
}

void ipv6_nud_confirm_ns(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh, int handle, bool success)
{
    BUG_ON(handle < 0);
    if (!neigh || neigh->ns_handle != handle)
        return;
    neigh->ns_handle = -1;
    if (!success)
        return;
    ipv6_nud_set_state(ipv6, neigh, IPV6_NUD_REACHABLE);

    /*
     * NOTE: if an ETX probe (NS) was sent to a neighbor and this neighbor is
     * selected as parent while that NS is pending confirmation, we have to
     * stay in PROBE state upon confirmation to send a NS(ARO) to that selected
     * parent.
     */
    if (!neigh->ns_has_aro) {
        if (rpl_is_parent(neigh) &&
            !IN6_IS_ADDR_UNSPECIFIED(&ipv6->dhcp.iaaddr.ipv6))
            ipv6_nud_set_state(ipv6, neigh, IPV6_NUD_PROBE);
        return;
    }

    neigh->ns_has_aro = false;
    if (IN6_IS_ADDR_UNSPECIFIED(&ipv6->dhcp.iaaddr.ipv6) || ipv6->rpl.fd < 0)
        return;
    /*
     *   RFC 6775 5.5. Registration and Neighbor Unreachability Detection
     * Even if the host doesn't have data to send, but is expecting others
     * to try to send packets to the host, the host needs to maintain its
     * NCEs in the routers. This is done by sending NS messages with an ARO
     * to the router well in advance of the Registration Lifetime expiring.
     *
     * Note: we give a 5 minute window for retries.
     * If the neighbor is not our parent anymore, we will unregister on DAO-ACK
     * or disconnection.
     */
    ipv6_nud_own_aro_timer_start(ipv6, neigh);

    if (!rpl_is_parent(neigh) || ipv6_has_pending_ns_aro(ipv6))
        return;
    /*
     * NOTE: arbitrarily start a 3s timer before sending DAO to allow for
     * NA RX.
     */
    if (timer_stopped(&ipv6->rpl.dao_refresh_timer))
        timer_start_rel(&ipv6->timer_group, &ipv6->rpl.dao_refresh_timer, 3 * 1000);
}

static void ipv6_nud_probe(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh)
{
    uint64_t delay_ms;
    int handle;

    // MAX_UNICAST_SOLICIT = 3
    if (neigh->nud_probe_count >= 3) {
        /*
         *   RFC 4861 7.3.3. Node Behavior
         * If no response is received after waiting RetransTimer milliseconds
         * after sending the MAX_UNICAST_SOLICIT solicitations, retransmissions
         * cease and the entry SHOULD be deleted.
         *   RFC 6775 6. Router Behavior for 6LRs and 6LBRs
         * [...] if NUD on the router determines that the host is UNREACHABLE
         * (based on the logic in [RFC4861]), the NCE SHOULD NOT be deleted but
         * rather retained until the Registration Lifetime expires.
         */
        if (timer_stopped(&neigh->aro_lifetime))
            ipv6_neigh_del(ipv6, neigh);
        else
            ipv6_nud_set_state(ipv6, neigh, IPV6_NUD_UNREACHABLE);
    } else {
        /*
         *   RFC 6775 4.1. Address Registration Option
         * [...]
         * Thus, it can be included in the unicast NS messages that a
         * host sends as part of NUD to determine that it can still reach
         * a default router.
         */
        if (neigh->rpl && neigh->rpl->path_ctl && !IN6_IS_ADDR_UNSPECIFIED(&ipv6->dhcp.iaaddr.ipv6)) {
            handle = ipv6_own_aro_register(ipv6, neigh);
            if (handle >= 0) {
                neigh->ns_handle = handle;
                neigh->ns_has_aro = true;
            }
        } else {
            handle = ipv6_send_ns(ipv6, neigh);
            if (handle >= 0) {
                neigh->ns_handle = handle;
                neigh->ns_has_aro = false;
            }
        }
        neigh->nud_probe_count++;
        delay_ms = randf_range(0.5 * ipv6->probe_delay_ms, 1.5 * ipv6->probe_delay_ms);
        timer_start_rel(&ipv6->timer_group, &neigh->nud_timer, delay_ms);
    }
}

static void ipv6_nud_expire(struct timer_group *group, struct timer_entry *timer)
{
    struct ipv6_neigh *neigh = container_of(timer, struct ipv6_neigh, nud_timer);
    struct ipv6_ctx *ipv6 = container_of(group, struct ipv6_ctx, timer_group);

    switch (neigh->nud_state) {
    case IPV6_NUD_REACHABLE:
        ipv6_nud_set_state(ipv6, neigh, IPV6_NUD_STALE);
        break;
    case IPV6_NUD_DELAY:
        ipv6_nud_set_state(ipv6, neigh, IPV6_NUD_PROBE);
        break;
    case IPV6_NUD_PROBE:
        ipv6_nud_probe(ipv6, neigh);
        break;
    default:
        BUG();
    }
}

void ipv6_nud_set_state(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh, int state)
{
    uint64_t delay_ms;

    timer_stop(&ipv6->timer_group, &neigh->nud_timer);
    neigh->nud_state = state;
    neigh->nud_probe_count = 0;
    TRACE(TR_NEIGH_IPV6, "neigh-ipv6 nud %s set state=%s",
          tr_ipv6(neigh->gua.s6_addr), tr_nud_state(neigh->nud_state));
    switch (state) {
    case IPV6_NUD_REACHABLE:
        // MIN_RANDOM_FACTOR = 0.5, MAX_RANDOM_FACTOR = 1.5
        delay_ms = randf_range(0.5 * ipv6->reach_base_ms,
                               1.5 * ipv6->reach_base_ms);
        timer_start_rel(&ipv6->timer_group, &neigh->nud_timer, delay_ms);
        break;
    case IPV6_NUD_STALE:
    case IPV6_NUD_UNREACHABLE:
        break;
    case IPV6_NUD_DELAY:
        delay_ms = randf_range(0, ipv6->probe_delay_ms);
        timer_start_rel(&ipv6->timer_group, &neigh->nud_timer, delay_ms);
        break;
    case IPV6_NUD_PROBE:
        ipv6_nud_probe(ipv6, neigh);
        break;
    default:
        BUG();
    }
}

static void ipv6_neigh_aro_expire(struct timer_group *group, struct timer_entry *timer)
{
    struct ipv6_neigh *nce = container_of(timer, struct ipv6_neigh, aro_lifetime);
    struct ipv6_ctx *ipv6 = container_of(group, struct ipv6_ctx, timer_group);

    TRACE(TR_NEIGH_IPV6, "neigh-ipv6 aro %s expire eui64=%s",
          tr_ipv6(nce->gua.s6_addr), tr_eui64(nce->eui64.u8));
    nce->tid = -1;
    // NOTE: Keep neighbor if it has associated RPL data.
    if (nce->nud_state == IPV6_NUD_UNREACHABLE || !nce->rpl)
        ipv6_neigh_del(ipv6, nce);
}

static void ipv6_own_aro_refresh(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh)
{
    BUG_ON(!neigh->rpl);
    // NOTE: do not refresh if not a parent anymore
    if (!neigh->rpl->path_ctl && !neigh->rpl->path_ctl_acked)
        return;
    ipv6_nud_set_state(ipv6, neigh, IPV6_NUD_PROBE);
}

static void ipv6_own_aro_timeout(struct timer_group *group, struct timer_entry *timer)
{
    struct ipv6_neigh *neigh = container_of(timer, struct ipv6_neigh, own_aro_timer);
    struct ipv6_ctx *ipv6 = container_of(group, struct ipv6_ctx, timer_group);

    TRACE(TR_NEIGH_IPV6, "neigh-ipv6 aro %s expire eui64=%s (own)",
          tr_ipv6(neigh->gua.s6_addr), tr_eui64(neigh->eui64.u8));
    ipv6_own_aro_refresh(ipv6, neigh);
}

static void ipv6_ncr_timeout(struct timer_group *group, struct timer_entry *timer)
{
    struct ipv6_neigh *neigh = container_of(timer, struct ipv6_neigh, ncr_timer);
    struct ipv6_ctx *ipv6 = container_of(group, struct ipv6_ctx, timer_group);

    ipv6_own_aro_refresh(ipv6, neigh);
}

static int ipv6_recv_ns_aro(struct ipv6_ctx *ipv6,
                            const void *buf, size_t buf_len,
                            const struct in6_addr *src,
                            const struct in6_addr *ns_target)
{
    uint64_t lifetime_ms, rpl_unit_ms;
    const struct in6_addr *addr;
    struct ipv6_neigh *parent;
    struct ndp_opt_earo aro;
    struct ipv6_neigh *nce;
    struct eui64 eui64;
    int addr_type;

    if (buf_len != sizeof(struct ndp_opt_earo)) {
        TRACE(TR_DROP, "drop %-9s: malformed packet", "ns(aro)");
        return -EINVAL;
    }
    memcpy(&aro, buf, sizeof(struct ndp_opt_earo));

    /*
     *   RFC 6775 4.1. Address Registration Option
     * [...] the address that is to be registered MUST be the IPv6 source
     * address of the NS message.
     *   RFC 8505 5.5. Registering the Target Address
     * [...] the Registered Address is found in the Target Address field of the
     * NS and NA messages as opposed to the Source Address field.
     */
    addr = ndp_is_earo(&aro) ? ns_target : src;

    addr_type = ndp_is_earo(&aro) ?
                FIELD_GET(NDP_MASK_ARO_P, aro.flags) :
                NDP_ADDR_TYPE_UNICAST;
    if (!(addr_type == NDP_ADDR_TYPE_UNICAST   && IN6_IS_ADDR_UC_GLOBAL(addr)) &&
        !(addr_type == NDP_ADDR_TYPE_MULTICAST && IN6_IS_ADDR_MULTICAST(addr))) {
        TRACE(TR_DROP, "drop %-9s: unsupported addr=%s",
              "ns(aro)", tr_ipv6(addr->s6_addr));
        return -ENOTSUP;
    }

    eui64.be64 = aro.eui64;

    parent = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);
    if (!parent || !rpl_has_acked_parent(ipv6)) {
        ipv6_send_na_aro_err(ipv6, ns_target, &aro, NDP_ARO_STATUS_NOMEM);
        return -EPERM;
    }

    if (addr_type == NDP_ADDR_TYPE_UNICAST) {
        /*
         *   RFC 6775 6.5.3. Updating the Neighbor Cache
         * If the ARO did not result in a duplicate address being detected [...]
         * the router creates (if it didn't exist) or updates (otherwise) an NCE
         * for the IPv6 source address of the NS.
         */
        nce = ipv6_neigh_fetch(ipv6, addr, &eui64);
    } else {
        nce = ipv6_neigh_get_from_eui64(ipv6, &eui64);
        if (!nce) {
            TRACE(TR_DROP, "drop %-9s: multicast aro w/o prior unicast aro", "ns(earo)");
            ipv6_send_na_aro_err(ipv6, ns_target, &aro, NDP_ARO_STATUS_REMOVED);
            return -ENOTSUP;
        }
    }

    lifetime_ms = (uint64_t)ntohs(aro.lifetime_minutes) * 60 * 1000;
    if (ndp_is_earo(&aro) && addr_type == NDP_ADDR_TYPE_UNICAST) {
        /*
         *   Wi-SUN FAN 1.1v11 6.2.3.1.4.2 LFN Neighbor Discovery
         * The Path Lifetime field MUST be set to the lesser of:
         * a. The value converted from the Registration Lifetime obtained from
         *    the NS(EARO) issued by the LFN.
         * b. The maximum value of DAO path lifetime (254) * the Lifetime Unit
         *    from the latest receipt of the DODAG Configuration Option.
         *   RFC 9010 9.2.2.
         * In that operation, the Path Lifetime must be set to ensure that the
         * path has a longer lifetime than the registration
         */
        rpl_unit_ms = ntohs(parent->rpl->config.lifetime_unit_s) * 1000;
        lifetime_ms = MIN(divup(lifetime_ms, rpl_unit_ms), 254) * rpl_unit_ms;
    }

    TRACE(TR_NEIGH_IPV6, "neigh-ipv6 aro %s set lifetime=%umin eui64=%s",
          tr_ipv6(addr->s6_addr), (int)(lifetime_ms / 1000 / 60), tr_eui64(eui64.u8));
    if (addr_type == NDP_ADDR_TYPE_UNICAST) {
        timer_start_rel(&ipv6->timer_group, &nce->aro_lifetime, lifetime_ms);
        if (ipv6->on_aro_set)
            ipv6->on_aro_set(ipv6, nce);
    } else if (addr_type == NDP_ADDR_TYPE_MULTICAST) {
        ipv6_earo_mc_set(nce, addr, lifetime_ms);
        ipv6_send_na_aro(ipv6, ns_target, &aro);
        return 0;
    }

    // NOTE: Parent will be discarded during parent selection as it is a child
    if (rpl_is_parent(nce)) {
        WARN("discard child from parent set");
        rpl_update_parents(ipv6);
        if (!rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED)) {
            WARN("no more preferred parent, discard child");
            ipv6_send_na_aro_err(ipv6, ns_target, &aro, NDP_ARO_STATUS_NOMEM);
            timer_stop(&ipv6->timer_group, &nce->aro_lifetime);
            return -EPERM;
        }
    }

    if (ndp_is_earo(&aro)) {
        nce->tid = aro.tid;
        if (aro.lifetime_minutes) {
            // NOTE: Make sure that the LFN is included in the latest DAO
            if (!nce->dao_ack_pending && !rfc8415_txalg_stopped(&ipv6->rpl.dao_txalg))
                rfc8415_txalg_stop(&ipv6->rpl.dao_txalg);
            nce->dao_ack_pending = true;
            nce->na_earo_pending = true;
            rpl_start_dao(ipv6);
        } else {
            nce->dao_ack_pending = false;
            nce->na_earo_pending = false;
            rpl_proxy_dao_no_path(ipv6);
            ipv6_send_na_aro(ipv6, ns_target, &aro);
        }
    } else {
        WARN_ON(nce->tid >= 0, "recv ns(aro) after ns(earo)");
        nce->tid = -1;
        nce->dao_ack_pending = false;
        nce->na_earo_pending = false;
    }

    return 0;
}

void ipv6_neigh_aro_refresh(struct ipv6_ctx *ipv6,
                            const struct eui64 *src_eui64,
                            const struct in6_addr *src)
{
    struct ipv6_neigh *nce;

    nce = ipv6_neigh_get_from_eui64(ipv6, src_eui64);
    if (!nce || !IN6_ARE_ADDR_EQUAL(&nce->gua, src))
        return;
    if (timer_stopped(&nce->aro_lifetime))
        return;
    timer_start_rel(&ipv6->timer_group, &nce->aro_lifetime,
                    timer_duration_ms(&nce->aro_lifetime));
    TRACE(TR_NEIGH_IPV6, "neigh-ipv6 aro %s set lifetime=%umin eui64=%s (refresh)",
          tr_ipv6(src->s6_addr), (int)(timer_duration_ms(&nce->aro_lifetime) / 1000 / 60),
          tr_eui64(nce->eui64.u8));
}

void ipv6_recv_ns(struct ipv6_ctx *ipv6,
                  const void *buf, size_t buf_len,
                  const struct in6_addr *src)
{
    struct in6_addr addr_linklocal = ipv6_prefix_linklocal;
    const struct nd_neighbor_solicit *ns;
    const struct ndp_opt_earo *aro;
    const struct nd_opt_hdr *opt;
    struct iobuf_read iobuf = {
        .data      = buf,
        .data_size = buf_len,
    };
    const char *tr_ns;

    ns = iobuf_pop_data_ptr(&iobuf, sizeof(struct nd_neighbor_solicit));
    opt = ndp_opt_find(iobuf_ptr(&iobuf), iobuf_remaining_size(&iobuf), NDP_OPT_ARO);
    aro = opt ? (const struct ndp_opt_earo *)(opt + 1) : NULL;

    if (!aro)
        tr_ns = "ns";
    else if (ndp_is_earo(aro))
        tr_ns = "ns(earo)";
    else
        tr_ns = "ns(aro)";

    TRACE(TR_ICMP, "rx-icmp %-9s src=%s", tr_ns, tr_ipv6(src->s6_addr));

    // RFC 4861 7.1.1. Validation of Neighbor Solicitations
    if (!ns || ns->nd_ns_code != 0) {
        TRACE(TR_DROP, "drop %-9s: malformed packet", tr_ns);
        return;
    }
    // RFC 9685 4. Amending RFC 4861
    if (IN6_IS_ADDR_MULTICAST(&ns->nd_ns_target) &&
        !(aro && ndp_is_earo(aro) &&
          FIELD_GET(NDP_MASK_ARO_P, aro->flags) == NDP_ADDR_TYPE_MULTICAST)) {
        TRACE(TR_DROP, "drop %-9s: invalid target address", tr_ns);
        return;
    }

    /*
     *   RFC 4861 7.2.3. Receipt of Neighbor Solicitations
     * The Target Address is a "valid" unicast or anycast address assigned to
     * the receiving interface [...]
     *   RFC 8505 5.5. Registering the Target Address
     * [...] this specification changes the behavior of the 6LN and the 6LR so
     * that the Registered Address is found in the Target Address field of the
     * NS and NA messages as opposed to the Source Address field.
     *
     * NOTE: Disable the target address check when there is an EARO.
     */
    ipv6_addr_conv_iid_eui64(addr_linklocal.s6_addr + 8, ipv6->eui64.u8);
    if (!(aro && ndp_is_earo(aro)) &&
        !IN6_ARE_ADDR_EQUAL(&ns->nd_ns_target, &ipv6->dhcp.iaaddr.ipv6) &&
        !IN6_ARE_ADDR_EQUAL(&ns->nd_ns_target, &addr_linklocal)) {
        TRACE(TR_DROP, "drop %-9s: invalid target=%s", tr_ns, tr_ipv6(ns->nd_ns_target.s6_addr));
        return;
    }

    if (aro)
        ipv6_recv_ns_aro(ipv6, aro,
                         opt->nd_opt_len * 8 - sizeof(struct nd_opt_hdr),
                         src, &ns->nd_ns_target);

    /*
     *   Wi-SUN FAN 1.1v09 6.2.3.1.4.1 FFN Neighbor Discovery
     * An FFN MUST NOT implement Neighbor Solicitation with the Source
     * Link-Layer Address Option (SLLAO)
     */
    if (ndp_opt_find(iobuf_ptr(&iobuf), iobuf_remaining_size(&iobuf), ND_OPT_SOURCE_LINKADDR))
        TRACE(TR_IGNORE, "ignore %-9s: unsupported opt=sllao", tr_ns);
}

static void ipv6_recv_na_aro(struct ipv6_ctx *ipv6, const struct nd_neighbor_advert *na,
                             const void *buf, size_t buf_len, struct ipv6_neigh *nce)
{
    const struct ndp_opt_earo *aro;
    struct eui64 eui64;

    if (buf_len != sizeof(struct ndp_opt_earo)) {
        TRACE(TR_DROP, "drop %-9s: malformed packet", "na(aro)");
        return;
    }
    aro = buf;

    eui64.be64 = aro->eui64;
    TRACE(TR_ICMP, "rx-icmp %-9s status=%u eui64=%s", "na(aro)", aro->status, tr_eui64(eui64.u8));

    /*
     *   RFC 6775 5.5.2. Processing a Neighbor Advertisement
     * If the EUI-64 field does not match the EUI-64 of the interface, the
     * option is silently ignored.
     *   Wi-SUN FAN 1.1v11 6.2.3.1.4.1 FFN Neighbor Discovery
     * Upon receipt of a Registration Refresh Request, child nodes [...] MUST
     * ignore the ROVR field (EUI-64)
     */
    if (!eui64_eq(&ipv6->eui64, &eui64) && aro->status != NDP_ARO_STATUS_REFRESH) {
        TRACE(TR_DROP, "drop %-9s: eui64 mismatch", "na(aro)");
        return;
    }

    if (!rpl_is_parent(nce)) {
        TRACE(TR_DROP, "drop %-9s: not our parent", "na(aro)");
        return;
    }
    switch (aro->status) {
    case NDP_ARO_STATUS_SUCCESS:
        break;
    case NDP_ARO_STATUS_REFRESH:
        /*
         *   Wi-SUN FAN 1.1v09 6.2.3.1.4.1 FFN Neighbor Discovery
         * Upon receipt of a Registration Refresh Request, child nodes whose
         * routing parent (preferred or alternate) is the issuing FFN MUST
         * ignore the TID value and re-register their IP addresses with the FFN
         * parent by sending an NS(ARO) once and only once within an
         * NCR_RESP_WINDOW.
         */
        if (time_now_ms(CLOCK_MONOTONIC) > nce->ncr_timestamp_ms + ipv6->ncr_resp_window_ms) {
            nce->ncr_timestamp_ms = time_now_ms(CLOCK_MONOTONIC);
            timer_start_rel(&ipv6->timer_group, &nce->ncr_timer,
                            randf_range(0, ipv6->ncr_resp_window_ms));
        } else {
            TRACE(TR_DROP, "drop %-9s: ncr already in progress", "na(aro)");
        }
        break;
    default:
        TRACE(TR_DROP, "drop %-9s: unsupported aro status=%u", "na(aro)", aro->status);
        rpl_neigh_deny(ipv6, nce); // Arbitrary
        break;
    }
}

void ipv6_recv_na(struct ipv6_ctx *ipv6, const void *buf, size_t buf_len, const struct in6_addr *dst)
{
    const struct nd_neighbor_advert *na;
    const struct nd_opt_hdr *opt;
    struct iobuf_read iobuf = {
        .data      = buf,
        .data_size = buf_len,
    };
    struct ipv6_neigh *nce;
    struct eui64 eui64;

    na = iobuf_pop_data_ptr(&iobuf, sizeof(struct nd_neighbor_advert));
    if (!na) {
        TRACE(TR_DROP, "drop %-9s: malformed packet", "na");
        return;
    }

    TRACE(TR_ICMP, "rx-icmp %-9s target=%s r=%u s=%u o=%u", "na", tr_ipv6(na->nd_na_target.s6_addr),
          (bool)(na->nd_na_flags_reserved & ND_NA_FLAG_ROUTER),
          (bool)(na->nd_na_flags_reserved & ND_NA_FLAG_SOLICITED),
          (bool)(na->nd_na_flags_reserved & ND_NA_FLAG_OVERRIDE));

    // RFC 4861 7.1.2. Validation of Neighbor Advertisements
    if (na->nd_na_code != 0) {
        TRACE(TR_DROP, "drop %-9s: invalid ICMP code %u", "na", na->nd_na_code);
        return;
    }
    if (IN6_IS_ADDR_MULTICAST(&na->nd_na_target)) {
        TRACE(TR_DROP, "drop %-9s: invalid multicast target address", "na");
        return;
    }
    if (IN6_IS_ADDR_MULTICAST(dst) && na->nd_na_flags_reserved & ND_NA_FLAG_SOLICITED) {
        TRACE(TR_DROP, "drop %-9s: inconsistent solicited flag and multicast ipv6 destination", "na");
        return;
    }

    // RFC 4861 7.2.5. Receipt of Neighbor Advertisements
    if (IN6_IS_ADDR_LINKLOCAL(na->nd_na_target.s6_addr)) {
        ipv6_addr_conv_iid_eui64(eui64.u8, na->nd_na_target.s6_addr + 8);
        nce = ipv6_neigh_get_from_eui64(ipv6, &eui64);
    } else {
        nce = ipv6_neigh_get_from_gua(ipv6, &na->nd_na_target);
    }
    if (!nce) {
        TRACE(TR_DROP, "drop %-9s: ipv6 neigh associated to target not found", "na");
        return;
    }

    if (na->nd_na_flags_reserved & ND_NA_FLAG_SOLICITED)
        ipv6_nud_set_state(ipv6, nce, IPV6_NUD_REACHABLE);
    else
        ipv6_nud_set_state(ipv6, nce, IPV6_NUD_STALE);

    while (iobuf_remaining_size(&iobuf)) {
        opt = iobuf_pop_data_ptr(&iobuf, sizeof(struct nd_opt_hdr));
        if (!opt || !opt->nd_opt_len ||
            !iobuf_pop_data_ptr(&iobuf, opt->nd_opt_len * 8 - sizeof(struct nd_opt_hdr))) {
            TRACE(TR_DROP, "drop %-9s: malformed packet", "na");
            return;
        }
        switch (opt->nd_opt_type) {
        case NDP_OPT_ARO:
            ipv6_recv_na_aro(ipv6, na, opt + 1, opt->nd_opt_len * 8 - sizeof(struct nd_opt_hdr), nce);
            break;
        default:
            TRACE(TR_IGNORE, "ignore %-9s: unsupported opt=%u", "na", opt->nd_opt_type);
            continue;
        }
    }
}

static void ipv6_ncr_send(struct timer_group *group, struct timer_entry *timer)
{
    struct ipv6_ctx *ipv6 = container_of(timer, struct ipv6_ctx, ncr_req_timer);
    struct nd_neighbor_advert *na;
    struct ndp_opt_earo aro = { };
    struct pktbuf pktbuf = { };
    const struct in6_addr *dst;
    struct in6_addr src;

    BUG_ON(IN6_IS_ADDR_UNSPECIFIED(&ipv6->dhcp.iaaddr.ipv6));

    na = pktbuf_push_tail(&pktbuf, NULL, sizeof(struct nd_neighbor_advert));
    na->nd_na_type           = ND_NEIGHBOR_ADVERT;
    na->nd_na_flags_reserved = ND_NA_FLAG_ROUTER;

    /*
     *   RFC 9685 7.3. Registration Extensions
     * [...] the Target MUST be set to the link-local address that was exposed
     * previously by this node to accept registrations.
     */
    src = ipv6_prefix_linklocal;
    ipv6_addr_conv_iid_eui64(src.s6_addr + 8, ipv6->eui64.u8);
    na->nd_na_target = src;

    aro.status = NDP_ARO_STATUS_REFRESH;
    ndp_opt_push(&pktbuf, NDP_OPT_ARO, &aro, sizeof(aro));

    /*
     *   RFC 9685 7.3. Registration Extensions
     * That asynchronous multicast NA(EARO) MUST be sent to the all-nodes
     * link-scope multicast address (ff02::1).
     */
    dst = &ipv6_addr_all_nodes_link;

    na = (struct nd_neighbor_advert *)pktbuf_head(&pktbuf);
    na->nd_na_cksum = ipv6_cksum(&src, dst, IPPROTO_ICMPV6,
                                 pktbuf_head(&pktbuf), pktbuf_len(&pktbuf));

    TRACE(TR_ICMP, "tx-icmp %-9s dst=%s", "na(aro)", tr_ipv6(dst->s6_addr));
    ipv6_push_hdr(&pktbuf, IPPROTO_ICMPV6, 255, &src, dst);
    ipv6_sendto_mac(ipv6, &pktbuf, NULL);
    pktbuf_free(&pktbuf);
}

void ipv6_ncr_start(struct ipv6_ctx *ipv6)
{
    if (!timer_stopped(&ipv6->ncr_req_timer))
        return;
    /*
     *   Wi-SUN FAN 1.1v11 6.2.3.1.4.1 FFN Neighbor Discovery
     * The initial transmission and all retries SHOULD be completed within
     * NCR_RESP_WINDOW.
     */
    ipv6->ncr_req_timer.period_ms = ipv6->ncr_resp_window_ms / ipv6->ncr_req_retries;
    ipv6->ncr_req_timer.rounds = ipv6->ncr_req_retries + 1;
    ipv6->ncr_req_timer.callback = ipv6_ncr_send;
    timer_start_rel(&ipv6->timer_group, &ipv6->ncr_req_timer, 0);
}

struct ipv6_neigh *ipv6_neigh_get_from_gua(const struct ipv6_ctx *ipv6,
                                           const struct in6_addr *gua)
{
    struct ipv6_neigh *neigh;

    return SLIST_FIND(neigh, &ipv6->neigh_cache, link,
                      IN6_ARE_ADDR_EQUAL(&neigh->gua, gua));
}

struct ipv6_neigh *ipv6_neigh_get_from_eui64(const struct ipv6_ctx *ipv6,
                                             const struct eui64 *eui64)
{
    struct ipv6_neigh *neigh;

    return SLIST_FIND(neigh, &ipv6->neigh_cache, link,
                      eui64_eq(&neigh->eui64, eui64));
}

struct ipv6_neigh *ipv6_neigh_fetch(struct ipv6_ctx *ipv6,
                                    const struct in6_addr *gua,
                                    const struct eui64 *eui64)
{
    struct ipv6_neigh *neigh;

    neigh = ipv6_neigh_get_from_eui64(ipv6, eui64);
    if (neigh) {
        if (IN6_ARE_ADDR_EQUAL(&neigh->gua, gua))
            return neigh;
        WARN("neigh-ipv6 overwrite");
        ipv6_neigh_del(ipv6, neigh);
    }
    neigh = ipv6_neigh_get_from_gua(ipv6, gua);
    if (neigh) {
        if (eui64_eq(&neigh->eui64, eui64))
            return neigh;
        WARN("neigh-ipv6 overwrite");
        ipv6_neigh_del(ipv6, neigh);
    }

    neigh = zalloc(sizeof(*neigh));
    SLIST_INSERT_HEAD(&ipv6->neigh_cache, neigh, link);
    neigh->gua = *gua;
    neigh->eui64 = *eui64;
    neigh->nud_timer.callback = ipv6_nud_expire;
    neigh->aro_lifetime.callback = ipv6_neigh_aro_expire;
    neigh->own_aro_timer.callback = ipv6_own_aro_timeout;
    neigh->ncr_timer.callback = ipv6_ncr_timeout;
    neigh->aro_refresh_handle = -1;
    neigh->ns_handle = -1;
    neigh->tid = -1;
    TRACE(TR_NEIGH_IPV6, "neigh-ipv6 add %s eui64=%s",
          tr_ipv6(neigh->gua.s6_addr), tr_eui64(neigh->eui64.u8));
    ipv6_nud_set_state(ipv6, neigh, IPV6_NUD_REACHABLE);
    return neigh;
}

void ipv6_neigh_del(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh)
{
    timer_stop(&ipv6->timer_group, &neigh->nud_timer);
    timer_stop(&ipv6->timer_group, &neigh->aro_lifetime);
    timer_stop(&ipv6->timer_group, &neigh->ncr_timer);
    /*
     * Stopping this timer will ensure we do not send any NS(ARO) lifetime 0 to
     * the parent that is being deleted.
     */
    timer_stop(&ipv6->timer_group, &neigh->own_aro_timer);
    TRACE(TR_NEIGH_IPV6, "neigh-ipv6 del %s eui64=%s",
          tr_ipv6(neigh->gua.s6_addr), tr_eui64(neigh->eui64.u8));
    if (neigh->rpl)
        rpl_neigh_del(ipv6, neigh);
    free(neigh->earo_mc_list);
    SLIST_REMOVE(&ipv6->neigh_cache, neigh, ipv6_neigh, link);
    free(neigh);
}

void ipv6_neigh_clean(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *neigh;
    struct ipv6_neigh *tmp;

    SLIST_FOREACH_SAFE(neigh, &ipv6->neigh_cache, link, tmp)
        ipv6_neigh_del(ipv6, neigh);
}
