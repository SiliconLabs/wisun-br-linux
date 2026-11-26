/*
 * SPDX-License-Identifier: LicenseRef-MSLA
 * Copyright (c) 2023 Silicon Laboratories Inc. (www.silabs.com)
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
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <math.h>

#include "common/ws/ws_neigh.h"
#include "common/specs/ndp.h"
#include "common/bits.h"
#include "common/dbus.h"
#include "common/iobuf.h"
#include "common/log.h"
#include "common/named_values.h"
#include "common/netinet_in_extra.h"
#include "common/seqno.h"
#include "common/string_extra.h"
#include "common/sys_queue_extra.h"
#include "common/rpl_lollipop.h"
#include "common/time_extra.h"
#include "common/mathutils.h"
#include "common/memutils.h"
#include "common/specs/icmpv6.h"
#include "common/specs/rpl.h"
#include "common/ipv6/ipv6_addr.h"
#include "app_wsrd/ipv6/rpl_mrhof.h"
#include "app_wsrd/ipv6/ipv6.h"
#include "rpl_storage.h"
#include "rpl.h"

static const struct name_value rpl_codes[] = {
    { "dis",     RPL_CODE_DIS },
    { "dio",     RPL_CODE_DIO },
    { "dao",     RPL_CODE_DAO },
    { "dao-ack", RPL_CODE_DAO_ACK },
    { 0 }
};

const uint8_t rpl_path_ctl_table[RPL_PARENTS_MAX] = {
    RPL_PATH_CTL_PREFERRED,
    RPL_PATH_CTL_SECONDARY,
};

static const char *tr_icmp_rpl(uint8_t code)
{
    return val_to_str(code, rpl_codes, "unknown");
}

bool rpl_can_update_parent(struct ipv6_ctx *ipv6)
{
    return timer_stopped(&ipv6->rpl.parent_update_timer) &&
           rfc8415_txalg_stopped(&ipv6->rpl.dis_txalg) &&
           !trickle_stopped(&ipv6->rpl.dio_trickle);
}

static void rpl_neigh_on_deny_timer_timeout(struct timer_group *group, struct timer_entry *timer)
{
    struct rpl_neigh *rpl = container_of(timer, struct rpl_neigh, deny_timer);
    struct ipv6_ctx *ipv6 = container_of(group, struct ipv6_ctx, timer_group);
    struct ipv6_neigh *nce = SLIST_FIND(nce, &ipv6->neigh_cache, link, nce->rpl == rpl);

    BUG_ON(!nce);
    ipv6_nud_set_state(ipv6, nce, IPV6_NUD_PROBE);
}

void rpl_neigh_deny(struct ipv6_ctx *ipv6, struct ipv6_neigh *neigh)
{
    BUG_ON(!neigh->rpl);
    timer_start_rel(&ipv6->timer_group, &neigh->rpl->deny_timer, 10 * 60 * 1000);
    TRACE(TR_NEIGH_IPV6, "rpl: neigh deny %s for %"PRIu64"s", tr_ipv6(neigh->gua.s6_addr),
          timer_duration_ms(&neigh->rpl->deny_timer) / 1000);
    rpl_update_parents(ipv6);
}

static void rpl_neigh_update(struct ipv6_ctx *ipv6, struct ipv6_neigh *nce,
                             const struct rpl_dio *dio,
                             const struct rpl_opt_config *config,
                             const struct rpl_opt_prefix *prefix)
{
    WARN_ON(nce->rpl->dio.instance_id != dio->instance_id);
    WARN_ON(!IN6_ARE_ADDR_EQUAL_SAFE(&nce->rpl->dio.dodag_id, &dio->dodag_id));
    WARN_ON(memcmp(&nce->rpl->config, config, sizeof(nce->rpl->config)));
    nce->rpl->dio = *dio;
    nce->rpl->config   = *config;
    // TODO: timer for prefix lifetime
    TRACE(TR_RPL, "rpl: neigh set %s rank=%u ",
          tr_ipv6(nce->gua.s6_addr), ntohs(dio->rank));
    if (rpl_can_update_parent(ipv6))
        rpl_update_parents(ipv6);
}

static void rpl_neigh_add(struct ipv6_ctx *ipv6, struct ipv6_neigh *nce,
                          const struct rpl_dio *dio,
                          const struct rpl_opt_config *config,
                          const struct rpl_opt_prefix *prefix)
{
    BUG_ON(nce->rpl);
    nce->rpl = zalloc(sizeof(struct rpl_neigh));
    nce->rpl->deny_timer.callback = rpl_neigh_on_deny_timer_timeout;
    nce->rpl->dio    = *dio;
    nce->rpl->config = *config;
    TRACE(TR_RPL, "rpl: neigh add %s", tr_ipv6(nce->gua.s6_addr));
    if (rpl_can_update_parent(ipv6))
        rpl_update_parents(ipv6);
}

void rpl_neigh_del(struct ipv6_ctx *ipv6, struct ipv6_neigh *nce)
{
    /*
     * We deny the parent to trigger a new parent selection. If no new parent is
     * chosen, RPL will take care of poisoning. Note that when cleaning our ipv6
     * neigh cache, RPL may not be operational so we do not want to select a new
     * parent after deleting the current one.
     */
    if (nce->rpl->path_ctl && ipv6->rpl.fd >= 0)
        rpl_neigh_deny(ipv6, nce);
    TRACE(TR_RPL, "rpl: neigh del %s", tr_ipv6(nce->gua.s6_addr));
    timer_stop(&ipv6->timer_group, &nce->rpl->deny_timer);
    free(nce->rpl);
    nce->rpl = NULL;
}

bool rpl_is_parent(const struct ipv6_neigh *nce)
{
    return nce->rpl && nce->rpl->path_ctl;
}

bool rpl_has_acked_parent(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *nce;

    return SLIST_FIND(nce, &ipv6->neigh_cache, link,
                      nce->rpl && nce->rpl->path_ctl_acked) != NULL;
}

struct ipv6_neigh *rpl_neigh_get_parent(struct ipv6_ctx *ipv6, uint8_t path_ctl)
{
    struct ipv6_neigh *nce;

    return SLIST_FIND(nce, &ipv6->neigh_cache, link,
                      nce->rpl && nce->rpl->path_ctl == path_ctl);
}

void rpl_get_parents(struct ipv6_ctx *ipv6, struct ipv6_neigh *parents[RPL_PARENTS_MAX])
{
    memset(parents, 0, sizeof(struct ipv6_neigh *) * RPL_PARENTS_MAX);
    for (int i = 0; i < RPL_PARENTS_MAX; i++) {
        parents[i] = rpl_neigh_get_parent(ipv6, rpl_path_ctl_table[i]);
        if (!parents[i])
            break;
    }
}

static void rpl_register_to_parent(struct ipv6_ctx *ipv6, struct ipv6_neigh *nce)
{
    BUG_ON(IN6_IS_ADDR_UNSPECIFIED(&ipv6->dhcp.iaaddr.ipv6));
    ipv6_nud_set_state(ipv6, nce, IPV6_NUD_PROBE);
}

static void rpl_unregister_from_parent(struct ipv6_ctx *ipv6, struct ipv6_neigh *nce)
{
    struct ws_neigh *ws_neigh;

    ws_neigh = ws_neigh_get(ipv6->rpl.mrhof.ws_neigh_table, &nce->eui64);
    // NOTE: allow reselection of this parent until we receive a new DIO
    if (ws_neigh && ws_neigh->child_metrics.child_count > 0)
        ws_neigh->child_metrics.child_count--;
    ipv6_own_aro_unregister(ipv6, nce);
}

static bool rpl_dag_rank_increased(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *preferred_parent = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);
    uint16_t rank_new = rpl_mrhof_rank(ipv6);

    if (!preferred_parent || rank_new == RPL_RANK_INFINITE)
        return false;
    return rpl_dag_rank(ntohs(preferred_parent->rpl->config.min_hop_rank_inc), rank_new) >
           rpl_dag_rank(ntohs(preferred_parent->rpl->config.min_hop_rank_inc), ipv6->rpl.last_advertised_rank);
}

static void rpl_send_dio(struct ipv6_ctx *ipv6, struct ipv6_neigh *parent,
                         const struct in6_addr *dst);
static void rpl_send_dio_mc(struct trickle *tkl, struct timer_group *group);
void rpl_update_parents(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *parents_cur[RPL_PARENTS_MAX] = { };
    struct ipv6_neigh *parents_new[RPL_PARENTS_MAX] = { };
    int dtsn_old = ipv6->rpl.dtsn;
    struct ipv6_neigh *nce;
    bool send_dao;

    rpl_get_parents(ipv6, parents_cur);
    rpl_mrhof_select_parents(ipv6);
    rpl_get_parents(ipv6, parents_new);

    // NOTE: send DIO if our DagRank increased to reduce rank forwarding errors
    if (rpl_dag_rank_increased(ipv6))
        rpl_send_dio_mc(&ipv6->rpl.dio_trickle, &ipv6->timer_group);

    if (dtsn_old >= 0 && dtsn_old != ipv6->rpl.dtsn) {
        /*
         *   Wi-SUN FAN 1.1v12 6.2.3.1.6.6 DAO Trigger Sequence Number
         * [...] the Router parent MUST also transmit to the Border Router a
         * RPL DAO on behalf of each of its LFN child nodes.
         *
         * NOTE: NA(EARO) is ommited on DAO-ACK success to prevent the LFN from
         * assuming that its lifetime has been refreshed by the parent.
         */
        SLIST_FOREACH(nce, &ipv6->neigh_cache, link)
            if (nce->tid >= 0)
                nce->dao_ack_pending = true;

        /*
         * NOTES:
         * - if the parent changed, a DAO will be sent later
         * - if dao_refresh_timer is stopped, a DAO will be sent after all ns(aro)
         *   have been sent and acked
         */
        if (!memcmp(parents_cur, parents_new, sizeof(parents_cur)) &&
            !timer_stopped(&ipv6->rpl.dao_refresh_timer)) {
            rfc8415_txalg_stop(&ipv6->rpl.dao_txalg);
            rpl_start_dao(ipv6);
        }
    }

    if (!memcmp(parents_cur, parents_new, sizeof(parents_cur)))
        return;

    if (parents_cur[0] != parents_new[0]) {
        dbus_emit_change("PrimaryParent");
        if (parents_new[0] && !parents_cur[0]) {
            TRACE(TR_RPL, "rpl: select inst-id=%u dodag-id=%s", parents_new[0]->rpl->dio.instance_id,
                  tr_ipv6(parents_new[0]->rpl->dio.dodag_id.s6_addr));
            if (!rpl_storage_load(&ipv6->rpl) ||
                !IN6_ARE_ADDR_EQUAL_SAFE(&parents_new[0]->rpl->dio.dodag_id, &ipv6->rpl.dodag_id)) {
                TRACE(TR_RPL, "rpl: dodag-id mismatch, reset path-seq");
                ipv6->rpl.dodag_id = parents_new[0]->rpl->dio.dodag_id;
                ipv6->rpl.path_seq = RPL_LOLLIPOP_INIT;
                ipv6->rpl.path_seq_last_tx = -1;
                rpl_storage_store(&ipv6->rpl);
            }
        }
    }
    if (parents_cur[1] != parents_new[1])
        dbus_emit_change("SecondaryParent");

    timer_stop(&ipv6->timer_group, &ipv6->rpl.dao_refresh_timer);
    rfc8415_txalg_stop(&ipv6->rpl.dao_txalg);

    /*
     *   Wi-SUN FAN 1.1v09 - 6.2.3.1.4.1 FFN Neighbor Discovery
     * If an FFN decides to change its parent or leave the network, it is
     * RECOMMENDED that the FFN attempt to de-register with its current
     * parent by sending an NS(ARO) with zero lifetime (see also [RFC6775]
     * Section 5.5).
     */
    send_dao = memzcmp(parents_new, sizeof(parents_new)) != 0;
    if (!IN6_IS_ADDR_UNSPECIFIED(&ipv6->dhcp.iaaddr.ipv6)) {
        for (int i = 0; i < ARRAY_SIZE(parents_cur); i++) {
            if (parents_cur[i] != parents_new[i]) {
                if (parents_new[i] && timer_stopped(&parents_new[i]->own_aro_timer)) {
                    parents_new[i]->rpl->path_ctl_acked = 0;
                    rpl_register_to_parent(ipv6, parents_new[i]);
                    send_dao = false;
                }
            }
        }
    } else {
        send_dao = false;
    }

    if (send_dao)
        rpl_start_dao(ipv6);
    /*
     * NOTE: if we have no new parent, it means our current parent is not
     * reliable enough to send a DAO No-Path.
     * We skip the poisoning below if the DIO trickle is stopped.
     */
    if (!memzcmp(parents_new, sizeof(parents_new)) && !trickle_stopped(&ipv6->rpl.dio_trickle)) {
        trickle_stop(&ipv6->rpl.dio_trickle, &ipv6->timer_group);
        rpl_send_dio(ipv6, parents_cur[0], &ipv6_addr_all_rpl_nodes_link);
        ipv6->rpl.dodag_verno = -1;
        ipv6->rpl.dodag_id = in6addr_any;
    }
    if (parents_cur[0] != parents_new[0] && ipv6->rpl.mrhof.on_pref_parent_change)
        ipv6->rpl.mrhof.on_pref_parent_change(&ipv6->rpl.mrhof, parents_new[0]);
}

static void rpl_parent_update_timer_cb(struct timer_group *group, struct timer_entry *timer)
{
    struct ipv6_ctx *ipv6 = container_of(group, struct ipv6_ctx, timer_group);

    BUG_ON(rfc8415_txalg_stopped(&ipv6->rpl.dis_txalg));
    rpl_update_parents(ipv6);
    TRACE(TR_RPL, "rpl: next parent selection in %"PRIu64"ms", timer_remaining_ms(&ipv6->rpl.dis_txalg.timer_rt));
}

static void rpl_opt_push(struct iobuf_write *iobuf, uint8_t type,
                         const void *data, uint8_t len)
{
    struct rpl_opt opt = {
        .type = type,
        .len  = len,
    };

    iobuf_push_data(iobuf, &opt, sizeof(opt));
    iobuf_push_data(iobuf, data, len);
}

static void rpl_send(struct ipv6_ctx *ipv6, uint8_t code,
                     const void *buf, size_t buf_len,
                     const struct in6_addr *dst)
{
    struct icmpv6_hdr hdr = {
        .type  = ICMPV6_TYPE_RPL,
        .code  = code,
        .cksum = 0, // Filled by kernel
    };
    struct sockaddr_in6 addr = {
        .sin6_family = AF_INET6,
        .sin6_addr   = *dst,
    };
    struct iovec iov[2] = {
        { &hdr,        sizeof(hdr) },
        { (void *)buf, buf_len },
    };
    struct msghdr msg = {
        .msg_name    = &addr,
        .msg_namelen = sizeof(addr),
        .msg_iov     = iov,
        .msg_iovlen  = ARRAY_SIZE(iov),
    };
    const struct rpl_dio *dio;
    ssize_t ret;

    BUG_ON(ipv6->rpl.fd < 0);

    if (code == RPL_CODE_DIO) {
        BUG_ON(buf_len < sizeof(struct rpl_dio));
        dio = buf;
        TRACE(TR_ICMP, "tx-icmp rpl-%-9s dst=%s rank=%u",
              tr_icmp_rpl(code), tr_ipv6(dst->s6_addr), ntohs(dio->rank));
    } else {
        TRACE(TR_ICMP, "tx-icmp rpl-%-9s dst=%s",
              tr_icmp_rpl(code), tr_ipv6(dst->s6_addr));
    }

    ret = sendmsg(ipv6->rpl.fd, &msg, 0);
    if (ret < sizeof(hdr) + buf_len)
        WARN("%s: sendto %s: %m", __func__, tr_ipv6(dst->s6_addr));
}

static void rpl_send_dio(struct ipv6_ctx *ipv6, struct ipv6_neigh *parent,
                         const struct in6_addr *dst)
{
    struct iobuf_write iobuf = { };
    struct rpl_opt_prefix prefix;
    struct rpl_dio dio;

    BUG_ON(!parent || !parent->rpl);
    BUG_ON(ipv6->rpl.dtsn == -1);
    BUG_ON(ipv6->rpl.dodag_verno == -1);
    BUG_ON(IN6_IS_ADDR_UNSPECIFIED(&ipv6->dhcp.iaaddr));

    ipv6->rpl.last_advertised_rank = rpl_mrhof_rank(ipv6);
    if (ipv6->rpl.last_advertised_rank < ipv6->rpl.mrhof.lowest_advertised_rank)
        ipv6->rpl.mrhof.lowest_advertised_rank = ipv6->rpl.last_advertised_rank;
    memset(&dio, 0, sizeof(dio));
    dio.instance_id = parent->rpl->dio.instance_id;
    dio.dodag_verno = ipv6->rpl.dodag_verno;
    dio.rank        = htons(ipv6->rpl.last_advertised_rank);
    dio.g_mop_prf   = parent->rpl->dio.g_mop_prf;
    dio.dtsn        = ipv6->rpl.dtsn;
    dio.dodag_id    = ipv6->rpl.dodag_id;
    iobuf_push_data(&iobuf, &dio, sizeof(dio));

    rpl_opt_push(&iobuf, RPL_OPT_CONFIG, &parent->rpl->config, sizeof(parent->rpl->config));

    memset(&prefix, 0, sizeof(prefix));
    /*
     * FIXME: Silicon Labs's embedded Wi-SUN stack is buggy and does not handle
     * the L flag. When the L flag is set in its parent's DIOs, the stack
     * becomes unable to route packets to its parent. Additionnaly, for some
     * reason, the stack will always override the prefix length to 64.
     */
    if (ipv6->rpl.compat) {
        prefix.prefix_len       = 64;
        prefix.flags            = RPL_MASK_OPT_PREFIX_R;
    } else {
        prefix.prefix_len       = 128;
        prefix.flags            = RPL_MASK_OPT_PREFIX_L | RPL_MASK_OPT_PREFIX_R;
    }
    prefix.lifetime_valid_s     = htonl(dhcp_iaaddr_valid_lifetime_s(&ipv6->dhcp.iaaddr));
    prefix.lifetime_preferred_s = htonl(dhcp_iaaddr_preferred_lifetime_s(&ipv6->dhcp.iaaddr));
    prefix.prefix               = ipv6->dhcp.iaaddr.ipv6;
    rpl_opt_push(&iobuf, RPL_OPT_PREFIX, &prefix, sizeof(prefix));

    rpl_send(ipv6, RPL_CODE_DIO, iobuf.data, iobuf.len, dst);
    iobuf_free(&iobuf);
}

void rpl_send_dio_poison(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *parent = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);

    BUG_ON(!parent);
    // HACK: Temporarily disable parent to force advertised rank at 0xffff
    parent->rpl->path_ctl = 0;
    rpl_send_dio(ipv6, parent, &ipv6_addr_all_rpl_nodes_link);
    parent->rpl->path_ctl = RPL_PATH_CTL_PREFERRED;
}

static void rpl_send_dio_mc(struct trickle *tkl, struct timer_group *group)
{
    struct ipv6_ctx *ipv6 = container_of(tkl, struct ipv6_ctx, rpl.dio_trickle);
    struct ipv6_neigh *parent = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);

    BUG_ON(!parent);
    rpl_send_dio(ipv6, parent, &ipv6_addr_all_rpl_nodes_link);
}

void rpl_start_dio(struct ipv6_ctx *ipv6)
{
    struct trickle_cfg *cfg = &ipv6->rpl.dio_trickle_cfg;
    struct ipv6_neigh *parent;

    parent = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);
    if (!parent) {
        WARN("%s: not ready", __func__);
        return;
    }

    /*
     *   RFC 6550 - 8.3.1. Trickle Parameters
     * Imin: learned from the DIO message as (2^DIOIntervalMin) ms.
     */
    cfg->Imin_ms = POW2(parent->rpl->config.dio_i_min);
    cfg->Imax_ms = TRICKLE_DOUBLINGS(cfg->Imin_ms, parent->rpl->config.dio_i_doublings);
    cfg->k       = parent->rpl->config.dio_redundancy;
    trickle_start(&ipv6->rpl.dio_trickle, &ipv6->timer_group);
}

void rpl_send_dis(struct ipv6_ctx *ipv6, const struct in6_addr *dst)
{
    struct rpl_dis dis = { };

    rpl_send(ipv6, RPL_CODE_DIS, &dis, sizeof(dis), dst);
}

void rpl_start_dis(struct ipv6_ctx *ipv6)
{
    BUG_ON(!timer_stopped(&ipv6->rpl.parent_update_timer));
    rfc8415_txalg_start(&ipv6->rpl.dis_txalg);
}

void rpl_stop_dis(struct ipv6_ctx *ipv6)
{
    rfc8415_txalg_stop(&ipv6->rpl.dis_txalg);
    timer_stop(&ipv6->timer_group, &ipv6->rpl.parent_update_timer);
}

static void rpl_proxy_dao_ack(struct ipv6_ctx *ipv6,
                              const struct rpl_dao_ack *dao_ack)
{
    struct ndp_opt_earo earo = { };
    struct ipv6_neigh *nce, *tmp;

    earo.flags |= NDP_MASK_ARO_T;
    if (dao_ack) {
        /*
         *   Wi-SUN FAN 1.1v11 6.2.3.1.4.2 LFN Neighbor Discovery
         * Upon receipt of a RPL DAO-ACK for a proxied DAO, the Router parent
         * MUST transmit a Neighbor Advertisement with Extended Address
         * Registration Option to the LFN. [...]
         * i.  The Status field MUST be [...] (set to 0 if the value of the
         *     DAO-ACK Status Field is less than 128, or set to 2 otherwise)
         * ii. The ‘R’ flag MUST be set to 1 if the value of the DAO-ACK Status
         *     Field is less than 128.
         */
        earo.status = dao_ack->status & RPL_MASK_STATUS_U ?
                      NDP_ARO_STATUS_NOMEM : NDP_ARO_STATUS_SUCCESS;
        if (!(dao_ack->status & RPL_MASK_STATUS_U))
            earo.flags |= NDP_MASK_ARO_R;
    } else {
        /*
         *   Wi-SUN FAN 1.1v12 6.2.3.1.4.2 LFN Neighbor Discovery
         * On failure to receive DAO-ACK and with retries exhausted, the Router
         * MUST unicast an NA(EARO) with R flag set to 0 and Status set to 0.
         */
        earo.status = NDP_ARO_STATUS_SUCCESS;
    }

    SLIST_FOREACH_SAFE(nce, &ipv6->neigh_cache, link, tmp) {
        if (nce->tid < 0 || !nce->dao_ack_pending)
            continue;

        if (dao_ack)
            nce->dao_ack_pending = false;

        if (!dao_ack || dao_ack->status & RPL_MASK_STATUS_U) {
            /*
             * NOTE: Request transmission of a NA(EARO) on failure. If NA(EARO)
             * status=0 R=0 is emitted, this also requests a following NA(EARO)
             * status=0 R=1 on later success.
             */
            nce->na_earo_pending = true;
        }

        if (!nce->na_earo_pending)
            continue;

        earo.tid = nce->tid;
        earo.lifetime_minutes = htons(timer_duration_ms(&nce->aro_lifetime) / 1000 / 60);
        earo.eui64 = nce->eui64.be64;
        ipv6_send_na_aro(ipv6, &nce->gua, &earo);

        if (dao_ack) {
            if (dao_ack->status & RPL_MASK_STATUS_U)
                ipv6_neigh_del(ipv6, nce);
            else
                nce->na_earo_pending = false;
        }
    }
}

static void rpl_dao_txalg_failure(struct rfc8415_txalg *txalg)
{
    struct ipv6_ctx *ipv6 = container_of(txalg, struct ipv6_ctx, rpl.dao_txalg);
    struct ipv6_neigh *parent = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);

    BUG_ON(!parent);

    TRACE(TR_RPL, "rpl: dao-ack failure");
    rpl_neigh_deny(ipv6, parent);

    /*
     * Handle DAO failure with LFN children: register LFNs locally and try
     * to register to the BR again through another parent.
     */
    if (rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED))
        rpl_proxy_dao_ack(ipv6, NULL);
}

/*
 * Configure the content of a DAO:
 *           SELF + PROXY : Register parents and pending LFN children
 * NO_PATH + SELF + PROXY : Unregister all parents and all LFN children
 * NO_PATH +        PROXY : Unregister LFN children with lifetime 0 (usually 1)
 */
#define RPL_DAO_NO_PATH       0x01
#define RPL_DAO_INCLUDE_SELF  0x02
#define RPL_DAO_INCLUDE_PROXY 0x04

static void rpl_send_dao(struct ipv6_ctx *ipv6, int flags)
{
    struct ipv6_neigh *parents[RPL_PARENTS_MAX] = { };
    struct iobuf_write iobuf = { };
    struct rpl_opt_transit transit;
    struct rpl_opt_target target;
    struct in6_addr dodag_id;
    struct ipv6_neigh *nce;
    uint64_t rpl_unit_ms;
    struct rpl_dao dao;
    bool unreg_all;

    rpl_get_parents(ipv6, parents);
    BUG_ON(!parents[0]);
    // Prevent GCC warning -Waddress-of-packed-member
    dodag_id = parents[0]->rpl->dio.dodag_id;

    //   Wi-SUN FAN 1.1v08 6.2.3.1.6.4 Downward Route Formation
    memset(&dao, 0, sizeof(dao));
    dao.instance_id = parents[0]->rpl->dio.instance_id;
    // The K flag MUST be set to 1.
    if (!(flags & RPL_DAO_NO_PATH))
        dao.flags |= RPL_MASK_DAO_K;
    dao.dao_seq = ipv6->rpl.path_seq;
    ipv6->rpl.path_seq_last_tx = ipv6->rpl.path_seq;
    iobuf_push_data(&iobuf, &dao, sizeof(dao));

    if (flags & RPL_DAO_INCLUDE_SELF) {
        /*
         * A RPL Target option MUST be included and populated for each GUA/ULA
         * to be advertised to the DODAG root.
         */
        memset(&target, 0, sizeof(target));
        target.prefix_len = 128;
        target.prefix     = ipv6->dhcp.iaaddr.ipv6;
        rpl_opt_push(&iobuf, RPL_OPT_TARGET, &target, sizeof(target));

        /*
         * A Transit Information Option MUST be included for each member of the
         * parent set, populated with the parent's GUA/ULA. The Path Control
         * field MUST be populated to correctly rank the priority of each
         * Transit Information Option.
         */
        for (int i = 0; i < ARRAY_SIZE(parents); i++) {
            if (!parents[i])
                break;
            memset(&transit, 0, sizeof(transit));
            transit.path_ctl      = parents[i]->rpl->path_ctl;
            transit.path_seq      = ipv6->rpl.path_seq;
            transit.path_lifetime = flags & RPL_DAO_NO_PATH ? 0 :
                                    parents[0]->rpl->config.lifetime_default;
            transit.parent_addr   = parents[i]->gua;
            rpl_opt_push(&iobuf, RPL_OPT_TRANSIT, &transit, sizeof(transit));
        }
    }

    if (flags & RPL_DAO_INCLUDE_PROXY) {
        unreg_all = (flags & RPL_DAO_NO_PATH) && (flags & RPL_DAO_INCLUDE_SELF);
        // Wi-SUN FAN 1.1 6.2.3.1.4.2 LFN Neighbor Discovery
        rpl_unit_ms = ntohs(parents[0]->rpl->config.lifetime_unit_s) * 1000;
        SLIST_FOREACH(nce, &ipv6->neigh_cache, link) {
            if (nce->tid < 0)
                continue;

            if (( (flags & RPL_DAO_NO_PATH) && timer_duration_ms(&nce->aro_lifetime) && !unreg_all) ||
                (!(flags & RPL_DAO_NO_PATH) && !nce->dao_ack_pending))
                continue;

            memset(&target, 0, sizeof(target));
            target.prefix_len = 128;
            target.prefix     = nce->gua;
            rpl_opt_push(&iobuf, RPL_OPT_TARGET, &target, sizeof(target));

            memset(&transit, 0, sizeof(transit));
            transit.flags         = RPL_MASK_OPT_TRANSIT_E;
            transit.path_ctl      = RPL_PATH_CTL_PREFERRED;
            transit.path_seq      = nce->tid;
            transit.path_lifetime = unreg_all ? 0 : timer_duration_ms(&nce->aro_lifetime) / rpl_unit_ms;
            transit.parent_addr   = ipv6->dhcp.iaaddr.ipv6;
            rpl_opt_push(&iobuf, RPL_OPT_TRANSIT, &transit, sizeof(transit));
        }
    }

    rpl_send(ipv6, RPL_CODE_DAO, iobuf.data, iobuf.len, &dodag_id);
    iobuf_free(&iobuf);
}

static void rpl_path_seq_update(struct ipv6_ctx *ipv6)
{
    // NOTE: Do not increment if current value was not used in any packet yet
    if (ipv6->rpl.path_seq_last_tx != ipv6->rpl.path_seq)
        return;
    ipv6->rpl.path_seq = rpl_lollipop_inc(ipv6->rpl.path_seq);
    rpl_storage_store(&ipv6->rpl);
}

void rpl_send_dao_no_path(struct ipv6_ctx *ipv6)
{
    rpl_path_seq_update(ipv6);
    rpl_send_dao(ipv6, RPL_DAO_NO_PATH | RPL_DAO_INCLUDE_SELF | RPL_DAO_INCLUDE_PROXY);
    timer_stop(&ipv6->timer_group, &ipv6->rpl.dao_refresh_timer);
}

void rpl_proxy_dao_no_path(struct ipv6_ctx *ipv6)
{
    // NOTE: Include all NCE with TID and ARO lifetime 0 (usually one).
    rpl_send_dao(ipv6, RPL_DAO_NO_PATH | RPL_DAO_INCLUDE_PROXY);
}

void rpl_dao_txalg_send(struct rfc8415_txalg *txalg)
{
    struct ipv6_ctx *ipv6 = container_of(txalg, struct ipv6_ctx, rpl.dao_txalg);
    struct ipv6_neigh *parent = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);

    BUG_ON(!parent);
    rpl_send_dao(ipv6, RPL_DAO_INCLUDE_SELF | RPL_DAO_INCLUDE_PROXY);
}

void rpl_start_dao(struct ipv6_ctx *ipv6)
{
    if (!rfc8415_txalg_stopped(&ipv6->rpl.dao_txalg))
        return;
    /*
     *   RFC 6550 6.7.8 Transit Information
     * Path Sequence: When a RPL Target option is issued by the node that owns
     * the Target prefix (i.e., in a DAO message), that node sets the Path
     * Sequence and increments the Path Sequence each time it issues a RPL
     * Target option with updated information.
     *
     * Path Lifetime: The period startswhen a new Path Sequence is seen.
     *
     * Considering those two statements, we can conclude that the Path Sequence
     * can be incremented at every DAO transmission sequence in order to ensure
     * transits are always applied.
     */
    rpl_path_seq_update(ipv6);
    rfc8415_txalg_start(&ipv6->rpl.dao_txalg);
}

/*
 * NOTE: the dao_refresh_timer is also used to delay the first DAO after
 * NS(ARO) ack to allow for NA RX.
 */
static void rpl_on_dao_refresh_timer_timeout(struct timer_group *group, struct timer_entry *timer)
{
    struct ipv6_ctx *ipv6 = container_of(group, struct ipv6_ctx, timer_group);
    struct ipv6_neigh *parent = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);

    BUG_ON(!parent);

    TRACE(TR_RPL, "rpl: dao triggered");
    rpl_start_dao(ipv6);
}

static void rpl_recv_dio(struct ipv6_ctx *ipv6, const uint8_t *buf, size_t buf_len,
                         const struct in6_addr *src, const struct in6_addr *dst)
{
    struct ipv6_neigh *parents_cur[RPL_PARENTS_MAX] = { };
    struct ipv6_neigh *parents_new[RPL_PARENTS_MAX] = { };
    const struct rpl_opt_config *config = NULL;
    const struct rpl_opt_prefix *prefix = NULL;
    const struct rpl_dio *dio;
    const struct rpl_opt *opt;
    struct ipv6_neigh *nce;
    struct in6_addr addr;
    struct eui64 eui64;
    struct iobuf_read iobuf = {
        .data_size = buf_len,
        .data = buf,
    };
    uint16_t min_hop_rank_inc;
    int dodag_verno_old;
    uint16_t rank_old;
    int dtsn_old;

    if (!IN6_IS_ADDR_LINKLOCAL(src)) {
        TRACE(TR_DROP, "drop %-9s: invalid source address", tr_icmp_rpl(RPL_CODE_DIO));
        return;
    }

    dio = iobuf_pop_data_ptr(&iobuf, sizeof(*dio));
    if (!dio)
        goto malformed;

    TRACE(TR_ICMP, "rx-icmp rpl-%-9s src=%s dst=%s dodag-verno=%u dtsn=%u rank=%u", tr_icmp_rpl(RPL_CODE_DIO),
          tr_ipv6(src->s6_addr), tr_ipv6(dst->s6_addr), dio->dodag_verno, dio->dtsn, ntohs(dio->rank));

    if (FIELD_GET(RPL_MASK_INSTANCE_ID_TYPE, dio->instance_id) == RPL_INSTANCE_ID_TYPE_LOCAL) {
        TRACE(TR_DROP, "drop %-9s: unsupported local RPL instance", tr_icmp_rpl(RPL_CODE_DIO));
        return;
    }
    if (!FIELD_GET(RPL_MASK_DIO_G, dio->g_mop_prf)) {
        TRACE(TR_DROP, "drop %-9s: unsupported floating DODAG", tr_icmp_rpl(RPL_CODE_DIO));
        return;
    }
    if (FIELD_GET(RPL_MASK_DIO_MOP, dio->g_mop_prf) != RPL_MOP_NON_STORING) {
        TRACE(TR_DROP, "drop %-9s: unsupported mode of operation", tr_icmp_rpl(RPL_CODE_DIO));
        return;
    }

    while (iobuf_remaining_size(&iobuf)) {
        opt = (const struct rpl_opt *)iobuf_ptr(&iobuf);
        if (opt->type == RPL_OPT_PAD1) {
            iobuf_pop_u8(&iobuf);
            continue;
        }
        if (!iobuf_pop_data_ptr(&iobuf, sizeof(*opt)))
            goto malformed;
        if (!iobuf_pop_data_ptr(&iobuf, opt->len))
            goto malformed;
        switch (opt->type) {
        case RPL_OPT_PADN:
            continue;
        case RPL_OPT_CONFIG:
            if (opt->len < sizeof(*config))
                goto malformed;
            config = (const struct rpl_opt_config *)(opt + 1);
            if (!config->min_hop_rank_inc)
                goto malformed;
            break;
        case RPL_OPT_PREFIX:
            if (opt->len < sizeof(*prefix))
                goto malformed;
            if (prefix)
                TRACE(TR_IGNORE, "ignore %-9s: multiple prefix options", tr_icmp_rpl(RPL_CODE_DIO));
            prefix = (const struct rpl_opt_prefix *)(opt + 1);
            if (prefix->prefix_len > 128)
                goto malformed;
            if (!FIELD_GET(RPL_MASK_OPT_PREFIX_R, prefix->flags)) {
                TRACE(TR_DROP, "drop %-9s: unsupported prefix w/o router address", tr_icmp_rpl(RPL_CODE_DIO));
                return;
            }
            addr = prefix->prefix; // -Waddress-of-packed-member
            if (!IN6_IS_ADDR_UC_GLOBAL(&addr)) {
                TRACE(TR_DROP, "drop %-9s: unsupported non-global unicast prefix", tr_icmp_rpl(RPL_CODE_DIO));
                return;
            }
            break;
        default:
            TRACE(TR_IGNORE, "ignore %-9s: unsupported option %u", tr_icmp_rpl(RPL_CODE_DIO), opt->type);
            break;
        }
    }
    if (iobuf.err) {
        TRACE(TR_DROP, "drop %-9s: malformed packet", tr_icmp_rpl(RPL_CODE_DIO));
        return;
    }
    if (!config) {
        TRACE(TR_DROP, "drop %-9s: missing DODAG configuration option", tr_icmp_rpl(RPL_CODE_DIO));
        return;
    }
    if (ntohs(config->ocp) != RPL_OCP_MRHOF) {
        TRACE(TR_DROP, "drop %-9s: unsupported objective function", tr_icmp_rpl(RPL_CODE_DIO));
        return;
    }
    if (!prefix) {
        TRACE(TR_DROP, "drop %-9s: missing prefix information option", tr_icmp_rpl(RPL_CODE_DIO));
        return;
    }

    /*
     *   Wi-SUN FAN 1.1v08 6.2.3.1.4.1 FFN Neighbor Discovery
     * Router Solicitation/Router Advertisement is not used. Router discovery
     * is performed using DIO and DIS messaging.
     *
     * NOTE: Since a NCE is normally created on receipt of an RA packet, it is
     * being created here instead.
     */
    addr = prefix->prefix; // Prevent GCC warning -Waddress-of-packed-member
    ipv6_addr_conv_iid_eui64(eui64.u8, src->s6_addr + 8);
    nce = ipv6_neigh_fetch(ipv6, &addr, &eui64);

    /*
     *   RFC 6550 3.2.2 DODAG Repair
     * A DODAG root institutes a global repair operation by incrementing the
     * DODAGVersionNumber. This initiates a new DODAG Version. Nodes in the new
     * DODAG Version can choose a new position whose Rank is not constrained by
     * their Rank within the old DODAG Version.
     * NOTE: this implementation increases the DODAGVersionNumber when one of
     * the selected parent propagates a new DODAGVersionNumber.
     *
     *   Wi-SUN FAN 1.1v10 6.2.3.1.6.5 RPL Global Repair
     * A Router MUST send a new DAO to the Border Router
     */
    dodag_verno_old = ipv6->rpl.dodag_verno;
    if (rpl_is_parent(nce) && seqno_cmp8(dio->dodag_verno, ipv6->rpl.dodag_verno) > 0) {
        ipv6->rpl.dodag_verno = dio->dodag_verno;
        ipv6->rpl.mrhof.lowest_advertised_rank = RPL_RANK_INFINITE;
        rpl_start_dao(ipv6);
        TRACE(TR_RPL, "rpl: set dodag-verno=%u", ipv6->rpl.dodag_verno);
    }

    rank_old = rpl_mrhof_rank(ipv6);
    dtsn_old = ipv6->rpl.dtsn;
    rpl_get_parents(ipv6, parents_cur);

    if (!nce->rpl)
        rpl_neigh_add(ipv6, nce, dio, config, prefix);
    else
        rpl_neigh_update(ipv6, nce, dio, config, prefix);

    rpl_get_parents(ipv6, parents_new);

    /*
     *   RFC 6550 8.3 DIO Transmission
     * A DIO from a sender with a lesser DAGRank that causes no changes to the
     * recipient's parent set, preferred parent, or Rank SHOULD be considered
     * consistent with respect to the Trickle timer.
     *
     * The following packets and events MUST be considered inconsistencies with
     * respect to the Trickle timer, and cause the Trickle timer to reset:
     * [...]
     * - When a node joins a new DODAG Version (e.g., by updating its
     *   DODAGVersionNumber, joining a new RPL Instance, etc.).
     *
     * NOTE: this implementation considers a DTSN change as an inconsistency.
     */
    min_hop_rank_inc = ntohs(config->min_hop_rank_inc);
    if (dodag_verno_old != ipv6->rpl.dodag_verno || dtsn_old != ipv6->rpl.dtsn)
        trickle_inconsistent(&ipv6->rpl.dio_trickle, &ipv6->timer_group);
    else if (rpl_dag_rank(min_hop_rank_inc, ntohs(dio->rank)) < rpl_dag_rank(min_hop_rank_inc, rpl_mrhof_rank(ipv6)) &&
             !memcmp(parents_cur, parents_new, sizeof(parents_cur)) && rank_old == rpl_mrhof_rank(ipv6))
        trickle_consistent(&ipv6->rpl.dio_trickle);

    // TODO: filter candidate neighbors according to
    // Wi-SUN FAN 1.1v08 6.2.3.1.6.3 Upward Route Formation

    return;

malformed:
    TRACE(TR_DROP, "drop %-9s: malformed packet", tr_icmp_rpl(RPL_CODE_DIO));
}

static bool rpl_opt_solicit_matches(const struct rpl_opt_solicit *solicit, const struct rpl_dio *dio)
{
    if (solicit->flags & RPL_MASK_OPT_SOLICIT_I && solicit->instance_id != dio->instance_id)
        return false;
    if (solicit->flags & RPL_MASK_OPT_SOLICIT_D && !IN6_ARE_ADDR_EQUAL_SAFE(&solicit->dodag_id, &dio->dodag_id))
        return false;
    if (solicit->flags & RPL_MASK_OPT_SOLICIT_V && solicit->dodag_verno != dio->dodag_verno)
        return false;
    return true;
}

static void rpl_recv_dis(struct ipv6_ctx *ipv6, const uint8_t *buf, size_t buf_len,
                         const struct in6_addr *src, const struct in6_addr *dst)
{
    const struct rpl_opt_solicit *solicit;
    const struct rpl_dis *dis;
    const struct rpl_opt *opt;
    struct ipv6_neigh *parent;
    struct iobuf_read iobuf = {
        .data_size = buf_len,
        .data = buf,
    };

    parent = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);
    if (!parent || !rpl_has_acked_parent(ipv6)) {
        TRACE(TR_DROP, "drop %-9s: routing not ready", tr_icmp_rpl(RPL_CODE_DIS));
        return;
    }

    dis = iobuf_pop_data_ptr(&iobuf, sizeof(*dis));
    if (!dis)
        goto malformed;

    TRACE(TR_ICMP, "rx-icmp rpl-%-9s src=%s dst=%s", tr_icmp_rpl(RPL_CODE_DIS),
          tr_ipv6(src->s6_addr), tr_ipv6(dst->s6_addr));

    while (iobuf_remaining_size(&iobuf)) {
        opt = (const struct rpl_opt *)iobuf_ptr(&iobuf);
        if (opt->type == RPL_OPT_PAD1) {
            iobuf_pop_u8(&iobuf);
            continue;
        }
        if (!iobuf_pop_data_ptr(&iobuf, sizeof(*opt)))
            goto malformed;
        if (!iobuf_pop_data_ptr(&iobuf, opt->len))
            goto malformed;
        switch (opt->type) {
        case RPL_OPT_PADN:
            continue;
        case RPL_OPT_SOLICIT:
            if (opt->len < sizeof(*solicit))
                goto malformed;
            solicit = (const struct rpl_opt_solicit *)(opt + 1);
            if (!rpl_opt_solicit_matches(solicit, &parent->rpl->dio)) {
                TRACE(TR_DROP, "drop %-9s: solicited information mismatch", tr_icmp_rpl(RPL_CODE_DIS));
                return;
            }
            break;
        default:
            TRACE(TR_IGNORE, "ignore %-9s: unsupported option %u", tr_icmp_rpl(RPL_CODE_DIS), opt->type);
            break;
        }
    }

    if (IN6_IS_ADDR_MULTICAST(dst))
        trickle_inconsistent(&ipv6->rpl.dio_trickle, &ipv6->timer_group);
    else
        rpl_send_dio(ipv6, parent, src);
    return;

malformed:
    TRACE(TR_DROP, "drop %-9s: malformed packet", tr_icmp_rpl(RPL_CODE_DIS));
}

static void rpl_recv_dao_ack(struct ipv6_ctx *ipv6, const uint8_t *buf, size_t buf_len,
                             const struct in6_addr *src)
{
    const struct rpl_dao_ack *dao_ack;
    struct ipv6_neigh *parent, *nce;
    struct iobuf_read iobuf = {
        .data_size = buf_len,
        .data = buf,
    };
    int64_t rpl_unit_ms;

    parent = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);
    if (!parent) {
        TRACE(TR_DROP, "drop %-9s: no preferred parent", tr_icmp_rpl(RPL_CODE_DAO_ACK));
        return;
    }

    dao_ack = iobuf_pop_data_ptr(&iobuf, sizeof(*dao_ack));
    if (!dao_ack) {
        TRACE(TR_DROP, "drop %-9s: malformed packet", tr_icmp_rpl(RPL_CODE_DAO_ACK));
        return;
    }

    TRACE(TR_ICMP, "rx-icmp rpl-%-9s src=%s", tr_icmp_rpl(RPL_CODE_DAO_ACK), tr_ipv6(src->s6_addr));

    if (dao_ack->instance_id != parent->rpl->dio.instance_id) {
        TRACE(TR_DROP, "drop %-9s: InstanceID mismatch", tr_icmp_rpl(RPL_CODE_DAO_ACK));
        return;
    }
    if (dao_ack->flags & RPL_MASK_DAO_ACK_D) {
        TRACE(TR_DROP, "drop %-9s: unsupported DODAGID present", tr_icmp_rpl(RPL_CODE_DAO_ACK));
        return;
    }
    if (rfc8415_txalg_stopped(&ipv6->rpl.dao_txalg) || dao_ack->dao_seq != ipv6->rpl.path_seq) {
        TRACE(TR_DROP, "drop %-9s: unexpected DAOSequence", tr_icmp_rpl(RPL_CODE_DAO_ACK));
        return;
    }
    rfc8415_txalg_stop(&ipv6->rpl.dao_txalg);
    if (dao_ack->status & RPL_MASK_STATUS_U) {
        if (SLIST_FIND(nce, &ipv6->neigh_cache, link,
                       nce->tid >= 0 && nce->dao_ack_pending)) {
            rpl_proxy_dao_ack(ipv6, dao_ack);
            // NOTE: The DAO failure may have been caused by a LFN target.
            rpl_start_dao(ipv6);
        } else {
            rpl_dao_txalg_failure(&ipv6->rpl.dao_txalg);
        }
        return;
    }

    rpl_unit_ms = ntohs(parent->rpl->config.lifetime_unit_s) * 1000;
    // NOTE: 90% of the lifetime is arbitrary
    timer_start_rel(&ipv6->timer_group, &ipv6->rpl.dao_refresh_timer,
                    parent->rpl->config.lifetime_default * rpl_unit_ms * 90 / 100);

    SLIST_FOREACH(nce, &ipv6->neigh_cache, link) {
        if (!nce->rpl)
            continue;
        if (nce->rpl->path_ctl) {
            nce->rpl->path_ctl_acked = nce->rpl->path_ctl;
        } else if (nce->rpl->path_ctl_acked || !timer_stopped(&nce->own_aro_timer)) {
            nce->rpl->path_ctl_acked = 0;
            rpl_unregister_from_parent(ipv6, nce);
        }
    }
    rpl_proxy_dao_ack(ipv6, dao_ack);
    if (ipv6->rpl.on_dao_ack)
        ipv6->rpl.on_dao_ack(ipv6);
}

static void rpl_recv_dispatch(struct ipv6_ctx *ipv6, const uint8_t *pkt, size_t size,
                              const struct in6_addr *src, const struct in6_addr *dst)
{
    struct iobuf_read buf = {
        .data_size = size,
        .data      = pkt,
    };
    uint8_t type, code;

    type = iobuf_pop_u8(&buf);
    code = iobuf_pop_u8(&buf);
    iobuf_pop_be16(&buf); // Checksum verified by kernel
    BUG_ON(buf.err);

    if (type != ICMPV6_TYPE_RPL) {
        TRACE(TR_DROP, "drop %-9s: unexpected type=%u", "rpl", type);
        return;
    }

    switch (code) {
    case RPL_CODE_DIO:
        rpl_recv_dio(ipv6, iobuf_ptr(&buf), iobuf_remaining_size(&buf), src, dst);
        break;
    case RPL_CODE_DIS:
        rpl_recv_dis(ipv6, iobuf_ptr(&buf), iobuf_remaining_size(&buf), src, dst);
        break;
    case RPL_CODE_DAO_ACK:
        rpl_recv_dao_ack(ipv6, iobuf_ptr(&buf), iobuf_remaining_size(&buf), src);
        break;
    default:
        TRACE(TR_DROP, "drop %-9s: unsupported code %u", "rpl", code);
        break;
    }
}

void rpl_recv(struct ipv6_ctx *ipv6)
{
    uint8_t cmsgbuf[CMSG_SPACE(sizeof(struct in6_pktinfo))];
    struct sockaddr_in6 src;
    uint8_t buf[1280];
    struct iovec iov = {
        .iov_base = buf,
        .iov_len  = sizeof(buf),
    };
    struct msghdr msg = {
        .msg_iov        = &iov,
        .msg_iovlen     = 1,
        .msg_name       = &src,
        .msg_namelen    = sizeof(src),
        .msg_control    = cmsgbuf,
        .msg_controllen = sizeof(cmsgbuf),
    };
    struct in6_pktinfo *pktinfo;
    struct cmsghdr *cmsg;
    ssize_t size;

    BUG_ON(ipv6->rpl.fd < 0);

    size = recvmsg(ipv6->rpl.fd, &msg, 0);
    FATAL_ON(size < 0, 2, "%s: recvmsg: %m", __func__);
    if (msg.msg_namelen != sizeof(src) || src.sin6_family != AF_INET6) {
        TRACE(TR_DROP, "drop %-9s: source address not IPv6", "rpl");
        return;
    }
    cmsg = CMSG_FIRSTHDR(&msg);
    BUG_ON(!cmsg);
    BUG_ON(cmsg->cmsg_level != IPPROTO_IPV6);
    BUG_ON(cmsg->cmsg_type  != IPV6_PKTINFO);
    BUG_ON(cmsg->cmsg_len < sizeof(struct in6_pktinfo));
    pktinfo = (struct in6_pktinfo *)CMSG_DATA(cmsg);
    rpl_recv_dispatch(ipv6, iov.iov_base, size,
                      &src.sin6_addr, &pktinfo->ipi6_addr);
}

void rpl_stop(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *nce;

    if (!IN6_IS_ADDR_UNSPECIFIED(&ipv6->dhcp.iaaddr)) {
        SLIST_FOREACH(nce, &ipv6->neigh_cache, link) {
            if (!nce->rpl)
                continue;
            nce->rpl->path_ctl = 0;
            nce->rpl->path_ctl_acked = 0;
            if (!timer_stopped(&nce->own_aro_timer) || nce->ns_has_aro)
                rpl_unregister_from_parent(ipv6, nce);
        }
    }
    trickle_stop(&ipv6->rpl.dio_trickle, &ipv6->timer_group);
    rfc8415_txalg_stop(&ipv6->rpl.dis_txalg);
    rfc8415_txalg_stop(&ipv6->rpl.dao_txalg);
    timer_stop(&ipv6->timer_group, &ipv6->rpl.dao_refresh_timer);
    close(ipv6->rpl.fd);
    ipv6->rpl.fd = -1;
    ipv6->rpl.mrhof.lowest_advertised_rank = RPL_RANK_INFINITE;
    ipv6->rpl.last_advertised_rank = RPL_RANK_INFINITE;
    ipv6->rpl.dodag_id = in6addr_any;
    ipv6->rpl.dodag_verno = -1;
    ipv6->rpl.dtsn = -1;
    ipv6->rpl.path_seq_last_tx = -1;
}

void rpl_start(struct ipv6_ctx *ipv6)
{
    struct icmp6_filter filter;
    int err;

    BUG_ON(ipv6->rpl.fd >= 0);
    BUG_ON(!ipv6->rpl.mrhof.ws_neigh_table);
    BUG_ON(!ipv6->rpl.mrhof.max_link_metric);
    BUG_ON(!ipv6->rpl.mrhof.parent_switch_threshold);
    BUG_ON(!ipv6->rpl.mrhof.device_min_sens_dbm);
    BUG_ON(!ipv6->rpl.dis_txalg.tx);
    BUG_ON(!IN6_IS_ADDR_UNSPECIFIED(&ipv6->rpl.dodag_id));

    strcpy(ipv6->rpl.dio_trickle.debug_name, "dio");
    ipv6->rpl.dio_trickle.cfg = &ipv6->rpl.dio_trickle_cfg;
    ipv6->rpl.dio_trickle.on_transmit = rpl_send_dio_mc;
    trickle_init(&ipv6->rpl.dio_trickle);
    rfc8415_txalg_init(&ipv6->rpl.dis_txalg);
    ipv6->rpl.dao_txalg.tx = rpl_dao_txalg_send;
    ipv6->rpl.dao_txalg.fail = rpl_dao_txalg_failure;
    rfc8415_txalg_init(&ipv6->rpl.dao_txalg);
    ipv6->rpl.dao_refresh_timer.callback = rpl_on_dao_refresh_timer_timeout;
    ipv6->rpl.parent_update_timer.callback = rpl_parent_update_timer_cb;
    ipv6->rpl.mrhof.lowest_advertised_rank = RPL_RANK_INFINITE;
    ipv6->rpl.last_advertised_rank = RPL_RANK_INFINITE;
    ipv6->rpl.dodag_verno = -1;
    ipv6->rpl.dtsn = -1;
    ipv6->rpl.path_seq = RPL_LOLLIPOP_INIT;
    ipv6->rpl.path_seq_last_tx = -1;

    ipv6->rpl.fd = socket(PF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    FATAL_ON(ipv6->rpl.fd < 0, 2, "%s: socket: %m", __func__);
    err = setsockopt(ipv6->rpl.fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, (int[1]){ true }, sizeof(int));
    FATAL_ON(err < 0, 2, "%s: setsockopt IPV6_RECVPKTINFO: %m", __func__);
    err = setsockopt(ipv6->rpl.fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, (int[1]){ false }, sizeof(int));
    FATAL_ON(err < 0, 2, "%s: setsockopt IPV6_MULTICAST_LOOP: %m", __func__);
    err = setsockopt(ipv6->rpl.fd, SOL_SOCKET, SO_BINDTODEVICE, ipv6->tun.ifname, IF_NAMESIZE);
    FATAL_ON(err < 0, 2, "%s: setsockopt SO_BINDTODEVICE %s: %m", __func__, ipv6->tun.ifname);
    ICMP6_FILTER_SETBLOCKALL(&filter);
    ICMP6_FILTER_SETPASS(ICMPV6_TYPE_RPL, &filter);
    err = setsockopt(ipv6->rpl.fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof(filter));
    FATAL_ON(err < 0, 2, "%s: setsockopt ICMP6_FILTER: %m", __func__);
}
