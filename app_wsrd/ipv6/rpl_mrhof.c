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
#include <arpa/inet.h>
#include <errno.h>
#include <math.h>

#include "app_wsrd/ipv6/ipv6.h"
#include "app_wsrd/ipv6/rpl.h"
#include "common/ipv6/ipv6_addr.h"
#include "common/ws/ws_neigh.h"
#include "common/netinet_in_extra.h"
#include "common/sys_queue_extra.h"
#include "common/named_values.h"
#include "common/mathutils.h"
#include "common/memutils.h"
#include "common/seqno.h"
#include "common/dbus.h"
#include "common/log.h"

#include "rpl_mrhof.h"

#ifndef RPL_MRHOF_CANDIDATES_MAX
#define RPL_MRHOF_CANDIDATES_MAX 5
#endif

#define RPL_CAND_HYSTERESIS_DB 4

static const char *tr_path_ctl(uint8_t path_ctl)
{
    static const struct name_value rpl_path_ctl_names[RPL_PARENTS_MAX] = {
        { "preferred",  RPL_PATH_CTL_PREFERRED },
        { "secondary",  RPL_PATH_CTL_SECONDARY },
    };

    return val_to_str(path_ctl, rpl_path_ctl_names, "??");
}

float rpl_mrhof_etx(const struct ipv6_ctx *ipv6, const struct ipv6_neigh *nce)
{
    struct ws_neigh *neigh = ws_neigh_get(ipv6->rpl.mrhof.ws_neigh_table, &nce->eui64);

    return neigh ? neigh->ws_etx.etx : NAN;
}

float rpl_mrhof_rsl(const struct ipv6_ctx *ipv6, const struct ipv6_neigh *nce)
{
    struct ws_neigh *neigh = ws_neigh_get(ipv6->rpl.mrhof.ws_neigh_table, &nce->eui64);

    return neigh ? neigh->rsl_in_dbm_unsecured : NAN;
}

// RFC 6719 3.1. Computing the Path Cost
static float rpl_mrhof_path_cost(const struct ipv6_ctx *ipv6, const struct ipv6_neigh *nce)
{
    const struct rpl_mrhof *mrhof = &ipv6->rpl.mrhof;
    float etx;

    etx = rpl_mrhof_etx(ipv6, nce);

    /*
     * If the selected metric is a link metric and the metric of the link
     * to a neighbor is not available, the path cost for the path through
     * that neighbor SHOULD be set to MAX_PATH_COST.
     */
    if (isnan(etx))
        return mrhof->max_path_cost;
    /*
     * A non-root node computes a neighbor's path cost by adding two
     * components:
     * 1. If the selected metric is a link metric, the selected metric for
     *    the link to the candidate neighbor. [...]
     * 2. [...] ETX is the selected metric -- use the Rank advertised by
     *    that neighbor as the second component.
     */
    return etx + ntohs(nce->rpl->dio.rank);
}

/*
 *   RFC 6550 8.2.2.4.  Rank and Movement within a DODAG Version
 * Let L be the lowest Rank within a DODAG Version that a given node has
 * advertised. Within the same DODAG Version, that node MUST NOT advertise
 * an effective Rank higher than L + DAGMaxRankIncrease.
 * NOTE: to avoid discarding all candidates with a higher rank when
 * MaxRankIncrease is set to 0, the rank limit is set to the upper DAGRank.
 */
uint16_t rpl_mrhof_get_rank_limit(struct rpl_mrhof *mrhof, uint16_t max_rank_inc, uint16_t min_hop_rank_inc)
{
    uint16_t max_dag_rank;
    uint32_t rank_limit;

    max_dag_rank = rpl_dag_rank(min_hop_rank_inc, add16sat(mrhof->lowest_advertised_rank, max_rank_inc));
    rank_limit = (max_dag_rank + 1) * min_hop_rank_inc;
    if (rank_limit >= UINT16_MAX)
        return RPL_RANK_INFINITE;
    return rank_limit - 1;
}

enum rpl_cand_status rpl_cand_is_acceptable(struct ipv6_ctx *ipv6, struct ipv6_neigh *nce, bool is_parent)
{
    struct ws_neigh *neigh = ws_neigh_get(ipv6->rpl.mrhof.ws_neigh_table, &nce->eui64);

    BUG_ON(!nce->rpl);
    if (!neigh)
        return RPL_CAND_DISCARD_L2;
    if (!nce->rpl->rsl_valid &&
        neigh->rsl_in_dbm_unsecured >= ipv6->rpl.mrhof.device_min_sens_dbm)
        nce->rpl->rsl_valid = true;
    if (!nce->rpl->rsl_valid)
        return RPL_CAND_DISCARD_RSL;
    if (!timer_stopped(&nce->rpl->deny_timer))
        return RPL_CAND_DISCARD_DENY;
    if (ipv6_neigh_is_child(nce))
        return RPL_CAND_DISCARD_CHILD;
    if (!IN6_IS_ADDR_UNSPECIFIED(&ipv6->rpl.dodag_id) &&
        !IN6_ARE_ADDR_EQUAL_SAFE(&ipv6->rpl.dodag_id, &nce->rpl->dio.dodag_id))
        return RPL_CAND_DISCARD_DODAGID;
    if (ipv6->rpl.dodag_verno != -1 && nce->rpl->dio.dodag_verno != ipv6->rpl.dodag_verno)
        return RPL_CAND_DISCARD_VERNO;
    if (ntohs(nce->rpl->dio.rank) == RPL_RANK_INFINITE)
        return RPL_CAND_DISCARD_RANK;
    /*
     * NOTE: current parents are exempt from the capacity check as such nodes
     * already hold a child slot for us.
     */
    if (neigh->child_metrics.max_child_count > 0 &&
        neigh->child_metrics.child_count >= neigh->child_metrics.max_child_count &&
        !is_parent)
        return RPL_CAND_DISCARD_CAPACITY;
    return RPL_CAND_OK;
}

static bool rpl_cand_needs_probe(struct ipv6_ctx *ipv6, struct ipv6_neigh *nce)
{
    return nce->rpl->cand_pref && isnan(rpl_mrhof_etx(ipv6, nce));
}

static enum rpl_cand_status rpl_cand_can_parent(struct ipv6_ctx *ipv6, struct ipv6_neigh *nce,
                                                uint16_t rank_limit, float etx_max, bool is_parent)
{
    enum rpl_cand_status discard;
    uint16_t new_rank;
    float etx;

    discard = rpl_cand_is_acceptable(ipv6, nce, is_parent);
    if (discard)
        return discard;
    new_rank = rpl_mrhof_path_rank(ipv6, nce);
    etx = rpl_mrhof_etx(ipv6, nce);
    if (isnan(etx))
        return RPL_CAND_DISCARD_ETX;
    /*
     * If the selected metric for a link is greater than MAX_LINK_METRIC,
     * the node SHOULD exclude that link from consideration during parent
     * selection.
     */
    if (etx > etx_max)
        return RPL_CAND_DISCARD_ETX;
    if (new_rank > rank_limit || new_rank == RPL_RANK_INFINITE)
        return RPL_CAND_DISCARD_RANK;
    return RPL_CAND_OK;
}

const char *tr_cand_status(enum rpl_cand_status status)
{
    static struct name_value table[] = {
        { "",            RPL_CAND_OK },
        { "etx",         RPL_CAND_DISCARD_ETX },
        { "rsl",         RPL_CAND_DISCARD_RSL },
        { "denied",      RPL_CAND_DISCARD_DENY },
        { "child",       RPL_CAND_DISCARD_CHILD },
        { "15.4-neigh",  RPL_CAND_DISCARD_L2 },
        { "rank",        RPL_CAND_DISCARD_RANK },
        { "dodag-verno", RPL_CAND_DISCARD_VERNO },
        { "pref",        RPL_CAND_DISCARD_PREF },
        { "dodagid",     RPL_CAND_DISCARD_DODAGID },
        { "capacity",    RPL_CAND_DISCARD_CAPACITY },
        { }
    };

    return val_to_str(status, table, "???");
}

/*
 * NOTE: Since we restrict ourselves from advancing to the next DAGRank, we may
 * still want to know if candidates that would make us increase our rank as
 * such exist around us. This allows us to detect situations where no suitable
 * parent exists within the allowed rank range, and take appropriate action.
 */
bool rpl_mrhof_has_candidates(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *nce;

    return SLIST_FIND(nce, &ipv6->neigh_cache, link,
                      nce->rpl && rpl_cand_can_parent(ipv6, nce, RPL_RANK_INFINITE,
                                                      ipv6->rpl.mrhof.max_link_metric,
                                                      nce->rpl->path_ctl) == RPL_CAND_OK);
}

static bool rpl_mrhof_cand_is_parent(struct ipv6_neigh *nce, struct ipv6_neigh *const parents[RPL_PARENTS_MAX])
{
    for (int i = 0; i < RPL_PARENTS_MAX; i++)
        if (nce == parents[i])
            return true;
    return false;
}

static struct ipv6_neigh *rpl_mrhof_select_best_candidate(struct ipv6_ctx *ipv6,
                                                          struct ipv6_neigh *parent_cur,
                                                          struct ipv6_neigh *const parents_prev[RPL_PARENTS_MAX],
                                                          float cur_min_path_cost, uint16_t rank_limit)
{
    struct rpl_mrhof *mrhof = &ipv6->rpl.mrhof;
    float pref_path_cost = mrhof->max_path_cost;
    struct ipv6_neigh *parent_new = NULL;
    enum rpl_cand_status discard;
    char str[INET6_ADDRSTRLEN];
    struct ipv6_neigh *nce;
    int maxstrlen = 10;
    float path_cost;

    /*
     * A node MUST select the candidate neighbor with the lowest path cost as
     * its preferred parent [...]
     */
    SLIST_FOREACH(nce, &ipv6->neigh_cache, link) {
        inet_ntop(AF_INET6, &nce->gua, str, sizeof(str));
        maxstrlen = MAX(maxstrlen, strlen(str));
    }
    TRACE(TR_RPL, "rpl:   %-*s  rsl verno  etx  rank  cost new-rank pref discard",
          maxstrlen, "candidate");

    SLIST_FOREACH(nce, &ipv6->neigh_cache, link) {
        if (!nce->rpl || nce->rpl->path_ctl)
            continue;

        path_cost = rpl_mrhof_path_cost(ipv6, nce);
        discard = rpl_cand_can_parent(ipv6, nce, rank_limit,
                                      ipv6->rpl.mrhof.max_link_metric,
                                      rpl_mrhof_cand_is_parent(nce, parents_prev));
        if (!discard && !nce->rpl->cand_pref)
            discard = RPL_CAND_DISCARD_PREF;

        /*
         *   Wi-SUN FAN 1.1v08 6.3.4.6.3.2.4 FFN Join State 4: Configure Routing
         * The FFN MUST perform unicast Neighbor Discovery (Neighbor Solicit
         * using its link local IPv6 address) with all FFNs from which it has
         * received a RPL DIO (thereby collecting ETX and bi-directional RSL
         * for the neighbor).
         */
        if (discard && nce->nud_state != IPV6_NUD_PROBE &&
            rpl_cand_needs_probe(ipv6, nce))
            ipv6_nud_set_state(ipv6, nce, IPV6_NUD_PROBE);

        TRACE(TR_RPL, "rpl:   %-*s %4.0f %5u %4.0f %5u %5.0f %8u %4u %s",
              maxstrlen, tr_ipv6(nce->gua.s6_addr), rpl_mrhof_rsl(ipv6, nce),
              nce->rpl->dio.dodag_verno, rpl_mrhof_etx(ipv6, nce),
              ntohs(nce->rpl->dio.rank), path_cost, rpl_mrhof_path_rank(ipv6, nce),
              nce->rpl->cand_pref, tr_cand_status(discard));
        if (discard)
            continue;
        if (path_cost >= pref_path_cost)
            continue;
        pref_path_cost = path_cost;
        parent_new = nce;
    }

    if (parent_new == parent_cur && cur_min_path_cost < mrhof->max_path_cost) {
        TRACE(TR_RPL, "rpl: parent select %s (keep)", parent_new ? tr_ipv6(parent_new->gua.s6_addr) : "none");
        return parent_cur;
    }

    /*
     * If the smallest path cost for paths through the candidate neighbors is
     * smaller than cur_min_path_cost by less than PARENT_SWITCH_THRESHOLD, the
     * node MAY continue to use the current preferred parent.
     */
    if (cur_min_path_cost < mrhof->max_path_cost && pref_path_cost < mrhof->max_path_cost &&
        pref_path_cost + mrhof->parent_switch_threshold > cur_min_path_cost) {
        BUG_ON(!parent_cur); // we should always have a current parent here
        if (!seqno_cmp8(parent_cur->rpl->dio.dodag_verno, ipv6->rpl.dodag_verno)) {
            TRACE(TR_RPL, "rpl: discard %s: path-cost=%.0f + thresh=%.0f > min-path-cost=%.0f",
                  parent_new ? tr_ipv6(parent_new->gua.s6_addr) : "none", pref_path_cost,
                  mrhof->parent_switch_threshold, cur_min_path_cost);
            TRACE(TR_RPL, "rpl: parent select %s (keep)", tr_ipv6(parent_cur->gua.s6_addr));
            return parent_cur;
        }
    }

    /*
     * NOTE: Try keeping the current parent if no other candidate with a better
     * ETX was found. This mechanism is useful during primary parent selection
     * as the rank limit can be set to RPL_RANK_INFINITE. It can also be used
     * during secondary parent selection if the rank of the secondary parent
     * does not exceed the rank of the preferred parent.
     */
    if (!parent_new && parent_cur && !parent_cur->rpl->path_ctl) {
        discard = rpl_cand_can_parent(ipv6, parent_cur, rank_limit, WS_ETX_MAX, true);
        if (!discard) {
            TRACE(TR_RPL, "rpl: parent select %s (keep etx > %.0f)", tr_ipv6(parent_cur->gua.s6_addr),
                  ipv6->rpl.mrhof.max_link_metric);
            return parent_cur;
        }
    }

    if (parent_new)
        TRACE(TR_RPL, "rpl: parent select %s", tr_ipv6(parent_new->gua.s6_addr));
    else
        TRACE(TR_RPL, "rpl: parent select none");
    return parent_new;
}

// <0 if a worse than b
// >0 if a better than b
int rpl_cand_cmp(struct ipv6_ctx *ipv6,
                 const struct ipv6_neigh *a,
                 const struct ipv6_neigh *b)
{
    const uint16_t a_dagrank = rpl_dag_rank(ntohs(a->rpl->config.min_hop_rank_inc), ntohs(a->rpl->dio.rank));
    const uint16_t b_dagrank = rpl_dag_rank(ntohs(b->rpl->config.min_hop_rank_inc), ntohs(b->rpl->dio.rank));
    const struct ws_neigh *a_l2, *b_l2;
    float a_rsl, b_rsl;

    // Prefer parents
    if (a->rpl->path_ctl != b->rpl->path_ctl)
        return a->rpl->path_ctl - b->rpl->path_ctl;
    // Prefer lower DAGRank
    if (a_dagrank != b_dagrank)
        return b_dagrank - a_dagrank;
    // Prefer higher RSL
    a_l2 = ws_neigh_get(ipv6->rpl.mrhof.ws_neigh_table, &a->eui64);
    b_l2 = ws_neigh_get(ipv6->rpl.mrhof.ws_neigh_table, &b->eui64);
    BUG_ON(!a_l2 || !b_l2);
    a_rsl = a_l2->rsl_in_dbm_unsecured;
    b_rsl = b_l2->rsl_in_dbm_unsecured;
    // Apply hysteresis to previous candidates to avoid switching too often
    if (a->rpl->cand_pref < 0)
        a_rsl += RPL_CAND_HYSTERESIS_DB;
    if (b->rpl->cand_pref < 0)
        b_rsl += RPL_CAND_HYSTERESIS_DB;
    return a_rsl - b_rsl;
}

static void rpl_cand_update(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *nce, *best;

    SLIST_FOREACH(nce, &ipv6->neigh_cache, link) {
        if (!nce->rpl)
            continue;
        if (rpl_cand_is_acceptable(ipv6, nce, nce->rpl->path_ctl) == RPL_CAND_OK)
            // HACK: indicates that RSL hysteresis is applied.
            nce->rpl->cand_pref = -nce->rpl->cand_pref;
        else
            nce->rpl->cand_pref = 0;
    }
    for (int pref = RPL_MRHOF_CANDIDATES_MAX; pref; pref--) {
        best = NULL;
        SLIST_FOREACH(nce, &ipv6->neigh_cache, link) {
            if (!nce->rpl)
                continue;
            if (nce->rpl->cand_pref > 0)
                continue;
            if (rpl_cand_is_acceptable(ipv6, nce, nce->rpl->path_ctl) != RPL_CAND_OK)
                continue;
            if (best && rpl_cand_cmp(ipv6, nce, best) <= 0)
                continue;
            best = nce;
        }
        if (!best)
            break;
        best->rpl->cand_pref = pref;
    }
    SLIST_FOREACH(nce, &ipv6->neigh_cache, link)
        if (nce->rpl && nce->rpl->cand_pref < 0)
            nce->rpl->cand_pref = 0;
}

static int rpl_mrhof_check_parent_loss(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *parents_acked[RPL_PARENTS_MAX] = { };
    struct ipv6_neigh *nce;

    /*
     * If we already had parents, ensure continuity of the routing state before
     * selecting new parents. To remain reachable during a parent transition,
     * these states must be maintained:
     *   - IPv6 address must be registered to old parents using NS(ARO)
     *   - Old parent must be registered at the BR using DAO
     * In practice only the NS(ARO) is actively maintained. This implementation
     * does not keep track of the DAO lifetime recorded by the BR so that
     * information may expire and not be renewed.
     *
     * If all existing parents are unreachable, force parent selection failure.
     * New parents may be selected by invoking parent selection again after
     * performing disconnection procedures.
     */
    for (int i = 0; i < RPL_PARENTS_MAX; i++)
        parents_acked[i] = SLIST_FIND(nce, &ipv6->neigh_cache, link,
                                      nce->rpl && nce->rpl->path_ctl_acked == rpl_path_ctl_table[i]);
    if (!parents_acked[0])
        return 0;

    for (int i = 0; i < RPL_PARENTS_MAX; i++)
        if (parents_acked[i] && rpl_cand_is_acceptable(ipv6, parents_acked[i], true) == RPL_CAND_OK)
            return 0;

    TRACE(TR_RPL, "rpl: no more valid parents, force parent loss before reselecting");

    SLIST_FOREACH(nce, &ipv6->neigh_cache, link)
        if (nce->rpl && nce->rpl->cand_pref > 0)
            nce->rpl->cand_pref = 0;

    return -EAGAIN;
}

// RFC 6719 3.2.2. Parent Selection Algorithm
void rpl_mrhof_select_parents(struct ipv6_ctx *ipv6)
{
    struct ipv6_neigh *parents_prev[RPL_PARENTS_MAX] = { };
    struct rpl_mrhof *mrhof = &ipv6->rpl.mrhof;
    int dtsn_best = ipv6->rpl.dtsn;
    struct ipv6_neigh *parent_new;
    float cur_min_path_cost;
    uint32_t rank_limit;
    bool parent_lost;

    rpl_cand_update(ipv6);
    rpl_get_parents(ipv6, parents_prev);

    // NOTE: do not move this below the path_ctl clearing, see rpl_cand_is_acceptable.
    parent_lost = rpl_mrhof_check_parent_loss(ipv6) < 0;

    for (int i = 0; i < ARRAY_SIZE(parents_prev); i++) {
        // Reset all path controls to allow re-selection
        if (parents_prev[i])
            parents_prev[i]->rpl->path_ctl = 0;
    }

    if (parents_prev[0])
        rank_limit = rpl_mrhof_get_rank_limit(mrhof, ntohs(parents_prev[0]->rpl->config.max_rank_inc),
                                              ntohs(parents_prev[0]->rpl->config.min_hop_rank_inc));
    else
        rank_limit = RPL_RANK_INFINITE;

    for (int i = 0; i < ARRAY_SIZE(rpl_path_ctl_table); i++) {
        /*
         * NOTE: MRHOF hysteresis is applied on all parents to prevent swapping
         * too often.
         */
        cur_min_path_cost = mrhof->max_path_cost;
        if (parents_prev[i] && timer_stopped(&parents_prev[i]->rpl->deny_timer) && !parents_prev[i]->rpl->path_ctl)
            cur_min_path_cost = rpl_mrhof_path_cost(ipv6, parents_prev[i]);

        TRACE(TR_RPL, "rpl: selecting %s parent cur=%s dodag-verno=%d min-path-cost=%.0f max-link-metric=%.0f rank-limit=%u",
              tr_path_ctl(rpl_path_ctl_table[i]), parents_prev[i] ? tr_ipv6(parents_prev[i]->gua.s6_addr) : "none",
              ipv6->rpl.dodag_verno, cur_min_path_cost, ipv6->rpl.mrhof.max_link_metric, rank_limit);

        parent_new = rpl_mrhof_select_best_candidate(ipv6, parents_prev[i], parents_prev,
                                                      cur_min_path_cost, rank_limit);
        if (!parent_new && !parent_lost &&
            rpl_path_ctl_table[i] == RPL_PATH_CTL_PREFERRED &&
            rank_limit != RPL_RANK_INFINITE) {
            ipv6->rpl.mrhof.lowest_advertised_rank = RPL_RANK_INFINITE;
            rank_limit = RPL_RANK_INFINITE;
            TRACE(TR_RPL, "rpl: no %s parent selected, retry with rank-limit=%u",
                  tr_path_ctl(rpl_path_ctl_table[i]), rank_limit);
            parent_new = rpl_mrhof_select_best_candidate(ipv6, parents_prev[i], parents_prev,
                                                          cur_min_path_cost, rank_limit);
        }
        if (!parent_new)
            break;
        parent_new->rpl->path_ctl = rpl_path_ctl_table[i];
        if (dtsn_best == -1 || seqno_cmp8(parent_new->rpl->dio.dtsn, dtsn_best) > 0)
            dtsn_best = parent_new->rpl->dio.dtsn;
        if (ipv6->rpl.dodag_verno == -1) {
            ipv6->rpl.dodag_verno = parent_new->rpl->dio.dodag_verno;
            TRACE(TR_RPL, "rpl: set dodag-verno=%u", ipv6->rpl.dodag_verno);
        }

        if (rpl_path_ctl_table[i] == RPL_PATH_CTL_PREFERRED) {
            rank_limit = rpl_mrhof_get_rank_limit(mrhof, ntohs(parent_new->rpl->config.max_rank_inc),
                                                  ntohs(parent_new->rpl->config.min_hop_rank_inc));
            /*
             * NOTE: If we have no rank limit, set it to our DagRank + 1 through
             * our preferred parent.
             */
            if (rank_limit == RPL_RANK_INFINITE) {
                rank_limit = rpl_dag_rank(ntohs(parent_new->rpl->config.min_hop_rank_inc),
                                          rpl_mrhof_path_rank(ipv6, parent_new));
                rank_limit = (rank_limit + 1) * ntohs(parent_new->rpl->config.min_hop_rank_inc) - 1;
                if (rank_limit >= UINT16_MAX)
                    rank_limit = RPL_RANK_INFINITE;
            }
        }
    }
    /*
     *   RFC 6550 9.6 Triggering DAO Messages
     * In Non-Storing mode, if a node hears one of its DAO parents increment
     * its DTSN, the node MUST increment its own DTSN.
     */
    if (dtsn_best != ipv6->rpl.dtsn) {
        ipv6->rpl.dtsn = dtsn_best;
        TRACE(TR_RPL, "rpl: set dtsn=%u", ipv6->rpl.dtsn);
    }
}

uint16_t rpl_mrhof_path_rank(const struct ipv6_ctx *ipv6,
                             const struct ipv6_neigh *nce)
{
    uint16_t path_rank;
    float path_cost;

    /*
     *   RFC 6719 3.3. Computing Rank
     * Once a non-root node selects its parent set, it can use the following
     * table to covert the path cost of a parent (written as Cost in the
     * table) to a Rank value:
     *     +------------------+------------+
     *     | Node/link Metric |    Rank    |
     *     +------------------+------------+
     *     |     Hop-Count    |    Cost    |
     *     |      Latency     | Cost/65536 |
     *     |        ETX       |    Cost    |
     *     +------------------+------------+
     */
    path_cost = rpl_mrhof_path_cost(ipv6, nce);
    // NOTE: Overflow during float to int conversion is undefined behavior.
    path_rank = MIN(path_cost, (float)UINT16_MAX);

    /*
     * The Rank associated with a path through a member of the parent set is
     * the maximum of two values. The first is the corresponding Rank value
     * calculated with the table above, the second is that nodes' advertised
     * Rank plus MinHopRankIncrease.
     */
    return MAX(path_rank, add16sat(ntohs(nce->rpl->dio.rank),
                                   ntohs(nce->rpl->config.min_hop_rank_inc)));
}

// RFC 6719 3.3. Computing Rank
uint16_t rpl_mrhof_rank(struct ipv6_ctx *ipv6)
{
    uint16_t min_hop_rank_inc, max_rank_inc;
    uint16_t rank = RPL_RANK_INFINITE;
    struct ipv6_neigh *worst_neigh;
    uint16_t worst_rank = 0;
    struct ipv6_neigh *nce;

    /*
     * A node sets its Rank to the maximum of three values:
     *
     * 1. The Rank calculated for the path through the preferred parent.
     */
    nce = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);
    if (!nce)
        return RPL_RANK_INFINITE;
    rank = rpl_mrhof_path_rank(ipv6, nce);

    min_hop_rank_inc = ntohs(nce->rpl->config.min_hop_rank_inc);
    max_rank_inc     = ntohs(nce->rpl->config.max_rank_inc);

    /*
     * 2. The Rank of the member of the parent set with the highest advertised
     *    Rank, rounded to the next higher integral Rank, i.e., to
     *    MinHopRankIncrease * (1 + floor(Rank/MinHopRankIncrease)).
     */
    SLIST_FOREACH(nce, &ipv6->neigh_cache, link) {
        if (!nce->rpl || !nce->rpl->path_ctl)
            continue;
        if (worst_rank >= ntohs(nce->rpl->dio.rank))
            continue;
        worst_neigh = nce;
        worst_rank  = ntohs(worst_neigh->rpl->dio.rank);
    }
    rank = MAX(rank, min_hop_rank_inc * (worst_rank / min_hop_rank_inc + 1));

    /*
     * 3. The largest calculated Rank among paths through the parent set, minus
     *    MaxRankIncrease.
     */
    worst_rank = 0;
    SLIST_FOREACH(nce, &ipv6->neigh_cache, link) {
        if (!nce->rpl || !nce->rpl->path_ctl)
            continue;
        worst_rank = MAX(worst_rank, rpl_mrhof_path_rank(ipv6, nce));
    }
    rank = MAX(rank, worst_rank - max_rank_inc);

    return rank;
}
