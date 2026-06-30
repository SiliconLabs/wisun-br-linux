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
#ifndef WSRD_WS_H
#define WSRD_WS_H

struct ws_frame_ctx;
struct timer_group;
struct timer_entry;
struct ws_neigh;
struct trickle;
struct ws_ctx;
struct ws_cnf;
struct ws_ind;
struct wsrd;

void ws_sync_fhss_bc(struct wsrd *wsrd, const struct ws_neigh *ws_neigh);
void ws_start_lfn_bc(struct wsrd *wsrd);
void ws_stop_lfn_bc(struct wsrd *wsrd);

void ws_on_recv_ind(struct ws_ctx *ws, struct ws_ind *ind);
void ws_on_recv_cnf(struct ws_ctx *ws, struct ws_cnf *cnf);

void ws_on_pan_selection_timer_timeout(struct timer_group *group, struct timer_entry *timer);
void ws_on_pas_interval_done(struct trickle *tkl, struct timer_group *group);
void ws_on_send_pas(struct trickle *tkl, struct timer_group *group);
void ws_on_send_pa(struct trickle *tkl, struct timer_group *group);
void ws_on_send_pcs(struct trickle *tkl, struct timer_group *group);
void ws_on_send_pc(struct trickle *tkl, struct timer_group *group);
void ws_on_send_lts(struct timer_group *group,  struct timer_entry *timer);
void ws_on_send_dis(struct rfc8415_txalg *txalg);

void ws_set_pan_id(struct wsrd *wsrd, uint16_t pan_id);
void ws_set_pan_version(struct wsrd *wsrd, int pan_version);

void ws_on_pan_timeout(struct timer_group *group, struct timer_entry *timer);
void ws_pan_timeout_update(struct wsrd *wsrd);

void ws_check_gtkhash(struct wsrd *wsrd);

void ws_fhss_uc_use_rand_fixed_chan(struct wsrd *wsrd);
void ws_fhss_uc_use_default(struct wsrd *wsrd);

#endif
