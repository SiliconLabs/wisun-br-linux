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
#include <systemd/sd-bus.h>
#include <netinet/in.h>
#include <errno.h>

#include "common/dbus.h"
#include "common/ws/ws_mode_switch.h"
#include "common/crypto/ws_keys.h"
#include "common/memutils.h"
#include "common/version.h"
#include "app_wsrd/app/wsrd.h"

#include "dbus.h"

int dbus_set_link_mode_switch(sd_bus_message *m, void *userdata, sd_bus_error *ret_error)
{
    struct ws_ctx *ws = userdata;
    const struct eui64 *eui64;
    struct ws_neigh *neigh;
    uint32_t phy_mode_id;
    size_t eui64_len;
    uint8_t mode;
    int ret;

    sd_bus_message_read_array(m, 'y', (const void **)&eui64, &eui64_len);
    sd_bus_message_read_basic(m, 'u', &phy_mode_id);
    sd_bus_message_read_basic(m, 'y', &mode);

    if (eui64_len == 0) {
        neigh = NULL;
    } else if (eui64_len == 8) {
        neigh = ws_neigh_get(&ws->neigh_table, eui64);
        if (!neigh)
            return sd_bus_error_set_errno(ret_error, ENODEV);
    } else {
        return sd_bus_error_set_errno(ret_error, EINVAL);
    }

    ret = ws_mode_switch_set(&ws->phy, neigh, mode, phy_mode_id);
    if (ret < 0)
        return sd_bus_error_set_errno(ret_error, -ret);
    return sd_bus_reply_method_return(m, NULL);
}

static int dbus_join_multicast_group(sd_bus_message *m, void *userdata, sd_bus_error *ret_error)
{
    struct ipv6_ctx *ipv6 = userdata;
    const struct in6_addr *addr;
    size_t len;
    int ret;

    sd_bus_message_read_array(m, 'y', (const void **)&addr, &len);
    if (len != 16  || !IN6_IS_ADDR_MULTICAST(addr))
        return sd_bus_error_set_errno(ret_error, EINVAL);

    ret = tun_addr_add_mc(&ipv6->tun, addr);
    if (ret < 0) {
        WARN("tun_addr_add_mc %s: %s", tr_ipv6(addr->s6_addr), strerror(-ret));
        return sd_bus_error_set_errno(ret_error, -ret);
    }
    return sd_bus_reply_method_return(m, NULL);
}

int dbus_leave_multicast_group(sd_bus_message *m, void *userdata, sd_bus_error *ret_error)
{
    struct ipv6_ctx *ipv6 = userdata;
    const struct in6_addr *addr;
    size_t len;
    int ret;

    sd_bus_message_read_array(m, 'y', (const void **)&addr, &len);
    if (len != 16 || !IN6_IS_ADDR_MULTICAST(addr))
        return sd_bus_error_set_errno(ret_error, EINVAL);

    ret = tun_addr_del_mc(&ipv6->tun, addr);
    if (ret < 0) {
        WARN("tun_addr_del_mc %s: %s", tr_ipv6(addr->s6_addr), strerror(-ret));
        return sd_bus_error_set_errno(ret_error, -ret);
    }
    return sd_bus_reply_method_return(m, NULL);
}

static int dbus_tx_duration_reset(sd_bus_message *m, void *userdata, sd_bus_error *ret_error)
{
    struct ws_ctx *ws = userdata;

    if (version_older_than(ws->rcp.version_api, 2, 11, 0))
        return sd_bus_error_set_errno(ret_error, ENOTSUP);
    ws->tx_duration_ms = 0;
    rcp_req_radio_tx_duration_reset(&ws->rcp);
    return sd_bus_reply_method_return(m, NULL);
}

static int dbus_get_join_state(sd_bus *bus, const char *path, const char *interface,
                               const char *property, sd_bus_message *reply,
                               void *userdata, sd_bus_error *ret_error)
{
    enum wsrd_state state = *(enum wsrd_state *)userdata;
    uint32_t join_state;

    switch (state) {
        case WSRD_STATE_DISCOVERY:
            join_state = 1;
            break;
        case WSRD_STATE_AUTHENTICATE:
            join_state = 2;
            break;
        case WSRD_STATE_CONFIGURE:
        case WSRD_STATE_RECONNECT:
            join_state = 3;
            break;
        case WSRD_STATE_RPL_PARENT:
        case WSRD_STATE_ROUTING:
            join_state = 4;
            break;
        case WSRD_STATE_OPERATIONAL:
            join_state = 5;
            break;
        case WSRD_STATE_DISCONNECTING:
            join_state = 6;
            break;
        default:
            BUG();
    }
    sd_bus_message_append_basic(reply, 'u', &join_state);
    return 0;
}

static int dbus_get_dodag_id(sd_bus *bus, const char *path, const char *interface,
                             const char *property, sd_bus_message *reply,
                             void *userdata, sd_bus_error *ret_error)
{
    struct ipv6_ctx *ipv6 = userdata;
    struct ipv6_neigh *parent;

    parent = rpl_neigh_get_parent(ipv6, RPL_PATH_CTL_PREFERRED);
    if (!parent)
        return sd_bus_error_set_errno(ret_error, EAGAIN);
    sd_bus_message_append_array(reply, 'y', &ipv6->rpl.dodag_id,
                                sizeof(ipv6->rpl.dodag_id));
    return 0;
}

static void dbus_get_parent(struct ipv6_ctx *ipv6, sd_bus_message *reply, uint8_t path_ctl)
{
    struct ipv6_neigh *parent;

    parent = rpl_neigh_get_parent(ipv6, path_ctl);
    if (!parent)
        sd_bus_message_append_array(reply, 'y', in6addr_any.s6_addr, sizeof(in6addr_any.s6_addr));
    else
        sd_bus_message_append_array(reply, 'y', parent->gua.s6_addr, sizeof(parent->gua.s6_addr));
}

// Experimental property, will be removed in the future.
// FIXME: drop once the 'Nodes' property is available.
static int dbus_get_primary_parent(sd_bus *bus, const char *path, const char *interface,
                                   const char *property, sd_bus_message *reply,
                                   void *userdata, sd_bus_error *ret_error)
{
    dbus_get_parent(userdata, reply, RPL_PATH_CTL_PREFERRED);
    return 0;
}

// Experimental property, will be removed in the future.
// FIXME: drop once the 'Nodes' property is available.
static int dbus_get_secondary_parent(sd_bus *bus, const char *path, const char *interface,
                                     const char *property, sd_bus_message *reply,
                                     void *userdata, sd_bus_error *ret_error)
{
    dbus_get_parent(userdata, reply, RPL_PATH_CTL_SECONDARY);
    return 0;
}

static int __dbus_get_gaks(struct wsrd *wsrd, sd_bus_message *reply,
                           int offset, int count)
{
    uint8_t gak[16];

    sd_bus_message_open_container(reply, 'a', "ay");
    for (int i = 0; i < count; i++) {
        ws_generate_gak(wsrd->config.ws_netname, wsrd->supp.gtks[i + offset].key, gak);
        sd_bus_message_append_array(reply, 'y', gak, sizeof(gak));
    }
    sd_bus_message_close_container(reply);
    return 0;
}

static int dbus_get_gaks(sd_bus *bus, const char *path, const char *interface,
                         const char *property, sd_bus_message *reply,
                         void *userdata, sd_bus_error *ret_error)
{
    return __dbus_get_gaks(userdata, reply, 0, WS_GTK_COUNT);
}

static int dbus_get_lgaks(sd_bus *bus, const char *path, const char *interface,
                          const char *property, sd_bus_message *reply,
                          void *userdata, sd_bus_error *ret_error)
{
    return __dbus_get_gaks(userdata, reply, WS_GTK_COUNT, WS_LGTK_COUNT);
}

static int dbus_get_hw_address(sd_bus *bus, const char *path, const char *interface,
                               const char *property, sd_bus_message *reply,
                               void *userdata, sd_bus_error *ret_error)
{
    uint8_t *hw_addr = userdata;

    sd_bus_message_append_array(reply, 'y', hw_addr, 8);
    return 0;
}

static int dbus_get_tx_duration(sd_bus *bus, const char *path, const char *interface,
                                const char *property, sd_bus_message *reply,
                                void *userdata, sd_bus_error *ret_error)
{
    struct wsrd *wsrd = userdata;

    if (version_older_than(wsrd->ws.rcp.version_api, 2, 11, 0))
        return sd_bus_error_set_errno(ret_error, ENOTSUP);
    sd_bus_message_append_basic(reply, 'u', &wsrd->ws.tx_duration_ms);
    return 0;
}

int dbus_get_duty_cycle_level(sd_bus *bus, const char *path, const char *interface,
                         const char *property, sd_bus_message *reply,
                         void *userdata, sd_bus_error *ret_error)
{
    struct wsrd *wsrd = userdata;
    int level, chan_count;

    if (version_older_than(wsrd->ws.rcp.version_api, 2, 11, 0))
        return sd_bus_error_set_errno(ret_error, ENOTSUP);
    chan_count = ws_chan_mask_count(wsrd->ws.fhss.uc_chan_mask);
    level = duty_cycle_level(&wsrd->config.duty_cycle,
                             wsrd->ws.tx_duration_ms,
                             chan_count);
    sd_bus_message_append_basic(reply, 'i', &level);
    return 0;
}

const struct sd_bus_vtable wsrd_dbus_vtable[] = {
    SD_BUS_VTABLE_START(0),
    SD_BUS_METHOD_WITH_OFFSET("SetLinkModeSwitch", "ayuy", NULL, dbus_set_link_mode_switch,  offsetof(struct wsrd, ws), 0),
    SD_BUS_METHOD_WITH_OFFSET("JoinMulticastGroup",  "ay", NULL, dbus_join_multicast_group,  offsetof(struct wsrd, ipv6), 0),
    SD_BUS_METHOD_WITH_OFFSET("LeaveMulticastGroup", "ay", NULL, dbus_leave_multicast_group, offsetof(struct wsrd, ipv6), 0),
    SD_BUS_METHOD_WITH_OFFSET("TxDurationReset",     NULL, NULL, dbus_tx_duration_reset,     offsetof(struct wsrd, ws), 0),
    SD_BUS_PROPERTY("HwAddress",     "ay",  dbus_get_hw_address,     offsetof(struct wsrd, ws.rcp.eui64), 0),
    SD_BUS_PROPERTY("RcpApiVersion", "(uuu)", dbus_get_version,      offsetof(struct wsrd, ws.rcp.version_api), 0),
    SD_BUS_PROPERTY("TxDuration",    "u",   dbus_get_tx_duration,    0, 0),
    SD_BUS_PROPERTY("DutyCycleLevel", "i",  dbus_get_duty_cycle_level, 0,                                   SD_BUS_VTABLE_PROPERTY_EMITS_CHANGE),
    SD_BUS_PROPERTY("PanId",         "q",   NULL,                    offsetof(struct wsrd, ws.pan_id),      SD_BUS_VTABLE_PROPERTY_EMITS_CHANGE),
    SD_BUS_PROPERTY("Gaks",          "aay", dbus_get_gaks,           0,                                     SD_BUS_VTABLE_PROPERTY_EMITS_CHANGE),
    SD_BUS_PROPERTY("Lgaks",         "aay", dbus_get_lgaks,          0,                                     SD_BUS_VTABLE_PROPERTY_EMITS_CHANGE),
    SD_BUS_PROPERTY("PanVersion",    "i",   NULL,                    offsetof(struct wsrd, ws.pan_version), SD_BUS_VTABLE_PROPERTY_EMITS_CHANGE),
    SD_BUS_PROPERTY("PrimaryParent", "ay",  dbus_get_primary_parent, offsetof(struct wsrd, ipv6),           SD_BUS_VTABLE_PROPERTY_EMITS_CHANGE),
    SD_BUS_PROPERTY("SecondaryParent", "ay", dbus_get_secondary_parent, offsetof(struct wsrd, ipv6),        SD_BUS_VTABLE_PROPERTY_EMITS_CHANGE),
    SD_BUS_PROPERTY("JoinState",     "u",   dbus_get_join_state,     offsetof(struct wsrd, state),          SD_BUS_VTABLE_PROPERTY_EMITS_CHANGE),
    SD_BUS_PROPERTY("DodagId",       "ay",  dbus_get_dodag_id,       offsetof(struct wsrd, ipv6),           0),
    SD_BUS_VTABLE_END,
};
