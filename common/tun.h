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
#ifndef TUN_H
#define TUN_H

#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>

struct nlmsghdr;
struct in6_addr;

struct tun_ctx {
    char ifname[IF_NAMESIZE];
    int  ifindex;
    int  fd[2];
    int  mc_sockfd;

    void *nlsock;
    struct nlmsghdr *nlbuf;
    unsigned int nlseq;
};

#define TUN_AUTOCONF 0x01
#define TUN_MULTIQ   0x02 // Open a multiple queues tun->fd[i]

// ip tuntap add dev [tun->ifname] mode tun [(flags & TUN_MULTIQ) ? multi_queue]
// if (flags & TUN_AUTOCONF)
//     ip link set dev [tun->ifname] mtu 1280 txqueuelen 10 addrgenmode none
//     ip link set dev [tun->ifname] up
void tun_init(struct tun_ctx *tun, int flags);

// ip addr add dev [tun->ifname] [addr]/[prefix_len]
void tun_addr_add(struct tun_ctx *tun, const struct in6_addr *addr, uint8_t prefix_len);
// ip addr del dev [tun->ifname] [addr]/[prefix_len]
void tun_addr_del(struct tun_ctx *tun, const struct in6_addr *addr, uint8_t prefix_len);

// ip -6 addr show dev [tun->ifname] scope link
int tun_addr_get_linklocal(struct tun_ctx *tun, struct in6_addr *addr);
// ip -6 addr show dev [tun->ifname] scope global
int tun_addr_get_uc_global(struct tun_ctx *tun, struct in6_addr *addr);

int tun_addr_add_mc(struct tun_ctx *tun, const struct in6_addr *addr);
int tun_addr_del_mc(struct tun_ctx *tun, const struct in6_addr *addr);

// ip -6 route add dev [tun->ifname] [addr]
void tun_route_add(struct tun_ctx *tun, const struct in6_addr *addr);
// ip -6 route del dev [tun->ifname] [addr]
void tun_route_del(struct tun_ctx *tun, const struct in6_addr *addr);

// ip neigh add proxy [addr] dev [ifname]
void tun_neigh_add_proxy(struct tun_ctx *tun, const struct in6_addr *addr, int ifindex);
// ip neigh del proxy [addr] dev [ifname]
void tun_neigh_del_proxy(struct tun_ctx *tun, const struct in6_addr *addr, int ifindex);

// sysctl [dir]/[ifname]/key=[val]
void tun_sysctl_set(const char *dir, const char *ifname,
                    const char *key, const char *val);

// tc qdisc add dev [tun->ifname] clsact
void tun_qdisc_add(struct tun_ctx *tun);

// tc filter add dev [tun->ifname] egress protocol ipv6 flower
//               ip_proto udp dst_port [dst_port]
//               action skbedit priority [prio]
void tun_filter_add_udp(struct tun_ctx *tun, uint32_t prio, uint16_t dst_port);
// tc filter add dev [tun->ifname] egress protocol ipv6 flower
//               ip_proto icmpv6 type [type] code [code]
//               action skbedit priority [prio]
void tun_filter_add_icmp6(struct tun_ctx *tun, uint32_t prio, uint8_t type, uint8_t code);

// Internal APIs
void tun_impl_init(struct tun_ctx *tun);
void tun_link_init(struct tun_ctx *tun);
void tun_link_check(struct tun_ctx *tun);

#endif
