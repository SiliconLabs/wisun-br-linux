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
#include <netinet/in.h>
#include <linux/if_tun.h>
#include <linux/bpf.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <syscall.h>
#include <fcntl.h>
#include <errno.h>
#include <ifaddrs.h>
#include <limits.h>
#include <stdio.h>
#include <unistd.h>

#include "common/log.h"
#include "common/memutils.h"
#include "common/netinet_in_extra.h"

#include "tun.h"

static int bpf(int cmd, union bpf_attr *attr, unsigned int attr_len)
{
    return syscall(SYS_bpf, cmd, attr, attr_len);
}

static int bpf_prog_load(enum bpf_prog_type prog_type,
                         const struct bpf_insn *prog, uint32_t prog_len,
                         const char *license)
{
    union bpf_attr attr = {
        .prog_type = prog_type,
        .insn_cnt  = prog_len,
        .insns     = (uintptr_t)prog,
        .license   = (uintptr_t)license,
    };

    return bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
}

static void tun_set_steering(struct tun_ctx *tun)
{
    /*
     * This eBPF program maps directly the buffer priority to the queue index.
     * Priorities greater than the queue count n are wrapped modulo n.
     *
     * uint32_t select_queue(struct __skb_buff *skb)
     * {
     *     return skb->priority;
     * }
     */
    struct bpf_insn prog[] = {
        // r0 = skb->priority;
        { .code = BPF_LDX | BPF_W | BPF_MEM,
          .dst_reg = BPF_REG_0, .src_reg = BPF_REG_1,
          .off = offsetof(struct __sk_buff, priority) },
        // return r0;
        { .code = BPF_JMP | BPF_EXIT },
    };
    int prog_fd, ret;

    prog_fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER,
                            prog, ARRAY_SIZE(prog), "MSLA");
    FATAL_ON(prog_fd < 0, 1, "bpf_prog_load: %m");

    ret = ioctl(tun->fd[0], TUNSETSTEERINGEBPF, &prog_fd);
    FATAL_ON(ret < 0, 1, "ioctl TUNSETSTEERINGEBPF: %m");
}

// ip tuntap add dev [tun->ifname] mode tun [multiq ? multi_queue]
static void tun_open(struct tun_ctx *tun, bool multiq)
{
    struct ifreq ifr = { };
    int ret;

    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (multiq)
        ifr.ifr_flags |= IFF_MULTI_QUEUE;
    strcpy(ifr.ifr_name, tun->ifname);

    for (int i = 0; i < (multiq ? ARRAY_SIZE(tun->fd) : 1); i++) {
        tun->fd[i] = open("/dev/net/tun", O_RDWR);
        FATAL_ON(tun->fd[i] < 0, 2, "open /dev/net/tun: %m");

        ret = ioctl(tun->fd[i], TUNSETIFF, &ifr);
        FATAL_ON(ret < 0, 2, "ioctl TUNSETIFF: %m");
    }

    strcpy(tun->ifname, ifr.ifr_name);
    tun->ifindex = if_nametoindex(tun->ifname);
    FATAL_ON(!tun->ifindex, 2, "if_nametoindex %s: %m", tun->ifname);

    if (multiq)
        tun_set_steering(tun);
}

static int tun_addr_get(struct tun_ctx *tun, struct in6_addr *addr,
                        bool accept_uc_global, bool accept_linklocal)
{
    struct sockaddr_in6 *sockaddr;
    struct ifaddrs *ifas, *ifa;
    int ret;

    ret = getifaddrs(&ifas);
    if (ret < 0)
        return -errno;

    for (ifa = ifas; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr)
            continue;
        if (ifa->ifa_addr->sa_family != AF_INET6)
            continue;
        if (strcmp(ifa->ifa_name, tun->ifname))
            continue;
        sockaddr = (struct sockaddr_in6 *)ifa->ifa_addr;
        if ((!accept_linklocal && IN6_IS_ADDR_LINKLOCAL(sockaddr->sin6_addr.s6_addr)) ||
            (!accept_uc_global && IN6_IS_ADDR_UC_GLOBAL(sockaddr->sin6_addr.s6_addr)))
            continue;
        *addr = sockaddr->sin6_addr;
        freeifaddrs(ifas);
        return 0;
    }

    freeifaddrs(ifas);
    return -EADDRNOTAVAIL;
}

int tun_addr_get_linklocal(struct tun_ctx *tun, struct in6_addr *addr)
{
    return tun_addr_get(tun, addr, false, true);
}

int tun_addr_get_uc_global(struct tun_ctx *tun, struct in6_addr *addr)
{
    return tun_addr_get(tun, addr, true, false);
}

static int tun_addr_set_mc(struct tun_ctx *tun, const struct in6_addr *addr, int opt)
{
    struct ipv6_mreq mreq = {
        .ipv6mr_multiaddr = *addr,
        .ipv6mr_interface = tun->ifindex,
    };
    int ret;

    ret = setsockopt(tun->mc_sockfd, SOL_IPV6, opt, &mreq, sizeof(mreq));
    return ret < 0 ? -errno : 0;
}

int tun_addr_add_mc(struct tun_ctx *tun, const struct in6_addr *addr)
{
    return tun_addr_set_mc(tun, addr, IPV6_JOIN_GROUP);
}

int tun_addr_del_mc(struct tun_ctx *tun, const struct in6_addr *addr)
{
    return tun_addr_set_mc(tun, addr, IPV6_LEAVE_GROUP);
}

// sysctl [dir]/[ifname]/key=[val]
void tun_sysctl_set(const char *dir, const char *ifname,
                    const char *key, const char *val)
{
    const int val_len = strlen(val);
    char path[PATH_MAX];
    char val_cur[16];
    ssize_t ret;
    int fd;

    snprintf(path, sizeof(path), "%s/%s/%s", dir, ifname, key);
    BUG_ON(val_len >= sizeof(val_cur));

    fd = open(path, O_RDONLY);
    FATAL_ON(fd < 0, 2, "open %s: %m", path);
    ret = read(fd, val_cur, sizeof(val_cur) - 1);
    FATAL_ON(ret < 0, 2, "read %s: %m", path);
    val_cur[ret] = '\0';
    close(fd);

    if (!strcmp(val, val_cur))
        return;

    fd = open(path, O_WRONLY);
    FATAL_ON(fd < 0, 2, "open %s: %m", path);
    ret = write(fd, val, val_len);
    FATAL_ON(ret != val_len, 2, "write %s %s: %m", path, val);
    close(fd);
}

void tun_init(struct tun_ctx *tun, int flags)
{
    tun_open(tun, flags & TUN_MULTIQ);
    tun_impl_init(tun);

    if (flags & TUN_AUTOCONF)
        tun_link_init(tun);
    else
        tun_link_check(tun);

    tun->mc_sockfd = socket(AF_INET6, SOCK_RAW, IPPROTO_IPV6);
    FATAL_ON(tun->mc_sockfd < 0, 2, "socket AF_INET6 SOCK_RAW IPPROTO_IPV6: %m");
}
