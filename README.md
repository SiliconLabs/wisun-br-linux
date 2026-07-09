[<img align="right" src="misc/wisun-logo.png" width="300" alt="Wi-SUN Logo">][wisun]

Wi-SUN Linux Border Router
==========================

The goal of this project is to implement the [Wi-SUN protocol][wisun] on Linux
devices and allow the use of Linux hosts as Border Routers for Wi-SUN networks.
For the time being, the implementation is mostly a port of Silicon Labs'
embedded stack on a Linux host. However, the ultimate goal is to replace
services currently provided by the stack with native Linux services.

[wisun]: https://wi-sun.org/

# Quick Start Guide

## Prerequisites

This project provides the `wsbrd` daemon, which is responsible for running the
Wi-SUN protocol high-level layers. It is paired with an RF device RCP (Radio
Co-Processor) handling the low-level layers and RF activities. The RCP devices
currently supported are EFR32FG12, EFR32MG12, EFR32FG25, EFR32FG28, and
EFR32ZG28.

The RCP needs to be flashed with a specific firmware to communicate with the
daemon. This firmware is provided in binary format. The [online documentation][rcp]
explains how to build RCP firmware and flash it.

The communication between the Linux host and the RCP is supported through a
serial link (UART). On Silicon Labs mainboards, this serial link is provided
over USB. The `/dev/ttyACMx` device should appear when you connect the
mainboard.

[docker]: https://github.com/SiliconLabs/wisun-br-linux-docker
[rcp]: https://docs.silabs.com/wisun/latest/wisun-network-configuration/03-wisun-linux-border-router#flashing-the-wi-sun-rcp

## Cloning wisun-br-linux

If it is not yet done, start by cloning this repository:

    git clone https://github.com/SiliconLabs/wisun-br-linux.git

## Compiling

The build requires `mbedTLS` (> 3.0), `libmnl`, and `cmake`. `libcap` and
`libsystemd` are also recommended (note that `libsystemd` can be replaced by
`elogind` if you do not want to pull `systemd`). Optionally, you can
also install Rust/Cargo.

We also encourage the use of Ninja as the `cmake` back-end.

On Debian and its derivatives, install the necessary dependencies with:

    sudo apt-get install libmnl-dev libcap-dev \
        libsystemd-dev libmbedtls-dev cmake ninja-build pkg-config lrzsz

> [!NOTE]
> MbedTLS version 3 or 4 is required. v3.6 is packaged by Debian stable since
> [version 13][trixie] (released on Aug 9th 2025). If your distribution does
> not provide a compatible package, consider building from [source][mbedtls].

[trixie]: https://www.debian.org/releases/trixie/
[mbedtls]: https://github.com/Mbed-TLS/mbedtls

To additionally compile `wsbrd_cli`:

    sudo apt-get install cargo libdbus-1-dev
    cargo fetch --manifest-path=tools/wsbrd_cli/Cargo.toml

Optionally, `wsbrd` can be compiled with support for [Silabs
CPC](#should-i-use-cpc-or-plain-uart). To install Silabs CPC library:

    git clone https://github.com/SiliconLabs/cpc_daemon.git
    cd cpc_daemon
    cmake -B build -G Ninja .
    ninja -C build
    sudo ninja -C build install
    sudo ldconfig

> [!CAUTION]
> The RCP is responsible for encrypting and decrypting IEEE 802.15.4 frames.
> MAC layer data appears in cleartext in HIF commands so integrators are
> expected to secure the serial link, for example using
> [CPC with link encpryption][cpc-sec], otherwise the system may be exposed to
> packet injection or eavesdropping. IEEE 802.15.4 encryption keys can even be
> stolen if a malicious actor intercepts the HIF command which transfers them
> to the RCP.

[cpc-sec]: https://github.com/SiliconLabs/cpc-daemon/blob/main/readme.md#encrypted-serial-link

Then, you can compile `wsbrd` with:

    cd wisun-br-linux/
    cmake -B build -G Ninja .
    ninja -C build

Finally, install the service with:

    sudo ninja -C build install

> No script for any start-up service is provided for now.

## Launching

You must provide a configuration file to the Wi-SUN border router. A commented
example is available in `/usr/local/share/doc/wsbrd/examples/wsbrd.conf`.

    cp -r /usr/local/share/doc/wsbrd/examples .
    <edit examples/wsbrd.conf>

You can copy and edit it. You will notice that you need certificates and keys to
authenticate your network's Wi-SUN nodes. The generation of these files is
described in [[Generating the Wi-SUN Public Key Infrastructure]]. For now, you
can use the certificate examples installed in
`/usr/local/share/doc/wsbrd/examples/`.

You also must provide the path of the UART representing your RCP device.

Finally, launch `wsbrd` with:

    sudo wsbrd -F examples/wsbrd.conf -u /dev/ttyACM0

`wsbrd` lists the useful options in the output of `wsbrd --help`.

# Tools

A suite of tools is provided for various tasks around `wsbrd` and its RCP. For
more detail, refer to the `README.md` present in the relevant source folder
(under [`tools/`](tools)), or the `--help` message output by the application.
Some of these are not compiled by default and require setting
`COMPILE_DEVTOOLS=ON` when configuring the project with CMake.

| Application    | Description                                                   |
|----------------|---------------------------------------------------------------|
| `wsbrd_cli`    | A simple application for querying the D-Bus interface         |
| `silabs-fwup`  | A tool for updating the RCP firmware                          |
| `wsbrd-fuzz`   | A tool for fuzzing and debugging `wsbrd`                      |
| `silabs-hwping`| A tool for testing the serial link                            |
| `wstbu`        | An implementation of the [Wi-SUN Test Bed Unit REST API][tbu] |
| [`wsrd`][wsrd] | An experimental Wi-SUN router for Linux (use `COMPILE_WSRD`)  |
| `silabs-ws-dc` | [Silicon Labs Wi-SUN Direct Connect][dc] Linux client         |
|[`silabs-ws-auth`][auth]|Wi-SUN Authenticator for key sharing between PANs      |

[tbu]: https://bitbucket.org/wisunalliance/test-bed-unit-api
[dc]: https://docs.silabs.com/wisun/latest/wisun-direct-connect
[wsrd]: app_wsrd/README.md
[auth]: tools/silabs-ws-auth/README.md

# Using `wsbrd_cli` and the D-Bus Interface

`wsbrd_cli` is a small utility to retrieve the status of the Wi-SUN network. Its
usage is described in the output of `wsbrd_cli --help`. The tool relies on the
D-Bus interface provided by `wsbrd`, which is described in `DBUS.md`.

# Generating the Wi-SUN Public Key Infrastructure

The certificate generation process is described in section 6.5.1 of the Wi-SUN
specification. It uses the standard X.509 certificate format. Some fields and
algorithms are enforced.

The process to get official certificates is described on the [Wi-SUN alliance
Web site][cert] (restricted access).

[cert]: https://wi-sun.org/cyber-security-certificates/

# Using an External DHCPv6 Server

`wsbrd` provides a built-in DHCPv6 server. However, it is still possible to use
an external DHCPv6 server. If the DHCP server runs on a remote host, you need to
launch a DHCPv6 relay.

`wsbrd` has been tested with ISC DHCP and dnsmasq. Both projects provide DHCP
server and DHCP relay implementations.

The server address must be specified in `wsbrd.conf`. To run the server
locally, use the loopback address:

    dhcp_server = ::1

When running the server locally, the DHCP server needs a network interface to
run. You can launch the server just after `wsbrd` (you have to ensure the DHCP
service is started before Wi-SUN nodes connect, but they will not connect before
at least several dozen seconds) or [create the interface before launching
`wsbrd`](#running-wsbrd-without-root-privilege).

If the address is not loopback, `wsbrd` will start a DHCP Relay Agent and
forward the DHCP packets to the server.

### Using `dnsmasq`

Because of [this issue][dnsmasq], `dnsmasq` is supported from the version 2.87.

[dnsmasq]: https://www.mail-archive.com/dnsmasq-discuss@lists.thekelleys.org.uk/msg16394.html

`dnsmasq` does not need any specific options. A classical invocation can be
used. We suggest increasing the lease time (`336h`) and disabling DNS server
(`-p 0`):

    sudo dnsmasq -d -C /dev/null -p 0 -i tun0 --dhcp-range 2001:db8::,2001:db8::ffff,64,336h

## Using `isc-dhcp`

Note that ISC DHCP needs to be patched to comply with Wi-SUN specification (for
relay and server). We provide the needed patches in `misc/`.

`isc-dhcpd` will not start if the lease file does not exist:

    sudo mkdir -p /var/lib/dhcpd/
    sudo touch /var/lib/dhcpd/dhcpd.leases

We provide a sample configuration file for isc-dhcp. See `examples/dhcpd.conf`
for details:

    sudo dhcpd -6 --no-pid -lf /var/lib/dhcpd/dhcpd.leases -cf examples/dhcpd.conf tun0

# Running `wsbrd` Without Root Privilege

The recommended method to run `wsbrd` is to start it as root, let it initialize
necessary resources as root, and then switch to a less privileged user using
the `user` and `group` parameters, following the principle of least privilege.
If for some reason this method is not desired, the following steps should
enable running `wsbrd` without being the root user.

To run `wsbrd` without root permissions, first ensure you have permission to
access the UART device (you will have to logout/login after this command):

    sudo usermod -aG dialout YOUR_USER

Then, `wsbrd` needs some permissions to a initialize network resources
(sockets, virtual interface, addresses...). The following Linux
[capabilities][capabilities] are required:

  - `CAP_NET_ADMIN`: Create TUN interface, manage addresses, routes and
    neighbor proxy entries.
  - `CAP_NET_BIND_SERVICE`: Open sockets on privileged ports (DHCPv6).
  - `CAP_NET_RAW`: Join multicast groups, open ICMPv6 socket for RPL.
  - `CAP_SYS_ADMIN`: Load eBPF program for traffic classification.

They can be assigned to the `wsbrd` binary using:

    sudo setcap cap_net_admin,cap_net_bind_service,cap_net_raw,cap_sys_admin=+ep $(which wsbrd)

[capabilities]: https://man7.org/linux/man-pages/man7/capabilities.7.html

Note that this is comparable to making wsbrd a "setuid" binary, but with
selected permissions. You can now run `wsbrd` without root privileges.

While giving those permissions will enable `wsbrd` to create its own network
interface, you can also choose to configure it manually. This process can be
useful to set up unusual configurations, or if you need to access tun interface
before `wsbrd` is launched. Note that `wsbrd` will still need the
aforementioned privileges to function whether you manually configure its
network interface or not.

First, create the network interface to give your user the permission to use
it:

    sudo ip tuntap add mode tun tun0 user YOUR_USER multi_queue

The MTU must be set to 1280 bytes to comply with 802.15.4g:

    sudo ip link set dev tun0 mtu 1280

Silicon Labs suggests reducing the queue size of the interface to avoid huge
latencies:

    sudo ip link set dev tun0 txqueuelen 10

The Wi-SUN interface cannot be configured through SLAAC, so do not pollute your
network with unnecessary Router Solicitations:

    sudo sysctl net.ipv6.conf.tun0.accept_ra=0

Wi-SUN needs a link-address matching the EUI64 of the node. Therefore, Linux
should not generate any link-local address by itself.

    sudo sysctl net.ipv6.conf.tun0.addr_gen_mode=1

Then, `wsbrd` can automatically set up the IP addresses (Global and Link-Local)
of the interface. However, to run without root privileges, you have to do it
yourself.

Disable the `tun_autoconf` parameter in `wsbrd`'s configuration. Then add IP
addresses:

    sudo ip addr add dev tun0 fe80::200:5eef:1000:1/64
    sudo ip addr add dev tun0 2001:db8::200:5eef:1000:1/64

The 64 least significant bits of these addresses must match with the EUI-64 of
the RCP (you can check logs of `wsbrd` to find it).

The network mask of the GUA must match with the `ipv6_prefix` parameter.

Finally, bring up the interface:

    sudo ip link set dev tun0 up

Finally, you can run `wsbrd`.

# Using IPv6 Transparent Proxy

Transparent IPv6 proxy provides IPv6 connectivity to the Wi-SUN
network without changing configuration of existing IPv6 infrastructure.
Once enabled:
   - The Wi-SUN nodes will appear as classical hosts on the network.
   - The other hosts on the network will be able to reach them.
   - The Wi-SUN nodes will be able to reach the Internet through the gateway of
     the host.
   - If the upstream gateway provides global addresses and there is no firewall
     on the way (which is uncommon), hosts on the Internet can reach the Wi-SUN
     nodes.

To enable this feature:
   - The `neighbor_proxy` parameter must be set to the name of the upstream
     network interface.
   - The `ipv6_prefix` parameter must be set to the same prefix as the hosting
     network.
   - IPv6 forward must be enabled on the host (with `sysctl
     net.ipv6.conf.all.forwarding=1`). Note that [enabling forwarding per
     interface does not work][ip-fwd].


Under the hood, when `neighbor_proxy` is in use:
   - NDP proxy (`/proc/sys/net/ipv6/conf/*/proxy_ndp`) is enabled.
   - Wi-SUN nodes are automatically added to the neighbor proxy list (user can
     dump them with `ip -6 neigh show proxy`).
   - IPv6 routes are automatically added for the Wi-SUN nodes (user can dump
     them with `ip -6 route show`).
   - The delay before answering multicast neighbor solicitations
     (`/proc/sys/net/ipv6/neigh/*/proxy_delay`) is set to 0.


[ip-fwd]: https://docs.kernel.org/networking/ip-sysctl.html#proc-sys-net-ipv6-variables

# Bugs and Limitations

## I See "congestion detected: frame spent X sec in RCP" Warnings

`wsbrd` generates warnings when frames spend an unusually long time in the RCP.
These warnings appear in the logs as:

    congestion detected: frame spent 5 sec in RCP

**This may not be critical and is most likely indicative of a busy radio
environment.**

These delays typically occur due to radio congestion in busy networks. When
many devices are transmitting simultaneously and hear each other, the RCP may
need to retransmit frames multiple times due to interference or channel
conflicts before successful transmission. This increases the time frames spend
in the RCP and can trigger the warning. This is an expected behavior in dense
Wi-SUN deployments.

If you experience frequent warnings or performance issues, this may indicate
excessive application traffic or misconfigured network parameters relative to
your network topology. Please verify that the `size` parameter in `wsbrd.conf`
and the connection parameters on the FFN/LFN side are appropriately configured
to match your network environment.

## Should I Use CPC or Plain UART?

CPC protocol relies on an external service (CPCd). Therefore, plain UART allows
an easier integration for simple setups. However, CPC offers some features:

  - Support for SPI bus.
  - Support for encrypted link with the RCP.
  - Support for Dynamic MultiProtocol (DMP). Thus, CPCd can share the RCP
    between several network stacks (that is, Bluetooth, Zigbee, OpenThread, and
    Wi-SUN)

## I Cannot Connect FAN 1.0 devices

Wi-SUN FAN 1.1 is putting an emphasis on Low Function Nodes (LFNs).
Unfortunately, the way the standard was written does not allow to safely mix
FAN 1.0 devices with LFNs. The default configuration provided allows LFNs but
refuses FAN 1.0 routers. Users need to explicitly set `enable_ffn10 = yes` in
their configuration in order to connect legacy devices.

## I get `error inflating zlib stream; class=Zlib (5)` During Compilation

The last update of GitHub seems incompatible with the git version bundled with
Rust 1.45. The issue and the workaround are described [here][zlib-issue] and
the root cause is solved [here][zlib-solve].

Before launching `cmake`, you can run:

   export CARGO_NET_GIT_FETCH_WITH_CLI=true

[zlib-issue]: https://github.com/rust-lang/cargo/issues/10303
[zlib-solve]: https://github.com/libgit2/libgit2/pull/5740

## I Cannot Connect to DBus Interface

First, check you have followed the installation process. Especially, check you
have run `ninja install`.

There are several DBus instances on your system:
  - One system instance
  - An instance for each user

By default, `wsbrd` tries to use the `user` instance and falls back to `system`
instance.

The DBus session used is shown in the first lines of the log output:

    Successfully registered to system DBus

Then, use `busctl --system` or `busctl --user` accordingly.

Note that if you use `sudo` to launch `wsbrd` as root user, it will use the
`system` instance.

You can enforce the session used with an environment variable
`DBUS_STARTER_BUS_TYPE=system` or `DBUS_STARTER_BUS_TYPE=user`. If you use
`sudo`, you must define this variable inside the `sudo` environment:

    sudo env DBUS_STARTER_BUS_TYPE=system wsbrd ...

## LFNs and the D-Bus interface

Low function nodes (LFN) that are connected directly to the border router do
not appear as having parent when querrying the D-Bus `Nodes` API. This is due
to them being routed differently, and will be fixed in an future version. Tools
like `wsbrd_cli` and the web GUI that rely on this D-Bus API are affected by
this limitation.

## I Cannot Communicate With My Nodes Right After a Restart

Upon restart, `wsbrd` restores its IPv6 neighbor cache and its RPL routes from
storage. However, it has lost its neighbors' frequency hopping timing
information. Therefore, right after a restart, downstream traffic is not
possible. These frequency hopping timing information will be restored once
`wsbrd` receives a PAN Configuration or a Data frame from each neighbor. From
there, downstream traffic within the network will resume. Note that to be able
to send Data Frames upward, `wsbrd`'s neighbors must have updated `wsbrd`'s
frequency hopping timing information as well. Without this, upstream traffic
will not be possible either.

Finally, it is important to know that communication with neighboring LFN devices
cannot be resumed the same way after a restart. LFN devices expect to receive an
LFN Time Sync (LTS) Frame every so often depending on your network parameters.
After a restart, since `wsbrd` does not have the necessary frequency hopping
timing information to send such frames, LFN devices will consider that their
parent is not present anymore and perform a full join procedure.

## Connection Stuck In Join State 4: No RPL/DHCP Response

Packets received by the RCP are submitted to the Linux kernel through a TUN
interface. RPL, DHCP and some other packets are processed using sockets, so
they must not be blocked by the kernel firewall. Here is a list of packets
types that need to be allowed:

| Protocol      | Packet          | Allow on TUN | Allow on backhaul
|---------------|-----------------|--------------|------------------
| RPL           | ICMPv6 Type=155 | required     |
| DHCPv6 Client | UDP Port=546    | required     |
| DHCPv6 Server | UDP Port=547    | required     | if using external DHCPv6 server
| RADIUS        | UDP Port=1812   |              | if using external RADIUS server
| EAPoL Relay   | UDP Port=10253  | required     |

## I Cannot Communicate Between Wi-SUN and the Backhaul

Make sure that IPv6 forwarding is enabled:

    sudo sysctl net.ipv6.conf.all.forwarding=1

If forwarding still does not work, consider checking the `ip6tables`
configuration. If Docker is installed, it will by default add [a rule which
prevents packet forwarding][docker-fwd].

[docker-fwd]: https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-on-a-router

## I Do Not See Intermediate Hops Using `traceroute`

Wi-SUN routing works using [IPv6-in-IPv6 tunnels][tunnel]. This means that
from the perspective of tools like `traceroute`, traffic from the border router
to *any* Wi-SUN node is seen as a single IPv6 hop, even though there may have
been more intermediate hops handled by the tunnel.

The sequence of Wi-SUN nodes traversed for routing from the border router can
be reconstructed using the D-Bus property [`RoutingGraph`][graph]. Note that
this approach does not generate any traffic contrary to `traceroute`.

[tunnel]: https://datatracker.ietf.org/doc/html/rfc2473
[graph]:  /DBUS.md#routinggraph-aaybaay

## I Have Issues when Trying to Send UDP Data

Path MTU Discovery works as expected on the Wi-SUN network. The Border Router
replies with `ICMPv6/Packet Too Big` if necessary. (Remember that in IPv6,
routers cannot fragment packets, therefore the sender is responsible for the
size of the packet). Direct neighbors of the Border Router can receive frames up
to 1504 bytes, while the other nodes can receive frames up to 1280 bytes.

If you try to send a UDP frame larger than the MTU, there are two
options:

  - The packet has been sent with `IPV6_DONTFRAG`, and the operating system will
    return an error.
  - The packet is not marked with `IPV6_DONTFRAG`, and the operating system will
    fragment the packet.

On the receiver, the buffer must be large enough (up to 64 kB) to handle the
fragmented packet. This feature is sometimes limited on embedded devices.
[IPv6][rfc8200-5] requires at least 1500 bytes available during reception, and
warns on sending more:

> A node must be able to accept a fragmented packet that, after reassembly, is
> as large as 1500 octets.  A node is permitted to accept fragmented packets
> that reassemble to more than 1500 octets. An upper-layer protocol or
> application that depends on IPv6 fragmentation to send packets larger than
> the MTU of a path should not send packets larger than 1500 octets unless it
> has assurance that the destination is capable of reassembling packets of that
> larger size.

Typically, on Silicon Labs nodes, the default fragmentation buffer size is 1504
bytes. Therefore, if you send a buffer greater than 1504 bytes (including IP
and MAC headers), the packet will be silently dropped.

As another consequence, the commonly used tool `nc` cannot be used to stress
Wi-SUN networks with a continuous data stream, as `nc` sends 16 kB-long UDP
when fed an endless source such as `/dev/urandom`. There is no option to reduce
frame size (or to enable `IPV6_DONTFRAG`).

Therefore, sending UDP packets with `IPV6_DONTFRAG` is recommended. Use
`IPV6_PATHMTU` and `IPV6_RECVPATHMTU` to determine the optimal packet size.
Read [RFC 8900][rfc8900] for more insights on the question.

[rfc8200-5]: https://www.rfc-editor.org/rfc/rfc8200.html#section-5
[rfc8900]: https://www.rfc-editor.org/rfc/rfc8900.html

## What are the required options for MBedTLS?

`MbedTLS` is highly customizable. The default configuration provided with the
source is sane.

If you want a stripped-down version, you can configure it with the configuration
file provided in `examples/mbedtls-config.h`:

    CFLAGS="-I$FULL_PATH_TO_WSBRD_SRC/examples -DMBEDTLS_CONFIG_FILE='<mbedtls-config.h>'" cmake -G Ninja .

> This configuration file has been written for `mbedtls` 3.0. Adapt it if
> necessary.

<br clear="right"/><!-- Right align the Wi-SUN Logo -->
