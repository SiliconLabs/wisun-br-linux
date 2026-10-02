#
# SPDX-License-Identifier: LicenseRef-MSLA
# Copyright (c) 2024 Silicon Laboratories Inc. (www.silabs.com)
#
# The licensor of this software is Silicon Laboratories Inc. Your use of this
# software is governed by the terms of the Silicon Labs Master Software License
# Agreement (MSLA) available at [1].  This software is distributed to you in
# Object Code format and/or Source Code format and is governed by the sections
# of the MSLA applicable to Object Code, Source Code and Modified Open Source
# Code. By using this software, you agree to the terms of the MSLA.
#
# [1]: https://www.silabs.com/about-us/legal/master-software-license-agreement
#
cmake_minimum_required(VERSION  3.16.3)
project(wsbrd LANGUAGES C)
set(COMPILE_WSRD     OFF CACHE BOOL "Compile the experimental Wi-SUN Linux Router implementation")
set(COMPILE_DEVTOOLS OFF CACHE BOOL "Keep unset if you don't consider to develop new features")
set(COMPILE_DEMOS    OFF CACHE BOOL "Keep unset if you don't consider to develop new features")
set(SISDK_PATH "" CACHE STRING "Path to the Simplicity SDK, used to compile the simulation stubs")
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(GNUInstallDirs)

include(CheckCCompilerFlag)
check_c_compiler_flag(-Wall                  CC_HAVE_WALL)
check_c_compiler_flag(-Wno-format-zero-length CC_HAVE_WNO_FORMAT_ZERO_LENGTH)
check_c_compiler_flag(-Wno-stringop-overread CC_HAVE_WNO_STRINGOP_OVERREAD)
check_c_compiler_flag(-Wno-stringop-overflow CC_HAVE_WNO_STRINGOP_OVERFLOW)
check_c_compiler_flag(-Wno-format-truncation CC_HAVE_WNO_FORMAT_TRUNCATION)
check_c_compiler_flag(-funwind-tables        CC_HAVE_UNWIND_TABLES)
check_c_compiler_flag(-rdynamic              CC_HAVE_RDYNAMIC)

include(CheckIncludeFile)
check_include_file(sl_cpc.h LIBCPC_FOUND)
# Depending of the distribution backtrace.h may be packaged with gcc. Else,
# the libbacktrace project provides a fully compatible library.
check_include_file(backtrace.h BACKTRACE_FOUND)

check_include_file(sys/queue.h SYSQUEUE_FOUND)
if(NOT SYSQUEUE_FOUND)
    message(FATAL_ERROR "wsbrd needs sys/queue.h")
endif()

include(CheckSymbolExists)
set(CMAKE_REQUIRED_LIBRARIES ${CMAKE_DL_LIBS})
set(CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)
check_symbol_exists(dladdr dlfcn.h LIBDL_FOUND)
unset(CMAKE_REQUIRED_DEFINITIONS)
unset(CMAKE_REQUIRED_LIBRARIES)

check_symbol_exists(strlcpy string.h STRLCPY_FOUND)
if(STRLCPY_FOUND)
    add_compile_definitions(HAVE_STRLCPY)
endif()

find_package(Rust 1.38)
find_package(Cargo 1.38)

# HACK: Parse .slconf comments to retrieve package path
include(FindPackageHandleStandardArgs)
macro(slt_find_pkg SLCONF PKG_NAME)
    unset(${PKG_NAME}_DIR)
    if(EXISTS ${SLCONF})
        file(STRINGS ${SLCONF} LINE REGEX ${PKG_NAME}/)
        string(REGEX REPLACE [[ *"(.*)",.*]] \\1 ${PKG_NAME}_DIR "${LINE}")
    endif()
    find_package_handle_standard_args(${PKG_NAME}
        REQUIRED_VARS ${PKG_NAME}_DIR
    )
endmacro()

find_package(ns3 QUIET)
mark_as_advanced(ns3_DIR)
if(ns3_FOUND)
    enable_language(CXX)
    # The wsbrd simulation library only works with a ns-3 fork private to
    # Silicon Labs. See tools/simulation/README.md.
    include(CheckIncludeFileCXX)
    get_target_property(NS3_INCLUDE_DIRECTORIES ns3::libcore INTERFACE_INCLUDE_DIRECTORIES)
    set(CMAKE_REQUIRED_INCLUDES ${NS3_INCLUDE_DIRECTORIES})
    set(CMAKE_REQUIRED_QUIET ON)
    unset(ns3_FOUND)
    check_include_file_cxx(ns3/sl-wisun-linux.hpp ns3_FOUND)
    unset(CMAKE_REQUIRED_QUIET)
    unset(CMAKE_REQUIRED_INCLUDES)
endif()
if(ns3_FOUND AND COMPILE_DEVTOOLS)
    message(STATUS "Checking for simulation dependencies")
    slt_find_pkg(${CMAKE_CURRENT_LIST_DIR}/tools/simulation/conan.slconf wisun)
    slt_find_pkg(${CMAKE_CURRENT_LIST_DIR}/tools/simulation/conan.slconf wisun_internal)
    slt_find_pkg(${CMAKE_CURRENT_LIST_DIR}/tools/simulation/conan.slconf platform_core)
    if(wisun_FOUND AND wisun_internal_FOUND AND platform_core_FOUND)
        message(STATUS "Checking for simulation dependencies - Success")
    else()
        message(STATUS "Checking for simulation dependencies - Missing")
        message(STATUS "    Download them with 'conan install tools/simulation' and re-run CMake.")
        set(ns3_FOUND OFF)
    endif()
endif()

set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads)

find_package(MbedTLS REQUIRED)
if(MbedTLS_VERSION VERSION_LESS 3.6 OR
   MbedTLS_VERSION VERSION_GREATER_EQUAL 5)
   message(FATAL_ERROR "Unsupported MbedTLS ${MbedTLS_VERSION}")
endif()

# Check if MbedTLS has been compiled with -fPIC
set(CMAKE_REQUIRED_LIBRARIES MbedTLS::mbedtls)
set(CMAKE_REQUIRED_LINK_OPTIONS ${CMAKE_SHARED_LIBRARY_CREATE_C_FLAGS})
set(CMAKE_REQUIRED_QUIET True)
check_symbol_exists(mbedtls_ssl_session_init mbedtls/ssl.h MBEDTLS_COMPILED_WITH_PIC)
unset(CMAKE_REQUIRED_QUIET)
unset(CMAKE_REQUIRED_LINK_OPTIONS)
unset(CMAKE_REQUIRED_LIBRARIES)
if(MBEDTLS_COMPILED_WITH_PIC)
    set_target_properties(MbedTLS::mbedtls PROPERTIES POSITION_INDEPENDENT_CODE True)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBCAP               IMPORTED_TARGET libcap>=2.29)
pkg_check_modules(LIBSYSTEMD           IMPORTED_TARGET libsystemd)
pkg_check_modules(LIBNL_ROUTE          IMPORTED_TARGET libnl-route-3.0)
pkg_check_modules(LIBMNL               IMPORTED_TARGET libmnl)
pkg_check_modules(LIBMOSQUITTO         IMPORTED_TARGET libmosquitto)

if(NOT LIBMNL_FOUND AND NOT LIBNL_ROUTE_FOUND)
    message(FATAL_ERROR "This project requires libmnl.")
endif()
if(LIBMNL_FOUND)
    set(TUN_IMPL_C common/tun_libmnl.c)
    set(TUN_IMPL_LIB PkgConfig::LIBMNL)
else()
    message(WARNING "This project is migrating to libmnl, libnl support will "
                    "be removed in the near future.")
    set(TUN_IMPL_C common/tun_libnl.c)
    set(TUN_IMPL_LIB PkgConfig::LIBNL_ROUTE)
endif()

add_compile_definitions(_GNU_SOURCE)
add_compile_definitions(_DEFAULT_SOURCE)

# Greatly improve warning messages. There is no reason to not enable that.
if(CC_HAVE_WALL)
    add_compile_options(-Wall)
endif()

# ... but it generate two irrelevant warnings
if(CC_HAVE_WNO_FORMAT_ZERO_LENGTH)
    add_compile_options(-Wno-format-zero-length)
endif()
if(CC_HAVE_WNO_STRINGOP_OVERREAD)
    add_compile_options(-Wno-stringop-overread)
endif()
if(CC_HAVE_WNO_STRINGOP_OVERFLOW)
    add_compile_options(-Wno-stringop-overflow)
endif()
if(CC_HAVE_WNO_FORMAT_TRUNCATION)
    add_compile_options(-Wno-format-truncation)
endif()

# In come case, backtraces are not available without that flags. Increase size
# of the  binary file, but can be stripped.
if(CC_HAVE_UNWIND_TABLES)
    add_compile_options(-funwind-tables)
endif()

# -rdynamic improves backtraces when debugs symbols are not available. Slightly
# increase size of the binary file (can be stripped?).
if(CC_HAVE_RDYNAMIC AND LIBDL_FOUND)
    add_link_options(-rdynamic)
endif()

add_custom_target(check_git
    ALL
    BYPRODUCTS version.c
    COMMENT "Checking the git repository for changes..."
    COMMAND ${CMAKE_CURRENT_LIST_DIR}/version.sh ${CMAKE_CURRENT_LIST_DIR} version.c)

add_library(libwsbrd STATIC
    version.c
    app_wsbrd/app/wsbrd.c
    app_wsbrd/app/wsbr_cfg.c
    app_wsbrd/app/wsbr_mac.c
    app_wsbrd/app/wsbr_pcapng.c
    app_wsbrd/app/tun.c
    app_wsbrd/app/commandline.c
    app_wsbrd/app/commandline_values.c
    common/authenticator/authenticator.c
    common/authenticator/authenticator_key.c
    common/authenticator/authenticator_eap.c
    common/authenticator/authenticator_radius.c
    common/authenticator/authenticator_storage.c
    common/crypto/ieee80211.c
    common/crypto/nist_kw.c
    common/crypto/tls.c
    common/crypto/ws_keys.c
    common/ipv6/ipv6_addr.c
    common/ipv6/ipv6_flow_label.c
    common/ws/ws_chan_mask.c
    common/ws/eapol_relay.c
    common/ws/etsi_apc.c
    common/ws/ws_ie.c
    common/ws/ws_ie_list.c
    common/ws/ws_ie_validation.c
    common/ws/ws_lto.c
    common/ws/ws_mode_switch.c
    common/ws/ws_neigh.c
    common/ws/ws_etx.c
    common/ws/ws_regdb.c
    common/crc.c
    common/bus_uart.c
    common/capture.c
    common/config.c
    common/duty_cycle.c
    common/log.c
    common/bits.c
    common/eap.c
    common/eapol.c
    common/endian.c
    common/kde.c
    common/rand.c
    common/mbedtls_config_check.c
    common/mqtt.c
    common/named_values.c
    common/fnv_hash.c
    common/parsers.c
    common/pcapng.c
    common/pktbuf.c
    common/dhcp_relay.c
    common/dhcp_server.c
    common/dhcp_common.c
    common/iobuf.c
    common/hif.c
    common/spinel.c
    common/trickle.c
    common/key_value_storage.c
    common/ieee802154_frame.c
    common/ieee802154_ie.c
    common/mpx.c
    common/time_extra.c
    common/random_early_detection.c
    common/rail_config.c
    common/rcp_api.c
    common/timer.c
    common/tun.c
    ${TUN_IMPL_C}
    app_wsbrd/6lowpan/lowpan_adaptation_interface.c
    app_wsbrd/6lowpan/bootstraps/protocol_6lowpan.c
    app_wsbrd/6lowpan/fragmentation/cipv6_fragmenter.c
    app_wsbrd/6lowpan/iphc_decode/cipv6.c
    app_wsbrd/6lowpan/iphc_decode/iphc_compress.c
    app_wsbrd/6lowpan/iphc_decode/iphc_decompress.c
    app_wsbrd/6lowpan/mac/mac_helper.c
    app_wsbrd/ipv6/nd_router_object.c
    app_wsbrd/ws/ws_pan_info_storage.c
    app_wsbrd/ws/ws_bootstrap.c
    app_wsbrd/ws/ws_bootstrap_6lbr.c
    app_wsbrd/ws/ws_common.c
    app_wsbrd/ws/ws_llc.c
    app_wsbrd/ws/ws_mngt.c
    app_wsbrd/ipv6/icmpv6.c
    app_wsbrd/ipv6/ipv6.c
    app_wsbrd/ipv6/ipv6_resolution.c
    app_wsbrd/net/ns_address_internal.c
    app_wsbrd/net/ns_buffer.c
    app_wsbrd/ipv6/ipv6_neigh_storage.c
    app_wsbrd/ipv6/ipv6_routing_table.c
    common/ipv6/mpl.c
    app_wsbrd/net/protocol.c
    app_wsbrd/net/protocol_abstract.c
    app_wsbrd/rpl/rpl_glue.c
    app_wsbrd/rpl/rpl_storage.c
    app_wsbrd/rpl/rpl_srh.c
    app_wsbrd/rpl/rpl.c
)
target_include_directories(libwsbrd PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    app_wsbrd/
)
# target_compile_definitions(libwsbrd PRIVATE EXTRA_DEBUG_INFO)
target_link_options(libwsbrd PUBLIC -Wl,--wrap=time) # Required by common/capture.c
target_link_libraries(libwsbrd PRIVATE MbedTLS::mbedtls ${TUN_IMPL_LIB})
target_compile_definitions(libwsbrd PUBLIC HAVE_MBEDTLS)
if(LIBCAP_FOUND)
    target_compile_definitions(libwsbrd PRIVATE HAVE_LIBCAP)
    target_sources(libwsbrd PRIVATE common/drop_privileges.c)
    target_link_libraries(libwsbrd PRIVATE PkgConfig::LIBCAP)
endif()
if(LIBSYSTEMD_FOUND)
    target_compile_definitions(libwsbrd PRIVATE HAVE_LIBSYSTEMD)
    target_sources(libwsbrd PRIVATE common/dbus.c app_wsbrd/app/dbus.c)
    target_link_libraries(libwsbrd PRIVATE PkgConfig::LIBSYSTEMD)
endif()
if(BACKTRACE_FOUND)
    target_compile_definitions(libwsbrd PRIVATE HAVE_BACKTRACE)
    target_sources(libwsbrd PRIVATE common/backtrace_show.c)
    target_link_libraries(libwsbrd PRIVATE backtrace)
endif()
if(LIBDL_FOUND)
    target_compile_definitions(libwsbrd PRIVATE HAVE_LIBDL)
    target_link_libraries(libwsbrd PRIVATE ${CMAKE_DL_LIBS})
endif()
if(LIBCPC_FOUND)
    target_compile_definitions(libwsbrd PRIVATE HAVE_LIBCPC)
    target_sources(libwsbrd PRIVATE common/bus_cpc.c)
    target_link_libraries(libwsbrd PRIVATE cpc)
endif()
if(LIBMOSQUITTO_FOUND)
    target_compile_definitions(libwsbrd PRIVATE HAVE_MQTT HAVE_AUTH_MQTT)
    target_sources(libwsbrd PRIVATE
        common/authenticator/authenticator_mqtt.c
    )
    target_link_libraries(libwsbrd PRIVATE PkgConfig::LIBMOSQUITTO)
endif()
set_target_properties(libwsbrd PROPERTIES OUTPUT_NAME wsbrd)

add_executable(wsbrd app_wsbrd/app/main.c)
add_dependencies(wsbrd libwsbrd)
target_link_libraries(wsbrd libwsbrd)
install(TARGETS wsbrd RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

if(COMPILE_WSRD)
    add_library(libwsrd STATIC
        app_wsrd/app/commandline.c
        app_wsrd/app/join_state.c
        app_wsrd/app/wsrd.c
        app_wsrd/app/wsrd_storage.c
        app_wsrd/app/ws.c
        app_wsrd/ipv6/6lowpan.c
        app_wsrd/ipv6/ipv6.c
        app_wsrd/ipv6/ndp.c
        app_wsrd/ipv6/rpl.c
        app_wsrd/ipv6/rpl_storage.c
        app_wsrd/ipv6/rpl_mrhof.c
        app_wsrd/ipv6/rpl_rpi.c
        app_wsrd/ipv6/rpl_srh.c
        app_wsrd/supplicant/supplicant_storage.c
        app_wsrd/supplicant/supplicant_eap.c
        app_wsrd/supplicant/supplicant_key.c
        app_wsrd/supplicant/supplicant.c
        common/crypto/ieee80211.c
        common/crypto/nist_kw.c
        common/crypto/ws_keys.c
        common/crypto/tls.c
        common/ipv6/6lowpan_frag.c
        common/ipv6/6lowpan_iphc.c
        common/ipv6/icmpv6_err.c
        common/ipv6/ipv6_addr.c
        common/ipv6/mpl.c
        common/ws/eapol_relay.c
        common/ws/etsi_apc.c
        common/ws/ws_chan_mask.c
        common/ws/ws_ie_validation.c
        common/ws/ws_ie.c
        common/ws/ws_ie_list.c
        common/ws/ws_interface.c
        common/ws/ws_lto.c
        common/ws/ws_mode_switch.c
        common/ws/ws_neigh.c
        common/ws/ws_etx.c
        common/ws/ws_regdb.c
        common/bits.c
        common/bus_uart.c
        common/capture.c
        common/config.c
        common/crc.c
        common/dhcp_client.c
        common/dhcp_common.c
        common/dhcp_relay.c
        common/duty_cycle.c
        common/eap.c
        common/eapol.c
        common/endian.c
        common/hif.c
        common/ieee802154_frame.c
        common/ieee802154_ie.c
        common/iobuf.c
        common/kde.c
        common/key_value_storage.c
        common/log.c
        common/mbedtls_config_check.c
        common/mpx.c
        common/named_values.c
        common/parsers.c
        common/pktbuf.c
        common/rail_config.c
        common/rand.c
        common/rcp_api.c
        common/rfc8415_txalg.c
        common/timer.c
        common/time_extra.c
        common/trickle.c
        common/tun.c
        ${TUN_IMPL_C}
        version.c
    )
    target_include_directories(libwsrd PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_options(libwsrd PUBLIC -Wl,--wrap=time) # Required by common/capture.c
    target_link_libraries(libwsrd PUBLIC MbedTLS::mbedtls ${TUN_IMPL_LIB})
    target_compile_definitions(libwsrd PUBLIC HAVE_MBEDTLS)
    if(LIBCAP_FOUND)
        target_compile_definitions(libwsrd PRIVATE HAVE_LIBCAP)
        target_sources(libwsrd PRIVATE common/drop_privileges.c)
        target_link_libraries(libwsrd PRIVATE PkgConfig::LIBCAP)
    endif()
    if(LIBSYSTEMD_FOUND)
        target_compile_definitions(libwsrd PRIVATE HAVE_LIBSYSTEMD)
        target_sources(libwsrd PRIVATE common/dbus.c app_wsrd/app/dbus.c)
        target_link_libraries(libwsrd PRIVATE PkgConfig::LIBSYSTEMD)
    endif()
    if(BACKTRACE_FOUND)
        target_compile_definitions(libwsrd PRIVATE HAVE_BACKTRACE)
        target_sources(libwsrd PRIVATE common/backtrace_show.c)
        target_link_libraries(libwsrd PUBLIC backtrace)
    endif()
    if(LIBDL_FOUND)
        target_compile_definitions(libwsrd PRIVATE HAVE_LIBDL)
        target_link_libraries(libwsrd PUBLIC ${CMAKE_DL_LIBS})
    endif()
    if(LIBCPC_FOUND)
        target_compile_definitions(libwsrd PRIVATE HAVE_LIBCPC)
        target_sources(libwsrd PRIVATE common/bus_cpc.c)
        target_link_libraries(libwsrd PUBLIC cpc)
    endif()

    add_executable(wsrd app_wsrd/app/main.c)
    add_dependencies(wsrd libwsrd)
    target_link_libraries(wsrd libwsrd)
    install(TARGETS wsrd RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

if(RUST_FOUND AND CARGO_FOUND AND RUST_VERSION VERSION_GREATER_EQUAL 1.31)
    message(STATUS "Checking for 'wsbrd_cli' dependencies")
    execute_process(
        COMMAND ${CARGO_COMMAND} fetch --offline --locked
                                       --manifest-path=${CMAKE_CURRENT_SOURCE_DIR}/tools/wsbrd_cli/Cargo.toml
        RESULT_VARIABLE CARGO_CHECK_RESULT
    )
    if(CARGO_CHECK_RESULT EQUAL 0)
        message(STATUS "Checking for 'wsbrd_cli' dependencies - Success")
        set(WSBRD_CLI_DEPENDENCIES_FOUND TRUE)
    else()
        message(STATUS "Checking for 'wsbrd_cli' dependencies - Missing")
        message(STATUS "   Download them with 'cargo fetch' and re-run CMake.")
    endif()
    unset(CARGO_CHECK_RESULT)
endif()

if(WSBRD_CLI_DEPENDENCIES_FOUND)
    string(TOUPPER "${CMAKE_BUILD_TYPE}" CMAKE_BUILD_TYPE_UPPER)
    if(NOT CMAKE_BUILD_TYPE_UPPER OR CMAKE_BUILD_TYPE_UPPER STREQUAL DEBUG)
        set(RUST_TARGET_DIR cargo/${RUST_TARGET}/debug)
        set(RUST_BUILD_FLAG)
    else()
        set(RUST_TARGET_DIR cargo/${RUST_TARGET}/release)
        set(RUST_BUILD_FLAG --release)
    endif()

    add_custom_target(cargo-wsbrd_cli ALL DEPENDS wsbrd_cli)
    add_custom_command(OUTPUT wsbrd_cli
        COMMAND ${CARGO_COMMAND} build ${RUST_BUILD_FLAG} --target=${RUST_TARGET} --target-dir=cargo/
                                       --offline
                                       --manifest-path=${CMAKE_CURRENT_SOURCE_DIR}/tools/wsbrd_cli/Cargo.toml
        COMMAND ${CMAKE_COMMAND} -E copy ${RUST_TARGET_DIR}/wsbrd_cli wsbrd_cli
        DEPENDS tools/wsbrd_cli/Cargo.toml tools/wsbrd_cli/wsbrd_cli.rs tools/wsbrd_cli/wsbrddbusapi.rs
        USES_TERMINAL
    )
    set_target_properties(cargo-wsbrd_cli PROPERTIES ADDITIONAL_CLEAN_FILES cargo)
    install(PROGRAMS ${CMAKE_CURRENT_BINARY_DIR}/wsbrd_cli DESTINATION ${CMAKE_INSTALL_BINDIR})

endif()

add_executable(silabs-fwup
    tools/silabs-fwup/fwup.c
    common/bits.c
    common/log.c
    common/crc.c
    common/bus_uart.c
    common/hif.c
    common/spinel.c
    common/iobuf.c
    common/endian.c
    common/named_values.c
)
target_include_directories(silabs-fwup PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
install(TARGETS silabs-fwup RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
# Install symlink with legacy name for backwards compatibility
add_custom_target(wsbrd-fwup ALL DEPENDS silabs-fwup
                  COMMAND ${CMAKE_COMMAND} -E create_symlink silabs-fwup wsbrd-fwup)
install(PROGRAMS ${CMAKE_CURRENT_BINARY_DIR}/wsbrd-fwup DESTINATION ${CMAKE_INSTALL_BINDIR})

if(COMPILE_DEVTOOLS)
    add_executable(wsbrd-fuzz
        tools/fuzz/wsbrd_fuzz.c
        tools/fuzz/commandline.c
        tools/fuzz/interfaces.c
        tools/fuzz/replay.c
        tools/fuzz/rand.c
        tools/fuzz/main.c
    )
    target_include_directories(wsbrd-fuzz PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        app_wsbrd/
    )
    add_dependencies(wsbrd-fuzz libwsbrd)
    target_link_libraries(wsbrd-fuzz libwsbrd)
    if(BACKTRACE_FOUND)
        target_compile_definitions(wsbrd-fuzz PRIVATE HAVE_BACKTRACE)
    endif()
    target_link_options(wsbrd-fuzz PRIVATE
        -Wl,--wrap=parse_commandline
        -Wl,--wrap=print_help_br
        -Wl,--wrap=uart_open
        -Wl,--wrap=uart_rx
        -Wl,--wrap=crc_check
        -Wl,--wrap=spinel_prop_is_valid
        -Wl,--wrap=wsbr_tun_init
        -Wl,--wrap=tun_addr_get_uc_global
        -Wl,--wrap=tun_addr_get_linklocal
        -Wl,--wrap=timerfd_create
        -Wl,--wrap=timerfd_settime
        -Wl,--wrap=clock_gettime
        -Wl,--wrap=read
        -Wl,--wrap=write
        -Wl,--wrap=writev
        -Wl,--wrap=recv
        -Wl,--wrap=recvfrom
        -Wl,--wrap=recvmsg
        -Wl,--wrap=socket
        -Wl,--wrap=setsockopt
        -Wl,--wrap=bind
        -Wl,--wrap=connect
        -Wl,--wrap=send
        -Wl,--wrap=sendto
        -Wl,--wrap=sendmsg
        -Wl,--wrap=xgetrandom
    )
    install(TARGETS wsbrd-fuzz RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

    add_executable(silabs-hwping
        tools/silabs-hwping/hwping.c
        common/bits.c
        common/log.c
        common/crc.c
        common/bus_uart.c
        common/hif.c
        common/spinel.c
        common/named_values.c
        common/iobuf.c
        common/endian.c
    )
    target_include_directories(silabs-hwping PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        app_wsbrd/
    )
    if(LIBCPC_FOUND)
        target_compile_definitions(silabs-hwping PRIVATE HAVE_LIBCPC)
        target_sources(silabs-hwping PRIVATE common/bus_cpc.c)
        target_link_libraries(silabs-hwping PRIVATE cpc)
    endif()

    add_library(libdc STATIC
        version.c
        tools/silabs-ws-dc/dc.c
        tools/silabs-ws-dc/authenticator_stubs.c
        tools/silabs-ws-dc/commandline.c
        tools/silabs-ws-dc/ws.c
        common/authenticator/authenticator.c
        common/authenticator/authenticator_key.c
        common/authenticator/authenticator_storage.c
        common/crypto/ieee80211.c
        common/crypto/nist_kw.c
        common/crypto/ws_keys.c
        common/ipv6/6lowpan_frag.c
        common/ipv6/6lowpan_iphc.c
        common/ipv6/ipv6_addr.c
        common/ws/etsi_apc.c
        common/ws/ws_chan_mask.c
        common/ws/ws_ie.c
        common/ws/ws_ie_list.c
        common/ws/ws_ie_validation.c
        common/ws/ws_interface.c
        common/ws/ws_lto.c
        common/ws/ws_mode_switch.c
        common/ws/ws_neigh.c
        common/ws/ws_etx.c
        common/ws/ws_regdb.c
        common/bits.c
        common/bus_uart.c
        common/capture.c
        common/config.c
        common/crc.c
        common/duty_cycle.c
        common/eapol.c
        common/endian.c
        common/hif.c
        common/ieee802154_frame.c
        common/ieee802154_ie.c
        common/iobuf.c
        common/kde.c
        common/key_value_storage.c
        common/log.c
        common/mbedtls_config_check.c
        common/mpx.c
        common/named_values.c
        common/parsers.c
        common/pktbuf.c
        common/rail_config.c
        common/rand.c
        common/rcp_api.c
        common/time_extra.c
        common/timer.c
        common/tun.c
        ${TUN_IMPL_C}
    )

    target_include_directories(libdc PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_options(libdc PUBLIC -Wl,--wrap=time) # Required by common/capture.c
    target_link_libraries(libdc PUBLIC MbedTLS::mbedtls ${TUN_IMPL_LIB})
    target_compile_definitions(libdc PUBLIC HAVE_MBEDTLS)
    if(LIBCAP_FOUND)
        target_compile_definitions(libdc PRIVATE HAVE_LIBCAP)
        target_sources(libdc PRIVATE common/drop_privileges.c)
        target_link_libraries(libdc PRIVATE PkgConfig::LIBCAP)
    endif()
    if(LIBSYSTEMD_FOUND)
        target_compile_definitions(libdc PRIVATE HAVE_LIBSYSTEMD)
        target_sources(libdc PRIVATE common/dbus.c tools/silabs-ws-dc/dbus.c)
        target_link_libraries(libdc PRIVATE PkgConfig::LIBSYSTEMD)
    endif()
    if(LIBCPC_FOUND)
        target_compile_definitions(libdc PRIVATE HAVE_LIBCPC)
        target_sources(libdc PRIVATE common/bus_cpc.c)
        target_link_libraries(libdc PRIVATE cpc)
    endif()
    add_executable(silabs-ws-dc tools/silabs-ws-dc/main.c)
    add_dependencies(silabs-ws-dc libdc)
    target_link_libraries(silabs-ws-dc libdc)
    install(TARGETS silabs-ws-dc RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(FILES examples/silabs-ws-dc.conf DESTINATION ${CMAKE_INSTALL_DOCDIR}/examples)
    install(FILES misc/com.silabs.Wisun.DirectConnect.service
        DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/dbus-1/system-services)
    install(FILES misc/com.silabs.Wisun.DirectConnect.conf
        DESTINATION /etc/dbus-1/system.d)

    if(LIBMOSQUITTO_FOUND)
        add_executable(silabs-ws-auth
            tools/silabs-ws-auth/main.c
            tools/silabs-ws-auth/commandline.c
            common/authenticator/authenticator.c
            common/authenticator/authenticator_eap.c
            common/authenticator/authenticator_key.c
            common/authenticator/authenticator_radius.c
            common/authenticator/authenticator_storage.c
            common/crypto/ieee80211.c
            common/crypto/nist_kw.c
            common/crypto/tls.c
            common/crypto/ws_keys.c
            common/ws/eapol_relay.c
            common/bits.c
            common/capture.c
            common/config.c
            common/crc.c
            common/eap.c
            common/eapol.c
            common/endian.c
            common/hif.c
            common/iobuf.c
            common/kde.c
            common/key_value_storage.c
            common/log.c
            common/mqtt.c
            common/named_values.c
            common/parsers.c
            common/pktbuf.c
            common/rand.c
            common/timer.c
            common/time_extra.c
            version.c
        )
        target_include_directories(silabs-ws-auth PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
        target_compile_definitions(silabs-ws-auth PRIVATE HAVE_MBEDTLS HAVE_MQTT)
        target_link_libraries(silabs-ws-auth PUBLIC MbedTLS::mbedtls PkgConfig::LIBMOSQUITTO)
        target_link_options(silabs-ws-auth PUBLIC -Wl,--wrap=time) # Required by common/capture.c
        install(TARGETS silabs-ws-auth RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    endif()

    if(ns3_FOUND)
        if (NOT MBEDTLS_COMPILED_WITH_PIC)
            message(FATAL_ERROR "wsbrd-ns3 needs MbedTLS compiled with -fPIC")
        endif()
        if(NOT Threads_FOUND)
            message(FATAL_ERROR "wsbrd-ns3 needs libpthread")
        endif()

        # To embed wsbrd into a shared library to be used with ns-3, dependencies
        # must be compiled with -fPIC. This is also the case for MbedTLS, which
        # cannot be ensured by CMake when resolving dependencies.
        set_property(TARGET libwsbrd PROPERTY POSITION_INDEPENDENT_CODE ON)
        add_library(wsbrd-ns3 SHARED
            tools/simulation/rand.cpp
            tools/simulation/time.cpp
            tools/simulation/uart.cpp
            tools/simulation/wsbrd_ns3.cpp
            tools/fuzz/commandline.c
            tools/fuzz/rand.c
            tools/fuzz/wsbrd_fuzz.c
        )
        # Prevent conflict with bitand()
        target_compile_options(wsbrd-ns3 PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-fno-operator-names>)
        target_include_directories(wsbrd-ns3 PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}
            app_wsbrd/
            ${NS3_INCLUDE_DIRECTORIES}
        )
        target_link_libraries(wsbrd-ns3 libwsbrd)
        target_link_libraries(wsbrd-ns3 Threads::Threads)
        target_link_options(wsbrd-ns3 PRIVATE
            -Wl,--wrap=uart_open
            -Wl,--wrap=writev
            -Wl,--wrap=xgetrandom
            -Wl,--wrap=getrandom
            -Wl,--wrap=read
            -Wl,--wrap=timerfd_create
            -Wl,--wrap=timerfd_settime
            -Wl,--wrap=clock_gettime
            -Wl,--wrap=sigaction
            -Wl,--wrap=exit
            -Wl,--wrap=__tr_printf
        )
        install(TARGETS wsbrd-ns3 LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})

        set_property(TARGET libdc PROPERTY POSITION_INDEPENDENT_CODE ON)
        add_library(dc-ns3 SHARED
            tools/simulation/rand.cpp
            tools/simulation/time.cpp
            tools/simulation/uart.cpp
            tools/simulation/dc_ns3.cpp
        )
        # Prevent conflict with bitand()
        target_compile_options(dc-ns3 PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-fno-operator-names>)
        target_include_directories(dc-ns3 PRIVATE ${NS3_INCLUDE_DIRECTORIES})
        target_link_libraries(dc-ns3 libdc)
        target_link_libraries(dc-ns3 Threads::Threads)
        target_link_options(dc-ns3 PRIVATE
            -Wl,--wrap=uart_open
            -Wl,--wrap=writev
            -Wl,--wrap=getrandom
            -Wl,--wrap=read
            -Wl,--wrap=timerfd_create
            -Wl,--wrap=timerfd_settime
            -Wl,--wrap=clock_gettime
            -Wl,--wrap=signal
            -Wl,--wrap=exit
            -Wl,--wrap=__tr_printf
            -Wl,--wrap=auth_eap_send_request_identity
        )
        install(TARGETS dc-ns3 LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})

        if(COMPILE_WSRD)
            set_property(TARGET libwsrd PROPERTY POSITION_INDEPENDENT_CODE ON)
            add_library(wsrd-ns3 SHARED
                tools/simulation/ncp_api.c
                tools/simulation/ncp_iface.cpp
                tools/simulation/ncp_socket.c
                tools/simulation/ncp_values.c
                tools/simulation/rand.cpp
                tools/simulation/time.cpp
                tools/simulation/uart.cpp
                tools/simulation/wsrd_ncp.c
                tools/simulation/wsrd_ns3.cpp
            )
            # Prevent conflict with bitand()
            target_compile_options(wsrd-ns3 PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-fno-operator-names>)
            target_compile_definitions(wsrd-ns3 PRIVATE
                "__STATIC_INLINE=static inline"
                __SOCKET_H__ # Prevent Silicon Labs socket.h from being included.
            )
            target_include_directories(wsrd-ns3 PRIVATE
                ${CMAKE_CURRENT_SOURCE_DIR}
                tools/simulation/include
                ${NS3_INCLUDE_DIRECTORIES}
                ${platform_core_DIR}/platform/common/inc
                ${wisun_DIR}/stack/inc
                ${wisun_internal_DIR}/stack/debug
            )
            target_link_libraries(wsrd-ns3 libwsrd)
            target_link_libraries(wsrd-ns3 Threads::Threads)
            target_link_options(wsrd-ns3 PRIVATE
                -Wl,--wrap=uart_open
                -Wl,--wrap=writev
                -Wl,--wrap=getrandom
                -Wl,--wrap=read
                -Wl,--wrap=timerfd_create
                -Wl,--wrap=timerfd_settime
                -Wl,--wrap=clock_gettime
                -Wl,--wrap=signal
                -Wl,--wrap=exit
                -Wl,--wrap=__tr_printf
                -Wl,--wrap=join_state_transition
                -Wl,--wrap=tun_addr_add
                -Wl,--wrap=rfc8415_txalg_start
                -Wl,--wrap=dbus_emit_change
                -Wl,--wrap=ws_mode_switch_update
                -Wl,--wrap=timer_start_rel
            )
            install(TARGETS wsrd-ns3 LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
        endif()
    endif()
endif()

if(COMPILE_DEMOS)
    add_executable(demo-timer
        common/bits.c
        common/log.c
        common/time_extra.c
        common/timer.c
        tools/demo/timer.c
    )
    target_include_directories(demo-timer PRIVATE ${CMAKE_CURRENT_LIST_DIR})

    add_executable(demo-tun
        common/bits.c
        common/log.c
        common/tun.c
        ${TUN_IMPL_C}
        tools/demo/tun.c
    )
    target_include_directories(demo-tun PRIVATE ${CMAKE_CURRENT_LIST_DIR})
    target_link_libraries(demo-tun PRIVATE ${TUN_IMPL_LIB})

    add_executable(demo-eapol
        app_wsrd/supplicant/supplicant.c
        app_wsrd/supplicant/supplicant_eap.c
        app_wsrd/supplicant/supplicant_key.c
        app_wsrd/supplicant/supplicant_storage.c
        common/authenticator/authenticator.c
        common/authenticator/authenticator_eap.c
        common/authenticator/authenticator_key.c
        common/authenticator/authenticator_radius.c
        common/authenticator/authenticator_storage.c
        common/crypto/ieee80211.c
        common/crypto/nist_kw.c
        common/crypto/ws_keys.c
        common/crypto/tls.c
        common/bits.c
        common/eap.c
        common/eapol.c
        common/endian.c
        common/capture.c
        common/crc.c
        common/config.c
        common/hif.c
        common/ieee802154_frame.c
        common/ieee802154_ie.c
        common/iobuf.c
        common/kde.c
        common/key_value_storage.c
        common/log.c
        common/rfc8415_txalg.c
        common/named_values.c
        common/parsers.c
        common/pktbuf.c
        common/rand.c
        common/time_extra.c
        common/timer.c
        tools/demo/eapol.c
    )
    target_include_directories(demo-eapol PRIVATE ${CMAKE_CURRENT_LIST_DIR})
    target_compile_definitions(demo-eapol PRIVATE HAVE_MBEDTLS)
    target_link_options(demo-eapol PRIVATE
        -Wl,--wrap=send
        -Wl,--wrap=time
    )
    target_link_libraries(demo-eapol PRIVATE MbedTLS::mbedtls)
endif()

add_custom_command(OUTPUT wsbrd.conf
    COMMAND sed 's: examples/: ${CMAKE_INSTALL_FULL_DOCDIR}/examples/:'
            ${CMAKE_CURRENT_SOURCE_DIR}/examples/wsbrd.conf > wsbrd.conf
    DEPENDS examples/wsbrd.conf)
add_custom_command(OUTPUT wsrd.conf
    COMMAND sed 's: examples/: ${CMAKE_INSTALL_FULL_DOCDIR}/examples/:'
            ${CMAKE_CURRENT_SOURCE_DIR}/examples/wsrd.conf > wsrd.conf
    DEPENDS examples/wsrd.conf)
add_custom_target(examples-wsbrd.conf ALL DEPENDS wsbrd.conf)
add_custom_target(examples-wsrd.conf ALL DEPENDS wsrd.conf)
install(FILES examples/br_cert.pem examples/br_key.pem examples/ca_cert.pem
              examples/node_cert.pem examples/node_key.pem
              ${CMAKE_CURRENT_BINARY_DIR}/wsbrd.conf ${CMAKE_CURRENT_BINARY_DIR}/wsrd.conf
    DESTINATION ${CMAKE_INSTALL_DOCDIR}/examples)
install(FILES CHANGES.md README.md
    DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(FILES misc/com.silabs.Wisun.BorderRouter.service
    DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/dbus-1/system-services)
install(FILES misc/com.silabs.Wisun.Router.service
    DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/dbus-1/system-services)
# systemd does not document /usr/local/lib/systemd/system, but it seems to work
install(FILES misc/wisun-borderrouter.service
    DESTINATION ${CMAKE_INSTALL_PREFIX}/lib/systemd/system)
install(FILES misc/wisun-router.service
    DESTINATION ${CMAKE_INSTALL_PREFIX}/lib/systemd/system)
# We try to avoid PATH hardcoding, but dbus does not watch
# /usr/local/share/dbus-1/system.d
install(FILES misc/com.silabs.Wisun.BorderRouter.conf
    DESTINATION /etc/dbus-1/system.d)
install(FILES misc/com.silabs.Wisun.Router.conf
    DESTINATION /etc/dbus-1/system.d)
# FIXME: use ${CMAKE_INSTALL_LOCALSTATEDIR}/lib/wsbrd and report this value in
# the code
install(DIRECTORY DESTINATION /var/lib/wsbrd
    DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ WORLD_READ)
install(CODE "execute_process(COMMAND useradd --system --shell /sbin/nologin --home-dir /var/lib/wsbrd wisun)")
install(CODE "execute_process(COMMAND chown -R wisun:wisun /var/lib/wsbrd)")
if(COMPILE_WSRD)
    install(DIRECTORY DESTINATION /var/lib/wsrd
        DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ WORLD_READ)
    install(CODE "execute_process(COMMAND chown -R wisun:wisun /var/lib/wsrd)")
endif()
if(COMPILE_DEVTOOLS)
    install(DIRECTORY DESTINATION /var/lib/silabs-ws-auth
        DIRECTORY_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ WORLD_READ)
    install(CODE "execute_process(COMMAND chown -R wisun:wisun /var/lib/silabs-ws-auth)")
endif()
