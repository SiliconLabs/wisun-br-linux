/*
 * SPDX-License-Identifier: LicenseRef-MSLA
 * Copyright (c) 2021-2023 Silicon Laboratories Inc. (www.silabs.com)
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
#include <stddef.h>
#include <limits.h>

#include "common/hif.h"
#include "common/mathutils.h"
#include "common/memutils.h"
#include "ws_regdb.h"

const int valid_ws_modes[] = {
    0x1a, 0x1b, 0x2a, 0x2b, 0x03, 0x4a, 0x4b, 0x05,
    INT_MIN
};

const int valid_ws_phy_mode_ids[] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // FSK
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, // FSK w/ FEC
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, // OFDM 1
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, // OFDM 2
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, // OFDM 3
    0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, // OFDM 4
    0x60, 0x61, 0x62, 0x63, 0x70, 0x71, 0x72, 0x73, // OQPSK
    INT_MIN
};

const int valid_ws_classes[] = {
    0x01, 0x02, 0x03, 0x04,
    INT_MIN
};

static const int valid_ws_chan_plan_ids[] = {
    0x01, 0x02, 0x03, 0x04, 0x05,                         // NA / BZ / MX
    0x15, 0x16, 0x17, 0x18,                               // JP
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x27, 0x28,       // EU / IN
    0x29, 0x2a, 0x2b,                                     // SG
    0x30, 0x31,                                           // PH / NZ
    0x40, 0x41,                                           // TH / VN
    0x50, 0x51,                                           // MY
    0x60, 0x61,                                           // KR
    0x62, 0x63,                                           // SG
    0x70, 0x71,                                           // WW
    0x80,                                                 // CN
    0xa0,                                                 // CN
    INT_MIN
};

const struct name_value valid_ws_domains[] = {
    { "WW", REG_DOMAIN_WW }, // World wide
    { "NA", REG_DOMAIN_NA }, // North America
    { "JP", REG_DOMAIN_JP }, // Japan
    { "EU", REG_DOMAIN_EU }, // European Union
    { "CN", REG_DOMAIN_CN }, // China
    { "IN", REG_DOMAIN_IN }, // India
    { "MX", REG_DOMAIN_MX }, // Mexico
    { "BZ", REG_DOMAIN_BZ }, // Brazil
    { "AZ", REG_DOMAIN_AZ }, // Australia
    { "NZ", REG_DOMAIN_NZ }, // New Zealand (share its ID with Australia)
    { "KR", REG_DOMAIN_KR }, // Korea
    { "PH", REG_DOMAIN_PH }, // Philippines
    { "MY", REG_DOMAIN_MY }, // Malaysia
    { "HK", REG_DOMAIN_HK }, // Hong Kong
    { "SG", REG_DOMAIN_SG }, // Singapore
    { "TH", REG_DOMAIN_TH }, // Thailand
    { "VN", REG_DOMAIN_VN }, // Vietnam
    { NULL },
};

const struct name_value valid_fsk_modulation_indexes[] = {
    { "0.5", MODULATION_INDEX_0_5 },
    { "1.0", MODULATION_INDEX_1_0 },
    { NULL },
};

const struct option_struct ws_regdb_opts[] = {
    { "domain",       offsetof(struct ws_regdb_cfg, reg_domain),      conf_set_enum,         &valid_ws_domains },
    { "mode",         offsetof(struct ws_regdb_cfg, phy_op_mode),     conf_set_enum_int_hex, &valid_ws_modes },
    { "class",        offsetof(struct ws_regdb_cfg, phy_op_class),    conf_set_enum_int,     &valid_ws_classes },
    { "phy_mode_id",  offsetof(struct ws_regdb_cfg, phy_mode_id),     conf_set_enum_int,     &valid_ws_phy_mode_ids },
    { "chan_plan_id", offsetof(struct ws_regdb_cfg, chan_plan_id),    conf_set_enum_int,     &valid_ws_chan_plan_ids },
    { "chan0_freq",   offsetof(struct ws_regdb_cfg, chan0_freq_hz),   conf_set_number,       NULL },
    { "chan_spacing", offsetof(struct ws_regdb_cfg, chan_spacing_hz), conf_set_number,       NULL },
    { "chan_count",   offsetof(struct ws_regdb_cfg, chan_count),      conf_set_number,       NULL },
    { }
};

void ws_regdb_cfg_check(const struct ws_regdb_cfg *cfg)
{
    if (cfg->chan0_freq_hz || cfg->chan_spacing_hz || cfg->chan_count) {
        if (cfg->reg_domain != REG_DOMAIN_UNDEF || cfg->phy_op_class || cfg->chan_plan_id)
            FATAL(1, "custom channel plan is exclusive with \"class\", \"chan_plan_id\" and \"domain\"");
        if (!cfg->chan0_freq_hz)
            FATAL(1, "custom channel plan need \"chan0_freq\"");
        if (!cfg->chan_spacing_hz)
            FATAL(1, "custom channel plan need \"chan_spacing\"");
        if (!cfg->chan_count)
            FATAL(1, "custom channel plan need \"chan_count\"");
    } else {
        if (cfg->reg_domain == REG_DOMAIN_UNDEF)
            FATAL(1, "missing \"domain\" parameter");
        if (!cfg->phy_op_class && !cfg->chan_plan_id)
            FATAL(1, "missing \"chan_plan_id\" parameter");
    }
    if (!cfg->phy_op_mode && !cfg->phy_mode_id)
        FATAL(1, "missing \"phy_mode_id\" parameter");
    if (cfg->phy_op_mode && cfg->phy_mode_id)
        FATAL(1, "\"phy_mode_id\" and \"mode\" are mutually exclusive");
    if (cfg->phy_op_class && cfg->chan_plan_id)
        FATAL(1, "\"chan_plan_id\" and \"class\" are mutually exclusive");
    if (cfg->phy_op_class && cfg->phy_mode_id)
        WARN("mix FAN 1.1 PHY mode with FAN1.0 class");
    if (cfg->chan_plan_id && !cfg->phy_mode_id)
        WARN("mix FAN 1.0 mode with FAN1.1 channel plan");
}

const struct phy_params phy_params_table[] = {
    /*                                                                                     ,- oqpsk_chip_rate
       ,- rail_phy_mode_id                                                                 |  ,- oqpsk_rate_mode
       |   ,- phy_mode_id                                     ofdm_mcs -.  ,- ofdm_option  |  |  ,- oqpsk_spreading_mode
       |   |    modulation      datarate  mode  fsk_modulation_index    |  |   fec         |  |  |  */
    {  1, 0x01, MODULATION_2FSK,   50000, 0x1a, MODULATION_INDEX_0_5,   0, 0, false,       0, 0, 0 },
    {  2, 0x02, MODULATION_2FSK,   50000, 0x1b, MODULATION_INDEX_1_0,   0, 0, false,       0, 0, 0 },
    {  3, 0x03, MODULATION_2FSK,  100000, 0x2a, MODULATION_INDEX_0_5,   0, 0, false,       0, 0, 0 },
    {  4, 0x04, MODULATION_2FSK,  100000, 0x2b, MODULATION_INDEX_1_0,   0, 0, false,       0, 0, 0 },
    {  5, 0x05, MODULATION_2FSK,  150000, 0x03, MODULATION_INDEX_0_5,   0, 0, false,       0, 0, 0 },
    {  6, 0x06, MODULATION_2FSK,  200000, 0x4a, MODULATION_INDEX_0_5,   0, 0, false,       0, 0, 0 },
    {  7, 0x07, MODULATION_2FSK,  200000, 0x4b, MODULATION_INDEX_1_0,   0, 0, false,       0, 0, 0 },
    {  8, 0x08, MODULATION_2FSK,  300000, 0x05, MODULATION_INDEX_0_5,   0, 0, false,       0, 0, 0 },
    { 17, 0x11, MODULATION_2FSK,   50000,    0, MODULATION_INDEX_0_5,   0, 0,  true,       0, 0, 0 },
    { 18, 0x12, MODULATION_2FSK,   50000,    0, MODULATION_INDEX_1_0,   0, 0,  true,       0, 0, 0 },
    { 19, 0x13, MODULATION_2FSK,  100000,    0, MODULATION_INDEX_0_5,   0, 0,  true,       0, 0, 0 },
    { 20, 0x14, MODULATION_2FSK,  100000,    0, MODULATION_INDEX_1_0,   0, 0,  true,       0, 0, 0 },
    { 21, 0x15, MODULATION_2FSK,  150000,    0, MODULATION_INDEX_0_5,   0, 0,  true,       0, 0, 0 },
    { 22, 0x16, MODULATION_2FSK,  200000,    0, MODULATION_INDEX_0_5,   0, 0,  true,       0, 0, 0 },
    { 23, 0x17, MODULATION_2FSK,  200000,    0, MODULATION_INDEX_1_0,   0, 0,  true,       0, 0, 0 },
    { 24, 0x18, MODULATION_2FSK,  300000,    0, MODULATION_INDEX_0_5,   0, 0,  true,       0, 0, 0 },
    { 32, 0x20, MODULATION_OFDM,  100000,    0, MODULATION_INDEX_UNDEF, 0, 1, false,       0, 0, 0 }, // not Wi-SUN standard
    { 32, 0x21, MODULATION_OFDM,  200000,    0, MODULATION_INDEX_UNDEF, 1, 1, false,       0, 0, 0 }, // not Wi-SUN standard
    { 32, 0x22, MODULATION_OFDM,  400000,    0, MODULATION_INDEX_UNDEF, 2, 1, false,       0, 0, 0 },
    { 32, 0x23, MODULATION_OFDM,  800000,    0, MODULATION_INDEX_UNDEF, 3, 1, false,       0, 0, 0 },
    { 32, 0x24, MODULATION_OFDM, 1200000,    0, MODULATION_INDEX_UNDEF, 4, 1, false,       0, 0, 0 },
    { 32, 0x25, MODULATION_OFDM, 1600000,    0, MODULATION_INDEX_UNDEF, 5, 1, false,       0, 0, 0 },
    { 32, 0x26, MODULATION_OFDM, 2400000,    0, MODULATION_INDEX_UNDEF, 6, 1, false,       0, 0, 0 },
    { 32, 0x27, MODULATION_OFDM, 3600000,    0, MODULATION_INDEX_UNDEF, 7, 1, false,       0, 0, 0 }, // not IEEE 802.15.4 standard
    { 48, 0x30, MODULATION_OFDM,   50000,    0, MODULATION_INDEX_UNDEF, 0, 2, false,       0, 0, 0 }, // not Wi-SUN standard
    { 48, 0x31, MODULATION_OFDM,  100000,    0, MODULATION_INDEX_UNDEF, 1, 2, false,       0, 0, 0 }, // not Wi-SUN standard
    { 48, 0x32, MODULATION_OFDM,  200000,    0, MODULATION_INDEX_UNDEF, 2, 2, false,       0, 0, 0 }, // not Wi-SUN standard
    { 48, 0x33, MODULATION_OFDM,  400000,    0, MODULATION_INDEX_UNDEF, 3, 2, false,       0, 0, 0 },
    { 48, 0x34, MODULATION_OFDM,  600000,    0, MODULATION_INDEX_UNDEF, 4, 2, false,       0, 0, 0 },
    { 48, 0x35, MODULATION_OFDM,  800000,    0, MODULATION_INDEX_UNDEF, 5, 2, false,       0, 0, 0 },
    { 48, 0x36, MODULATION_OFDM, 1200000,    0, MODULATION_INDEX_UNDEF, 6, 2, false,       0, 0, 0 },
    { 48, 0x37, MODULATION_OFDM, 1800000,    0, MODULATION_INDEX_UNDEF, 7, 2, false,       0, 0, 0 }, // not IEEE 802.15.4 standard
    { 64, 0x40, MODULATION_OFDM,   25000,    0, MODULATION_INDEX_UNDEF, 0, 3, false,       0, 0, 0 }, // not Wi-SUN standard
    { 64, 0x41, MODULATION_OFDM,   50000,    0, MODULATION_INDEX_UNDEF, 1, 3, false,       0, 0, 0 }, // not Wi-SUN standard
    { 64, 0x42, MODULATION_OFDM,  100000,    0, MODULATION_INDEX_UNDEF, 2, 3, false,       0, 0, 0 }, // not Wi-SUN standard
    { 64, 0x43, MODULATION_OFDM,  200000,    0, MODULATION_INDEX_UNDEF, 3, 3, false,       0, 0, 0 }, // not Wi-SUN standard
    { 64, 0x44, MODULATION_OFDM,  300000,    0, MODULATION_INDEX_UNDEF, 4, 3, false,       0, 0, 0 },
    { 64, 0x45, MODULATION_OFDM,  400000,    0, MODULATION_INDEX_UNDEF, 5, 3, false,       0, 0, 0 },
    { 64, 0x46, MODULATION_OFDM,  600000,    0, MODULATION_INDEX_UNDEF, 6, 3, false,       0, 0, 0 },
    { 64, 0x47, MODULATION_OFDM,  900000,    0, MODULATION_INDEX_UNDEF, 7, 3, false,       0, 0, 0 }, // not IEEE 802.15.4 standard
    { 80, 0x50, MODULATION_OFDM,   12500,    0, MODULATION_INDEX_UNDEF, 0, 4, false,       0, 0, 0 }, // not Wi-SUN standard
    { 80, 0x51, MODULATION_OFDM,   25000,    0, MODULATION_INDEX_UNDEF, 1, 4, false,       0, 0, 0 }, // not Wi-SUN standard
    { 80, 0x52, MODULATION_OFDM,   50000,    0, MODULATION_INDEX_UNDEF, 2, 4, false,       0, 0, 0 }, // not Wi-SUN standard
    { 80, 0x53, MODULATION_OFDM,  100000,    0, MODULATION_INDEX_UNDEF, 3, 4, false,       0, 0, 0 }, // not Wi-SUN standard
    { 80, 0x54, MODULATION_OFDM,  150000,    0, MODULATION_INDEX_UNDEF, 4, 4, false,       0, 0, 0 },
    { 80, 0x55, MODULATION_OFDM,  200000,    0, MODULATION_INDEX_UNDEF, 5, 4, false,       0, 0, 0 },
    { 80, 0x56, MODULATION_OFDM,  300000,    0, MODULATION_INDEX_UNDEF, 6, 4, false,       0, 0, 0 },
    { 80, 0x57, MODULATION_OFDM,  450000,    0, MODULATION_INDEX_UNDEF, 7, 4, false,       0, 0, 0 }, // not IEEE 802.15.4 standard
    { 96, 0x60, MODULATION_OQPSK,   6250,    0, MODULATION_INDEX_UNDEF, 0, 0, false,  100000, 0, 0 }, // not Wi-SUN standard
    { 96, 0x61, MODULATION_OQPSK,  12500,    0, MODULATION_INDEX_UNDEF, 0, 0, false,  100000, 1, 0 }, // not Wi-SUN standard
    { 96, 0x62, MODULATION_OQPSK,  25000,    0, MODULATION_INDEX_UNDEF, 0, 0, false,  100000, 2, 0 }, // not Wi-SUN standard
    { 96, 0x63, MODULATION_OQPSK,  50000,    0, MODULATION_INDEX_UNDEF, 0, 0, false,  100000, 3, 0 }, // not Wi-SUN standard
    {112, 0x70, MODULATION_OQPSK,  31250,    0, MODULATION_INDEX_UNDEF, 0, 0, false, 1000000, 0, 0 }, // not Wi-SUN standard
    {112, 0x71, MODULATION_OQPSK, 125000,    0, MODULATION_INDEX_UNDEF, 0, 0, false, 1000000, 1, 0 }, // not Wi-SUN standard
    {112, 0x72, MODULATION_OQPSK, 250000,    0, MODULATION_INDEX_UNDEF, 0, 0, false, 1000000, 2, 0 }, // not Wi-SUN standard
    {112, 0x73, MODULATION_OQPSK, 500000,    0, MODULATION_INDEX_UNDEF, 0, 0, false, 1000000, 3, 0 }, // not Wi-SUN standard
    {  0,    0, MODULATION_UNDEFINED,  0,    0, MODULATION_INDEX_UNDEF, 0, 0, false,       0, 0, 0 },
};

const struct chan_params chan_params_table[] = {
    /*                    chan_plan_id -.     chan_spacing -.     ,- chan_count
         domain   class regional_reg    |   chan0_freq      |     |    valid_phy_modes */
    { REG_DOMAIN_AZ, 1, HIF_REG_NONE,  48,  915200000,  200000,  64, { 0x02, 0x03, 0x12, 0x13                   }, }, // REG_DOMAIN_AZ and REG_DOMAIN_NZ share the same ID
    { REG_DOMAIN_AZ, 2, HIF_REG_NONE,  49,  915400000,  400000,  32, { 0x05, 0x06, 0x08, 0x15, 0x16, 0x18       }, },
    { REG_DOMAIN_BZ, 1, HIF_REG_NONE,   1,  902200000,  200000, 129, { 0x02, 0x03, 0x12, 0x13, 0x54, 0x55, 0x56 }, .chan_allowed = "0-25,65-128", },
    { REG_DOMAIN_BZ, 2, HIF_REG_NONE,   2,  902400000,  400000,  64, { 0x05, 0x06, 0x15, 0x16, 0x44, 0x45, 0x46 }, .chan_allowed = "0-11,33-63", },
    { REG_DOMAIN_BZ, 3, HIF_REG_NONE,   3,  902600000,  600000,  42, { 0x08, 0x18                               }, .chan_allowed = "0-7,22-41", },
    { REG_DOMAIN_BZ, 0, HIF_REG_NONE,   4,  902800000,  800000,  31, { 0x33, 0x34, 0x35, 0x36                   }, .chan_allowed = "0-4,17-30", },
    // NODE: Duplicate entry with different channel count for backward compatibility with legacy radio configurator
    { REG_DOMAIN_BZ, 0, HIF_REG_NONE,   4,  902800000,  800000,  32, { 0x33, 0x34, 0x35, 0x36                   }, .chan_allowed = "0-4,17-30", },
    { REG_DOMAIN_BZ, 0, HIF_REG_NONE,   5,  903200000, 1200000,  20, { 0x22, 0x23, 0x24, 0x25, 0x26             }, .chan_allowed = "0-2,11-19", },
    // NODE: Duplicate entry with different channel count for backward compatibility with legacy radio configurator
    { REG_DOMAIN_BZ, 0, HIF_REG_NONE,   5,  903200000, 1200000,  21, { 0x22, 0x23, 0x24, 0x25, 0x26             }, .chan_allowed = "0-2,11-19", },
    { REG_DOMAIN_CN, 1, HIF_REG_NONE, 160,  470200000,  200000, 199, { 0x02, 0x03, 0x05, 0x12, 0x13, 0x15       }, },
    { REG_DOMAIN_CN, 2, HIF_REG_NONE,   0,  779200000,  200000,  39, { 0x02, 0x03                               }, },
    { REG_DOMAIN_CN, 3, HIF_REG_NONE,   0,  779400000,  400000,  19, { 0x05, 0x06, 0x08                         }, },
    { REG_DOMAIN_CN, 4, HIF_REG_NONE, 128,  920625000,  250000,  16, { 0x02, 0x03, 0x05, 0x12, 0x13, 0x15       }, },
    { REG_DOMAIN_EU, 1, HIF_REG_NONE,   0,  863100000,  100000,  69, { 0x01                                     }, },
    { REG_DOMAIN_EU, 2, HIF_REG_NONE,   0,  863100000,  200000,  35, { 0x03, 0x05                               }, },
    { REG_DOMAIN_EU, 0, HIF_REG_NONE,  32,  863100000,  100000,  69, { 0x01, 0x11                               }, .chan_allowed = "0-54,57-60,64,67-68", },
    { REG_DOMAIN_EU, 0, HIF_REG_NONE,  33,  863100000,  200000,  35, { 0x03, 0x05, 0x13, 0x15, 0x54, 0x55, 0x56 }, .chan_allowed = "0-26,29,34", },
    { REG_DOMAIN_EU, 3, HIF_REG_NONE,  34,  870100000,  100000,  55, { 0x01, 0x11                               }, },
    { REG_DOMAIN_EU, 4, HIF_REG_NONE,  35,  870200000,  200000,  27, { 0x03, 0x05, 0x13, 0x15, 0x54, 0x55, 0x56 }, },
    { REG_DOMAIN_EU, 0, HIF_REG_NONE,  36,  863100000,  100000, 125, { 0x01, 0x11                               }, .chan_allowed = "0-54,57-60,64,67-124", },
    { REG_DOMAIN_EU, 0, HIF_REG_NONE,  37,  863100000,  200000,  62, { 0x03, 0x05, 0x13, 0x15, 0x54, 0x55, 0x56 }, .chan_allowed = "0-26,29,34-61", },
    { REG_DOMAIN_HK, 1, HIF_REG_NONE,  64,  920200000,  200000,  24, { 0x02, 0x03, 0x12, 0x13                   }, },
    { REG_DOMAIN_HK, 2, HIF_REG_NONE,  65,  920400000,  400000,  12, { 0x05, 0x06, 0x08, 0x15, 0x16, 0x18       }, },
    { REG_DOMAIN_IN, 1, HIF_REG_WPC,   39,  865100000,  100000,  29, { 0x01, 0x11                               }, },
    { REG_DOMAIN_IN, 2, HIF_REG_WPC,   40,  865100000,  200000,  15, { 0x03, 0x05, 0x13, 0x15, 0x54, 0x55, 0x56 }, },
    { REG_DOMAIN_JP, 1, HIF_REG_ARIB,  21,  920600000,  200000,  38, { 0x02, 0x12, 0x54, 0x55, 0x56             }, .chan_allowed = "9-37", },
    { REG_DOMAIN_JP, 2, HIF_REG_ARIB,  22,  920900000,  400000,  18, { 0x04, 0x05, 0x14, 0x15, 0x44, 0x45, 0x46 }, .chan_allowed = "4-17", },
    { REG_DOMAIN_JP, 3, HIF_REG_ARIB,  23,  920800000,  600000,  12, { 0x07, 0x08, 0x17, 0x18                   }, .chan_allowed = "3-11", },
    { REG_DOMAIN_JP, 0, HIF_REG_ARIB,  24,  921100000,  800000,   9, { 0x33, 0x34, 0x35, 0x36                   }, .chan_allowed = "2-8", },
    { REG_DOMAIN_KR, 1, HIF_REG_NONE,  96,  917100000,  200000,  32, { 0x02, 0x03, 0x12, 0x13                   }, },
    { REG_DOMAIN_KR, 2, HIF_REG_NONE,  97,  917300000,  400000,  16, { 0x05, 0x06, 0x08, 0x15, 0x16, 0x18       }, },
    { REG_DOMAIN_MX, 1, HIF_REG_NONE,   1,  902200000,  200000, 129, { 0x02, 0x03, 0x12, 0x13                   }, },
    { REG_DOMAIN_MX, 2, HIF_REG_NONE,   2,  902400000,  400000,  64, { 0x05, 0x06, 0x08, 0x15, 0x16, 0x18       }, },
    { REG_DOMAIN_MY, 1, HIF_REG_NONE,  80,  919200000,  200000,  19, { 0x02, 0x03, 0x12, 0x13                   }, },
    { REG_DOMAIN_MY, 2, HIF_REG_NONE,  81,  919200000,  400000,  10, { 0x05, 0x06, 0x08, 0x15, 0x16, 0x18       }, },
    { REG_DOMAIN_NA, 1, HIF_REG_NONE,   1,  902200000,  200000, 129, { 0x02, 0x03, 0x12, 0x13, 0x54, 0x55, 0x56 }, },
    { REG_DOMAIN_NA, 2, HIF_REG_NONE,   2,  902400000,  400000,  64, { 0x05, 0x06, 0x15, 0x16, 0x44, 0x45, 0x46 }, },
    { REG_DOMAIN_NA, 3, HIF_REG_NONE,   3,  902600000,  600000,  42, { 0x08, 0x18                               }, },
    { REG_DOMAIN_NA, 0, HIF_REG_NONE,   4,  902800000,  800000,  31, { 0x33, 0x34, 0x35, 0x36                   }, },
    // NODE: Duplicate entry with different channel count for backward compatibility with legacy radio configurator
    { REG_DOMAIN_NA, 0, HIF_REG_NONE,   4,  902800000,  800000,  32, { 0x33, 0x34, 0x35, 0x36                   }, .chan_allowed = "0-30" },
    { REG_DOMAIN_NA, 0, HIF_REG_NONE,   5,  903200000, 1200000,  20, { 0x22, 0x23, 0x24, 0x25, 0x26             }, },
    // NODE: Duplicate entry with different channel count for backward compatibility with legacy radio configurator
    { REG_DOMAIN_NA, 0, HIF_REG_NONE,   5,  903200000, 1200000,  21, { 0x22, 0x23, 0x24, 0x25, 0x26             }, .chan_allowed = "0-19" },
    { REG_DOMAIN_PH, 1, HIF_REG_NONE,   0,  915200000,  200000,  14, { 0x02, 0x03                               }, },
    { REG_DOMAIN_PH, 2, HIF_REG_NONE,   0,  915400000,  400000,   7, { 0x05, 0x06, 0x08                         }, },
    { REG_DOMAIN_PH, 0, HIF_REG_NONE,  48,  915200000,  200000,  64, { 0x02, 0x03, 0x12, 0x13                   }, .chan_allowed = "0-13", },
    { REG_DOMAIN_PH, 0, HIF_REG_NONE,  49,  915400000,  400000,  32, { 0x05, 0x06, 0x08, 0x15, 0x16, 0x18       }, .chan_allowed = "0-6", },
    { REG_DOMAIN_SG, 1, HIF_REG_NONE,  41,  866100000,  100000,  29, { 0x01, 0x11                               }, },
    { REG_DOMAIN_SG, 2, HIF_REG_NONE,  42,  866100000,  200000,  15, { 0x03, 0x05, 0x12, 0x15, 0x54, 0x55, 0x56 }, },
    { REG_DOMAIN_SG, 3, HIF_REG_NONE,  43,  866300000,  400000,   7, { 0x06, 0x08, 0x16, 0x18                   }, },
    { REG_DOMAIN_SG, 4, HIF_REG_NONE,  98,  917200000,  200000,  39, { 0x02, 0x03, 0x12, 0x13                   }, },
    { REG_DOMAIN_SG, 5, HIF_REG_NONE,  99,  917400000,  400000,  19, { 0x05, 0x06, 0x08, 0x15, 0x16, 0x18       }, },
    { REG_DOMAIN_TH, 1, HIF_REG_NONE,  64,  920200000,  200000,  24, { 0x02, 0x03, 0x12, 0x13                   }, },
    { REG_DOMAIN_TH, 2, HIF_REG_NONE,  65,  920400000,  400000,  12, { 0x05, 0x06, 0x08, 0x15, 0x16, 0x18       }, },
    { REG_DOMAIN_VN, 1, HIF_REG_NONE,  64,  920200000,  200000,  24, { 0x02, 0x03, 0x12, 0x13                   }, },
    { REG_DOMAIN_VN, 2, HIF_REG_NONE,  65,  920400000,  400000,  12, { 0x05, 0x06, 0x08, 0x15, 0x16, 0x18       }, },
    { REG_DOMAIN_WW, 1, HIF_REG_NONE, 112, 2400200000,  200000, 416, { 0x02, 0x03, 0x12, 0x13                   }, },
    { REG_DOMAIN_WW, 2, HIF_REG_NONE, 113, 2400400000,  400000, 207, { 0x05, 0x06, 0x08, 0x15, 0x16, 0x18       }, },
    { REG_DOMAIN_UNDEF, 0, HIF_REG_NONE, 0,         0,       0,   0, {                                          }, },
};

bool ws_regdb_check_phy_chan_compat(const struct phy_params *phy_params, const struct chan_params *chan_params)
{
    int i;

    if (!phy_params || !chan_params)
        return false;

    for (i = 0; chan_params->valid_phy_modes[i]; i++)
        if (chan_params->valid_phy_modes[i] == phy_params->phy_mode_id)
            return true;
    return false;
}

const struct phy_params *ws_regdb_phy_params_from_mode(int operating_mode)
{
    int i;

    for (i = 0; phy_params_table[i].phy_mode_id; i++)
        if (phy_params_table[i].op_mode == operating_mode)
            return &phy_params_table[i];
    return NULL;
}

const struct phy_params *ws_regdb_phy_params_from_id(int phy_mode_id)
{
    int i;

    for (i = 0; phy_params_table[i].phy_mode_id; i++)
        if (phy_params_table[i].phy_mode_id == phy_mode_id)
            return &phy_params_table[i];
    return NULL;
}

const struct phy_params *ws_regdb_phy_params(int phy_mode_id, int operating_mode)
{
    const struct phy_params* phy_params = NULL;
    phy_params = ws_regdb_phy_params_from_id(phy_mode_id);
    if (!phy_params)
        phy_params = ws_regdb_phy_params_from_mode(operating_mode);

    return phy_params;
}

static const struct chan_params *ws_regdb_chan_params_fan1_0(int reg_domain, int operating_class)
{
    int i;

    if (!operating_class)
        return NULL;
    for (i = 0; chan_params_table[i].chan0_freq; i++)
        if (chan_params_table[i].reg_domain == reg_domain &&
            chan_params_table[i].op_class == operating_class)
            return &chan_params_table[i];
    return NULL;
}

static const struct chan_params *ws_regdb_chan_params_fan1_1(int reg_domain, int chan_plan_id)
{
    int i;

    if (!chan_plan_id)
        return NULL;
    for (i = 0; chan_params_table[i].chan0_freq; i++)
        if (chan_params_table[i].reg_domain == reg_domain &&
            chan_params_table[i].chan_plan_id == chan_plan_id)
            return &chan_params_table[i];
    return NULL;
}

const struct chan_params * ws_regdb_chan_params(int reg_domain, int chan_plan_id, int operating_class)
{
    const struct chan_params * chan_params = NULL;

    chan_params = ws_regdb_chan_params_fan1_1(reg_domain, chan_plan_id);
    if (!chan_params)
        chan_params = ws_regdb_chan_params_fan1_0(reg_domain, operating_class);

    return chan_params;
}

static const struct {
    int val;
    int id;
} chan_spacing_table[] = {
    {  100000, CHANNEL_SPACING_100  },
    {  200000, CHANNEL_SPACING_200  },
    {  250000, CHANNEL_SPACING_250  },
    {  400000, CHANNEL_SPACING_400  },
    {  600000, CHANNEL_SPACING_600  },
    {  800000, CHANNEL_SPACING_800  },
    { 1200000, CHANNEL_SPACING_1200 },
};

int ws_regdb_chan_spacing_id(int val)
{
    int i;

    for (i = 0; i < ARRAY_SIZE(chan_spacing_table); i++)
        if (val == chan_spacing_table[i].val)
            return chan_spacing_table[i].id;
    return CHANNEL_SPACING_UNDEF;
}

int ws_regdb_chan_spacing_from_id(int id)
{
    int i;

    for (i = 0; i < ARRAY_SIZE(chan_spacing_table); i++)
        if (id == chan_spacing_table[i].id)
            return chan_spacing_table[i].val;
    return 0;
}

bool ws_regdb_is_std(uint8_t reg_domain, uint8_t phy_mode_id)
{
    int i, j;

    for (i = 0; chan_params_table[i].chan0_freq; i++) {
        if (chan_params_table[i].reg_domain == reg_domain) {
            for (j = 0; chan_params_table[i].valid_phy_modes[j]; j++)
                if (chan_params_table[i].valid_phy_modes[j] == phy_mode_id)
                    return true;
        }
    }
    return false;
}

// IEEE 802.15.4 21. SUN OFDM PHY
#define OFDM_SYMBOL_DURATION_US 120

int ws_regdb_frame_duration_ms(const struct phy_params *phy, size_t len)
{
    // Wi-SUN PHY 2v03 6.1.1 Preamble Length
    static const uint8_t fsk_preamble_len[] = { 8, 8, 8, 8, 12, 12, 12, 24 };
    // IEEE 802.15.4-2024 Table 21-9 PHR Symbols for SUN OFDM PHY options
    static const uint8_t ofdm_phr_symbols[][8] = {
        {  3,  3, 3, 3, 3, 3, 3, 3 }, // Option 1
        {  6,  6, 6, 6, 6, 6, 6, 6 }, // Option 2
        { 12,  6, 6, 6, 6, 6, 6, 6 }, // Option 3
        { 24, 24, 6, 6, 6, 6, 6, 6 }, // Option 4
    };
    size_t symbols = 0;
    size_t bits;

    len += 4; // FCS
    switch (phy->modulation) {
    case MODULATION_2FSK:
        len += 2; // PHR
        if (phy->fec)
            len *= 2;
        len += fsk_preamble_len[(phy->phy_mode_id & 0x0f) - 1];
        len += 2; // SFD
        return divup(len * 8 * 1000, phy->datarate);
    case MODULATION_OFDM:
        symbols += 4; // STF
        symbols += 2; // LTF
        symbols += ofdm_phr_symbols[phy->ofdm_option - 1][phy->ofdm_mcs];
        bits = len * 8;
        bits += 6; // PPDU Tail
        // IEEE 802.15.4-2024 21.4.10 Pad field
        if (phy->ofdm_option == 4 && phy->ofdm_mcs == 0)
            symbols += 2 * divup(bits * 1000000 / (2 * phy->datarate), OFDM_SYMBOL_DURATION_US);
        else
            symbols += divup(bits * 1000000 / phy->datarate, OFDM_SYMBOL_DURATION_US);
        return divup(symbols * OFDM_SYMBOL_DURATION_US, 1000);
    default:
        return divup(len * 8 * 1000, phy->datarate);
    }
}

const char *tr_modulation(int modulation)
{
    static const struct name_value table[] = {
        { "fsk",    MODULATION_2FSK, },
        { "ofdm",   MODULATION_OFDM, },
        { "o-qpsk", MODULATION_OQPSK, },
    };

    return val_to_str(modulation, table, "???");
}
