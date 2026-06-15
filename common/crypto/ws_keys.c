/*
 * SPDX-License-Identifier: LicenseRef-MSLA
 * Copyright (c) 2021-2024 Silicon Laboratories Inc. (www.silabs.com)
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
#include <fnmatch.h>
#include <string.h>

#include "common/log.h"
#include "common/mathutils.h"
#include "common/mbedtls_extra.h"
#include "common/key_value_storage.h"
#include "common/bits.h"

#include "ws_keys.h"

// GTK Liveness: BIT(i) is 1 if gtks[i] is live, 0 if gtks[i] is expired
uint8_t ws_gtkl(const struct ws_gtk *gtks, int count)
{
    uint8_t gtkl = 0;

    for (int i = 0; i < count; i++)
        if (ws_gtk_installed(&gtks[i]))
            gtkl |= BIT(i);
    return gtkl;
}

void ws_gtk_clear(struct timer_group *group, struct ws_gtk *gtk)
{
    memset(gtk->key, 0, sizeof(gtk->key));
    gtk->frame_counter = 0;
    timer_stop(group, &gtk->expiration_timer);
}

//   Wi-SUN FAN 1.1v08 6.5.4.1.1 Group AES Key (GAK)
// GAK = Truncate-128(SHA-256(Network Name || L/GTK[X])
void ws_generate_gak(const char *netname, const uint8_t gtk[16], uint8_t gak[16])
{
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    uint8_t hash[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];

    xpsa_hash_setup(&op, PSA_ALG_SHA_256);
    xpsa_hash_update(&op, (void *)netname, strlen(netname));
    xpsa_hash_update(&op, gtk, 16);
    xpsa_hash_finish(&op, hash, sizeof(hash), (size_t[1]){ });
    memcpy(gak, hash, 16);
}

/*
 *   Wi-SUN FAN 1.1v08 6.3.2.2.2 Pairwise Transient Key ID KDE (PTKID)
 *  PTKID = HMAC-SHA1-128(PTK, "PTK Name" || AA || SPA)
 */
void ws_derive_ptkid(const uint8_t ptk[48], const uint8_t auth_eui64[8], const uint8_t supp_eui64[8],
                     uint8_t ptkid[16])
{
    static const char *label = "PTK Name";
    psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
    uint8_t hmac[PSA_HASH_LENGTH(PSA_ALG_SHA_1)];
    mbedtls_svc_key_id_t key_id;

    key_id = psa_import_key_hmac(ptk, 48, PSA_ALG_SHA_1);
    xpsa_mac_sign_setup(&op, key_id, PSA_ALG_HMAC(PSA_ALG_SHA_1));
    xpsa_mac_update(&op, (const uint8_t *)label, strlen(label));
    xpsa_mac_update(&op, auth_eui64, 8);
    xpsa_mac_update(&op, supp_eui64, 8);
    xpsa_mac_sign_finish(&op, hmac, sizeof(hmac), (size_t[1]){ });
    psa_destroy_key(key_id);

    memcpy(ptkid, hmac, 16);
}

#define WS_GTK_COUNTER_FILENAME_LEN 32 // counter-xx:xx:xx:xx:xx:xx:xx:xx

static void ws_gtk_counter_filename(const uint8_t gtk[16],
                                    char filename[WS_GTK_COUNTER_FILENAME_LEN])
{
    uint8_t hash[PSA_HASH_LENGTH(PSA_ALG_SHA_256)];

    xpsa_hash_compute(PSA_ALG_SHA_256, gtk, 16,
                      hash, sizeof(hash), (size_t[1]){ });
    strcpy(filename, "counter-");
    str_bytes(hash + 24, 8, NULL, filename + strlen(filename),
              WS_GTK_COUNTER_FILENAME_LEN - strlen(filename), DELIM_COLON);
}

void ws_gtk_counter_load(struct ws_gtk *gtk)
{
    char filename[WS_GTK_COUNTER_FILENAME_LEN];
    struct storage_parse_info *info;

    gtk->frame_counter = 0;

    ws_gtk_counter_filename(gtk->key, filename);
    info = storage_open_prefix(filename, "r");
    if (!info)
        return;

    while (storage_parse_line(info) != EOF) {
        if (!fnmatch("frame_counter", info->key, 0))
            gtk->frame_counter = add32sat(strtoul(info->value, NULL, 0),
                                          WS_GTK_COUNTER_INC);
        else
            WARN("%s:%d: invalid key: '%s'", info->filename, info->linenr, info->line);
    }

    storage_close(info);
}

void ws_gtk_counter_store(const struct ws_gtk *gtk)
{
    char filename[WS_GTK_COUNTER_FILENAME_LEN];
    struct storage_parse_info *info;

    ws_gtk_counter_filename(gtk->key, filename);
    info = storage_open_prefix(filename, "w");
    if (!info)
        return;

    fprintf(info->file, "frame_counter = %u\n", gtk->frame_counter);

    storage_close_flush(info);
}

void ws_gtk_counter_del(const struct ws_gtk *gtk)
{
    char filename[WS_GTK_COUNTER_FILENAME_LEN];

    ws_gtk_counter_filename(gtk->key, filename);
    storage_delete((const char *[]){ filename, NULL });
}
