/*
 * SPDX-License-Identifier: LicenseRef-MSLA
 * Copyright (c) 2026 Silicon Laboratories Inc. (www.silabs.com)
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
#include "common/rand.h"
#include "common/log.h"

#include "ws_lto.h"

// Compute the divisors of val closest to q_ref, possibly including 1 and val
static void ws_lto_calc_closest_divisors(uint24_t val, uint24_t q_ref,
                                         uint24_t *below, uint24_t *above)
{
    uint24_t q, _q;

    *below = 0;
    *above = 0;
    // Iterate through divisors from 1 to sqrt(val)
    for (q = 1; q * q <= val; q++) {
        if (val % q == 0) {
            if (q <= q_ref) {
                *below = q;
            } else {
                *above = q;
                return;
            }
        }
    }
    // Iterate through the remaining divisors
    q--;
    for (; q > 0; q--) {
        _q = val / q;
        if (val % _q == 0) {
            if (_q <= q_ref) {
                *below = _q;
            } else {
                *above = _q;
                return;
            }
        }
    }
}

// Compute the Adjusted Listening Interval to be included in the LTO-IE
// See Wi-SUN FAN 1.1v06 6.3.4.6.4.2.1.2 FFN Processing of LFN PAN Advertisement Solicit
uint24_t ws_lto_calc_interval(uint24_t uc_interval, uint24_t bc_interval,
                              uint24_t uc_interval_min, uint24_t uc_interval_max)
{
    uint24_t q_above, q_below, r;

    if (!bc_interval || !uc_interval || !uc_interval_min || !uc_interval_max)
        return 0;
    /*
     * Consider that an LFN advertizing an interval out of NR-IE bounds has its
     * reasons, do not proceed to do any adjustment.
     */
    if (uc_interval < uc_interval_min || uc_interval > uc_interval_max) {
        WARN("LUS-IE interval incoherent with NR-IE, cannot compute LTO-IE");
        return 0;
    }

    if (uc_interval > bc_interval) {
        /*
         * Current state:
         *   uc = q * bc + r
         * Desired state:
         *   uc' = q' * bc
         * This can be solved arithmetically:
         *   for a bigger interval:  uc' = uc + bc - r = (q + 1) * bc
         *   for a smaller interval: uc' = uc - r = q * bc
         */
        r = uc_interval % bc_interval;
        if (r == 0)
            return uc_interval; // No need to adjust
        if (uc_interval + bc_interval - r <= uc_interval_max)
            return uc_interval + bc_interval - r; // Extend interval
        if (uc_interval - r >= uc_interval_min)
            return uc_interval - r; // Reduce interval
        return uc_interval; // No multiple available in range
    } else {
        /*
         * Current state:
         *   bc = q * uc + r
         * Desired state:
         *   bc = q' * uc'
         * This case is much more difficult. The solution proposed here is
         * iterate through divisors of bc to find those closest to q:
         *   q_below <= q < q_above
         *   for a bigger interval:  uc' = bc / q_below
         *   for a smaller interval: uc' = bc / q_above
         */
        if (bc_interval % uc_interval == 0)
            return uc_interval; // No need to adjust

        ws_lto_calc_closest_divisors(bc_interval, bc_interval / uc_interval,
                                     &q_below, &q_above);

        if (q_above && bc_interval / q_above >= uc_interval_min)
            return bc_interval / q_above; // Reduce interval
        if (q_below && bc_interval / q_below <= uc_interval_max)
            return bc_interval / q_below; // Extend interval
        return uc_interval; // No sub-multiple available in range
    }
}

uint24_t ws_lto_calc_offset(uint24_t uc_interval, uint32_t bc_interval)
{
    const int slot_ms = 300; // Arbitrary
    int slot_max;

    // Cannot optimize with short intervals, do nothing.
    if (uc_interval < 2 * slot_ms || bc_interval < 2 * slot_ms)
        return 0;

    /*
     * This simple algorithm ensures that the LFN broadcast schedule will not
     * overlap with any LFN unicast schedule by dividing the LFN broadcast
     * interval into "LTO slots", and randomly offsetting the LFN unicast
     * schedule to align with a LTO slot. Discard the LTO slots that are too
     * close to the broadcast listening window. The algorithm assumes that the
     * unicast and broadcast have a multiplicative relationship, and limits the
     * range of acceptable offsets accordingly:
     *
     * If unicast is a multiple of broadcast:
     *
     * -*|*-----------*|*-----------*|*-----------*|*-----------*|*- LFN BC with margin
     * --|------|------|------|------|------|------|------|------|-- LFN UC aligned
     *     <-->        Acceptable offset
     *
     * If unicast is a sub-multiple of broadcast:
     *
     * -*|*-----------*|*-----------*|*-----------*|*-----------*|*- LFN BC with margin
     * --|---------------------------|---------------------------|-- LFN UC aligned
     *     <---------> Acceptable offset
     *
     * TODO: Track which LTO slots are already assigned to minimize overlap.
     */
    if (uc_interval >= bc_interval)
        slot_max = bc_interval / slot_ms;
    else
        slot_max = uc_interval / slot_ms;

    return slot_ms * rand_get_random_in_range(1, slot_max - 1);
}
