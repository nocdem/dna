/**
 * @file nodus/tests/test_ss_channels.c
 * @brief State sync: the collision check of the AD-5 row for channel 0x62
 *        (plan docs/plans/approved/2026-12-10-statesync.md §2.4 AD-5, §5.2,
 *        §5.3 item 5).
 *
 * ── WHAT IT PROVES ─────────────────────────────────────────────────────
 *  Every channel id the 4004 host can list in its NodeInfo once the state
 *  sync channels are registered (PEX 0x00, consensus 0x20-0x23, mempool
 *  0x30, evidence 0x38, block sync 0x40, statesync 0x60 / 0x61, backfill
 *  0x62, the nodus reactors 0x70-0x73) is DISTINCT, 0x62 is not any of the
 *  others, and the list fits CMT_P2P_MAX_NUM_CHANNELS.
 * ── FLAGS vs ENVIRONMENT ───────────────────────────────────────────────
 *  None. ── LEAVES BEHIND ── nothing.
 * ── FALSELY PASS ───────────────────────────────────────────────────────
 *  The list is written from the headers' macros; a channel registered by a
 *  file that has no macro is not seen (grep of the sources for new channel
 *  literals is the complement).
 *
 * Copyright (c) 2026 nocdem - SPDX-License-Identifier: Apache-2.0
 */

#include "witness/nodus_witness_p2p.h"
#include "dnac/cmt_bsync_msgs.h"
#include "dnac/cmt_evr.h"
#include "dnac/cmt_mem.h"
#include "dnac/cmt_p2p_nodeinfo.h"
#include "dnac/cmt_p2p_pex.h"
#include "dnac/cmt_ps.h"
#include "dnac/cmt_ss_messages.h"

#include <stdio.h>

int main(void) {
    const unsigned ids[] = {
        CMT_P2P_PEX_CHANNEL, CMT_CONR_STATE_CHANNEL, CMT_CONR_DATA_CHANNEL,
        CMT_CONR_VOTE_CHANNEL, CMT_CONR_VOTE_SET_BITS_CHANNEL, CMT_MEM_CHANNEL,
        CMT_EVR_CHANNEL, CMT_BSYNC_CHANNEL, CMT_SS_SNAPSHOT_CHANNEL,
        CMT_SS_CHUNK_CHANNEL, NODUS_P2P_CH_SSBACKFILL, NODUS_P2P_CH_GBUNDLE,
        NODUS_P2P_CH_CC_APPR, NODUS_P2P_CH_STPROBE, NODUS_P2P_CH_STFETCH,
    };
    const size_t n = sizeof(ids) / sizeof(ids[0]);
    int bad = 0;
    for (size_t i = 0; i < n; i++)
        for (size_t j = i + 1; j < n; j++)
            if (ids[i] == ids[j]) {
                fprintf(stderr, "T-SSCHAN FAIL: channel 0x%02x listed twice "
                        "(entries %zu and %zu)\n", ids[i], i, j);
                bad++;
            }
    if (NODUS_P2P_CH_SSBACKFILL != 0x62) {
        fprintf(stderr, "T-SSCHAN FAIL: the backfill channel is not 0x62\n");
        bad++;
    }
    if (n > CMT_P2P_MAX_NUM_CHANNELS) {
        fprintf(stderr, "T-SSCHAN FAIL: %zu channels exceed the NodeInfo "
                "bound %d\n", n, CMT_P2P_MAX_NUM_CHANNELS);
        bad++;
    }
    if (bad) return 1;
    printf("T-SSCHAN: PASS (%zu channels, bound %d)\n", n,
           CMT_P2P_MAX_NUM_CHANNELS);
    return 0;
}
