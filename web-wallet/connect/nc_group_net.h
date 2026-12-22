/*
 * Nodus Connect — the group day bucket on the network: the own OPEN entry of
 * (group, v, day) is read, united with this device's items and stored
 * (docs/plans/approved/2026-12-22-new-dht-kademlia.md 4.10, 7.3).
 * nc_group.c stays the pure codec; this file is the one place where a bucket
 * meets nc_read_one / nc_put.
 */
#ifndef NC_GROUP_NET_H
#define NC_GROUP_NET_H

#include "nc_core.h"
#include "nc_group.h"

#define NC_GROUP_BUCKET_TTL (7u * 24u * 3600u)   /* decision item 10: 7 days */

typedef enum {
    NC_BUCKET_PUBLISHED = 0,
    NC_BUCKET_UNCHANGED,   /* the entry read already holds every item         */
    NC_BUCKET_WAIT,        /* the own entry could not be read: nothing written */
    NC_BUCKET_REFUSED,     /* the entry read does not decode, or is not this
                            * identity's: not overwritten                      */
    NC_BUCKET_FULL,        /* over 100 items or 1 MiB: nothing written         */
    NC_BUCKET_FAILED       /* the store did not end STORED                     */
} nc_bucket_status_t;

typedef struct {
    nc_bucket_status_t status;
    nc_outcome_t outcome;          /* how the own entry was read              */
    nc_why_t     why;
    nc_put_t     put;              /* the store, if one was made              */
    size_t       count;            /* PUBLISHED / UNCHANGED: the items on the
                                    * network after this call, in order       */
    uint8_t      ids[NC_GROUP_BUCKET_ITEMS_MAX][NC_GROUP_MSG_ID_LEN];
} nc_bucket_result_t;

/**
 * `items` = this device's own items for the bucket, concatenated, each as
 * nc_group_msg_seal made it; each must parse and carry gid / v / day and this
 * identity as its sender. The stored bucket is the items of the entry read in
 * this call, in their order, then the items it lacks. `addr` is the own entry
 * (nc_addr_group_bucket with this identity). On STALE the entry is read again
 * and the union is made on THAT version (4.10); at most one repeat.
 * @return NC_OK (see status); NC_ERR_ARG: an item is not this bucket's,
 *         nothing read or sent; NC_ERR_INTERNAL: a fault, nothing sent.
 */
int nc_group_bucket_add(const nc_ctx_t *ctx, const nc_addr_t *addr,
                        const uint8_t gid[NC_GROUP_ID_LEN], uint32_t v, uint32_t day,
                        const uint8_t *items, size_t items_len,
                        nc_bucket_result_t *res);

#endif
