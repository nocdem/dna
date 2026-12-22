/**
 * Nodus — the media types of the old client methods (m_put, m_meta, m_chunk)
 *
 * The media store itself is removed with the old DHT; no node serves these
 * methods any more. The types stay, under the old file name, only because the
 * client library's side of the methods still stands until Connect has moved to
 * the new DHT: nodus/nodus.h includes this file and nodus_media_meta_t is in
 * its interface (also used by protocol/nodus_tier2.h and the old messenger).
 * This file goes with that code.
 *
 * @file nodus_media_storage.h
 */

#ifndef NODUS_MEDIA_STORAGE_H
#define NODUS_MEDIA_STORAGE_H

#include "nodus/nodus_types.h"

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    NODUS_MEDIA_IMAGE = 0,
    NODUS_MEDIA_VIDEO = 1,
    NODUS_MEDIA_AUDIO = 2
} nodus_media_type_t;

typedef struct {
    uint8_t     content_hash[64];    /* SHA3-512 */
    char        owner_fp[129];       /* hex fingerprint */
    uint8_t     media_type;          /* nodus_media_type_t */
    uint64_t    total_size;
    uint32_t    chunk_count;
    bool        encrypted;
    uint32_t    ttl;
    uint64_t    created_at;
    uint64_t    expires_at;
    bool        complete;
} nodus_media_meta_t;

#ifdef __cplusplus
}
#endif

#endif /* NODUS_MEDIA_STORAGE_H */
