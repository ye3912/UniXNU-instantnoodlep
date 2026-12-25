/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Disjoint 1.5 GiB iOS 16 UFS persistence layout and IN2020K1 key-state metadata. */
#ifndef IN2020_PERSIST_META_H
#define IN2020_PERSIST_META_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* LUN 0 (4 KiB logical blocks, capacity 0x03ae4800, userdata [0x003f13a8, 0x03ae47fa]):
 *   - SHNGROOT (OS + SystemOS, 8,380,219,392 B = 0x1f3800 blks): [0x003f13a8, 0x005e4ba8)
 *   - iOS 16 1.5 GiB Persistent Store (this header):             [0x039647cd, 0x039c47dd)
 *   - iPadOS 17 3 GiB OwnerData Store (NEVER TOUCH):             [0x039c47dd, 0x03a847f6)
 */
#define IN2020_UFS_LUN0_BLOCKS        0x03ae4800ULL
#define IN2020_UFS_USER_FIRST         0x003f13a8ULL
#define IN2020_UFS_USER_LAST          0x03ae47faULL
#define IN2020_UFS_SHNGROOT_END       0x005e4ba8ULL
#define IN2020_IPADOS_STORE_FIRST     0x039c47ddU
#define IN2020_IPADOS_STORE_END       0x03a847f6U
#define IN2020_IPADOS_STORE_PAGES     786432ULL

#define IN2020_PERSIST_BLOCK_BYTES    4096U
#define IN2020_PERSIST_PAGES          393216ULL   /* 1536 MiB / 4096 = 0x60000 */
#define IN2020_PERSIST_BITMAP_BLKS    12ULL       /* ceil(393216 / 32768) */
#define IN2020_PERSIST_OVERLAY_BLKS   (1ULL + IN2020_PERSIST_BITMAP_BLKS + IN2020_PERSIST_PAGES) /* 393229 = 0x6000d */
#define IN2020_PERSIST_META_BLK       393229ULL   /* relative 0x6000d -> LBA 0x039c47da */
#define IN2020_PERSIST_BANK_BLK       393230ULL   /* relative 0x6000e -> LBA 0x039c47db */
#define IN2020_PERSIST_NONCE_BLK      393231ULL   /* relative 0x6000f -> LBA 0x039c47dc */
#define IN2020_PERSIST_TOTAL_BLKS     393232ULL   /* 0x60010 */

#define IN2020_UFS_STORE_END          IN2020_IPADOS_STORE_FIRST
#define IN2020_UFS_STORE_FIRST        (IN2020_UFS_STORE_END - (uint32_t)IN2020_PERSIST_TOTAL_BLKS) /* 0x039647cd */

#define IN2020_META_MAGIC             "IN2020K1"
#define IN2020_META_VERSION           1U
#define IN2020_META_FLAG_COMMITTED    (1U << 0)
#define IN2020_META_UTC_MIN           1704067200ULL /* 2024-01-01T00:00:00Z */
#define IN2020_META_UTC_MAX           4102444800ULL /* 2100-01-01T00:00:00Z */
#define IN2020_META_ENCODED_BYTES     156U

#if defined(__cplusplus)
#define IN2020_PERSIST_SASSERT(cond, msg) static_assert(cond, msg)
#else
#define IN2020_PERSIST_SASSERT(cond, msg) _Static_assert(cond, msg)
#endif

IN2020_PERSIST_SASSERT(IN2020_UFS_STORE_FIRST == 0x039647cdU, "iOS 16 store start LBA");
IN2020_PERSIST_SASSERT(IN2020_UFS_STORE_END == 0x039c47ddU, "iOS 16 store exclusive end == iPadOS 17 start");
IN2020_PERSIST_SASSERT(IN2020_UFS_STORE_END <= IN2020_IPADOS_STORE_FIRST, "disjoint from iPadOS 17 OwnerData");
IN2020_PERSIST_SASSERT(IN2020_UFS_STORE_FIRST > IN2020_UFS_SHNGROOT_END, "disjoint from SHNGROOT");
IN2020_PERSIST_SASSERT(IN2020_UFS_STORE_FIRST >= IN2020_UFS_USER_FIRST, "inside userdata lower bound");
IN2020_PERSIST_SASSERT(IN2020_UFS_STORE_END <= IN2020_UFS_USER_LAST + 1ULL, "inside userdata upper bound");
IN2020_PERSIST_SASSERT(IN2020_PERSIST_OVERLAY_BLKS == IN2020_PERSIST_META_BLK, "meta follows overlay");
IN2020_PERSIST_SASSERT(IN2020_PERSIST_TOTAL_BLKS == 0x60010ULL, "exact total store blocks");

struct in2020_persist_meta {
    uint32_t version;
    uint32_t flags;
    uint64_t generation;
    uint64_t pages;
    uint64_t host_utc;
    uint8_t  container_uuid[16];
    uint8_t  seed_sha256[32];
    uint8_t  bank_sha256[32];
    uint8_t  nonce_sha256[32];
};

static inline uint32_t
in2020_meta_crc32(const uint8_t *data, size_t bytes)
{
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0; i < bytes; ++i) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1U)));
        }
    }
    return ~crc;
}

static inline void
in2020_meta_put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static inline void
in2020_meta_put64(uint8_t *p, uint64_t v)
{
    in2020_meta_put32(p, (uint32_t)(v & 0xffffffffU));
    in2020_meta_put32(p + 4, (uint32_t)(v >> 32));
}

static inline uint32_t
in2020_meta_get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t
in2020_meta_get64(const uint8_t *p)
{
    return (uint64_t)in2020_meta_get32(p) | ((uint64_t)in2020_meta_get32(p + 4) << 32);
}

static inline int
in2020_meta_nonzero(const uint8_t *p, size_t n)
{
    unsigned any = 0;
    for (size_t i = 0; i < n; ++i) any |= p[i];
    return any != 0;
}

/* Refuse to touch a window whose block 0 carries another subsystem's signature. */
static inline int
in2020_persist_block0_is_foreign(const uint8_t block[IN2020_PERSIST_BLOCK_BYTES])
{
    if (!memcmp(block, "SHNGROOT", 8)) return 1;
    if (!memcmp(block, "EFI PART", 8)) return 2;
    if (!memcmp(block + 32, "NXSB", 4)) return 3;
    if (!memcmp(block, "SHNGDATA", 8) &&
        in2020_meta_get64(block + 16) == IN2020_IPADOS_STORE_PAGES) {
        return 4;
    }
    return 0;
}

/* Layout of 4096-byte IN2020K1 block:
 *   [0..7]     magic "IN2020K1"
 *   [8..11]    version (1)
 *   [12..15]   flags (bit 0 = committed)
 *   [16..23]   generation
 *   [24..31]   pages (393216)
 *   [32..39]   host_utc
 *   [40..55]   container_uuid[16]
 *   [56..87]   seed_sha256[32]
 *   [88..119]  bank_sha256[32]
 *   [120..151] nonce_sha256[32]
 *   [152..155] crc32 over [0..151]
 *   [156..4095] zero
 */
static inline void
in2020_persist_meta_encode(uint8_t block[IN2020_PERSIST_BLOCK_BYTES],
                           const struct in2020_persist_meta *m)
{
    memset(block, 0, IN2020_PERSIST_BLOCK_BYTES);
    memcpy(block + 0, IN2020_META_MAGIC, 8);
    in2020_meta_put32(block + 8, m->version);
    in2020_meta_put32(block + 12, m->flags);
    in2020_meta_put64(block + 16, m->generation);
    in2020_meta_put64(block + 24, m->pages);
    in2020_meta_put64(block + 32, m->host_utc);
    memcpy(block + 40, m->container_uuid, 16);
    memcpy(block + 56, m->seed_sha256, 32);
    memcpy(block + 88, m->bank_sha256, 32);
    memcpy(block + 120, m->nonce_sha256, 32);
    in2020_meta_put32(block + 152, in2020_meta_crc32(block, 152));
}

/* Returns 0 if block is a valid committed IN2020K1 matching expected generation/seed;
 * nonzero error code otherwise. */
static inline int
in2020_persist_meta_decode(const uint8_t block[IN2020_PERSIST_BLOCK_BYTES],
                           uint64_t expected_gen,
                           const uint8_t expected_seed[32],
                           struct in2020_persist_meta *out)
{
    if (memcmp(block + 0, IN2020_META_MAGIC, 8)) return 1;
    if (in2020_meta_get32(block + 8) != IN2020_META_VERSION) return 2;
    if (in2020_meta_get32(block + 152) != in2020_meta_crc32(block, 152)) return 3;
    for (unsigned i = IN2020_META_ENCODED_BYTES; i < IN2020_PERSIST_BLOCK_BYTES; ++i) {
        if (block[i]) return 4;
    }
    struct in2020_persist_meta tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.version = in2020_meta_get32(block + 8);
    tmp.flags = in2020_meta_get32(block + 12);
    tmp.generation = in2020_meta_get64(block + 16);
    tmp.pages = in2020_meta_get64(block + 24);
    tmp.host_utc = in2020_meta_get64(block + 32);
    memcpy(tmp.container_uuid, block + 40, 16);
    memcpy(tmp.seed_sha256, block + 56, 32);
    memcpy(tmp.bank_sha256, block + 88, 32);
    memcpy(tmp.nonce_sha256, block + 120, 32);

    if ((tmp.flags & IN2020_META_FLAG_COMMITTED) == 0) return 5;
    if (tmp.flags & ~IN2020_META_FLAG_COMMITTED) return 6;
    if (!tmp.generation || tmp.generation != expected_gen) return 7;
    if (tmp.pages != IN2020_PERSIST_PAGES) return 8;
    if (tmp.host_utc < IN2020_META_UTC_MIN || tmp.host_utc > IN2020_META_UTC_MAX) return 9;
    if (!in2020_meta_nonzero(tmp.container_uuid, 16)) return 10;
    if (memcmp(tmp.seed_sha256, expected_seed, 32)) return 11;
    if (!in2020_meta_nonzero(tmp.bank_sha256, 32)) return 12;
    if (!in2020_meta_nonzero(tmp.nonce_sha256, 32)) return 13;
    if (out) *out = tmp;
    return 0;
}

#ifdef __cplusplus
}
#endif
#endif /* IN2020_PERSIST_META_H */
