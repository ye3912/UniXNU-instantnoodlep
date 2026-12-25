/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* r236: 16 GiB persistent iOS 16 UFS store layout strictly disjoint from SHNGROOT,
 * legacy r214 1.5 GiB store [0x039647cd, 0x039c47dd), and iPadOS 17 OwnerData [0x039c47dd, 0x03a847f6). */
#ifndef IN2020_PERSIST_META_R236_H
#define IN2020_PERSIST_META_R236_H

#include "IN2020PersistMeta.h"

/* LUN 0 (4 KiB logical blocks, capacity 0x03ae4800, userdata [0x003f13a8, 0x03ae47fa]):
 *   - SHNGROOT (OS + SystemOS):                 [0x003f13a8, 0x005e4ba8)
 *   - r236 16 GiB iOS 16 Persistent Store:      [0x03564749, 0x039647cd)  (0x400084 blks)
 *   - Legacy r203-r235 1.5 GiB Store (boot_b):  [0x039647cd, 0x039c47dd)  (READ-ONLY migration source)
 *   - Legacy iPadOS 17 3 GiB Store:             [0x039c47dd, 0x03a847f6)  (UNTOUCHED)
 */
#define IN2020_BIG_DATA_BYTES         (16ULL * 1024ULL * 1024ULL * 1024ULL)
#define IN2020_BIG_PAGES              4194304ULL  /* 16 GiB / 4096 = 0x400000 */
#define IN2020_BIG_BITMAP_BLKS        128ULL      /* 4194304 / 32768 = 0x80 (512 KiB) */
#define IN2020_BIG_OVERLAY_BLKS       (1ULL + IN2020_BIG_BITMAP_BLKS + IN2020_BIG_PAGES) /* 4194433 = 0x400081 */
#define IN2020_BIG_META_BLK           4194433ULL  /* relative 0x400081 -> LBA 0x039647ca */
#define IN2020_BIG_BANK_BLK           4194434ULL  /* relative 0x400082 -> LBA 0x039647cb */
#define IN2020_BIG_NONCE_BLK          4194435ULL  /* relative 0x400083 -> LBA 0x039647cc */
#define IN2020_BIG_TOTAL_BLKS         4194436ULL  /* 0x400084 */

#define IN2020_BIG_UFS_END            IN2020_UFS_STORE_FIRST /* 0x039647cd */
#define IN2020_BIG_UFS_FIRST          (IN2020_BIG_UFS_END - (uint32_t)IN2020_BIG_TOTAL_BLKS) /* 0x03564749 */

/* Legacy read-only LBAs for automatic one-time sealed QSEE nonce + host_utc migration. */
#define IN2020_LEGACY_META_LBA        (IN2020_UFS_STORE_FIRST + (uint32_t)IN2020_PERSIST_META_BLK)  /* 0x039c47da */
#define IN2020_LEGACY_NONCE_LBA       (IN2020_UFS_STORE_FIRST + (uint32_t)IN2020_PERSIST_NONCE_BLK) /* 0x039c47dc */

/* Build-time calendar floor (2026-12-03 16:05:00 CST = 2026-12-03 08:05:00 UTC) so TLS never sees 1970-01-01. */
#define IN2020_WALLCLOCK_FLOOR_UTC    1796285100ULL

IN2020_PERSIST_SASSERT(IN2020_BIG_UFS_FIRST == 0x03564749U, "16 GiB iOS 16 store start LBA");
IN2020_PERSIST_SASSERT(IN2020_BIG_UFS_END == 0x039647cdU, "16 GiB store disjoint from r214 1.5 GiB store");
IN2020_PERSIST_SASSERT(IN2020_BIG_UFS_FIRST > IN2020_UFS_SHNGROOT_END, "16 GiB store disjoint from SHNGROOT");
IN2020_PERSIST_SASSERT(IN2020_BIG_UFS_FIRST >= IN2020_UFS_USER_FIRST, "16 GiB store inside userdata");
IN2020_PERSIST_SASSERT(IN2020_BIG_TOTAL_BLKS == 0x400084ULL, "16 GiB exact store blocks");

static inline int
in2020_big_meta_decode(const uint8_t block[IN2020_PERSIST_BLOCK_BYTES],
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
    if (tmp.pages != IN2020_BIG_PAGES) return 8;
    if (tmp.host_utc < IN2020_META_UTC_MIN || tmp.host_utc > IN2020_META_UTC_MAX) return 9;
    if (!in2020_meta_nonzero(tmp.container_uuid, 16)) return 10;
    if (memcmp(tmp.seed_sha256, expected_seed, 32)) return 11;
    if (!in2020_meta_nonzero(tmp.bank_sha256, 32)) return 12;
    if (!in2020_meta_nonzero(tmp.nonce_sha256, 32)) return 13;
    if (out) *out = tmp;
    return 0;
}

#endif /* IN2020_PERSIST_META_R236_H */
