// SPDX-License-Identifier: BSD-2-Clause-Patent
// Order 2 (ufs.md): Persistent UFS overlay & IN2020K1 state machine for IN2020DataRamBlock.
// Included inside r203's transformed IN2020DataRamBlock.cpp (never modifies r127).

#include <sys/errno.h>
#include <mach/mach_time.h>
#include "PersistOverlay.h"
#include "IN2020PersistMeta.h"

extern "C" {
uint32_t in2020_ufs_store_mode(void);
uint32_t in2020_ufs_store_reset_requested(void);
uint32_t in2020_ufs_store_gpt_check(void);
int in2020_ufs_store_open(uint64_t blocks, uint64_t *firstLba);
int in2020_ufs_store_read(uint64_t relative, uint32_t blocks, void *dst);
int in2020_ufs_store_write(uint64_t relative, uint32_t blocks, const void *src);
int in2020_ufs_store_sync(void);
}

namespace {

struct In2020StoreOps {
    bool read(uint64_t block, uint32_t count, void *dst) {
        if (block >= IN2020_PERSIST_OVERLAY_BLKS || count > IN2020_PERSIST_OVERLAY_BLKS - block) {
            return false;
        }
        return in2020_ufs_store_read(block, count, dst) != 0;
    }
    bool write(uint64_t block, uint32_t count, const void *src) {
        if (block >= IN2020_PERSIST_OVERLAY_BLKS || count > IN2020_PERSIST_OVERLAY_BLKS - block) {
            return false;
        }
        return in2020_ufs_store_write(block, count, src) != 0;
    }
    bool sync() {
        return in2020_ufs_store_sync() != 0;
    }
};

static inline bool in2020_bit_get(const uint8_t *bits, uint64_t i) {
    return ((bits[i >> 3] >> (i & 7)) & 1U) != 0;
}

static inline void in2020_bit_set(uint8_t *bits, uint64_t i) {
    bits[i >> 3] |= uint8_t(1U << (i & 7));
}

static inline uint64_t in2020_persist_boot_ms(void) {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000000ULL;
}

static IN2020DataRamBlock *in2020_persist_block_owner;
static bool in2020_persist_active_flag;
static bool in2020_persist_resumed_flag;
static uint64_t in2020_persist_gen_val;
static uint64_t in2020_persist_present_val;
static uint64_t in2020_persist_utc_val;
static uint8_t in2020_persist_seed_sha[32];
static uint8_t in2020_persist_bank_sha[32];
static uint8_t in2020_persist_nonce_sha[32];
static bool in2020_persist_bank_sha_set;
static bool in2020_persist_nonce_sha_set;
static uint8_t in2020_persist_expected_container[16];

} // namespace

extern "C" bool in2020_persist_is_active(void) {
    return __atomic_load_n(&in2020_persist_active_flag, __ATOMIC_ACQUIRE);
}

extern "C" bool in2020_persist_is_resumed(void) {
    return __atomic_load_n(&in2020_persist_resumed_flag, __ATOMIC_ACQUIRE);
}

extern "C" uint64_t in2020_persist_generation(void) {
    return __atomic_load_n(&in2020_persist_gen_val, __ATOMIC_ACQUIRE);
}

extern "C" uint64_t in2020_persist_present_pages(void) {
    return __atomic_load_n(&in2020_persist_present_val, __ATOMIC_ACQUIRE);
}

extern "C" uint64_t in2020_persist_host_utc(void) {
    return __atomic_load_n(&in2020_persist_utc_val, __ATOMIC_ACQUIRE);
}

extern "C" bool in2020_persist_get_expected_bank_sha(uint8_t out[32]) {
    if (!out || !in2020_persist_is_resumed() || !in2020_persist_bank_sha_set) return false;
    memcpy(out, in2020_persist_bank_sha, 32);
    return true;
}

extern "C" bool in2020_persist_get_expected_nonce_sha(uint8_t out[32]) {
    if (!out || !in2020_persist_is_resumed() || !in2020_persist_nonce_sha_set) return false;
    memcpy(out, in2020_persist_nonce_sha, 32);
    return true;
}

extern "C" void in2020_persist_record_nonce_sha(const uint8_t sha[32], uint64_t host_utc) {
    if (!sha) return;
    memcpy(in2020_persist_nonce_sha, sha, 32);
    in2020_persist_nonce_sha_set = true;
    in2020_persist_utc_val = host_utc;
}

extern "C" void in2020_persist_record_bank_sha(const uint8_t sha[32]) {
    if (!sha) return;
    memcpy(in2020_persist_bank_sha, sha, 32);
    in2020_persist_bank_sha_set = true;
}

bool
IN2020DataRamBlock::persistInit(const uint8_t digest[32])
{
    memcpy(seedSha, digest, 32);
    memcpy(in2020_persist_seed_sha, digest, 32);
    if (in2020_ufs_store_mode() != 1U) {
        IOLog("SMPERSIST203 OPEN mode=disabled\n");
        return true;
    }
    static_assert(IN2020_DATA_SIZE / 4096ULL == IN2020_PERSIST_PAGES, "1.5 GiB page count");
    const uint64_t bb = persist::bitmapBlocks(IN2020_PERSIST_PAGES);
    const size_t bitmapBytes = size_t(bb * persist::kBlock);
    uint64_t firstLba = 0;
    if (!in2020_ufs_store_open(IN2020_PERSIST_TOTAL_BLKS, &firstLba)) {
        IOLog("SMPERSIST203 OPEN failed=store_open\n");
        return false;
    }

    overlayBits = static_cast<uint8_t *>(IOMallocZero(bitmapBytes));
    dirtyBits = static_cast<uint8_t *>(IOMallocZero(bitmapBytes));
    loadedBits = static_cast<uint8_t *>(IOMallocZero(bitmapBytes));
    uint8_t *blk0 = static_cast<uint8_t *>(IOMallocZero(4096));
    uint8_t *metaBlk = static_cast<uint8_t *>(IOMallocZero(4096));
    if (!overlayBits || !dirtyBits || !loadedBits || !blk0 || !metaBlk) {
        if (blk0) IOFree(blk0, 4096);
        if (metaBlk) IOFree(metaBlk, 4096);
        IOLog("SMPERSIST203 OPEN failed=nomem\n");
        return false;
    }

    bool ok = in2020_ufs_store_read(0, 1, blk0) &&
              in2020_ufs_store_read(IN2020_PERSIST_META_BLK, 1, metaBlk);
    if (!ok) {
        IOFree(blk0, 4096);
        IOFree(metaBlk, 4096);
        IOLog("SMPERSIST203 OPEN failed=read_header\n");
        return false;
    }

    const int foreign = in2020_persist_block0_is_foreign(blk0);
    if (foreign) {
        IOFree(blk0, 4096);
        IOFree(metaBlk, 4096);
        IOLog("SMPERSIST203 OPEN failed=foreign code=%d\n", foreign);
        return false;
    }

    const bool resetReq = in2020_ufs_store_reset_requested() != 0U;
    uint64_t hdrGen = 0;
    const int hdrStatus = persist::checkHeader(blk0, IN2020_PERSIST_PAGES, digest, &hdrGen);
    struct in2020_persist_meta meta = {};
    const int metaStatus = (hdrStatus == 0 && !resetReq)
        ? in2020_persist_meta_decode(metaBlk, hdrGen, digest, &meta)
        : -1;

    In2020StoreOps ops;
    if (hdrStatus == 0 && metaStatus == 0 && !resetReq) {
        const persist::Open openRes = overlay.open(ops, IN2020_PERSIST_PAGES, digest, false, overlayBits, false);
        if (openRes != persist::Open::Resumed) {
            IOFree(blk0, 4096);
            IOFree(metaBlk, 4096);
            IOLog("SMPERSIST203 OPEN failed=overlay_resume res=%u\n", unsigned(openRes));
            return false;
        }
        /* Pre-load page 0 from overlay if modified so data+0x48 reflects persisted NXSB. */
        if (overlay.has(0)) {
            if (!in2020_ufs_store_read(persist::pageBlock(IN2020_PERSIST_PAGES, 0), 1, data)) {
                IOFree(blk0, 4096);
                IOFree(metaBlk, 4096);
                IOLog("SMPERSIST203 OPEN failed=load_page0\n");
                return false;
            }
            in2020_bit_set(loadedBits, 0);
        }
        if (memcmp(data + 32, "NXSB", 4) || memcmp(data + 0x48, meta.container_uuid, 16)) {
            IOFree(blk0, 4096);
            IOFree(metaBlk, 4096);
            IOLog("SMPERSIST203 OPEN failed=container_uuid_mismatch\n");
            return false;
        }
        persistActive = true;
        persistResumed = true;
        writeThrough = true;
        in2020_persist_gen_val = overlay.generation;
        in2020_persist_present_val = overlay.present;
        in2020_persist_utc_val = meta.host_utc;
        memcpy(in2020_persist_expected_container, meta.container_uuid, 16);
        memcpy(in2020_persist_bank_sha, meta.bank_sha256, 32);
        memcpy(in2020_persist_nonce_sha, meta.nonce_sha256, 32);
        in2020_persist_bank_sha_set = true;
        in2020_persist_nonce_sha_set = true;
    } else {
        /* Fresh provisioning: zero IN2020K1 first so any crash stays uncommitted. */
        memset(metaBlk, 0, 4096);
        if (!in2020_ufs_store_write(IN2020_PERSIST_META_BLK, 1, metaBlk) ||
            !in2020_ufs_store_sync()) {
            IOFree(blk0, 4096);
            IOFree(metaBlk, 4096);
            IOLog("SMPERSIST203 OPEN failed=zero_meta\n");
            return false;
        }
        const persist::Open openRes = overlay.open(ops, IN2020_PERSIST_PAGES, digest, false, overlayBits, true);
        if (openRes != persist::Open::Fresh) {
            IOFree(blk0, 4096);
            IOFree(metaBlk, 4096);
            IOLog("SMPERSIST203 OPEN failed=overlay_fresh res=%u\n", unsigned(openRes));
            return false;
        }
        /* All immutable seed pages are already resident in RAM on Fresh boot. */
        memset(loadedBits, 0xff, bitmapBytes);
        persistActive = true;
        persistResumed = false;
        writeThrough = false; /* Switched to true atomically in persistFlushProvisioned(). */
        in2020_persist_gen_val = overlay.generation;
        in2020_persist_present_val = 0;
    }

    IOFree(blk0, 4096);
    IOFree(metaBlk, 4096);

    const uint32_t gptAfter = in2020_ufs_store_gpt_check();
    if (gptAfter != 0U) {
        persistActive = false;
        persistBroken = true;
        IOLog("SMPERSIST203 OPEN failed=gpt_after code=%u\n", gptAfter);
        return false;
    }

    in2020_persist_block_owner = this;
    __atomic_store_n(&in2020_persist_resumed_flag, persistResumed, __ATOMIC_RELEASE);
    __atomic_store_n(&in2020_persist_active_flag, true, __ATOMIC_RELEASE);
    IOLog("SMPERSIST203 OPEN mode=%s gen=%llu present=%llu hdr=%d meta=%d reset=%u gpt=0/0 first=0x%llx\n",
          persistResumed ? "resumed" : "fresh",
          (unsigned long long)overlay.generation,
          (unsigned long long)overlay.present,
          hdrStatus, metaStatus, resetReq ? 1U : 0U,
          (unsigned long long)firstLba);
    return true;
}

bool
IN2020DataRamBlock::persistEnsureLoadedLocked(uint64_t block, uint64_t count)
{
    if (!persistActive) return true;
    if (persistBroken) return false;
    for (uint64_t i = 0; i < count; ) {
        const uint64_t p = block + i;
        if (!overlay.has(p) || in2020_bit_get(loadedBits, p)) {
            ++i;
            continue;
        }
        uint32_t run = 1;
        while (i + run < count && run < 16U &&
               overlay.has(p + run) && !in2020_bit_get(loadedBits, p + run)) {
            ++run;
        }
        if (!in2020_ufs_store_read(persist::pageBlock(overlay.pages, p), run, data + p * 4096ULL)) {
            persistBroken = true;
            return false;
        }
        for (uint32_t k = 0; k < run; ++k) {
            in2020_bit_set(loadedBits, p + k);
        }
        persistLazyReads += run;
        i += run;
    }
    return true;
}

bool
IN2020DataRamBlock::persistAfterWriteLocked(uint64_t block, uint64_t count, const uint8_t *address)
{
    if (!persistActive) return true;
    if (persistBroken) return false;
    for (uint64_t i = 0; i < count; ++i) {
        in2020_bit_set(loadedBits, block + i);
    }
    if (!writeThrough) {
        for (uint64_t i = 0; i < count; ++i) {
            in2020_bit_set(dirtyBits, block + i);
        }
        return true;
    }
    In2020StoreOps ops;
    uint64_t done = 0;
    while (done < count) {
        const uint32_t chunk = (count - done > 64ULL) ? 64U : uint32_t(count - done);
        if (!overlay.writeRun(ops, block + done, chunk, address + done * 4096ULL)) {
            persistBroken = true;
            return false;
        }
        done += chunk;
    }
    persistWrites += count;
    __atomic_store_n(&in2020_persist_present_val, overlay.present, __ATOMIC_RELEASE);
    return true;
}

int
IN2020DataRamBlock::persistFlushProvisioned(void)
{
    IOLockLock(gate);
    if (!online || !persistActive || persistBroken) {
        IOLockUnlock(gate);
        return EIO;
    }
    if (writeThrough) {
        IOLockUnlock(gate);
        return 0;
    }
    uint64_t totalDirty = 0;
    for (uint64_t p = 0; p < overlay.pages; ++p) {
        if (in2020_bit_get(dirtyBits, p)) ++totalDirty;
    }
    const uint64_t startMs = in2020_persist_boot_ms();
    IOLog("SMPERSIST203 FLUSH_BEGIN dirty=%llu boot_ms=%llu\n",
          (unsigned long long)totalDirty, (unsigned long long)startMs);

    uint64_t flushed = 0;
    for (uint64_t p = 0; p < overlay.pages; ) {
        if (!in2020_bit_get(dirtyBits, p)) {
            ++p;
            continue;
        }
        uint32_t run = 1;
        while (p + run < overlay.pages && run < 64U && in2020_bit_get(dirtyBits, p + run)) {
            ++run;
        }
        if (!in2020_ufs_store_write(persist::pageBlock(overlay.pages, p), run, data + p * 4096ULL)) {
            persistBroken = true;
            IOLockUnlock(gate);
            return EIO;
        }
        flushed += run;
        if ((flushed % 8192ULL) < run || flushed == totalDirty) {
            IOLog("SMPERSIST203 FLUSH_PROGRESS pages=%llu/%llu boot_ms=%llu\n",
                  (unsigned long long)flushed, (unsigned long long)totalDirty,
                  (unsigned long long)in2020_persist_boot_ms());
        }
        p += run;
    }

    const uint64_t bb = persist::bitmapBlocks(overlay.pages);
    memcpy(overlayBits, dirtyBits, size_t(bb * persist::kBlock));
    overlay.present = totalDirty;
    for (uint64_t b = 0; b < bb; ++b) {
        if (!in2020_ufs_store_write(1ULL + b, 1U, overlayBits + b * persist::kBlock)) {
            persistBroken = true;
            IOLockUnlock(gate);
            return EIO;
        }
    }
    if (!in2020_ufs_store_sync()) {
        persistBroken = true;
        IOLockUnlock(gate);
        return EIO;
    }
    writeThrough = true;
    persistWrites += flushed;
    __atomic_store_n(&in2020_persist_present_val, overlay.present, __ATOMIC_RELEASE);
    IOLog("SMPERSIST203 FLUSH_DONE pages=%llu elapsed_ms=%llu\n",
          (unsigned long long)flushed,
          (unsigned long long)(in2020_persist_boot_ms() - startMs));
    IOLockUnlock(gate);
    return 0;
}

extern "C" int
in2020_persist_commit(const uint8_t container_uuid[16])
{
    if (!in2020_persist_is_active()) {
        return 0;
    }
    if (in2020_persist_is_resumed()) {
        return 0;
    }
    if (!container_uuid || !in2020_persist_block_owner ||
        !in2020_persist_bank_sha_set || !in2020_persist_nonce_sha_set ||
        in2020_persist_utc_val < IN2020_META_UTC_MIN ||
        in2020_persist_utc_val > IN2020_META_UTC_MAX) {
        IOLog("SMPERSIST203 COMMIT failed=prereq bank=%u nonce=%u utc=%llu\n",
              in2020_persist_bank_sha_set ? 1U : 0U,
              in2020_persist_nonce_sha_set ? 1U : 0U,
              (unsigned long long)in2020_persist_utc_val);
        return EAUTH;
    }

    int err = in2020_persist_block_owner->persistFlushProvisioned();
    if (err) {
        IOLog("SMPERSIST203 COMMIT failed=flush errno=%d\n", err);
        return err;
    }
    const uint32_t gpt = in2020_ufs_store_gpt_check();
    if (gpt != 0U) {
        IOLog("SMPERSIST203 COMMIT failed=gpt code=%u\n", gpt);
        return EIO;
    }

    uint8_t *metaBlk = static_cast<uint8_t *>(IOMallocZero(4096));
    if (!metaBlk) {
        return ENOMEM;
    }
    struct in2020_persist_meta meta = {};
    meta.version = IN2020_META_VERSION;
    meta.flags = IN2020_META_FLAG_COMMITTED;
    meta.generation = in2020_persist_generation();
    meta.pages = IN2020_PERSIST_PAGES;
    meta.host_utc = in2020_persist_utc_val;
    memcpy(meta.container_uuid, container_uuid, 16);
    memcpy(meta.seed_sha256, in2020_persist_seed_sha, 32);
    memcpy(meta.bank_sha256, in2020_persist_bank_sha, 32);
    memcpy(meta.nonce_sha256, in2020_persist_nonce_sha, 32);
    in2020_persist_meta_encode(metaBlk, &meta);

    struct in2020_persist_meta check = {};
    if (in2020_persist_meta_decode(metaBlk, meta.generation, in2020_persist_seed_sha, &check) != 0) {
        IOFree(metaBlk, 4096);
        IOLog("SMPERSIST203 COMMIT failed=selfcheck\n");
        return EAUTH;
    }
    const bool wrote = in2020_ufs_store_write(IN2020_PERSIST_META_BLK, 1, metaBlk) &&
                       in2020_ufs_store_sync();
    IOFree(metaBlk, 4096);
    if (!wrote) {
        IOLog("SMPERSIST203 COMMIT failed=write_meta\n");
        return EIO;
    }
    IOLog("SMPERSIST203 COMMIT errno=0 gen=%llu pages=%llu gpt=0 boot_ms=%llu\n",
          (unsigned long long)meta.generation,
          (unsigned long long)in2020_persist_present_pages(),
          (unsigned long long)in2020_persist_boot_ms());
    return 0;
}
