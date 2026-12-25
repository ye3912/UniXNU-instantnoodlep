// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host unit tests for r203: IN2020PersistMeta.h + PersistOverlay.h + ArmSmmu4K kit.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

#include "IN2020PersistMeta.h"
#include "PersistOverlay.h"

extern "C" {
#include "ArmSmmu4K.h"
#include "ArmSmmu4KContext.h"
#include "ArmSmmu4KProgram.h"
#include "ArmSmmu4KMmio.h"
#include "ArmSmmu4KTableMemory.h"
#include "ArmSmmu4KAudit.h"
#include "ArmSmmu4KStreams.h"
#include "ArmSmmu4KLive.h"
}

struct MockStore {
    static constexpr uint64_t kPages = 64;
    static constexpr uint64_t kOverlayBlks = 1 + 1 + kPages; /* header + 1 bitmap + 64 pages */
    std::vector<uint8_t> mem;
    uint64_t writes = 0, syncs = 0;

    MockStore() : mem((kOverlayBlks + 3) * 4096, 0) {}

    bool read(uint64_t blk, uint32_t cnt, void *dst) {
        if (blk + cnt > kOverlayBlks) return false;
        memcpy(dst, mem.data() + blk * 4096, cnt * 4096);
        return true;
    }
    bool write(uint64_t blk, uint32_t cnt, const void *src) {
        if (blk + cnt > kOverlayBlks) return false;
        memcpy(mem.data() + blk * 4096, src, cnt * 4096);
        writes += cnt;
        return true;
    }
    bool sync() {
        ++syncs;
        return true;
    }
};

static void test_meta_and_disjoint_geometry() {
    assert(IN2020_UFS_STORE_FIRST == 0x039647cdU);
    assert(IN2020_UFS_STORE_END == 0x039c47ddU);
    assert(IN2020_UFS_STORE_END == IN2020_IPADOS_STORE_FIRST);
    assert(IN2020_PERSIST_META_BLK == 393229ULL);
    assert(IN2020_PERSIST_BANK_BLK == 393230ULL);
    assert(IN2020_PERSIST_NONCE_BLK == 393231ULL);
    assert(IN2020_PERSIST_TOTAL_BLKS == 393232ULL);
    assert(persist::bitmapBlocks(IN2020_PERSIST_PAGES) == IN2020_PERSIST_BITMAP_BLKS);
    assert(persist::windowBlocks(IN2020_PERSIST_PAGES) == IN2020_PERSIST_OVERLAY_BLKS);

    uint8_t blk[4096] = {};
    assert(in2020_persist_block0_is_foreign(blk) == 0);
    memcpy(blk, "SHNGROOT", 8);
    assert(in2020_persist_block0_is_foreign(blk) == 1);
    memcpy(blk, "EFI PART", 8);
    assert(in2020_persist_block0_is_foreign(blk) == 2);
    memset(blk, 0, sizeof(blk));
    memcpy(blk + 32, "NXSB", 4);
    assert(in2020_persist_block0_is_foreign(blk) == 3);
    uint8_t dummy_seed[32];
    memset(dummy_seed, 0x5a, 32);
    persist::encodeHeader(blk, IN2020_IPADOS_STORE_PAGES, dummy_seed, 1);
    assert(in2020_persist_block0_is_foreign(blk) == 4);
    persist::encodeHeader(blk, IN2020_PERSIST_PAGES, dummy_seed, 1);
    assert(in2020_persist_block0_is_foreign(blk) == 0);

    struct in2020_persist_meta m = {};
    m.version = IN2020_META_VERSION;
    m.flags = IN2020_META_FLAG_COMMITTED;
    m.generation = 7;
    m.pages = IN2020_PERSIST_PAGES;
    m.host_utc = 1796013600ULL;
    for (int i = 0; i < 16; ++i) m.container_uuid[i] = uint8_t(i + 1);
    for (int i = 0; i < 32; ++i) {
        m.seed_sha256[i] = uint8_t(0x10 + i);
        m.bank_sha256[i] = uint8_t(0x40 + i);
        m.nonce_sha256[i] = uint8_t(0x80 + i);
    }
    in2020_persist_meta_encode(blk, &m);

    struct in2020_persist_meta out = {};
    assert(in2020_persist_meta_decode(blk, 7, m.seed_sha256, &out) == 0);
    assert(out.generation == 7 && out.host_utc == 1796013600ULL);
    assert(memcmp(out.container_uuid, m.container_uuid, 16) == 0);
    assert(memcmp(out.bank_sha256, m.bank_sha256, 32) == 0);
    assert(memcmp(out.nonce_sha256, m.nonce_sha256, 32) == 0);

    // Wrong generation rejected
    assert(in2020_persist_meta_decode(blk, 8, m.seed_sha256, &out) == 7);
    // Bitflip in payload rejected by CRC32
    blk[45] ^= 1;
    assert(in2020_persist_meta_decode(blk, 7, m.seed_sha256, &out) == 3);
    blk[45] ^= 1;
    // Trailing nonzero rejected
    blk[2000] = 0x01;
    assert(in2020_persist_meta_decode(blk, 7, m.seed_sha256, &out) == 4);
    blk[2000] = 0;
    // Uncommitted flags rejected
    m.flags = 0;
    in2020_persist_meta_encode(blk, &m);
    assert(in2020_persist_meta_decode(blk, 7, m.seed_sha256, &out) == 5);
    // Out-of-range UTC rejected
    m.flags = IN2020_META_FLAG_COMMITTED;
    m.host_utc = 1000;
    in2020_persist_meta_encode(blk, &m);
    assert(in2020_persist_meta_decode(blk, 7, m.seed_sha256, &out) == 9);
}

static void test_overlay_boot1_boot2_and_crash_recovery() {
    MockStore store;
    uint8_t seed[32];
    memset(seed, 0xab, 32);
    uint8_t bits1[4096] = {};
    persist::Overlay ov1;
    // Simulate leftover non-zero Android data in block 0
    memset(store.mem.data(), 0xcc, 4096);
    assert(in2020_persist_block0_is_foreign(store.mem.data()) == 0);
    assert(ov1.open(store, MockStore::kPages, seed, false, bits1, true) == persist::Open::Fresh);
    assert(ov1.generation == 1 && ov1.present == 0);

    uint8_t page3[4096], page17[4096];
    memset(page3, 0x33, 4096);
    memset(page17, 0x77, 4096);
    assert(ov1.writePage(store, 3, page3));
    assert(ov1.writePage(store, 17, page17));
    assert(ov1.present == 2);

    // Boot 2 resume
    uint8_t bits2[4096] = {};
    persist::Overlay ov2;
    assert(ov2.open(store, MockStore::kPages, seed, false, bits2, false) == persist::Open::Resumed);
    assert(ov2.generation == 1 && ov2.present == 2);
    assert(ov2.has(3) && ov2.has(17) && !ov2.has(0));

    uint8_t verifyBuf[4096] = {};
    assert(store.read(persist::pageBlock(MockStore::kPages, 3), 1, verifyBuf));
    assert(memcmp(verifyBuf, page3, 4096) == 0);
    assert(store.read(persist::pageBlock(MockStore::kPages, 17), 1, verifyBuf));
    assert(memcmp(verifyBuf, page17, 4096) == 0);

    // Explicit reset increments generation and clears bitmap
    uint8_t bits3[4096] = {};
    persist::Overlay ov3;
    assert(ov3.open(store, MockStore::kPages, seed, false, bits3, true) == persist::Open::Fresh);
    assert(ov3.generation == 2 && ov3.present == 0 && !ov3.has(3));
}

static void test_arm_smmu_4k_kit() {
    alignas(4096) static uint64_t pool[16 * 512];
    alignas(4096) static uint64_t livePool[8 * 512];
    memset(pool, 0, sizeof(pool));
    memset(livePool, 0, sizeof(livePool));

    ArmSmmu4KConfig cfg = {};
    cfg.input_bits = 39;
    cfg.output_bits = 40;
    cfg.table_physical = 0x80000000ULL;
    cfg.leaf_budget = 16;

    ArmSmmu4KRange ranges[2] = {
        { 0x00010000ULL, 0x10000000ULL, 4096ULL, ArmSmmu4KRead | ArmSmmu4KWrite, 0, 2 },
        { 0x00020000ULL, 0x10008000ULL, 8192ULL, ArmSmmu4KRead, 1, 3 },
    };
    ArmSmmu4KResult built = {};
    assert(ArmSmmu4KBuild(&cfg, ranges, 2, pool, 16, &built) == ArmSmmu4KSuccess);
    assert(built.table_pages == 3 && built.leaf_pages == 3);

    ArmSmmu4KContextConfig ctxCfg = {};
    ctxCfg.lower = &cfg;
    ctxCfg.lower_tables = &built;
    ctxCfg.id0 = (1U << 30) | (1U << 28) | 16U;
    ctxCfg.id2 = (1U << 12) | (2U << 8) | (2U << 4) | 2U;
    ctxCfg.asid = 1;
    ArmSmmu4KContextImage img = {};
    assert(ArmSmmu4KEncodeContext(&ctxCfg, &img) == ArmSmmu4KSuccess);
    assert(ArmSmmu4KValidateContextReadback(&ctxCfg, &img) == ArmSmmu4KSuccess);

    ArmSmmu4KTableMemory tmem = {};
    tmem.count = 1;
    tmem.pools[0].mapping = pool;
    tmem.pools[0].physical = cfg.table_physical;
    tmem.pools[0].pages = 16;
    ArmSmmu4KTableIo tio = {};
    assert(ArmSmmu4KBindTableMemory(&tmem, &tio) == ArmSmmu4KSuccess);

    unsigned char visited[16] = {};
    ArmSmmu4KAuditRegion auditLower = {};
    auditLower.ranges = ranges;
    auditLower.range_count = 2;
    auditLower.capacity_pages = 16;
    auditLower.read_budget = 8192;
    auditLower.visited = visited;
    auditLower.visited_bytes = sizeof(visited);
    ArmSmmu4KAuditConfig auditCfg = {};
    auditCfg.io = tio;
    auditCfg.lower = &auditLower;
    ArmSmmu4KAuditResult auditRes = {};
    assert(ArmSmmu4KAuditDeclaredContext(&ctxCfg, &auditCfg, &auditRes) == ArmSmmu4KSuccess);
    assert(auditRes.complete == 1U);

    ArmSmmu4KLiveArena arena = {};
    arena.config.input_bits = 39;
    arena.config.output_bits = 40;
    arena.config.table_physical = 0x81000000ULL;
    arena.config.leaf_budget = 512;
    arena.iova = 0x10000000ULL;
    arena.bytes = 0x200000ULL;
    arena.mapping = livePool;
    arena.capacity_pages = 8;
    ArmSmmu4KLiveState state = {};
    ArmSmmu4KLiveResult lres = {};
    assert(ArmSmmu4KLivePrepare(&arena, &state) == ArmSmmu4KSuccess);
    assert(ArmSmmu4KLiveAudit(&arena, &state, nullptr, 0, &lres) == ArmSmmu4KSuccess);

    ArmSmmu4KStreamResult sres = {};
    assert(ArmSmmu4KCheckFaultedStreams(nullptr, nullptr, 0, 0, &sres) == ArmSmmu4KArgument);
    ArmSmmu4KProgramResult pres = {};
    assert(ArmSmmu4KObserveOwnedContext(nullptr, 0, nullptr, &pres) == ArmSmmu4KArgument);
}

int main() {
    test_meta_and_disjoint_geometry();
    test_overlay_boot1_boot2_and_crash_recovery();
    test_arm_smmu_4k_kit();
    printf("r203 host unit tests PASSED\n");
    return 0;
}
