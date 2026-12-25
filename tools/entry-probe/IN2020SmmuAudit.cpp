// SPDX-License-Identifier: BSD-2-Clause-Patent
// Order 1b (platform.md §2): ArmSmmu4K kit bring-up + read-only SM8250 SMMU boot audit.
//
// Strictly read-only on hardware SMMU registers:
//   - apps_smmu@0x15000000 (GR0): reads sCR0/ID0/ID1/ID2/sGFSR and SMR/S2CR table,
//     verifies DPU display stream 0x820 (mask 0x402) is preserved untouched.
//   - kgsl_smmu@0x03da0000: NEVER touched unless GCC GPU AHB clock, GPUCC CX GDSC,
//     and gpu_cc_hlos1_vote_gpu_smmu_clk are already powered & unhalted.
//   - Exercises all compiled ArmSmmu4K freestanding units (Build, EncodeContext,
//     ValidateContextReadback, BindTableMemory, AuditDeclaredContext, LivePrepare,
//     LiveAudit, BindMmio) in kernel RAM without activating any context bank.

#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <kern/task.h>
#include <libkern/libkern.h>
#include <stdint.h>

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

namespace {

constexpr uint64_t kAppsSmmuBase = 0x15000000ULL;
constexpr size_t   kSmmuGr0Bytes = 0x1000U;
constexpr uint64_t kGccGpuPage   = 0x00171000ULL;
constexpr uint64_t kGpuccBase    = 0x03d90000ULL;
constexpr size_t   kGpuccSize    = 0x6000U;
constexpr uint64_t kKgslSmmuBase = 0x03da0000ULL;

constexpr uint32_t kGccGpuCfgAhbOff = 0x004U;
constexpr uint32_t kGccGpuMemnocOff = 0x00cU;
constexpr uint32_t kGpuccCxGdscrOff = 0x106cU;
constexpr uint32_t kGpuccSmmuVoteOff = 0x5000U;
constexpr uint32_t kClkOffBit       = (1U << 31);
constexpr uint32_t kGdscPwrOnBit    = (1U << 31);

constexpr uint16_t kDpuStreamId     = 0x0820U;

struct MmioGuard {
    IOMemoryDescriptor *desc = nullptr;
    IOMemoryMap *map = nullptr;
    volatile uint8_t *base = nullptr;

    bool open(uint64_t phys, size_t bytes) {
        desc = IOMemoryDescriptor::withPhysicalAddress(phys, bytes, kIODirectionInOut);
        if (!desc) return false;
        map = desc->map(kIOMapInhibitCache);
        if (!map) {
            desc->release();
            desc = nullptr;
            return false;
        }
        base = reinterpret_cast<volatile uint8_t *>(map->getVirtualAddress());
        return base != nullptr;
    }

    uint32_t read32(size_t off) const {
        uint32_t v = *reinterpret_cast<const volatile uint32_t *>(base + off);
        __asm__ volatile("dsb sy" ::: "memory");
        return v;
    }

    ~MmioGuard() {
        if (map) map->release();
        if (desc) desc->release();
    }
};

static bool
auditAppsSmmu(uint32_t &outId0, uint32_t &outId2)
{
    MmioGuard win;
    if (!win.open(kAppsSmmuBase, kSmmuGr0Bytes)) {
        IOLog("SMSMMU203 APPS map_failed=1\n");
        return false;
    }

    ArmSmmu4KMmio mmio = { reinterpret_cast<volatile unsigned char *>(win.base), kSmmuGr0Bytes };
    ArmSmmu4KIo io = {};
    if (ArmSmmu4KBindMmio(&mmio, &io) != ArmSmmu4KSuccess) {
        IOLog("SMSMMU203 APPS bind_failed=1\n");
        return false;
    }

    uint32_t scr0 = 0, id0 = 0, id1 = 0, id2 = 0, gfsr = 0;
    if (io.read32(io.cookie, 0x00, &scr0) ||
        io.read32(io.cookie, 0x20, &id0) ||
        io.read32(io.cookie, 0x24, &id1) ||
        io.read32(io.cookie, 0x28, &id2) ||
        io.read32(io.cookie, 0x48, &gfsr)) {
        IOLog("SMSMMU203 APPS read_failed=1\n");
        return false;
    }

    unsigned numSmr = id0 & 0xffU;
    if (numSmr > 128U) numSmr = 128U;
    unsigned validCount = 0;
    int dpuSlot = -1;
    uint32_t dpuSmr = 0, dpuS2cr = 0;
    for (unsigned i = 0; i < numSmr; ++i) {
        uint32_t smr = 0, s2cr = 0;
        if (io.read32(io.cookie, 0x800U + 4U * i, &smr) ||
            io.read32(io.cookie, 0xc00U + 4U * i, &s2cr)) {
            break;
        }
        if (!(smr & 0x80000000U)) continue;
        ++validCount;
        const uint32_t mask = (smr >> 16) & 0x7fffU;
        const uint32_t sid = smr & 0x7fffU;
        if (((sid ^ kDpuStreamId) & ~mask) == 0 && dpuSlot < 0) {
            dpuSlot = static_cast<int>(i);
            dpuSmr = smr;
            dpuS2cr = s2cr;
        }
    }

    outId0 = id0;
    outId2 = id2;
    IOLog("SMSMMU203 APPS scr0=0x%x id0=0x%x id1=0x%x id2=0x%x gfsr=0x%x smrs=%u valid=%u dpu_slot=%d dpu_smr=0x%x dpu_s2cr=0x%x\n",
          scr0, id0, id1, id2, gfsr, numSmr, validCount, dpuSlot, dpuSmr, dpuS2cr);
    return true;
}

static void
auditKgslSmmuSafe(void)
{
    uint32_t gccAhb = 0xffffffffU, gccMemnoc = 0xffffffffU;
    uint32_t cxGdscr = 0, ccSmmu = 0xffffffffU;
    {
        MmioGuard gcc;
        if (!gcc.open(kGccGpuPage, 0x1000U)) {
            IOLog("SMSMMU203 KGSL gated=1 reason=gcc_map\n");
            return;
        }
        gccAhb = gcc.read32(kGccGpuCfgAhbOff);
        gccMemnoc = gcc.read32(kGccGpuMemnocOff);
    }
    if (gccAhb & kClkOffBit) {
        IOLog("SMSMMU203 KGSL gated=1 reason=gcc_ahb_off gcc_ahb=0x%x gcc_memnoc=0x%x\n",
              gccAhb, gccMemnoc);
        return;
    }
    {
        MmioGuard gpucc;
        if (!gpucc.open(kGpuccBase, kGpuccSize)) {
            IOLog("SMSMMU203 KGSL gated=1 reason=gpucc_map gcc_ahb=0x%x\n", gccAhb);
            return;
        }
        cxGdscr = gpucc.read32(kGpuccCxGdscrOff);
        ccSmmu = gpucc.read32(kGpuccSmmuVoteOff);
    }
    if (!(cxGdscr & kGdscPwrOnBit) || (ccSmmu & kClkOffBit)) {
        IOLog("SMSMMU203 KGSL gated=1 reason=cx_or_vote gcc_ahb=0x%x cx_gdscr=0x%x cc_smmu=0x%x\n",
              gccAhb, cxGdscr, ccSmmu);
        return;
    }
    MmioGuard smmu;
    if (!smmu.open(kKgslSmmuBase, kSmmuGr0Bytes)) {
        IOLog("SMSMMU203 KGSL gated=1 reason=smmu_map\n");
        return;
    }
    ArmSmmu4KMmio mmio = { reinterpret_cast<volatile unsigned char *>(smmu.base), kSmmuGr0Bytes };
    ArmSmmu4KIo io = {};
    uint32_t scr0 = 0, id0 = 0, id1 = 0, id2 = 0, gfsr = 0;
    if (ArmSmmu4KBindMmio(&mmio, &io) != ArmSmmu4KSuccess ||
        io.read32(io.cookie, 0x00, &scr0) ||
        io.read32(io.cookie, 0x20, &id0) ||
        io.read32(io.cookie, 0x24, &id1) ||
        io.read32(io.cookie, 0x28, &id2) ||
        io.read32(io.cookie, 0x48, &gfsr)) {
        IOLog("SMSMMU203 KGSL gated=0 read_failed=1\n");
        return;
    }
    IOLog("SMSMMU203 KGSL gated=0 scr0=0x%x id0=0x%x id1=0x%x id2=0x%x gfsr=0x%x smrs=%u cbs=%u\n",
          scr0, id0, id1, id2, gfsr, id0 & 0xffU, id1 & 0xffU);
}

static unsigned
smmuWidthBits(unsigned code)
{
    switch (code) {
        case 0: return 32;
        case 1: return 36;
        case 2: return 40;
        case 3: return 42;
        case 4: return 44;
        case 5: return 48;
        default: return 0;
    }
}

static bool
runArmSmmu4KKitSelftest(uint32_t obsId0, uint32_t obsId2)
{
    constexpr size_t kPoolPages = 16U;
    constexpr size_t kPoolBytes = kPoolPages * 4096U;
    constexpr size_t kLivePages = 8U;
    constexpr size_t kLiveBytes = kLivePages * 4096U;

    IOBufferMemoryDescriptor *poolBuf = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous,
        kPoolBytes, 0x0000000ffffff000ULL);
    IOBufferMemoryDescriptor *liveBuf = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous,
        kLiveBytes, 0x0000000ffffff000ULL);
    if (!poolBuf || !liveBuf) {
        if (poolBuf) poolBuf->release();
        if (liveBuf) liveBuf->release();
        IOLog("SMSMMU203 KIT alloc_failed=1\n");
        return false;
    }

    uint64_t *poolVa = static_cast<uint64_t *>(poolBuf->getBytesNoCopy());
    uint64_t *liveVa = static_cast<uint64_t *>(liveBuf->getBytesNoCopy());
    const uint64_t poolPa = poolBuf->getPhysicalAddress();
    const uint64_t livePa = liveBuf->getPhysicalAddress();
    memset(poolVa, 0, kPoolBytes);
    memset(liveVa, 0, kLiveBytes);

    /* Use observed hardware ID0/ID2 when stage-1 AArch64 + 4K granule are present. */
    uint32_t id0 = obsId0;
    uint32_t id2 = obsId2;
    unsigned hwVa = smmuWidthBits((id2 >> 8) & 15U);
    unsigned hwPa = smmuWidthBits((id2 >> 4) & 15U);
    if (!(id0 & (1U << 30)) || !(id2 & (1U << 12)) || hwVa < 36 || hwPa < 36) {
        id0 = (1U << 30) | (1U << 28) | 16U;
        id2 = (1U << 12) | (2U << 8) | (2U << 4) | 2U; /* 40-bit IAS/OAS/UBS + PTF4K */
        hwVa = 40;
        hwPa = 40;
    }
    const unsigned inBits = hwVa >= 39 ? 39U : 36U;
    const unsigned outBits = (hwPa >= 40 && (poolPa + kPoolBytes) < (1ULL << 40)) ? 40U : 36U;

    /* Choose two disjoint synthetic non-pool physical pages inside outBits PA space. */
    uint64_t testPa0 = 0x10000000ULL;
    uint64_t testPa1 = 0x10008000ULL;
    if ((testPa0 >= poolPa && testPa0 < poolPa + kPoolBytes) ||
        (testPa1 >= poolPa && testPa1 < poolPa + kPoolBytes)) {
        testPa0 = 0x20000000ULL;
        testPa1 = 0x20008000ULL;
    }

    ArmSmmu4KConfig cfg = {};
    cfg.input_bits = inBits;
    cfg.output_bits = outBits;
    cfg.table_physical = poolPa;
    cfg.leaf_budget = 16;

    ArmSmmu4KRange ranges[2] = {
        { 0x00010000ULL, testPa0, 4096ULL, ArmSmmu4KRead | ArmSmmu4KWrite, 0, 2 },
        { 0x00020000ULL, testPa1, 8192ULL, ArmSmmu4KRead, 1, 3 },
    };
    ArmSmmu4KResult built = {};
    const ArmSmmu4KStatus stBuild = ArmSmmu4KBuild(&cfg, ranges, 2, poolVa, kPoolPages, &built);

    ArmSmmu4KContextConfig ctxCfg = {};
    ctxCfg.lower = &cfg;
    ctxCfg.lower_tables = &built;
    ctxCfg.id0 = id0;
    ctxCfg.id2 = id2;
    ctxCfg.asid = 1;
    ctxCfg.coherent_walk = 0;
    ctxCfg.stall_on_fault = 0;
    ctxCfg.continue_after_fault = 0;

    ArmSmmu4KContextImage img = {};
    const ArmSmmu4KStatus stEncode = (stBuild == ArmSmmu4KSuccess)
        ? ArmSmmu4KEncodeContext(&ctxCfg, &img) : stBuild;
    const ArmSmmu4KStatus stReadback = (stEncode == ArmSmmu4KSuccess)
        ? ArmSmmu4KValidateContextReadback(&ctxCfg, &img) : stEncode;

    ArmSmmu4KTableMemory tmem = {};
    tmem.count = 1;
    tmem.pools[0].mapping = poolVa;
    tmem.pools[0].physical = poolPa;
    tmem.pools[0].pages = kPoolPages;
    ArmSmmu4KTableIo tio = {};
    const ArmSmmu4KStatus stBindTbl = (stReadback == ArmSmmu4KSuccess)
        ? ArmSmmu4KBindTableMemory(&tmem, &tio) : stReadback;

    unsigned char visited[kPoolPages] = {};
    ArmSmmu4KAuditRegion auditLower = {};
    auditLower.ranges = ranges;
    auditLower.range_count = 2;
    auditLower.capacity_pages = kPoolPages;
    auditLower.read_budget = 8192;
    auditLower.visited = visited;
    auditLower.visited_bytes = sizeof(visited);
    ArmSmmu4KAuditConfig auditCfg = {};
    auditCfg.io = tio;
    auditCfg.lower = &auditLower;
    ArmSmmu4KAuditResult auditRes = {};
    const ArmSmmu4KStatus stAudit = (stBindTbl == ArmSmmu4KSuccess)
        ? ArmSmmu4KAuditDeclaredContext(&ctxCfg, &auditCfg, &auditRes) : stBindTbl;

    /* Also exercise ArmSmmu4KLivePrepare + ArmSmmu4KLiveAudit on a clean 8-page arena. */
    ArmSmmu4KLiveArena arena = {};
    arena.config.input_bits = inBits;
    arena.config.output_bits = outBits;
    arena.config.table_physical = livePa;
    arena.config.leaf_budget = 512;
    arena.iova = 0x10000000ULL;
    arena.bytes = 0x200000ULL; /* 2 MiB single L3 table -> 3 pages (L1 + L2 + L3) */
    arena.upper_region = 0;
    arena.mapping = liveVa;
    arena.capacity_pages = kLivePages;
    ArmSmmu4KLiveState liveState = {};
    ArmSmmu4KLiveResult liveRes = {};
    ArmSmmu4KStatus stLive = ArmSmmu4KLivePrepare(&arena, &liveState);
    if (stLive == ArmSmmu4KSuccess) {
        stLive = ArmSmmu4KLiveAudit(&arena, &liveState, nullptr, 0, &liveRes);
    }

    /* Reference ArmSmmu4KStreams & ArmSmmu4KProgram symbols cleanly (read-only NULL-arg guard checks). */
    ArmSmmu4KStreamResult streamRes = {};
    const ArmSmmu4KStatus stStreamGuard = ArmSmmu4KCheckFaultedStreams(nullptr, nullptr, 0, 0, &streamRes);
    ArmSmmu4KProgramResult progRes = {};
    const ArmSmmu4KStatus stProgGuard = ArmSmmu4KObserveOwnedContext(nullptr, 0, nullptr, &progRes);

    const bool pass = (stBuild == ArmSmmu4KSuccess) &&
                      (stEncode == ArmSmmu4KSuccess) &&
                      (stReadback == ArmSmmu4KSuccess) &&
                      (stBindTbl == ArmSmmu4KSuccess) &&
                      (stAudit == ArmSmmu4KSuccess) &&
                      (auditRes.complete == 1U) &&
                      (stLive == ArmSmmu4KSuccess) &&
                      (stStreamGuard == ArmSmmu4KArgument) &&
                      (stProgGuard == ArmSmmu4KArgument);

    IOLog("SMSMMU203 KIT build=%u encode=%u readback=%u audit=%u live=%u table_pages=%zu leaf_pages=%zu pass=%u\n",
          unsigned(stBuild), unsigned(stEncode), unsigned(stReadback),
          unsigned(stAudit), unsigned(stLive), built.table_pages, built.leaf_pages,
          pass ? 1U : 0U);

    poolBuf->release();
    liveBuf->release();
    return pass;
}

} // namespace

extern "C" void in2020_smmu_audit_boot(void);
extern "C" void
in2020_smmu_audit_boot(void)
{
    static uint32_t done;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&done, &expected, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }
    uint32_t appsId0 = 0, appsId2 = 0;
    const bool appsOk = auditAppsSmmu(appsId0, appsId2);
    auditKgslSmmuSafe();
    const bool kitOk = runArmSmmu4KKitSelftest(appsId0, appsId2);
    IOLog("SMSMMU203 SUMMARY apps=%u kit=%u readonly=1\n", appsOk ? 1U : 0U, kitOk ? 1U : 0U);
}
