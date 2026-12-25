// SPDX-License-Identifier: BSD-2-Clause-Patent
// Order 7a (r211-sm8250-thermal-cpufreq):
//   1. SM8250 TSENS v2.4 (qcom,tsens24xx) read-only live thermal driver
//      (tsens0: SROT 0x0c222000 / TM 0x0c263000 / 16 ch;
//       tsens1: SROT 0x0c223000 / TM 0x0c265000 / 9 ch).
//   2. SM8250 EPSS CPU frequency governor (d0=0x18591000 4x Silver,
//      d1=0x18592000 3x Gold, d2=0x18593000 1x Prime) + L3 cache devfreq
//      (0x18590000, LUT +0x100, perf +0x320) with XNU recount_processor_usage
//      per-CPU load tracking, 1000 ms Touch Boost, 300 ms Frame Floor,
//      45 s Boot Ramp, and TSENS hysteresis thermal throttling guard.

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_time.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>

extern "C" {
uint64_t in2020_cpu_idle_mach(int cpu);
void in2020_temp_hid_stats(uint32_t *ep, uint64_t *queries, uint64_t *answers, uint64_t *refused)
    __attribute__((weak_import));
}

namespace {

/* ---------- SM8250 TSENS v2.4 (verified against instantnoodlep.vendor.dts & SmTsensReadOnly.h) ---------- */
constexpr uint64_t kTsensSrotPa[2]   = { 0x0c222000ULL, 0x0c223000ULL };
constexpr uint64_t kTsensTmPa[2]     = { 0x0c263000ULL, 0x0c265000ULL };
constexpr uint32_t kTsensChCount[2]  = { 16U, 9U };

constexpr uint32_t kTsensSrotHwVer   = 0x00U;
constexpr uint32_t kTsensSrotCtrl    = 0x04U;
constexpr uint32_t kTsensTmStatus0   = 0xa0U;
constexpr uint32_t kTsensTmReady     = 0xe4U;
constexpr uint32_t kTsensReadyBit    = (1U << 3);
constexpr uint32_t kTsensValidBit    = (1U << 21);

struct TsensController {
    IOMemoryMap *srotMap = nullptr;
    IOMemoryMap *tmMap = nullptr;
    uintptr_t srotBase = 0;
    uintptr_t tmBase = 0;
    uint32_t hwVer = 0;
    uint32_t srotCtrl = 0;
    uint32_t chCount = 0;
    bool ready = false;
};

struct TsensSnapshot {
    uint32_t validMask[2];
    int32_t mc[2][16];
    int32_t cpuMaxMc;
    int32_t gpuMaxMc;
    int32_t ddrMc;
    int32_t socMaxMc;
    uint64_t timestamp;
    uint64_t samples;
    bool hasCpu;
    bool hasGpu;
    bool hasDdr;
    bool hasSoc;
};

static TsensController gTsens[2];
static IOSimpleLock *gTsensLock = nullptr;
static TsensSnapshot gTsensSnap = {};
static volatile uint32_t gTsensProbed = 0;
static volatile uint32_t gTsensReadyCount = 0;

static inline uint32_t
mmioRd32(uintptr_t base, uint32_t off)
{
    __asm__ volatile("dmb oshld" ::: "memory");
    const uint32_t v = *reinterpret_cast<const volatile uint32_t *>(base + off);
    __asm__ volatile("dmb oshld" ::: "memory");
    return v;
}

static inline void
mmioWr32(uintptr_t base, uint32_t off, uint32_t val)
{
    *reinterpret_cast<volatile uint32_t *>(base + off) = val;
    __asm__ volatile("dsb oshst" ::: "memory");
}

static inline int32_t
decodeTsensMc(uint32_t raw)
{
    int32_t deci = static_cast<int32_t>(raw & 0xfffU);
    if (deci & 0x800) {
        deci -= 0x1000;
    }
    return deci * 100;
}

static bool
openRoPage(uint64_t phys, IOMemoryMap **mapOut, uintptr_t *baseOut)
{
    IODeviceMemory *mem = IODeviceMemory::withRange(phys, 0x1000U);
    if (!mem) return false;
    IOMemoryMap *m = mem->map(kIOMapAnywhere | kIOMapInhibitCache | kIOMapReadOnly);
    mem->release();
    if (!m || !m->getVirtualAddress()) {
        if (m) m->release();
        return false;
    }
    *mapOut = m;
    *baseOut = m->getVirtualAddress();
    return true;
}

static bool
openRwPage(uint64_t phys, IOMemoryMap **mapOut, uintptr_t *baseOut)
{
    IODeviceMemory *mem = IODeviceMemory::withRange(phys, 0x1000U);
    if (!mem) return false;
    IOMemoryMap *m = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    mem->release();
    if (!m || !m->getVirtualAddress()) {
        if (m) m->release();
        return false;
    }
    *mapOut = m;
    *baseOut = m->getVirtualAddress();
    return true;
}

static void
tsensSampleOnce(void)
{
    if (!__atomic_load_n(&gTsensReadyCount, __ATOMIC_ACQUIRE) || !gTsensLock) {
        return;
    }
    TsensSnapshot next = {};
    next.cpuMaxMc = -100000;
    next.gpuMaxMc = -100000;
    next.ddrMc = 0;
    next.socMaxMc = -100000;

    for (unsigned g = 0; g < 2U; ++g) {
        if (!gTsens[g].ready || !gTsens[g].tmBase) continue;
        const uint32_t rb = mmioRd32(gTsens[g].tmBase, kTsensTmReady);
        if ((rb & kTsensReadyBit) == 0U) continue;

        uint32_t valid = 0;
        int32_t temps[16] = {};
        for (unsigned ch = 0; ch < gTsens[g].chCount; ++ch) {
            const uint32_t raw = mmioRd32(gTsens[g].tmBase, kTsensTmStatus0 + ch * 4U);
            if ((raw & kTsensValidBit) == 0U) continue;
            const int32_t mc = decodeTsensMc(raw);
            if (mc < -40000 || mc > 130000) continue;
            valid |= (1U << ch);
            temps[ch] = mc;
        }
        const uint32_t ra = mmioRd32(gTsens[g].tmBase, kTsensTmReady);
        if ((ra & kTsensReadyBit) == 0U) continue;

        next.validMask[g] = valid;
        for (unsigned ch = 0; ch < gTsens[g].chCount; ++ch) {
            if ((valid & (1U << ch)) == 0U) continue;
            const int32_t mc = temps[ch];
            next.mc[g][ch] = mc;
            if (!next.hasSoc || mc > next.socMaxMc) {
                next.socMaxMc = mc;
                next.hasSoc = true;
            }
            if (g == 0U) {
                if (ch <= 14U) {
                    if (!next.hasCpu || mc > next.cpuMaxMc) {
                        next.cpuMaxMc = mc;
                        next.hasCpu = true;
                    }
                } else if (ch == 15U) {
                    if (!next.hasGpu || mc > next.gpuMaxMc) {
                        next.gpuMaxMc = mc;
                        next.hasGpu = true;
                    }
                }
            } else {
                if (ch == 3U) {
                    next.ddrMc = mc;
                    next.hasDdr = true;
                } else if (ch == 8U) {
                    if (!next.hasGpu || mc > next.gpuMaxMc) {
                        next.gpuMaxMc = mc;
                        next.hasGpu = true;
                    }
                }
            }
        }
    }

    if (!next.hasSoc) {
        return;
    }
    next.timestamp = mach_absolute_time();

    IOInterruptState ints = IOSimpleLockLockDisableInterrupt(gTsensLock);
    next.samples = gTsensSnap.samples + 1ULL;
    gTsensSnap = next;
    IOSimpleLockUnlockEnableInterrupt(gTsensLock, ints);
}

static void
tsensProbeOnce(void)
{
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gTsensProbed, &expected, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }
    gTsensLock = IOSimpleLockAlloc();
    if (!gTsensLock) {
        IOLog("SMTHERM211 PROBE ready=0 reason=lock\n");
        return;
    }

    uint32_t readyCnt = 0;
    for (unsigned g = 0; g < 2U; ++g) {
        gTsens[g].chCount = kTsensChCount[g];
        if (!openRoPage(kTsensSrotPa[g], &gTsens[g].srotMap, &gTsens[g].srotBase)) {
            continue;
        }
        if (!openRoPage(kTsensTmPa[g], &gTsens[g].tmMap, &gTsens[g].tmBase)) {
            continue;
        }
        gTsens[g].hwVer = mmioRd32(gTsens[g].srotBase, kTsensSrotHwVer);
        gTsens[g].srotCtrl = mmioRd32(gTsens[g].srotBase, kTsensSrotCtrl);
        const uint32_t major = (gTsens[g].hwVer >> 28) & 0xfU;
        const uint32_t tmReady = mmioRd32(gTsens[g].tmBase, kTsensTmReady);
        if (major == 2U && (gTsens[g].srotCtrl & 1U) != 0U && (tmReady & kTsensReadyBit) != 0U) {
            gTsens[g].ready = true;
            readyCnt++;
        }
    }
    __atomic_store_n(&gTsensReadyCount, readyCnt, __ATOMIC_RELEASE);
    if (readyCnt > 0U) {
        tsensSampleOnce();
    }

    int32_t cpuMc = 0, gpuMc = 0, ddrMc = 0, socMc = 0;
    uint32_t v0 = 0, v1 = 0;
    {
        IOInterruptState ints = IOSimpleLockLockDisableInterrupt(gTsensLock);
        cpuMc = gTsensSnap.hasCpu ? gTsensSnap.cpuMaxMc : 0;
        gpuMc = gTsensSnap.hasGpu ? gTsensSnap.gpuMaxMc : 0;
        ddrMc = gTsensSnap.hasDdr ? gTsensSnap.ddrMc : 0;
        socMc = gTsensSnap.hasSoc ? gTsensSnap.socMaxMc : 0;
        v0 = gTsensSnap.validMask[0];
        v1 = gTsensSnap.validMask[1];
        IOSimpleLockUnlockEnableInterrupt(gTsensLock, ints);
    }
    IOLog("SMTHERM211 PROBE ready=%u ver=0x%x/0x%x ctrl=0x%x/0x%x v0=0x%x v1=0x%x cpu=%d.%dC gpu=%d.%dC ddr=%d.%dC soc=%d.%dC\n",
          readyCnt, gTsens[0].hwVer, gTsens[1].hwVer, gTsens[0].srotCtrl, gTsens[1].srotCtrl,
          v0, v1,
          cpuMc / 1000, (cpuMc >= 0 ? (cpuMc % 1000) / 100 : ((-cpuMc) % 1000) / 100),
          gpuMc / 1000, (gpuMc >= 0 ? (gpuMc % 1000) / 100 : ((-gpuMc) % 1000) / 100),
          ddrMc / 1000, (ddrMc >= 0 ? (ddrMc % 1000) / 100 : ((-ddrMc) % 1000) / 100),
          socMc / 1000, (socMc >= 0 ? (socMc % 1000) / 100 : ((-socMc) % 1000) / 100));
}

/* ---------- SM8250 EPSS CPU + L3 Frequency Governor (verified against instantnoodlep.vendor.dts & qcom-cpufreq-hw.c) ---------- */
constexpr uint32_t kEpssRegEnable      = 0x000U;
constexpr uint32_t kEpssRegDomainState = 0x020U;
constexpr uint32_t kEpssRegDcvsCtrl    = 0x0b0U;
constexpr uint32_t kEpssRegFreqLut     = 0x100U;
constexpr uint32_t kEpssRegPerfState   = 0x320U;
constexpr uint32_t kEpssLutMaxRows     = 40U;
constexpr uint32_t kXoKHz              = 19200U;
constexpr uint32_t kAltKHz             = 300000U;

struct EpssDomain {
    const char *name;
    uint64_t phys;
    uint32_t firstCpu;
    uint32_t cpuCount;
    bool isL3;

    IOMemoryMap *map;
    uintptr_t base;
    bool ready;
    bool perCoreDcvs;
    uint32_t rowCount;
    uint32_t lutIndex[kEpssLutMaxRows];
    uint32_t lutKHz[kEpssLutMaxRows];
    uint32_t minKHz;
    uint32_t maxKHz;

    uint32_t curEntry;
    uint32_t downHold;
    uint32_t lastBusyPct;
    uint32_t lastHwKHz;
    uint32_t bootKHz;
};

static EpssDomain gDomains[4] = {
    { "d0", 0x18591000ULL, 0U, 4U, false, nullptr, 0, false, false, 0, {}, {}, 0, 0, 0, 0, 0, 0, 0 },
    { "d1", 0x18592000ULL, 4U, 3U, false, nullptr, 0, false, false, 0, {}, {}, 0, 0, 0, 0, 0, 0, 0 },
    { "d2", 0x18593000ULL, 7U, 1U, false, nullptr, 0, false, false, 0, {}, {}, 0, 0, 0, 0, 0, 0, 0 },
    { "l3", 0x18590000ULL, 0U, 0U, true,  nullptr, 0, false, false, 0, {}, {}, 0, 0, 0, 0, 0, 0, 0 },
};

static uint32_t gCpuFreqMode = 4U;
static uint32_t gCpuFreqCapMHz = 0U;
static volatile uint32_t gCpuFreqStarted = 0;
static volatile uint32_t gCpuFreqReady = 0;
static volatile uint32_t gThermalLevel = 0; /* 0=normal, 1=soft(80C), 2=hard(88C), 3=crit(95C) */
static volatile uint64_t gTouchBoostUntil = 0;
static volatile uint64_t gFrameBoostUntil = 0;
static volatile uint64_t gBootRampUntil = 0;
static volatile uint64_t gTouchBoostCount = 0;
static volatile uint64_t gFrameBoostCount = 0;
static volatile uint64_t gSwitchCount = 0;
static volatile uint64_t gGovTicks = 0;

static inline uint32_t
epssRowKHz(uint32_t row)
{
    const uint32_t src = (row >> 30) & 3U;
    const uint32_t lval = row & 0xffU;
    return src ? (lval * kXoKHz) : kAltKHz;
}

static bool
epssProbeDomain(EpssDomain &d)
{
    if (!openRwPage(d.phys, &d.map, &d.base)) {
        return false;
    }

    /* Validate LUT strictly before any write: in QEMU all reads return 0 -> probeOr == 0 -> safe no-op! */
    const uint32_t probeOr = mmioRd32(d.base, kEpssRegFreqLut + 0U) |
                             mmioRd32(d.base, kEpssRegFreqLut + 4U) |
                             mmioRd32(d.base, kEpssRegFreqLut + 8U);
    if (probeOr == 0U || probeOr == 0xffffffffU) {
        return false;
    }

    uint32_t rawFreq[kEpssLutMaxRows] = {};
    uint32_t rawCc[kEpssLutMaxRows] = {};
    uint32_t rawCount = 0;
    uint32_t prevFreq = 0;

    for (uint32_t i = 0; i < kEpssLutMaxRows; ++i) {
        const uint32_t row = mmioRd32(d.base, kEpssRegFreqLut + i * 4U);
        if (row == 0xffffffffU) {
            break;
        }
        const uint32_t khz = epssRowKHz(row);
        if (khz < 100000U || khz > 3500000U) {
            break;
        }
        if (i > 0U && khz == prevFreq) {
            break;
        }
        rawFreq[rawCount] = khz;
        rawCc[rawCount] = (row >> 16) & 7U;
        rawCount++;
        prevFreq = khz;
    }

    if (rawCount < 2U) {
        return false;
    }

    /* On multi-core CPU clusters (d0=4c, d1=3c), skip intermediate core_count==1 rows like Linux qcom-cpufreq-hw,
     * while preserving the top boost row if present; on 1-core d2 (Prime) and L3 keep all valid rows! */
    uint32_t outCount = 0;
    const bool filterTurbo = (!d.isL3 && d.cpuCount > 1U);
    for (uint32_t i = 0; i < rawCount; ++i) {
        if (filterTurbo && rawCc[i] == 1U && (i + 1U) < rawCount) {
            continue;
        }
        if (outCount > 0U && rawFreq[i] <= d.lutKHz[outCount - 1U]) {
            continue;
        }
        d.lutIndex[outCount] = i;
        d.lutKHz[outCount] = rawFreq[i];
        outCount++;
    }
    if (outCount < 2U) {
        /* Fallback: keep all strictly increasing rows. */
        outCount = 0;
        for (uint32_t i = 0; i < rawCount; ++i) {
            if (outCount > 0U && rawFreq[i] <= d.lutKHz[outCount - 1U]) {
                continue;
            }
            d.lutIndex[outCount] = i;
            d.lutKHz[outCount] = rawFreq[i];
            outCount++;
        }
    }
    if (outCount < 2U) {
        return false;
    }

    d.rowCount = outCount;
    d.minKHz = d.lutKHz[0];
    d.maxKHz = d.lutKHz[outCount - 1U];
    if (d.maxKHz < 300000U || d.maxKHz > 3500000U) {
        return false;
    }

    if (!d.isL3) {
        d.perCoreDcvs = (mmioRd32(d.base, kEpssRegDcvsCtrl) & 1U) != 0U;
        const uint32_t domState = mmioRd32(d.base, kEpssRegDomainState);
        const uint32_t lval = domState & 0xffU;
        d.lastHwKHz = lval ? (lval * kXoKHz) : d.minKHz;
        d.bootKHz = d.lastHwKHz;
    }

    const uint32_t curHwIdx = mmioRd32(d.base, kEpssRegPerfState) & 0x3fU;
    uint32_t best = 0;
    for (uint32_t i = 0; i < d.rowCount; ++i) {
        if (d.lutIndex[i] <= curHwIdx) {
            best = i;
        }
    }
    d.curEntry = best;
    if (d.isL3) {
        d.lastHwKHz = d.lutKHz[best];
        d.bootKHz = d.lastHwKHz;
    }
    d.ready = true;
    return true;
}

static uint32_t
epssFindEntryForKHz(const EpssDomain &d, uint32_t targetKHz)
{
    if (!d.ready || d.rowCount == 0U) return 0U;
    for (uint32_t i = 0; i < d.rowCount; ++i) {
        if (d.lutKHz[i] >= targetKHz) {
            return i;
        }
    }
    return d.rowCount - 1U;
}

static uint32_t
epssFindCapEntry(const EpssDomain &d, uint32_t capKHz)
{
    if (!d.ready || d.rowCount == 0U) return 0U;
    uint32_t best = 0;
    for (uint32_t i = 0; i < d.rowCount; ++i) {
        if (d.lutKHz[i] <= capKHz) {
            best = i;
        }
    }
    return best;
}

static void
epssWriteEntry(EpssDomain &d, uint32_t entry)
{
    if (!d.ready || entry >= d.rowCount) return;
    const uint32_t idx = d.lutIndex[entry];
    mmioWr32(d.base, kEpssRegPerfState, idx);
    if (!d.isL3 && d.perCoreDcvs) {
        for (uint32_t c = 1U; c < d.cpuCount; ++c) {
            mmioWr32(d.base, kEpssRegPerfState + c * 4U, idx);
        }
    }
    if (entry != d.curEntry) {
        d.curEntry = entry;
        __atomic_fetch_add(&gSwitchCount, 1ULL, __ATOMIC_RELAXED);
    }
}

static void
updateThermalLevel(void)
{
    if (!gTsensLock) return;
    int32_t socMc = 0;
    bool hasSoc = false;
    {
        IOInterruptState ints = IOSimpleLockLockDisableInterrupt(gTsensLock);
        hasSoc = gTsensSnap.hasSoc;
        socMc = gTsensSnap.socMaxMc;
        IOSimpleLockUnlockEnableInterrupt(gTsensLock, ints);
    }
    if (!hasSoc) return;

    uint32_t lvl = __atomic_load_n(&gThermalLevel, __ATOMIC_RELAXED);
    if (socMc >= 95000) {
        lvl = 3U;
    } else if (socMc >= 88000) {
        if (lvl < 2U) lvl = 2U;
    } else if (socMc >= 80000) {
        if (lvl < 1U) lvl = 1U;
    }
    if (lvl == 3U && socMc < 88000) lvl = 2U;
    if (lvl == 2U && socMc < 82000) lvl = 1U;
    if (lvl == 1U && socMc < 74000) lvl = 0U;
    __atomic_store_n(&gThermalLevel, lvl, __ATOMIC_RELEASE);
}

static uint32_t
applyCeilingPct(uint32_t maxKHz, uint32_t thermLvl, bool isL3)
{
    uint32_t pct = 100U;
    if (thermLvl == 1U) pct = 75U;
    else if (thermLvl == 2U) pct = isL3 ? 60U : 55U;
    else if (thermLvl >= 3U) pct = isL3 ? 45U : 35U;

    uint32_t capKHz = (maxKHz * pct) / 100U;
    if (!isL3 && gCpuFreqCapMHz > 0U) {
        const uint32_t userCapKHz = gCpuFreqCapMHz * 1000U;
        if (userCapKHz < capKHz) {
            capKHz = userCapKHz;
        }
    }
    return capKHz;
}

static void
governorThread(void *, wait_result_t)
{
    uint64_t prevTime = mach_absolute_time();
    uint64_t prevIdle[8] = {};
    for (int c = 0; c < 8; ++c) {
        prevIdle[c] = in2020_cpu_idle_mach(c);
    }

    uint32_t tsensDiv = 0;
    while (!panic_active()) {
        delay_for_interval(16, kMillisecondScale);
        const uint64_t now = mach_absolute_time();
        const uint64_t dt = (now > prevTime) ? (now - prevTime) : 1ULL;
        prevTime = now;

        /* Refresh TSENS every ~1.0s (62 x 16ms) and update thermal throttle state. */
        if (++tsensDiv >= 62U) {
            tsensDiv = 0;
            tsensSampleOnce();
            updateThermalLevel();
        }

        uint32_t cpuBusy[8] = {};
        for (int c = 0; c < 8; ++c) {
            const uint64_t curIdle = in2020_cpu_idle_mach(c);
            const uint64_t dIdle = (curIdle >= prevIdle[c]) ? (curIdle - prevIdle[c]) : 0ULL;
            prevIdle[c] = curIdle;
            if (dIdle >= dt) {
                cpuBusy[c] = 0U;
            } else {
                uint64_t busy = ((dt - dIdle) * 100ULL) / dt;
                if (busy > 100ULL) busy = 100ULL;
                cpuBusy[c] = static_cast<uint32_t>(busy);
            }
        }

        /* Refresh live hardware domain frequencies (read-only) for telemetry. */
        for (unsigned i = 0; i < 3U; ++i) {
            if (!gDomains[i].ready) continue;
            const uint32_t lval = mmioRd32(gDomains[i].base, kEpssRegDomainState) & 0xffU;
            if (lval) {
                gDomains[i].lastHwKHz = lval * kXoKHz;
            }
        }

        const uint32_t mode = gCpuFreqMode;
        const uint32_t thermLvl = __atomic_load_n(&gThermalLevel, __ATOMIC_ACQUIRE);
        const bool touchActive = now < __atomic_load_n(&gTouchBoostUntil, __ATOMIC_ACQUIRE);
        const bool frameActive = now < __atomic_load_n(&gFrameBoostUntil, __ATOMIC_ACQUIRE);
        const bool bootRamp = now < __atomic_load_n(&gBootRampUntil, __ATOMIC_ACQUIRE);

        uint32_t maxNormPct = 0U;

        for (unsigned i = 0; i < 3U; ++i) {
            EpssDomain &d = gDomains[i];
            if (!d.ready) continue;

            uint32_t busyMax = 0U;
            for (uint32_t c = 0; c < d.cpuCount; ++c) {
                const uint32_t b = cpuBusy[d.firstCpu + c];
                if (b > busyMax) busyMax = b;
            }
            d.lastBusyPct = busyMax;

            if (mode < 2U) {
                continue; /* Mode 0/1: read-only, zero writes. */
            }

            const uint32_t capKHz = applyCeilingPct(d.maxKHz, thermLvl, false);
            const uint32_t maxEntry = epssFindCapEntry(d, capKHz);
            uint32_t targetEntry = d.curEntry;

            if (mode == 2U) {
                targetEntry = maxEntry;
            } else if (mode == 3U) {
                const uint32_t wantKHz = d.minKHz + ((d.maxKHz - d.minKHz) * 75U) / 100U;
                targetEntry = epssFindEntryForKHz(d, wantKHz);
                if (targetEntry > maxEntry) targetEntry = maxEntry;
            } else {
                /* Mode 4: schedutil-style 1.25x headroom + hispeed jump + touch/frame/boot floors. */
                const uint32_t curKHz = d.lutKHz[d.curEntry];
                uint32_t desiredKHz = d.minKHz;

                if (busyMax >= 85U) {
                    desiredKHz = d.maxKHz;
                } else if (busyMax >= 55U) {
                    const uint32_t baseKHz = (curKHz > (d.minKHz + (d.maxKHz - d.minKHz) / 3U))
                        ? curKHz
                        : (d.minKHz + (d.maxKHz - d.minKHz) / 3U);
                    desiredKHz = static_cast<uint32_t>((static_cast<uint64_t>(baseKHz) * busyMax * 5ULL) / 400ULL);
                } else {
                    desiredKHz = static_cast<uint32_t>((static_cast<uint64_t>(curKHz) * busyMax * 5ULL) / 400ULL);
                }

                if (bootRamp) {
                    const uint32_t floorKHz = d.minKHz + ((d.maxKHz - d.minKHz) * 80U) / 100U;
                    if (desiredKHz < floorKHz) desiredKHz = floorKHz;
                }
                if (frameActive) {
                    const uint32_t pct = (i == 0U) ? 70U : 80U;
                    const uint32_t floorKHz = d.minKHz + ((d.maxKHz - d.minKHz) * pct) / 100U;
                    if (desiredKHz < floorKHz) desiredKHz = floorKHz;
                }
                if (touchActive) {
                    const uint32_t floorKHz = (i == 0U)
                        ? (d.minKHz + ((d.maxKHz - d.minKHz) * 75U) / 100U)
                        : d.maxKHz;
                    if (desiredKHz < floorKHz) desiredKHz = floorKHz;
                }

                uint32_t rawEntry = epssFindEntryForKHz(d, desiredKHz);
                if (rawEntry > maxEntry) rawEntry = maxEntry;

                if (rawEntry >= d.curEntry) {
                    targetEntry = rawEntry;
                    d.downHold = 0U;
                } else {
                    if (++d.downHold >= 4U) {
                        d.downHold = 0U;
                        targetEntry = (d.curEntry > rawEntry + 2U) ? (d.curEntry - 2U) : rawEntry;
                    } else {
                        targetEntry = d.curEntry;
                    }
                    if (targetEntry > maxEntry) targetEntry = maxEntry;
                }
            }

            if (targetEntry != d.curEntry) {
                epssWriteEntry(d, targetEntry);
            }

            const uint32_t normPct = (d.rowCount > 1U) ? ((d.curEntry * 100U) / (d.rowCount - 1U)) : 100U;
            if (normPct > maxNormPct) maxNormPct = normPct;
        }

        /* Scale L3 cache domain proportionally (or max under touch/frame/boot boost). */
        EpssDomain &l3 = gDomains[3];
        if (l3.ready && mode >= 2U) {
            const uint32_t capKHz = applyCeilingPct(l3.maxKHz, thermLvl, true);
            const uint32_t maxEntry = epssFindCapEntry(l3, capKHz);
            uint32_t targetEntry = l3.curEntry;

            if (mode == 2U || touchActive || frameActive || bootRamp) {
                targetEntry = maxEntry;
                l3.downHold = 0U;
            } else if (mode == 3U) {
                const uint32_t wantKHz = l3.minKHz + ((l3.maxKHz - l3.minKHz) * 75U) / 100U;
                targetEntry = epssFindEntryForKHz(l3, wantKHz);
                if (targetEntry > maxEntry) targetEntry = maxEntry;
            } else {
                const uint32_t wantKHz = l3.minKHz + ((l3.maxKHz - l3.minKHz) * maxNormPct) / 100U;
                uint32_t rawEntry = epssFindEntryForKHz(l3, wantKHz);
                if (rawEntry > maxEntry) rawEntry = maxEntry;
                if (rawEntry >= l3.curEntry) {
                    targetEntry = rawEntry;
                    l3.downHold = 0U;
                } else if (++l3.downHold >= 4U) {
                    l3.downHold = 0U;
                    targetEntry = (l3.curEntry > rawEntry + 1U) ? (l3.curEntry - 1U) : rawEntry;
                }
                if (targetEntry > maxEntry) targetEntry = maxEntry;
            }

            if (targetEntry != l3.curEntry) {
                epssWriteEntry(l3, targetEntry);
            }
            l3.lastHwKHz = l3.lutKHz[l3.curEntry];
        }

        __atomic_fetch_add(&gGovTicks, 1ULL, __ATOMIC_RELAXED);
    }

    thread_terminate(current_thread());
}

} // namespace

extern "C" void
in2020_tsens_ensure_probed(void)
{
    tsensProbeOnce();
}

extern "C" bool
in2020_tsens_read_channel(unsigned group, unsigned ch, int32_t *out_mc, uint64_t *out_ts)
{
    if (group >= 2U || ch >= 16U || !out_mc || !gTsensLock) return false;
    IOInterruptState ints = IOSimpleLockLockDisableInterrupt(gTsensLock);
    const bool ok = (gTsensSnap.samples > 0ULL) && ((gTsensSnap.validMask[group] & (1U << ch)) != 0U);
    if (ok) {
        *out_mc = gTsensSnap.mc[group][ch];
        if (out_ts) *out_ts = gTsensSnap.timestamp;
    }
    IOSimpleLockUnlockEnableInterrupt(gTsensLock, ints);
    return ok;
}

extern "C" bool
in2020_tsens_get_soc_mc(int32_t *out_mc, uint64_t *out_ts)
{
    if (!out_mc || !gTsensLock) return false;
    IOInterruptState ints = IOSimpleLockLockDisableInterrupt(gTsensLock);
    const bool ok = (gTsensSnap.samples > 0ULL) && gTsensSnap.hasSoc;
    if (ok) {
        *out_mc = gTsensSnap.socMaxMc;
        if (out_ts) *out_ts = gTsensSnap.timestamp;
    }
    IOSimpleLockUnlockEnableInterrupt(gTsensLock, ints);
    return ok;
}

extern "C" void
in2020_cpufreq_note_touch(void)
{
    if (!__atomic_load_n(&gCpuFreqReady, __ATOMIC_ACQUIRE)) return;
    uint64_t deadline = 0;
    clock_interval_to_deadline(1000, kMillisecondScale, &deadline);
    __atomic_store_n(&gTouchBoostUntil, deadline, __ATOMIC_RELEASE);
    __atomic_fetch_add(&gTouchBoostCount, 1ULL, __ATOMIC_RELAXED);
}

extern "C" void
in2020_cpufreq_note_frame(void)
{
    if (!__atomic_load_n(&gCpuFreqReady, __ATOMIC_ACQUIRE)) return;
    uint64_t deadline = 0;
    clock_interval_to_deadline(300, kMillisecondScale, &deadline);
    __atomic_store_n(&gFrameBoostUntil, deadline, __ATOMIC_RELEASE);
    __atomic_fetch_add(&gFrameBoostCount, 1ULL, __ATOMIC_RELAXED);
}

extern "C" void
in2020_thermal_cpufreq_start(void)
{
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gCpuFreqStarted, &expected, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }

    tsensProbeOnce();

    uint32_t mode = 4U;
    PE_parse_boot_argn("in2020-cpufreq", &mode, sizeof(mode));
    if (mode > 4U) mode = 4U;
    gCpuFreqMode = mode;

    uint32_t capMhz = 0U;
    PE_parse_boot_argn("in2020-cpufreq-cap", &capMhz, sizeof(capMhz));
    gCpuFreqCapMHz = capMhz;

    uint32_t readyMask = 0U;
    for (unsigned i = 0; i < 4U; ++i) {
        if (epssProbeDomain(gDomains[i])) {
            readyMask |= (1U << i);
        }
    }

    IOLog("SMCPUFREQ211 INIT mode=%u cap_mhz=%u mask=0x%x "
          "d0=%u..%uMHz(%u,pc=%u,boot=%u) "
          "d1=%u..%uMHz(%u,pc=%u,boot=%u) "
          "d2=%u..%uMHz(%u,pc=%u,boot=%u) "
          "l3=%u..%uMHz(%u,boot=%u)\n",
          mode, capMhz, readyMask,
          gDomains[0].minKHz / 1000U, gDomains[0].maxKHz / 1000U, gDomains[0].rowCount,
          gDomains[0].perCoreDcvs ? 1U : 0U, gDomains[0].bootKHz / 1000U,
          gDomains[1].minKHz / 1000U, gDomains[1].maxKHz / 1000U, gDomains[1].rowCount,
          gDomains[1].perCoreDcvs ? 1U : 0U, gDomains[1].bootKHz / 1000U,
          gDomains[2].minKHz / 1000U, gDomains[2].maxKHz / 1000U, gDomains[2].rowCount,
          gDomains[2].perCoreDcvs ? 1U : 0U, gDomains[2].bootKHz / 1000U,
          gDomains[3].minKHz / 1000U, gDomains[3].maxKHz / 1000U, gDomains[3].rowCount,
          gDomains[3].bootKHz / 1000U);

    if (readyMask == 0U && __atomic_load_n(&gTsensReadyCount, __ATOMIC_ACQUIRE) == 0U) {
        /* QEMU or unsupported hardware: zero MMIO writes, no background thread needed. */
        return;
    }

    /* Apply immediate high-performance boot floor for 45 s so backboardd + shader pre-warm run at full speed. */
    if (mode >= 2U && readyMask != 0U) {
        uint64_t rampDeadline = 0;
        clock_interval_to_deadline(45000, kMillisecondScale, &rampDeadline);
        __atomic_store_n(&gBootRampUntil, rampDeadline, __ATOMIC_RELEASE);
        for (unsigned i = 0; i < 4U; ++i) {
            EpssDomain &d = gDomains[i];
            if (!d.ready) continue;
            const uint32_t capKHz = applyCeilingPct(d.maxKHz, 0U, d.isL3);
            const uint32_t maxEntry = epssFindCapEntry(d, capKHz);
            uint32_t initEntry = maxEntry;
            if (mode == 3U) {
                const uint32_t wantKHz = d.minKHz + ((d.maxKHz - d.minKHz) * 75U) / 100U;
                initEntry = epssFindEntryForKHz(d, wantKHz);
                if (initEntry > maxEntry) initEntry = maxEntry;
            } else if (mode == 4U && !d.isL3) {
                const uint32_t wantKHz = d.minKHz + ((d.maxKHz - d.minKHz) * 85U) / 100U;
                initEntry = epssFindEntryForKHz(d, wantKHz);
                if (initEntry > maxEntry) initEntry = maxEntry;
            }
            epssWriteEntry(d, initEntry);
        }
    }

    __atomic_store_n(&gCpuFreqReady, 1U, __ATOMIC_RELEASE);

    thread_t thread = THREAD_NULL;
    const kern_return_t kr = kernel_thread_start(governorThread, nullptr, &thread);
    if (kr == KERN_SUCCESS && thread != THREAD_NULL) {
        thread_deallocate(thread);
    } else {
        IOLog("SMCPUFREQ211 THREAD_FAIL kr=0x%x\n", (unsigned)kr);
    }
}

extern "C" void
in2020_thermal_cpufreq_diag_report(uint32_t round)
{
    if (!__atomic_load_n(&gCpuFreqStarted, __ATOMIC_ACQUIRE)) {
        return;
    }

    int32_t cpuMc = 0, gpuMc = 0, ddrMc = 0, socMc = 0;
    uint32_t v0 = 0, v1 = 0;
    uint64_t samples = 0;
    if (gTsensLock) {
        IOInterruptState ints = IOSimpleLockLockDisableInterrupt(gTsensLock);
        cpuMc = gTsensSnap.hasCpu ? gTsensSnap.cpuMaxMc : 0;
        gpuMc = gTsensSnap.hasGpu ? gTsensSnap.gpuMaxMc : 0;
        ddrMc = gTsensSnap.hasDdr ? gTsensSnap.ddrMc : 0;
        socMc = gTsensSnap.hasSoc ? gTsensSnap.socMaxMc : 0;
        v0 = gTsensSnap.validMask[0];
        v1 = gTsensSnap.validMask[1];
        samples = gTsensSnap.samples;
        IOSimpleLockUnlockEnableInterrupt(gTsensLock, ints);
    }

    uint32_t hidEp = 0;
    uint64_t hidQ = 0, hidOk = 0, hidRef = 0;
    if (&in2020_temp_hid_stats) {
        in2020_temp_hid_stats(&hidEp, &hidQ, &hidOk, &hidRef);
    }

    const uint32_t thermLvl = __atomic_load_n(&gThermalLevel, __ATOMIC_RELAXED);
    IOLog("SMCPUFREQ211 STAT round=%u mode=%u therm=%u "
          "d0=%u/%uMHz(b%u%%) d1=%u/%uMHz(b%u%%) d2=%u/%uMHz(b%u%%) l3=%uMHz "
          "sw=%llu tb=%llu fb=%llu ticks=%llu\n",
          round, gCpuFreqMode, thermLvl,
          gDomains[0].ready ? gDomains[0].lutKHz[gDomains[0].curEntry] / 1000U : 0U,
          gDomains[0].lastHwKHz / 1000U, gDomains[0].lastBusyPct,
          gDomains[1].ready ? gDomains[1].lutKHz[gDomains[1].curEntry] / 1000U : 0U,
          gDomains[1].lastHwKHz / 1000U, gDomains[1].lastBusyPct,
          gDomains[2].ready ? gDomains[2].lutKHz[gDomains[2].curEntry] / 1000U : 0U,
          gDomains[2].lastHwKHz / 1000U, gDomains[2].lastBusyPct,
          gDomains[3].ready ? gDomains[3].lutKHz[gDomains[3].curEntry] / 1000U : 0U,
          (unsigned long long)__atomic_load_n(&gSwitchCount, __ATOMIC_RELAXED),
          (unsigned long long)__atomic_load_n(&gTouchBoostCount, __ATOMIC_RELAXED),
          (unsigned long long)__atomic_load_n(&gFrameBoostCount, __ATOMIC_RELAXED),
          (unsigned long long)__atomic_load_n(&gGovTicks, __ATOMIC_RELAXED));

    IOLog("SMTHERM211 STAT round=%u samples=%llu v0=0x%x v1=0x%x "
          "cpu=%d.%dC gpu=%d.%dC ddr=%d.%dC soc=%d.%dC "
          "hid_ep=%u q=%llu ok=%llu ref=%llu\n",
          round, (unsigned long long)samples, v0, v1,
          cpuMc / 1000, (cpuMc >= 0 ? (cpuMc % 1000) / 100 : ((-cpuMc) % 1000) / 100),
          gpuMc / 1000, (gpuMc >= 0 ? (gpuMc % 1000) / 100 : ((-gpuMc) % 1000) / 100),
          ddrMc / 1000, (ddrMc >= 0 ? (ddrMc % 1000) / 100 : ((-ddrMc) % 1000) / 100),
          socMc / 1000, (socMc >= 0 ? (socMc % 1000) / 100 : ((-socMc) % 1000) / 100),
          hidEp, (unsigned long long)hidQ, (unsigned long long)hidOk, (unsigned long long)hidRef);
}
