// SPDX-License-Identifier: BSD-2-Clause-Patent
// Order 3 (display.md):
//   1. Read-only SM8250 DPU v6.0.0 (0x0ae01000), DSI0 (0x0ae94000), DISPCC (0x0af02000),
//      and IRIS GPIO112 (0x0f970000) hardware pipe & refresh-rate timing probe.
//   2. Board wiring for UniXNU GopFramebuffer NativeGOPPresenter (NGPMode/NGPPresent/
//      NGPSwap/NGPComplete GPU handoff) bound to the live firmware GOP scanout.

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <kern/clock.h>
#include <libkern/c++/OSArray.h>
#include <libkern/libkern.h>
#include <mach/mach_time.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

extern "C" {
IOService *native_gop_presenter_create(void);
void native_gop_presenter_set_source(IOService *presenter, IOService *nub);
bool native_gop_gpu_offer(IOService *presenter, void *display, IOMemoryDescriptor *memory,
                          uint64_t stride, uint32_t width, uint32_t height);
extern volatile uint32_t native_gop_ready;
}

namespace {

constexpr uint64_t kDispccPage    = 0x0af02000ULL;
constexpr uint64_t kIrisGpio112   = 0x0f970000ULL;
constexpr uint64_t kDsi0Base      = 0x0ae94000ULL;
constexpr uint64_t kMdpBase       = 0x0ae01000ULL;
constexpr uint64_t kMdpSize       = 0x0008f000ULL;

/* Verified SM8250 DISPCC offsets (In2020BacklightTransport.h). */
constexpr uint32_t kDispccMdpCbcr     = 0x0cU;
constexpr uint32_t kDispccDsi0Byte    = 0x28U;
constexpr uint32_t kDispccDsi0Pclk    = 0x38U;
constexpr uint32_t kDispccAhbCbcr     = 0x80U;
constexpr uint32_t kBranchMask        = (1U << 31) | 1U;

/* Verified SM8250 DPU v6.0.0 (Linux dpu_6_0_sm8250.h) offsets inside 0x0ae01000. */
constexpr uint32_t kMdpHwRev          = 0x0000U;
constexpr uint32_t kCtl0Base          = 0x1000U;
constexpr uint32_t kCtlFlushActive    = 0x00f4U;
constexpr uint32_t kSsppVig0          = 0x4000U;
constexpr uint32_t kSsppVig1          = 0x6000U;
constexpr uint32_t kSsppDma0          = 0x24000U;
constexpr uint32_t kSsppSrcSize       = 0x0000U;
constexpr uint32_t kSsppSrc0Addr      = 0x0014U;
constexpr uint32_t kSsppSrcYstride0   = 0x0024U;
constexpr uint32_t kSsppSrcFormat     = 0x0030U;
constexpr uint32_t kIntf1Base         = 0x6a800U;
constexpr uint32_t kIntfTimingEn      = 0x0000U;
constexpr uint32_t kIntfFrameCount    = 0x00acU;
constexpr uint32_t kIntfLineCount     = 0x00b0U;
constexpr uint32_t kIntfTearCheckEn   = 0x0280U;
constexpr uint32_t kIntfTearIntCount  = 0x0298U;
constexpr uint32_t kPp0Base           = 0x70000U;
constexpr uint32_t kPpTearCheckEn     = 0x0000U;
constexpr uint32_t kPpIntCountVal     = 0x0024U;

static IOService *gIn2020GopPresenter;
static IOService *gIn2020GopNub;

/* Strictly read-only persistent mapping of INTF_1 page (0x0ae01000 + 0x6a000) for hardware VSYNC edge sync.
 * NEVER writes to any MDP register (SM8250 non-secure MDP writes stall the bus under secure display protection). */
static IOMemoryMap *gIn2020Intf1Map;
static const volatile uint32_t *gIn2020Intf1Page;
static volatile uint32_t gIn2020Intf1Ready;
static uint64_t gIn2020HwPeriodNs = 16666667ULL;
static uint64_t gIn2020LastEdgeAbs;
static uint32_t gIn2020LastEdgeFc;
static uint32_t gIn2020ConsecTimeouts;
static uint32_t gIn2020HwPaused;
static uint32_t gIn2020HwPausedFc;
static volatile uint64_t gIn2020HwSyncStats[4]; /* [0]=edges, [1]=timeouts, [2]=fast_hits, [3]=paused_skips */

constexpr uint32_t kIntf1PageOff      = 0x6a000U;
constexpr uint32_t kIntf1InPageOff    = 0x00800U;
constexpr uint32_t kIntf1FcWord       = (kIntf1InPageOff + kIntfFrameCount) / 4U;
constexpr uint32_t kIntf1LineWord     = (kIntf1InPageOff + kIntfLineCount) / 4U;
constexpr uint32_t kIntf1TeWord       = (kIntf1InPageOff + kIntfTearIntCount) / 4U;

} // namespace

extern "C" volatile uint32_t in2020_gop_gpu_enabled = 0;

namespace {

struct RoMap {
    IOMemoryMap *map = nullptr;
    uintptr_t base = 0;

    bool open(uint64_t phys, uint64_t bytes) {
        IODeviceMemory *mem = IODeviceMemory::withRange(phys, bytes);
        if (!mem) return false;
        map = mem->map(kIOMapAnywhere | kIOMapInhibitCache | kIOMapReadOnly);
        mem->release();
        if (!map) return false;
        base = map->getVirtualAddress();
        return base != 0;
    }

    uint32_t rd(uint32_t off) const {
        const uint32_t v = *reinterpret_cast<const volatile uint32_t *>(base + off);
        __asm__ volatile("dsb sy" ::: "memory");
        return v;
    }

    ~RoMap() {
        if (map) map->release();
    }
};

static void
logPipeIfActive(const RoMap &mdp, const char *name, uint32_t base)
{
    const uint32_t addr = mdp.rd(base + kSsppSrc0Addr);
    const uint32_t size = mdp.rd(base + kSsppSrcSize);
    const uint32_t stride = mdp.rd(base + kSsppSrcYstride0);
    const uint32_t fmt = mdp.rd(base + kSsppSrcFormat);
    if (addr != 0 || size != 0) {
        IOLog("SMDPU204 PIPE name=%s addr=0x%x size=0x%x stride=0x%x fmt=0x%x\n",
              name, addr, size, stride, fmt);
    }
}

} // namespace

extern "C" void
in2020_display_timing_probe(void)
{
    static uint32_t done;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&done, &expected, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }

    RoMap dispcc;
    if (!dispcc.open(kDispccPage, 0x1000U)) {
        IOLog("SMDPU204 SKIP reason=dispcc_map\n");
        return;
    }
    const uint32_t ahb = dispcc.rd(kDispccAhbCbcr);
    const uint32_t mdpClk = dispcc.rd(kDispccMdpCbcr);
    const uint32_t byteClk = dispcc.rd(kDispccDsi0Byte);
    const uint32_t pclk = dispcc.rd(kDispccDsi0Pclk);
    if ((ahb & kBranchMask) != 1U || (mdpClk & kBranchMask) != 1U) {
        IOLog("SMDPU204 SKIP reason=clocks_off ahb=0x%x mdp=0x%x byte=0x%x pclk=0x%x\n",
              ahb, mdpClk, byteClk, pclk);
        return;
    }

    uint32_t irisBypass = 0;
    {
        RoMap iris;
        if (iris.open(kIrisGpio112, 0x1000U)) {
            irisBypass = (!(iris.rd(0x00U) & ((1U << 9) | (0xfU << 2))) && (iris.rd(0x04U) & 1U)) ? 1U : 0U;
        }
    }

    uint32_t dsiVer = 0, dsiCtrl = 0, dsiStatus = 0, dsiTrig = 0;
    if ((byteClk & kBranchMask) == 1U && (pclk & kBranchMask) == 1U) {
        RoMap dsi;
        if (dsi.open(kDsi0Base, 0x1000U)) {
            dsiVer = dsi.rd(0x00U);
            dsiCtrl = dsi.rd(0x04U);
            dsiStatus = dsi.rd(0x08U);
            dsiTrig = dsi.rd(0x84U);
        }
    }

    RoMap mdp;
    if (!mdp.open(kMdpBase, kMdpSize)) {
        IOLog("SMDPU204 SKIP reason=mdp_map dsi_ver=0x%x\n", dsiVer);
        return;
    }
    const uint32_t hwRev = mdp.rd(kMdpHwRev);
    const uint32_t ctlActive = mdp.rd(kCtl0Base + kCtlFlushActive);
    IOLog("SMDPU204 REV hw_rev=0x%x ctl0_active=0x%x dsi_ver=0x%x dsi_ctrl=0x%x dsi_status=0x%x dsi_trig=0x%x iris_bypass=%u\n",
          hwRev, ctlActive, dsiVer, dsiCtrl, dsiStatus, dsiTrig, irisBypass);

    logPipeIfActive(mdp, "VIG0", kSsppVig0);
    logPipeIfActive(mdp, "VIG1", kSsppVig1);
    logPipeIfActive(mdp, "DMA0", kSsppDma0);

    /* Sample hardware TE/frame counters across ~120 ms (strictly read-only). */
    const uint32_t intfEn = mdp.rd(kIntf1Base + kIntfTimingEn);
    const uint32_t intfTeEn = mdp.rd(kIntf1Base + kIntfTearCheckEn);
    const uint32_t pp0TeEn = mdp.rd(kPp0Base + kPpTearCheckEn);

    const uint64_t t0 = mach_absolute_time();
    const uint32_t te0 = mdp.rd(kIntf1Base + kIntfTearIntCount);
    const uint32_t fc0 = mdp.rd(kIntf1Base + kIntfFrameCount);
    const uint32_t pp0 = mdp.rd(kPp0Base + kPpIntCountVal);
    IOSleep(120);
    const uint64_t t1 = mach_absolute_time();
    const uint32_t te1 = mdp.rd(kIntf1Base + kIntfTearIntCount);
    const uint32_t fc1 = mdp.rd(kIntf1Base + kIntfFrameCount);
    const uint32_t pp1 = mdp.rd(kPp0Base + kPpIntCountVal);

    uint64_t dtNs = 0;
    absolutetime_to_nanoseconds(t1 - t0, &dtNs);
    const uint64_t dtMs = dtNs / 1000000ULL;

    const uint32_t teFrames = ((te1 >> 16) - (te0 >> 16)) & 0xffffU;
    const uint32_t ppFrames = ((pp1 >> 16) - (pp0 >> 16)) & 0xffffU;
    const uint32_t vidFrames = fc1 - fc0;
    const uint32_t bestFrames = teFrames ? teFrames : (ppFrames ? ppFrames : vidFrames);
    const uint32_t hz10 = (dtNs > 0 && bestFrames > 0)
        ? uint32_t((uint64_t(bestFrames) * 10000000000ULL) / dtNs)
        : 0U;

    IOLog("SMDPU204 TIMING intf1_en=0x%x intf1_te=0x%x pp0_te=0x%x te_cnt=0x%x->0x%x pp_cnt=0x%x->0x%x vid_fc=%u->%u frames=%u dt_ms=%llu measured_hz10=%u\n",
          intfEn, intfTeEn, pp0TeEn, te0, te1, pp0, pp1, fc0, fc1,
          bestFrames, (unsigned long long)dtMs, hz10);

    /* Retain a strictly read-only 4 KiB mapping of INTF_1 (0x0ae01000 + 0x6a000) when vid_fc is live. */
    if (vidFrames >= 3U && vidFrames <= 32U && dtNs > 0) {
        const uint64_t periodNs = dtNs / vidFrames;
        if (periodNs >= 7500000ULL && periodNs <= 25000000ULL) {
            gIn2020HwPeriodNs = periodNs;
        }
        IODeviceMemory *intfMem = IODeviceMemory::withRange(kMdpBase + kIntf1PageOff, 0x1000U);
        IOMemoryMap *intfMap = intfMem
            ? intfMem->map(kIOMapAnywhere | kIOMapInhibitCache | kIOMapReadOnly)
            : nullptr;
        OSSafeReleaseNULL(intfMem);
        if (intfMap && intfMap->getVirtualAddress()) {
            gIn2020Intf1Map = intfMap;
            gIn2020Intf1Page = reinterpret_cast<const volatile uint32_t *>(intfMap->getVirtualAddress());

            /* Observe one read-only vid_fc edge to record line/TE phase at boot (bounded 25 ms). */
            const uint64_t e0 = mach_absolute_time();
            const uint32_t efc0 = gIn2020Intf1Page[kIntf1FcWord];
            const uint32_t eln0 = gIn2020Intf1Page[kIntf1LineWord];
            const uint32_t ete0 = gIn2020Intf1Page[kIntf1TeWord];
            uint32_t efc1 = efc0, eln1 = eln0, ete1 = ete0;
            uint64_t edtNs = 0;
            bool sawEdge = false;
            for (;;) {
                efc1 = gIn2020Intf1Page[kIntf1FcWord];
                __asm__ volatile("dsb sy" ::: "memory");
                const uint64_t now = mach_absolute_time();
                absolutetime_to_nanoseconds(now - e0, &edtNs);
                if (efc1 != efc0) {
                    eln1 = gIn2020Intf1Page[kIntf1LineWord];
                    ete1 = gIn2020Intf1Page[kIntf1TeWord];
                    gIn2020LastEdgeAbs = now;
                    gIn2020LastEdgeFc = efc1;
                    sawEdge = true;
                    break;
                }
                if (edtNs >= 25000000ULL) {
                    break;
                }
                IODelay(50);
            }
            if (sawEdge) {
                __atomic_store_n(&gIn2020Intf1Ready, 1U, __ATOMIC_RELEASE);
            }
            IOLog("SMDPU204 EDGE fc=%u->%u line=%u->%u te=0x%x->0x%x dt_us=%llu period_us=%llu sync_ready=%u\n",
                  efc0, efc1, eln0, eln1, ete0, ete1,
                  (unsigned long long)(edtNs / 1000ULL),
                  (unsigned long long)(gIn2020HwPeriodNs / 1000ULL),
                  sawEdge ? 1U : 0U);
        } else {
            OSSafeReleaseNULL(intfMap);
        }
    }
}

extern "C" uint32_t
in2020_display_hw_fc(void)
{
    if (!__atomic_load_n(&gIn2020Intf1Ready, __ATOMIC_ACQUIRE) || !gIn2020Intf1Page) {
        return 0U;
    }
    const uint32_t fc = gIn2020Intf1Page[kIntf1FcWord];
    __asm__ volatile("dsb sy" ::: "memory");
    return fc;
}

extern "C" bool
in2020_display_wait_vsync_edge(uint64_t *edge_abs_out, uint32_t *waited_us_out, uint32_t *fc_out)
{
    if (edge_abs_out) *edge_abs_out = 0;
    if (waited_us_out) *waited_us_out = 0;
    if (fc_out) *fc_out = 0;
    if (!__atomic_load_n(&gIn2020Intf1Ready, __ATOMIC_ACQUIRE) || !gIn2020Intf1Page) {
        return false;
    }

    const uint64_t t0 = mach_absolute_time();
    const uint32_t fc0 = gIn2020Intf1Page[kIntf1FcWord];
    __asm__ volatile("dsb sy" ::: "memory");
    if (fc_out) *fc_out = fc0;

    /* If vid_fc stalled (e.g. panel off), skip waiting until it advances again. */
    if (gIn2020HwPaused) {
        if (fc0 == gIn2020HwPausedFc) {
            __atomic_fetch_add(&gIn2020HwSyncStats[3], 1ULL, __ATOMIC_RELAXED);
            return false;
        }
        gIn2020HwPaused = 0;
        gIn2020ConsecTimeouts = 0;
    }

    /* If a hardware frame edge was just observed (<1.2 ms ago) on this same frame count,
     * we are already at the very top of the frame; burst-blit immediately without dropping a frame. */
    if (gIn2020LastEdgeAbs != 0 && fc0 == gIn2020LastEdgeFc && t0 >= gIn2020LastEdgeAbs) {
        uint64_t sinceNs = 0;
        absolutetime_to_nanoseconds(t0 - gIn2020LastEdgeAbs, &sinceNs);
        if (sinceNs < 1200000ULL) {
            if (edge_abs_out) *edge_abs_out = gIn2020LastEdgeAbs;
            __atomic_fetch_add(&gIn2020HwSyncStats[2], 1ULL, __ATOMIC_RELAXED);
            return true;
        }
    }

    uint64_t predictedNextNs = 0;
    if (gIn2020LastEdgeAbs != 0 && t0 >= gIn2020LastEdgeAbs) {
        uint64_t sinceNs = 0;
        absolutetime_to_nanoseconds(t0 - gIn2020LastEdgeAbs, &sinceNs);
        if (sinceNs < gIn2020HwPeriodNs) {
            predictedNextNs = gIn2020HwPeriodNs - sinceNs;
        }
    }

    constexpr uint64_t kMaxWaitNs = 18000000ULL; /* Hard 18 ms cap: never hang if panel blanks. */
    for (;;) {
        const uint32_t fc = gIn2020Intf1Page[kIntf1FcWord];
        __asm__ volatile("dsb sy" ::: "memory");
        const uint64_t now = mach_absolute_time();
        uint64_t elapsedNs = 0;
        absolutetime_to_nanoseconds(now - t0, &elapsedNs);
        if (fc != fc0) {
            gIn2020LastEdgeAbs = now;
            gIn2020LastEdgeFc = fc;
            gIn2020ConsecTimeouts = 0;
            if (edge_abs_out) *edge_abs_out = now;
            if (waited_us_out) *waited_us_out = (uint32_t)(elapsedNs / 1000ULL);
            if (fc_out) *fc_out = fc;
            __atomic_fetch_add(&gIn2020HwSyncStats[0], 1ULL, __ATOMIC_RELAXED);
            return true;
        }
        if (elapsedNs >= kMaxWaitNs) {
            if (waited_us_out) *waited_us_out = (uint32_t)(elapsedNs / 1000ULL);
            __atomic_fetch_add(&gIn2020HwSyncStats[1], 1ULL, __ATOMIC_RELAXED);
            if (++gIn2020ConsecTimeouts >= 3U) {
                gIn2020HwPaused = 1;
                gIn2020HwPausedFc = fc0;
            }
            return false;
        }
        /* Yield CPU in 250 us sleeps while >1.2 ms away; tight 40 us poll only in final approach. */
        if (predictedNextNs > elapsedNs + 1200000ULL) {
            delay_for_interval(250, kMicrosecondScale);
        } else if (predictedNextNs == 0 && elapsedNs < 14000000ULL) {
            delay_for_interval(200, kMicrosecondScale);
        } else {
            IODelay(40);
        }
    }
}

extern "C" void
in2020_display_sync_stats(uint64_t *edges, uint64_t *timeouts, uint64_t *fast_hits, uint64_t *paused_skips)
{
    if (edges) *edges = __atomic_load_n(&gIn2020HwSyncStats[0], __ATOMIC_RELAXED);
    if (timeouts) *timeouts = __atomic_load_n(&gIn2020HwSyncStats[1], __ATOMIC_RELAXED);
    if (fast_hits) *fast_hits = __atomic_load_n(&gIn2020HwSyncStats[2], __ATOMIC_RELAXED);
    if (paused_skips) *paused_skips = __atomic_load_n(&gIn2020HwSyncStats[3], __ATOMIC_RELAXED);
}

extern "C" bool
in2020_gop_presenter_start(IOService *provider, uint64_t phys, uint64_t bytes)
{
    if (!provider || !phys || !bytes) {
        return false;
    }
    if (__atomic_load_n(&gIn2020GopPresenter, __ATOMIC_ACQUIRE)) {
        return true;
    }

    IODeviceMemory *mem = IODeviceMemory::withRange(phys, bytes);
    OSArray *ranges = OSArray::withCapacity(1);
    IOService *nub = new IOService;
    if (!mem || !ranges || !nub || !nub->init() || !ranges->setObject(mem)) {
        OSSafeReleaseNULL(mem);
        OSSafeReleaseNULL(ranges);
        OSSafeReleaseNULL(nub);
        IOLog("SMGOP204 PRESENTER ready=0 stage=nub_alloc\n");
        return false;
    }
    nub->setDeviceMemory(ranges);
    nub->setName("NativeGOPFramebuffer");
    mem->release();
    ranges->release();

    if (!nub->attach(provider) || !nub->start(provider)) {
        nub->detach(provider);
        nub->release();
        IOLog("SMGOP204 PRESENTER ready=0 stage=nub_start\n");
        return false;
    }

    IOService *presenter = native_gop_presenter_create();
    if (!presenter || !presenter->init()) {
        OSSafeReleaseNULL(presenter);
        nub->stop(provider);
        nub->detach(provider);
        nub->release();
        IOLog("SMGOP204 PRESENTER ready=0 stage=presenter_alloc\n");
        return false;
    }
    native_gop_presenter_set_source(presenter, nub);
    if (!presenter->attach(provider) || !presenter->start(provider)) {
        presenter->detach(provider);
        presenter->release();
        nub->stop(provider);
        nub->detach(provider);
        nub->release();
        IOLog("SMGOP204 PRESENTER ready=0 stage=presenter_start\n");
        return false;
    }

    gIn2020GopNub = nub;
    uint32_t gpuMode = 0;
    PE_parse_boot_argn("sheng-fb-gpu", &gpuMode, sizeof(gpuMode));
    __atomic_store_n(&gIn2020GopPresenter, presenter, __ATOMIC_RELEASE);
    __atomic_store_n(&in2020_gop_gpu_enabled, gpuMode == 1U ? 1U : 0U, __ATOMIC_RELEASE);
    IOLog("SMGOP204 PRESENTER ready=%u gpu_mode=%u pa=0x%llx bytes=%llu\n",
          native_gop_ready, gpuMode == 1U ? 1U : 0U,
          (unsigned long long)phys, (unsigned long long)bytes);
    return true;
}

extern "C" bool
in2020_gop_try_offer(void *display, IOMemoryDescriptor *memory,
                     uint64_t stride, uint32_t width, uint32_t height)
{
    IOService *presenter = __atomic_load_n(&gIn2020GopPresenter, __ATOMIC_ACQUIRE);
    return presenter && native_gop_gpu_offer(presenter, display, memory, stride, width, height);
}
