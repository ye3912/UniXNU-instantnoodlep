/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Order 6a (r217): OnePlus 8 Pro (IN2020 / SM8250) QCA6390 Wi-Fi Board Layer + WifiNet en0 Bridge.
 * - Dynamically votes all 6 IN2020 QCA6390 rails via cmd_db (smpa6, smpf2, smpa4, smpa5, smpc8, ldoc5).
 * - Drives PCIe0 RC (0x01c00000), un-halts anoc_1_pcie_tbu (0x151a1000), claims apps_smmu pass-through
 *   context bank for SIDs 0x1c01 & 0x1c00, maps 32 MiB contiguous DMA arena < 4 GiB, programs inbound iATU.
 * - Loads QCA6390 firmware from /private/var/ngpu/firmware/qca6390/ OR read-only UFS modem_a (image/qca6390/).
 * - Wires GIC SPI 768 MSI wakeup into nw_wifi_step() worker and brings up native BSD en0 + Apple80211 ioctl ABI. */
#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSMetaClass.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <sys/vnode.h>
#include <sys/uio.h>
#include <sys/fcntl.h>
#include <sys/random.h>
#include <mach/kmod.h>
#include <vm/memory_types.h>
#include <libkern/zlib.h>
#include <stdarg.h>
#include "nw_abi.h"
#include "nw_control_endpoint.h"

extern "C" {
extern kmod_info_t g_kernel_kmod_info;
kern_return_t kernel_thread_start(void (*)(void *, wait_result_t), void *, thread_t *);
size_t qcom_usb_debug_write(const void *, size_t) __attribute__((weak_import));
int armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *), void *context,
                      uint32_t *readback, uint64_t *router) __attribute__((weak_import));
uint64_t armcpu_spi_count(uint32_t intid) __attribute__((weak_import));
void flush_dcache(vm_offset_t addr, unsigned count, int phys);
void pmap_set_cache_attributes(ppnum_t pn, unsigned int cacheattr);
unsigned int pmap_cache_attributes(ppnum_t pn);

/* Embedded SHA-256-verified mainline ath11k/QCA6390/hw2.0 firmware (zlib-9 compressed). */
extern const uint8_t in2020_qca6390_amss_z[] __attribute__((weak_import));
extern const uint32_t in2020_qca6390_amss_z_len __attribute__((weak_import));
extern const uint32_t in2020_qca6390_amss_raw_len __attribute__((weak_import));
extern const uint8_t in2020_qca6390_m3_z[] __attribute__((weak_import));
extern const uint32_t in2020_qca6390_m3_z_len __attribute__((weak_import));
extern const uint32_t in2020_qca6390_m3_raw_len __attribute__((weak_import));
extern const uint8_t in2020_qca6390_board2_z[] __attribute__((weak_import));
extern const uint32_t in2020_qca6390_board2_z_len __attribute__((weak_import));
extern const uint32_t in2020_qca6390_board2_raw_len __attribute__((weak_import));

/* IN2020Pcie0.c */
int in2020_pcie0_bringup(int run_msi_test);
uint32_t alioth_pcie_completed_step(void);
uint32_t in2020_pcie_dma_window64(uint32_t pci_base, uint64_t system_base, uint32_t size);
uint32_t in2020_pcie_dma_window64_region(uint32_t region, uint32_t pci_base, uint64_t system_base, uint32_t size);
void in2020_pcie_dump_diag(void);
bool alioth_rpmh_rail_vote(const char *name, uint32_t millivolts);

/* IN2020ModemFat.c */
int in2020_modem_read_file(const char *path, uint8_t **out_data, size_t *out_size);
int in2020_modem_find_prefix(const char *dir_path, const char *prefix, char *out_name, size_t out_cap);

/* IN2020WifiNet.late.o (from UniXNU-sheng/package/WifiNet.cpp, stripped __mod_init_func) */
void in2020_wifinet_static_init(void) __asm__("__GLOBAL__sub_I_IN2020WifiNet.cpp");
void sheng_wifi_net_start(const uint8_t mac[6]);
void sheng_wifi_net_rx_flush(void);

/* AliothAth11k objects */
int nw_wifi_start(const struct lx_platform *, const struct nw_board *);
int nw_wifi_step(void);
extern struct nw_wifi_stats nw_wifi_stats;
extern volatile unsigned long jiffies;
}

namespace {

struct Window {
    IOMemoryMap *map = nullptr;
    volatile uint8_t *v = nullptr;
    size_t n = 0;
    bool open(uint64_t pa, size_t bytes) {
        if (v) return true;
        auto *memory = IODeviceMemory::withRange(pa, bytes);
        if (!memory) return false;
        map = memory->map(kIOMapAnywhere | kIOMapInhibitCache);
        memory->release();
        n = bytes;
        v = map ? reinterpret_cast<volatile uint8_t *>(map->getVirtualAddress()) : nullptr;
        return v != nullptr;
    }
    uint32_t r(size_t o) const {
        uint32_t x = *reinterpret_cast<volatile uint32_t *>(v + o);
        __asm__ volatile("dmb oshld" ::: "memory");
        return x;
    }
    void w(size_t o, uint32_t x) {
        *reinterpret_cast<volatile uint32_t *>(v + o) = x;
        __asm__ volatile("dsb oshst" ::: "memory");
    }
};

constexpr uint64_t kBarBase     = 0x60300000ULL, kBarBytes  = 0x100000ULL;
constexpr uint64_t kConfBase    = 0x60100000ULL, kConfBytes = 0x1000ULL;
/* Step 19 inbound iATU region 0 translates PCI 0x60400000 -> system 0x17a10000 (MSI doorbell +0x40). */
constexpr uint32_t kMsiPciAddr  = 0x60400040U;
constexpr uint32_t kMsiSpi      = 768U;
constexpr uint64_t kTbuBase     = 0x151a1000ULL, kTbuBytes  = 0x1000ULL;
constexpr uint64_t kSmmuBase    = 0x15000000ULL, kSmmuBytes = 0xd0000ULL;
constexpr uint32_t kPrimarySid  = 0x1c01U;
constexpr uint32_t kEndpointSids[] = {0x1c01U, 0x1c00U};
constexpr uint32_t kSmrValid    = 1U << 31;
constexpr uint32_t kS2crTypeMask = 3U << 16;
constexpr uint32_t kS2crCbndx   = 0xffU;
constexpr uint32_t kCbarBypass  = 1U << 16;

constexpr uint16_t kDeviceId = 0x1101U;
/* Discovered dynamically from endpoint config capability chain at 0x34 (IN2020 QCA6390: MSI=0x50, PCIe=0x70). */
uint16_t gMsiCap = 0x50U;
uint16_t gPcieCap = 0x70U;

constexpr size_t kArenaTargetBytes = 64U * 1024U * 1024U;
constexpr unsigned kMaxArenaSlabs = 4U;
constexpr unsigned kTotalArenaBlocks = 16384U;

struct ArenaBlock {
    uint32_t off;
    uint32_t size;
    bool used;
};

struct DmaSlab {
    IOBufferMemoryDescriptor *desc = nullptr;
    uint8_t *va = nullptr;
    uint64_t pa = 0;
    size_t bytes = 0;
    uint32_t busBase = 0;
    size_t used = 0;
    ArenaBlock *blocks = nullptr;
    unsigned blockCount = 0;
    unsigned maxBlocks = 0;
};

Window gBar, gConf, gTbu, gTbuStatus, gSmmu;
IOLock *gArenaLock = nullptr;
DmaSlab gSlabs[kMaxArenaSlabs];
unsigned gSlabCount = 0;
size_t gArenaTotalBytes = 0;
size_t gArenaTotalUsed = 0;
uint32_t gArenaExhaustedCount = 0;
unsigned gSmmuBank = 0;
unsigned gSmmuPages = 0;

volatile bool gBoardOpen = false;
volatile bool gRuntimeStarted = false;
volatile bool gRuntimeStarting = false;
volatile bool gNetStarted = false;
volatile bool gNetMetaLoaded = false;
volatile uint64_t gMsiIrqs = 0;
volatile uint32_t gEndpointId = 0;
volatile uint32_t gTcsrVer = 0;
volatile uint32_t gWakeFlag = 0;
int gLastStartErr = 0;
int gWorkerEvent = 0;

void wifiLog(const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (qcom_usb_debug_write) {
        char out[280];
        const int n = snprintf(out, sizeof(out), "SMWIFI217 %s\n", buf);
        if (n > 0) qcom_usb_debug_write(out, size_t(n) < sizeof(out) ? size_t(n) : sizeof(out) - 1);
    } else {
        printf("SMWIFI217 %s\n", buf);
    }
}

uint64_t nowMs() {
    uint64_t abs = mach_absolute_time(), ns = 0;
    absolutetime_to_nanoseconds(abs, &ns);
    const uint64_t ms = ns / 1000000ULL;
    jiffies = static_cast<unsigned long>(ms);
    return ms;
}

uint64_t nowNs() {
    uint64_t abs = mach_absolute_time(), ns = 0;
    absolutetime_to_nanoseconds(abs, &ns);
    return ns;
}

void sleepMs(unsigned ms) {
    IOSleep(ms ? ms : 1);
    (void)nowMs();
}

void busyDelayUs(unsigned us) {
    IODelay(us);
}

void onFirmwareFailOnce();

bool hasSubstr(const char *s, const char *w) {
    if (!s || !w) return false;
    for (; *s; ++s) {
        size_t k = 0;
        while (w[k] && s[k] == w[k]) ++k;
        if (!w[k]) return true;
    }
    return false;
}

void platLog(int level, const char *line) {
    static uint32_t recent[16] = {};
    static unsigned logCount = 0;
    if (!line) return;
    if (!strncmp(line, "mhi bhi: load addr", 18) || !strncmp(line, "mhi bhie: load addr", 19)) {
        /* Drain ARM64 write-combine buffers to DRAM before ringing BHI/BHIe doorbell. */
        __asm__ volatile("dsb sy" ::: "memory");
    }
    /* Drop high-frequency per-packet/per-channel traces so CDC stays clean (per UniXNU WifiProbe). */
    if (hasSubstr(line, "chan scan list") || hasSubstr(line, "mac channel [")) return;
    if (level >= 7 && (hasSubstr(line, "htc rx completion") || hasSubstr(line, "rx ce pipe") ||
                       hasSubstr(line, "ext irq:") || hasSubstr(line, "event mgmt rx") ||
                       hasSubstr(line, "mgmt rx event") || hasSubstr(line, "chan info vdev_id") ||
                       hasSubstr(line, "scan event foreign channel"))) {
        return;
    }
    /* Deduplicate repeated identical messages (e.g. "System error detected" flood). */
    uint32_t h = 2166136261U;
    for (const char *c = line; *c; ++c) h = (h ^ static_cast<uint8_t>(*c)) * 16777619U;
    h ^= static_cast<uint32_t>(level);
    for (uint32_t r : recent) {
        if (r == h) return;
    }
    memmove(&recent[1], &recent[0], sizeof(recent) - sizeof(recent[0]));
    recent[0] = h;
    if (level <= 6 || logCount < 600) {
        ++logCount;
        if (qcom_usb_debug_write) {
            char out[280];
            const int n = snprintf(out, sizeof(out), "SMWIFI217[%d] %s\n", level, line);
            if (n > 0) qcom_usb_debug_write(out, size_t(n) < sizeof(out) ? size_t(n) : sizeof(out) - 1);
        } else {
            printf("SMWIFI217[%d] %s\n", level, line);
        }
    }
}

void platHalt() {
    wifiLog("HALT requested by ath11k");
}

void *platAlloc(size_t n) {
    if (!n) n = 1;
    uint8_t *p = static_cast<uint8_t *>(IOMalloc(n + 16));
    if (!p) return nullptr;
    *reinterpret_cast<size_t *>(p) = n;
    memset(p + 16, 0, n);
    return p + 16;
}

void platFree(void *p) {
    if (!p) return;
    uint8_t *raw = static_cast<uint8_t *>(p) - 16;
    const size_t n = *reinterpret_cast<size_t *>(raw);
    IOFree(raw, n + 16);
}

/* ---- Hardware-coherent WC DMA Arena (64 MiB contiguous in high RAM via PCI 0xa0000000) ---- */
uint64_t queryParEl1(const void *va) {
    uint64_t par = 1;
    __asm__ volatile("at s1e1r, %1\n\tisb\n\tmrs %0, par_el1" : "=r"(par) : "r"(va) : "memory");
    return par;
}

void releaseSlabs(unsigned count) {
    for (unsigned s = 0; s < count; ++s) {
        if (gSlabs[s].blocks) {
            IOFree(gSlabs[s].blocks, gSlabs[s].maxBlocks * sizeof(ArenaBlock));
            gSlabs[s].blocks = nullptr;
        }
        if (gSlabs[s].desc) {
            gSlabs[s].desc->complete();
            gSlabs[s].desc->release();
            gSlabs[s].desc = nullptr;
        }
        gSlabs[s].va = nullptr;
        gSlabs[s].pa = 0;
        gSlabs[s].bytes = 0;
        gSlabs[s].busBase = 0;
        gSlabs[s].used = 0;
        gSlabs[s].blockCount = 0;
        gSlabs[s].maxBlocks = 0;
    }
    gSlabCount = 0;
    gArenaTotalBytes = 0;
    gArenaTotalUsed = 0;
}

bool arenaOpen() {
    if (gSlabCount > 0) return true;
    if (!gArenaLock) gArenaLock = IOLockAlloc();
    static const struct { unsigned count; size_t slabBytes; } kPlans[] = {
        { 1U, 64U * 1024U * 1024U },
        { 2U, 32U * 1024U * 1024U },
        { 4U, 16U * 1024U * 1024U },
    };
    const IOOptionBits opts = static_cast<IOOptionBits>(kIODirectionInOut) |
                              static_cast<IOOptionBits>(kIOMemoryMapperNone) |
                              kIOMemoryPhysicallyContiguous;
    for (const auto &plan : kPlans) {
        unsigned got = 0;
        for (; got < plan.count; ++got) {
            IOBufferMemoryDescriptor *d = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
                kernel_task, opts, plan.slabBytes, 0xfffffffffffff000ULL);
            if (!d) break;
            if (d->prepare() != kIOReturnSuccess) { d->release(); break; }
            IOByteCount segLen = 0;
            const uint64_t pa = static_cast<uint64_t>(d->getPhysicalSegment(0, &segLen, kIOMemoryMapperNone));
            uint8_t *va = static_cast<uint8_t *>(d->getBytesNoCopy());
            if (!pa || !va || segLen < plan.slabBytes) {
                d->complete(); d->release(); break;
            }
            const unsigned perSlabBlocks = kTotalArenaBlocks / plan.count;
            ArenaBlock *blk = static_cast<ArenaBlock *>(IOMalloc(perSlabBlocks * sizeof(ArenaBlock)));
            if (!blk) { d->complete(); d->release(); break; }
            gSlabs[got].desc = d;
            gSlabs[got].va = va;
            gSlabs[got].pa = pa;
            gSlabs[got].bytes = plan.slabBytes;
            gSlabs[got].busBase = 0xa0000000U + got * uint32_t(plan.slabBytes);
            gSlabs[got].used = 0;
            gSlabs[got].blocks = blk;
            gSlabs[got].maxBlocks = perSlabBlocks;
            gSlabs[got].blocks[0] = { 0U, uint32_t(plan.slabBytes), false };
            gSlabs[got].blockCount = 1U;
        }
        if (got == plan.count) {
            gSlabCount = plan.count;
            gArenaTotalBytes = plan.count * plan.slabBytes;
            gArenaTotalUsed = 0;
            gArenaExhaustedCount = 0;
            for (unsigned s = 0; s < gSlabCount; ++s) {
                flush_dcache((vm_offset_t)gSlabs[s].pa, (unsigned)gSlabs[s].bytes, 1);
                for (uint64_t off = 0; off < gSlabs[s].bytes; off += 4096ULL) {
                    pmap_set_cache_attributes(static_cast<ppnum_t>((gSlabs[s].pa + off) >> 12), VM_WIMG_WCOMB);
                }
            }
            __asm__ volatile("dsb sy\n\tisb" ::: "memory");
            for (unsigned s = 0; s < gSlabCount; ++s) {
                wifiLog("DMA slab[%u/%u] bytes=%zu pa=0x%llx bus=0x%x wimg=0x%x par=0x%llx",
                        s, gSlabCount, gSlabs[s].bytes, (unsigned long long)gSlabs[s].pa,
                        gSlabs[s].busBase,
                        pmap_cache_attributes(static_cast<ppnum_t>(gSlabs[s].pa >> 12)),
                        (unsigned long long)queryParEl1(gSlabs[s].va));
            }
            return true;
        }
        releaseSlabs(got);
    }
    wifiLog("DMA arena alloc failed (target=%zu)", kArenaTargetBytes);
    return false;
}

uint64_t arenaBus(const void *p) {
    if (!gSlabCount || !p) return 0;
    const uint8_t *at = static_cast<const uint8_t *>(p);
    for (unsigned s = 0; s < gSlabCount; ++s) {
        if (at >= gSlabs[s].va && at < gSlabs[s].va + gSlabs[s].bytes) {
            return uint64_t(gSlabs[s].busBase) + static_cast<uint64_t>(at - gSlabs[s].va);
        }
    }
    return 0;
}

const uint8_t *arenaBusToVa(uint64_t bus, size_t n) {
    for (unsigned s = 0; s < gSlabCount; ++s) {
        if (bus >= gSlabs[s].busBase && bus + n <= uint64_t(gSlabs[s].busBase) + gSlabs[s].bytes) {
            return gSlabs[s].va + (bus - gSlabs[s].busBase);
        }
    }
    return nullptr;
}

void *dmaAlloc(size_t n, uint64_t *bus) {
    if (!arenaOpen() || !n) return nullptr;
    const uint32_t align = (n >= 65536U) ? 65536U : ((n >= 4096U) ? 4096U : (n <= 256U ? 256U : 64U));
    const uint32_t aligned = uint32_t((n + align - 1U) & ~size_t(align - 1U));
    if (gArenaLock) IOLockLock(gArenaLock);
    int chosenSlab = -1;
    int chosenIdx = -1;
    uint32_t chosenOff = 0;
    for (unsigned s = 0; s < gSlabCount && chosenSlab < 0; ++s) {
        DmaSlab &sl = gSlabs[s];
        for (unsigned i = 0; i < sl.blockCount; ++i) {
            if (sl.blocks[i].used) continue;
            const uint32_t start = (sl.blocks[i].off + align - 1U) & ~(align - 1U);
            const uint32_t pad = start - sl.blocks[i].off;
            if (sl.blocks[i].size >= pad + aligned) {
                chosenSlab = int(s);
                chosenIdx = int(i);
                chosenOff = start;
                break;
            }
        }
    }
    if (chosenSlab < 0) {
        const uint32_t cnt = ++gArenaExhaustedCount;
        const size_t used = gArenaTotalUsed, total = gArenaTotalBytes;
        unsigned totalBlocks = 0;
        for (unsigned s = 0; s < gSlabCount; ++s) totalBlocks += gSlabs[s].blockCount;
        if (gArenaLock) IOLockUnlock(gArenaLock);
        if (cnt <= 8U || (cnt % 10000U) == 0U) {
            wifiLog("DMA arena exhausted #%u used=%zu/%zu req=%u blocks=%u slabs=%u",
                    cnt, used, total, aligned, totalBlocks, gSlabCount);
        }
        return nullptr;
    }
    DmaSlab &sl = gSlabs[chosenSlab];
    unsigned idx = unsigned(chosenIdx);
    const uint32_t pad = chosenOff - sl.blocks[idx].off;
    if (pad > 0 && sl.blockCount < sl.maxBlocks) {
        memmove(&sl.blocks[idx + 1], &sl.blocks[idx], (sl.blockCount - idx) * sizeof(ArenaBlock));
        sl.blocks[idx].size = pad;
        sl.blocks[idx].used = false;
        sl.blocks[idx + 1].off = chosenOff;
        sl.blocks[idx + 1].size -= pad;
        ++sl.blockCount;
        ++idx;
    }
    const uint32_t rem = sl.blocks[idx].size - aligned;
    if (rem > 0 && sl.blockCount < sl.maxBlocks) {
        memmove(&sl.blocks[idx + 2], &sl.blocks[idx + 1], (sl.blockCount - idx - 1) * sizeof(ArenaBlock));
        sl.blocks[idx + 1].off = sl.blocks[idx].off + aligned;
        sl.blocks[idx + 1].size = rem;
        sl.blocks[idx + 1].used = false;
        sl.blocks[idx].size = aligned;
        ++sl.blockCount;
    }
    sl.blocks[idx].used = true;
    const uint32_t off = sl.blocks[idx].off;
    sl.used += sl.blocks[idx].size;
    gArenaTotalUsed += sl.blocks[idx].size;
    if (gArenaLock) IOLockUnlock(gArenaLock);

    void *p = sl.va + off;
    const uint64_t ba = uint64_t(sl.busBase) + off;
    memset(p, 0, aligned);
    __asm__ volatile("dsb sy" ::: "memory");
    if (bus) *bus = ba;
    static unsigned shown = 0;
    if (shown < 24 || aligned >= 65536U) wifiLog("dma[%u] bytes=%u bus=0x%llx pa=0x%llx", shown++, aligned,
                            (unsigned long long)ba, (unsigned long long)(sl.pa + off));
    return p;
}

void dmaFree(size_t, void *p, uint64_t) {
    if (!p || !gSlabCount) return;
    const uint8_t *at = static_cast<const uint8_t *>(p);
    int owner = -1;
    for (unsigned s = 0; s < gSlabCount; ++s) {
        if (at >= gSlabs[s].va && at < gSlabs[s].va + gSlabs[s].bytes) { owner = int(s); break; }
    }
    if (owner < 0) return;
    DmaSlab &sl = gSlabs[owner];
    const uint32_t off = uint32_t(at - sl.va);
    if (gArenaLock) IOLockLock(gArenaLock);
    for (unsigned i = 0; i < sl.blockCount; ++i) {
        if (sl.blocks[i].off != off || !sl.blocks[i].used) continue;
        const uint32_t freed = sl.blocks[i].size;
        sl.used = (sl.used >= freed) ? (sl.used - freed) : 0;
        gArenaTotalUsed = (gArenaTotalUsed >= freed) ? (gArenaTotalUsed - freed) : 0;
        sl.blocks[i].used = false;
        if (i + 1 < sl.blockCount && !sl.blocks[i + 1].used) {
            sl.blocks[i].size += sl.blocks[i + 1].size;
            memmove(&sl.blocks[i + 1], &sl.blocks[i + 2], (sl.blockCount - i - 2) * sizeof(ArenaBlock));
            --sl.blockCount;
        }
        if (i > 0 && !sl.blocks[i - 1].used) {
            sl.blocks[i - 1].size += sl.blocks[i].size;
            memmove(&sl.blocks[i], &sl.blocks[i + 1], (sl.blockCount - i - 1) * sizeof(ArenaBlock));
            --sl.blockCount;
        }
        break;
    }
    if (gArenaLock) IOLockUnlock(gArenaLock);
}

uint64_t dmaMap(void *p, size_t, int) { return arenaBus(p); }
void dmaSync(uint64_t, size_t, int) {
    /* Arena pages are hardware Normal Non-Cacheable (VM_WIMG_WCOMB); dsb sy drains write-combine buffers. */
    __asm__ volatile("dsb sy" ::: "memory");
}

/* ---- PCIe config space (STRICTLY 32-bit aligned accesses on SM8250!) ---- */
int cfgRead(int off, int size, uint32_t *v) {
    if (!gConf.v || !v) return -1;
    const uint32_t regOff = (off & 0x80000000) ? (gPcieCap + (uint32_t)(off & 0x7fffffff)) : (uint32_t)off;
    if (regOff >= kConfBytes) return -1;
    const uint32_t word = gConf.r(regOff & ~3U);
    const unsigned shift = (regOff & 3U) * 8U;
    if (size == 1) *v = (word >> shift) & 0xffU;
    else if (size == 2) *v = (word >> shift) & 0xffffU;
    else *v = word;
    return 0;
}

int cfgWrite(int off, int size, uint32_t v) {
    if (!gConf.v) return -1;
    const uint32_t regOff = (off & 0x80000000) ? (gPcieCap + (uint32_t)(off & 0x7fffffff)) : (uint32_t)off;
    if (regOff >= kConfBytes) return -1;
    const uint32_t aligned = regOff & ~3U;
    const unsigned shift = (regOff & 3U) * 8U;
    uint32_t word = (size == 4) ? v : gConf.r(aligned);
    if (size == 1) word = (word & ~(0xffU << shift)) | ((v & 0xffU) << shift);
    else if (size == 2) word = (word & ~(0xffffU << shift)) | ((v & 0xffffU) << shift);
    gConf.w(aligned, word);
    return 0;
}

int msiTarget(uint32_t *lo, uint32_t *hi, uint32_t *data) {
    if (lo) *lo = kMsiPciAddr;
    if (hi) *hi = 0;
    if (data) *data = kMsiSpi;
    return 0;
}

void *mapPhys(uint64_t pa, size_t n) {
    if (pa == kBarBase && n <= kBarBytes && gBar.v) return const_cast<uint8_t *>(gBar.v);
    auto *mem = IODeviceMemory::withRange(pa, n);
    if (!mem) return nullptr;
    auto *m = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    mem->release();
    return m ? reinterpret_cast<void *>(m->getVirtualAddress()) : nullptr;
}

/* ---- TBU un-halt & SMMU pass-through stream bank claim ---- */
bool unhaltTbu() {
    if (!gTbu.open(kTbuBase, kTbuBytes)) { wifiLog("TBU map failed"); return false; }
    const uint32_t before = gTbu.r(0x0);
    const uint32_t ackBefore = gTbu.r(0x20);
    uint32_t stA = 0, stB = 0;
    if (gTbuStatus.open(0x15182000ULL, 0x1000)) { stA = gTbuStatus.r(0x238); stB = gTbuStatus.r(0x23c); }
    if (before & (1U << 16)) {
        gTbu.w(0x0, before & ~(1U << 16));
        __asm__ volatile("dsb sy" ::: "memory");
    }
    const uint32_t after = gTbu.r(0x0);
    const uint32_t ackAfter = gTbu.r(0x20);
    wifiLog("TBU 0x151a1000 ctrl=0x%x->0x%x ack=0x%x->0x%x st=0x%x/0x%x",
            before, after, ackBefore, ackAfter, stA, stB);
    return (after & (1U << 16)) == 0;
}

bool claimSid(uint32_t sid, unsigned bank, unsigned groups, bool exids,
              unsigned *outSlot, uint32_t *outS2cr, uint32_t *outSmr) {
    int slot = -1;
    for (unsigned i = 0; i < groups; ++i) {
        const uint32_t smr = gSmmu.r(0x800 + 4 * i);
        const bool valid = exids ? ((gSmmu.r(0xc00 + 4 * i) & (1U << 24)) != 0) : ((smr & kSmrValid) != 0);
        if (valid && (smr & 0x7fffU) == sid) { slot = int(i); break; }
    }
    if (slot < 0) {
        for (unsigned i = 0; i < groups; ++i) {
            const uint32_t smr = gSmmu.r(0x800 + 4 * i);
            const bool valid = exids ? ((gSmmu.r(0xc00 + 4 * i) & (1U << 24)) != 0) : ((smr & kSmrValid) != 0);
            if (!valid) { slot = int(i); break; }
        }
    }
    if (slot < 0) return false;
    const uint32_t smrVal = exids ? sid : (kSmrValid | sid);
    const uint32_t s2crVal = exids ? (bank | (1U << 24)) : bank;
    gSmmu.w(0xc00 + 4 * unsigned(slot), s2crVal);
    const uint32_t s2cr = gSmmu.r(0xc00 + 4 * unsigned(slot));
    if ((s2cr & 0x300ffU) != bank) {
        wifiLog("S2CR slot=%d bank=%u failed read=0x%x", slot, bank, s2cr);
        return false;
    }
    gSmmu.w(0x800 + 4 * unsigned(slot), smrVal);
    const uint32_t smr = gSmmu.r(0x800 + 4 * unsigned(slot));
    if ((smr & 0x7fffU) != sid) {
        wifiLog("SMR slot=%d sid=0x%x failed read=0x%x", slot, sid, smr);
        return false;
    }
    *outSlot = unsigned(slot);
    *outS2cr = s2cr;
    *outSmr = smr;
    return true;
}

bool claimSmmuStream() {
    if (!gSmmu.open(kSmmuBase, kSmmuBytes)) { wifiLog("SMMU map failed"); return false; }
    const uint32_t id0 = gSmmu.r(0x20), id1 = gSmmu.r(0x24);
    const unsigned groups = id0 & 0xffU, banks = id1 & 0xffU;
    const unsigned pages = 1U << (((id1 >> 28) & 7U) + 1U);
    const bool exids = (id0 & (1U << 8)) != 0;
    if (!groups || groups > 128 || banks < 2 || banks > 128 || (pages + banks) * 4096U > kSmmuBytes) {
        wifiLog("SMMU unsupported geom id0=0x%x id1=0x%x", id0, id1);
        return false;
    }
    unsigned refs[128] = {};
    for (unsigned i = 0; i < groups; ++i) {
        const uint32_t smr = gSmmu.r(0x800 + 4 * i);
        if (!(smr & kSmrValid)) continue;
        const uint32_t s2cr = gSmmu.r(0xc00 + 4 * i);
        if ((s2cr & kS2crTypeMask) == 0 && (s2cr & kS2crCbndx) < banks) ++refs[s2cr & kS2crCbndx];
    }
    int chosen = -1;
    for (int bank = int(banks) - 1; bank >= 1; --bank) {
        const uint32_t cb = (pages + unsigned(bank)) * 4096U;
        const uint32_t sctlr = gSmmu.r(cb);
        if (sctlr & 1U) continue;
        const uint32_t cbar = gSmmu.r(0x1000 + 4 * unsigned(bank));
        const uint32_t cba2r = gSmmu.r(0x1800 + 4 * unsigned(bank));
        const bool isReady = (sctlr == 0 && cbar == kCbarBypass && (cba2r & 1U) != 0);
        if (refs[bank] && !isReady) continue;
        if (!isReady) {
            gSmmu.w(cb, 0);
            gSmmu.w(0x1800 + 4 * unsigned(bank), 1U);
            gSmmu.w(0x1000 + 4 * unsigned(bank), kCbarBypass);
            const uint32_t rbSctlr = gSmmu.r(cb);
            const uint32_t rbCbar = gSmmu.r(0x1000 + 4 * unsigned(bank));
            const uint32_t rbCba2r = gSmmu.r(0x1800 + 4 * unsigned(bank));
            if (rbSctlr != 0 || rbCbar != kCbarBypass || (rbCba2r & 1U) == 0) {
                wifiLog("SMMU bank=%d rejected bypass sctlr=0x%x cbar=0x%x cba2r=0x%x",
                        bank, rbSctlr, rbCbar, rbCba2r);
                continue;
            }
        }
        chosen = bank;
        break;
    }
    if (chosen < 0) { wifiLog("SMMU no usable pass-through bank"); return false; }
    const unsigned bank = unsigned(chosen);
    const uint32_t cb = (pages + bank) * 4096U;
    gSmmuBank = bank;
    gSmmuPages = pages;
    wifiLog("SMMU bank=%u verified sctlr=0x%x cbar=0x%x cba2r=0x%x refs=%u",
            bank, gSmmu.r(cb), gSmmu.r(0x1000 + 4 * bank), gSmmu.r(0x1800 + 4 * bank), refs[bank]);
    bool primary = false;
    for (uint32_t sid : kEndpointSids) {
        unsigned slot = 0; uint32_t s2cr = 0, smr = 0;
        const bool ok = claimSid(sid, bank, groups, exids, &slot, &s2cr, &smr);
        wifiLog("SMMU sid=0x%x ok=%u slot=%u bank=%u smr=0x%x s2cr=0x%x", sid, ok ? 1U : 0U, slot, bank, smr, s2cr);
        if (ok && sid == kPrimarySid) primary = true;
    }
    if (!primary) return false;
    gSmmu.w(0x68, 0); /* sTLBIALLNSNH */
    gSmmu.w(0x70, 0); /* sTLBGSYNC */
    unsigned spins = 0;
    while ((gSmmu.r(0x74) & 1U) && spins < 10000) ++spins;
    /* Clear sCR0.USFCFG (bit 10) so unmatched requester IDs bypass instead of faulting non-posted reads. */
    const uint32_t scr0Before = gSmmu.r(0x0);
    const uint32_t gfsrBefore = gSmmu.r(0x48);
    gSmmu.w(0x0, scr0Before & ~(1U << 10));
    const uint32_t scr0After = gSmmu.r(0x0);
    const uint32_t gfsrAfter = gSmmu.r(0x48);
    wifiLog("SMMU sync spins=%u scr0=0x%x->0x%x usfcfg=%u gfsr=0x%x->0x%x bank=%u",
            spins, scr0Before, scr0After, (scr0After >> 10) & 1U, gfsrBefore, gfsrAfter, bank);
    return true;
}

/* ---- Firmware loader: VFS (/private/var/ngpu/firmware/qca6390/) then read-only UFS modem_a ---- */
struct FirmwareEntry {
    char name[48];
    uint8_t *data;
    size_t size;
};
FirmwareEntry gFirmware[12];
unsigned gFirmwareCount = 0;

bool readVfsFile(const char *path, uint8_t **outData, size_t *outSize) {
    vfs_context_t ctx = vfs_context_kernel();
    vnode_t vp = NULLVP;
    if (vnode_open(path, FREAD, 0, 0, &vp, ctx) != 0) return false;
    struct vnode_attr va;
    VATTR_INIT(&va);
    VATTR_WANTED(&va, va_data_size);
    bool ok = false;
    if (vnode_getattr(vp, &va, ctx) == 0 && vnode_vtype(vp) == VREG &&
        va.va_data_size > 0 && va.va_data_size <= 32ULL * 1024ULL * 1024ULL) {
        const size_t len = static_cast<size_t>(va.va_data_size);
        uint8_t *buf = static_cast<uint8_t *>(IOMalloc(len));
        if (buf) {
            int resid = 0;
            if (vn_rdwr(UIO_READ, vp, reinterpret_cast<caddr_t>(buf), int(len), 0, UIO_SYSSPACE,
                        IO_NOAUTH, vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx)) == 0 && resid == 0) {
                *outData = buf;
                *outSize = len;
                ok = true;
            } else {
                IOFree(buf, len);
            }
        }
    }
    vnode_close(vp, FREAD, ctx);
    return ok;
}

bool boardMac(uint8_t m[6]) {
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    OSData *id = chosen ? OSDynamicCast(OSData, chosen->getProperty("unique-chip-id")) : nullptr;
    uint64_t seed = 0;
    if (id && id->getLength() >= sizeof(seed)) memcpy(&seed, id->getBytesNoCopy(), sizeof(seed));
    OSSafeReleaseNULL(chosen);
    if (!seed) seed = 0x534d38323530ULL;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (unsigned i = 0; i < 8; ++i) h = (h ^ ((seed >> (8U * i)) & 0xffU)) * 0x100000001b3ULL;
    for (unsigned i = 0; i < 6; ++i) m[i] = uint8_t(h >> (8U * i));
    m[0] = uint8_t((m[0] & 0xfeU) | 0x02U);
    return true;
}

void publishMacAddr(const uint8_t m[6], bool overwrite) {
    if (IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane)) {
        if (overwrite || !chosen->getProperty("mac-address-wifi0")) {
            chosen->setProperty("mac-address-wifi0", const_cast<uint8_t *>(m), 6);
        }
        chosen->release();
    }
    if (IORegistryEntry *wlan = IORegistryEntry::fromPath("/arm-io/wlan", gIODTPlane)) {
        if (overwrite || !wlan->getProperty("local-mac-address")) {
            wlan->setProperty("local-mac-address", const_cast<uint8_t *>(m), 6);
        }
        wlan->release();
    }
}

void publishMac() {
    uint8_t m[6] = {};
    if (!boardMac(m)) return;
    publishMacAddr(m, false);
}

voidpf wifiZalloc(voidpf, uInt items, uInt size) {
    const size_t bytes = size_t(items) * size_t(size);
    uint8_t *raw = static_cast<uint8_t *>(IOMalloc(bytes + 16));
    if (!raw) return Z_NULL;
    *reinterpret_cast<size_t *>(raw) = bytes;
    memset(raw + 16, 0, bytes);
    return raw + 16;
}

void wifiZfree(voidpf, voidpf addr) {
    if (!addr) return;
    uint8_t *raw = static_cast<uint8_t *>(addr) - 16;
    const size_t bytes = *reinterpret_cast<size_t *>(raw);
    IOFree(raw, bytes + 16);
}

bool inflateBuiltinFw(const uint8_t *zdata, uint32_t zlen, uint32_t rawLen, uint8_t **outData, size_t *outSize) {
    if (!zdata || !zlen || !rawLen || rawLen > 16U * 1024U * 1024U) return false;
    uint8_t *dst = static_cast<uint8_t *>(IOMalloc(rawLen));
    if (!dst) return false;
    z_stream st = {};
    st.zalloc = wifiZalloc;
    st.zfree = wifiZfree;
    st.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(zdata));
    st.avail_in = uInt(zlen);
    st.next_out = reinterpret_cast<Bytef *>(dst);
    st.avail_out = uInt(rawLen);
    if (inflateInit(&st) != Z_OK) {
        IOFree(dst, rawLen);
        return false;
    }
    const int rc = inflate(&st, Z_FINISH);
    inflateEnd(&st);
    if (rc != Z_STREAM_END || st.total_out != rawLen || st.avail_in != 0) {
        wifiLog("FW inflate failed rc=%d out=%lu/%u rem=%u", rc,
                static_cast<unsigned long>(st.total_out), rawLen, st.avail_in);
        IOFree(dst, rawLen);
        return false;
    }
    *outData = dst;
    *outSize = rawLen;
    return true;
}

int fwGet(const char *name, const uint8_t **data, size_t *size) {
    if (!name || !data || !size) return -1;
    const char *base = strrchr(name, '/');
    base = base ? base + 1 : name;
    if (!*base) return -1;
    if (!strcmp(base, "wlan_mac.bin")) {
        static char macText[40];
        static size_t macLen = 0;
        if (!macLen) {
            uint8_t m[6] = {};
            boardMac(m);
            macLen = size_t(snprintf(macText, sizeof(macText), "address=%02x%02x%02x%02x%02x%02x\n",
                                     m[0], m[1], m[2], m[3], m[4], m[5]));
        }
        *data = reinterpret_cast<const uint8_t *>(macText);
        *size = macLen;
        return 0;
    }
    for (unsigned i = 0; i < gFirmwareCount; ++i) {
        if (!strcmp(gFirmware[i].name, base)) {
            *data = gFirmware[i].data;
            *size = gFirmware[i].size;
            return 0;
        }
    }
    if (gFirmwareCount >= sizeof(gFirmware) / sizeof(gFirmware[0])) return -1;

    uint8_t *buf = nullptr;
    size_t len = 0;
    char path[160];

    /* 1. Try VFS /private/var/ngpu/firmware/qca6390/<base> (runtime override if present). */
    snprintf(path, sizeof(path), "/private/var/ngpu/firmware/qca6390/%s", base);
    if (readVfsFile(path, &buf, &len)) {
        wifiLog("FW loaded source=vfs path=%s bytes=%zu", path, len);
    }

    /* 2. Built-in SHA-256-verified mainline ath11k/QCA6390/hw2.0 (WLAN.HST, zlib-9 compressed).
     * Never substitute Android qcacld-3.0 modem_a:amss20.bin for ath11k amss.bin! */
    if (!buf) {
        const uint8_t *zptr = nullptr;
        uint32_t zlen = 0, rawLen = 0;
        if (!strcmp(base, "amss.bin") && in2020_qca6390_amss_z && &in2020_qca6390_amss_z_len && &in2020_qca6390_amss_raw_len) {
            zptr = in2020_qca6390_amss_z; zlen = in2020_qca6390_amss_z_len; rawLen = in2020_qca6390_amss_raw_len;
        } else if (!strcmp(base, "m3.bin") && in2020_qca6390_m3_z && &in2020_qca6390_m3_z_len && &in2020_qca6390_m3_raw_len) {
            zptr = in2020_qca6390_m3_z; zlen = in2020_qca6390_m3_z_len; rawLen = in2020_qca6390_m3_raw_len;
        } else if (!strcmp(base, "board-2.bin") && in2020_qca6390_board2_z && &in2020_qca6390_board2_z_len && &in2020_qca6390_board2_raw_len) {
            zptr = in2020_qca6390_board2_z; zlen = in2020_qca6390_board2_z_len; rawLen = in2020_qca6390_board2_raw_len;
        }
        if (zptr && inflateBuiltinFw(zptr, zlen, rawLen, &buf, &len)) {
            wifiLog("FW loaded source=builtin_ath11k name=%s bytes=%zu z=%u", base, len, zlen);
        }
    }

    /* 3. Optional read-only UFS modem_a FAT lookup for auxiliary files only (board.bin/regdb.bin). */
    if (!buf && strcmp(base, "amss.bin") != 0 && strcmp(base, "m3.bin") != 0 && strcmp(base, "firmware-2.bin") != 0) {
        const char *candidates[6] = {};
        unsigned ncand = 0;
        char dynPath[96] = {};
        if (!strcmp(base, "board.bin")) {
            candidates[ncand++] = "image/qca6390/bdwlan.elf";
            candidates[ncand++] = "image/qca6390/bdwlan.bin";
            candidates[ncand++] = "image/qca6390/bdwlan.e04";
            char bdfName[64] = {};
            if (in2020_modem_find_prefix("image/qca6390", "bdwlan", bdfName, sizeof(bdfName))) {
                snprintf(dynPath, sizeof(dynPath), "image/qca6390/%s", bdfName);
                candidates[ncand++] = dynPath;
            }
        } else if (!strcmp(base, "regdb.bin")) {
            candidates[ncand++] = "image/qca6390/regdb.bin";
            candidates[ncand++] = "image/regdb.bin";
        }
        for (unsigned i = 0; i < ncand; ++i) {
            if (in2020_modem_read_file(candidates[i], &buf, &len) == 0 && buf && len) {
                wifiLog("FW loaded source=modem_a path=%s bytes=%zu", candidates[i], len);
                break;
            }
        }
    }

    if (!buf || !len) {
        if (strcmp(base, "firmware-2.bin") != 0 && strcmp(base, "join.txt") != 0) {
            wifiLog("FW missing req=%s", base);
        }
        return -1;
    }
    strlcpy(gFirmware[gFirmwareCount].name, base, sizeof(gFirmware[0].name));
    gFirmware[gFirmwareCount].data = buf;
    gFirmware[gFirmwareCount].size = len;
    ++gFirmwareCount;
    *data = buf;
    *size = len;
    return 0;
}

void wifiMsiIsr(void *) {
    /* Strictly lock-free in GIC hard-IRQ context; worker thread polls gWakeFlag every 1..5 ms. */
    __atomic_fetch_add(&gMsiIrqs, 1ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&gWakeFlag, 1U, __ATOMIC_RELEASE);
}

void platPoll() {
    /* Keep Linux shim jiffies synchronized with real uptime for PongWait.h wait_event_timeout(). */
    (void)nowMs();
}

const struct lx_platform gPlatform = {
    .now_ms = nowMs,
    .sleep_ms = sleepMs,
    .poll = platPoll,
    .log = platLog,
    .halt = platHalt,
    .alloc = platAlloc,
    .free = platFree,
    .dma_alloc = dmaAlloc,
    .dma_free = dmaFree,
    .dma_map = dmaMap,
    .dma_sync = dmaSync,
    .fw_get = fwGet,
    .now_ns = nowNs,
    .boottime_ns = nowNs,
    .busy_delay_us = busyDelayUs,
    .preempt_disable = nullptr,
    .preempt_enable = nullptr,
};

struct nw_board gBoard = {
    .bar = nullptr,
    .bar_len = kBarBytes,
    .device_id = kDeviceId,
    .msi_cap = 0x50U,
    .irq_base = int(kMsiSpi),
    .cfg_read = cfgRead,
    .cfg_write = cfgWrite,
    .msi_target = msiTarget,
    .map_phys = mapPhys,
    .diagnostics = 0,
};

void scanEndpointCaps() {
    uint8_t cap = uint8_t(gConf.r(0x34) & 0xffU);
    for (unsigned guard = 0; cap >= 0x40U && guard < 48U; ++guard) {
        const uint32_t w = gConf.r(cap & ~3U);
        const uint8_t id = uint8_t(w & 0xffU);
        const uint8_t next = uint8_t((w >> 8) & 0xffU);
        if (id == 0x05U) gMsiCap = cap;
        else if (id == 0x10U) gPcieCap = cap;
        cap = next;
    }
    gBoard.msi_cap = gMsiCap;
    wifiLog("CAPS msi=0x%x pcie=0x%x", gMsiCap, gPcieCap);
}

int boardOpen() {
    if (gBoardOpen) return 0;
    const int pcieStep = in2020_pcie0_bringup(1);
    wifiLog("PCIE0 bringup step=%d", pcieStep);
    if (pcieStep < 17) {
        wifiLog("PCIE0 did not reach step 17 (got %d)", pcieStep);
        return -1;
    }
    if (!gConf.open(kConfBase, kConfBytes) || !gBar.open(kBarBase, kBarBytes)) {
        wifiLog("PCIe conf/BAR0 map failed");
        return -2;
    }
    gBoard.bar = const_cast<uint8_t *>(gBar.v);
    gEndpointId = gConf.r(0x0);
    gTcsrVer = gBar.r(0x0224);
    wifiLog("ENDPOINT id=0x%08x tcsr_ver=0x%08x (major=%u)",
            gEndpointId, gTcsrVer, (gTcsrVer >> 8) & 0xfU);
    scanEndpointCaps();
    /* Clear stale EP AER & DevStatus bits before runtime so any logged error is fresh. */
    gConf.w(0x104, gConf.r(0x104));
    gConf.w(0x110, gConf.r(0x110));
    if ((gEndpointId & 0xffffU) != 0x17cbU || ((gEndpointId >> 16) & 0xffffU) != kDeviceId) {
        wifiLog("Unexpected PCIe endpoint id=0x%08x", gEndpointId);
        return -3;
    }
    if (!unhaltTbu()) {
        wifiLog("TBU unhalt failed");
        return -4;
    }
    if (!claimSmmuStream()) {
        wifiLog("SMMU stream claim failed");
        return -5;
    }
    if (!arenaOpen()) {
        wifiLog("DMA arena open failed");
        return -6;
    }
    for (unsigned s = 0; s < gSlabCount; ++s) {
        const uint32_t iatu = in2020_pcie_dma_window64_region(
            1U + s, gSlabs[s].busBase, gSlabs[s].pa, uint32_t(gSlabs[s].bytes));
        wifiLog("INBOUND_IATU[%u] bus=0x%x pa=0x%llx size=0x%zx ctrl2=0x%x wimg=0x%x par=0x%llx",
                1U + s, gSlabs[s].busBase, (unsigned long long)gSlabs[s].pa, gSlabs[s].bytes, iatu,
                pmap_cache_attributes(static_cast<ppnum_t>(gSlabs[s].pa >> 12)),
                (unsigned long long)queryParEl1(gSlabs[s].va));
        if (!iatu) {
            wifiLog("Inbound iATU[%u] programming failed", 1U + s);
            return -7;
        }
    }
    wifiLog("BAR0 class=0x%08x bhi=0x%x bhie=0x%x win=0x%x",
            gConf.r(0x08), gBar.r(0x028), gBar.r(0x02c), gBar.r(0x310c));
    publishMac();
    if (armcpu_spi_attach) {
        uint32_t rb = 0; uint64_t router = 0;
        const int arc = armcpu_spi_attach(kMsiSpi, true, wifiMsiIsr, nullptr, &rb, &router);
        wifiLog("MSI SPI=%u attach=%d rb=0x%x router=0x%llx", kMsiSpi, arc, rb, (unsigned long long)router);
    }
    gBoardOpen = true;
    wifiLog("BOARD_READY id=0x%08x tcsr=0x%08x dma=0x%llx slabs=%u total=%zu",
            gEndpointId, gTcsrVer, (unsigned long long)gSlabs[0].pa, gSlabCount, gArenaTotalBytes);
    return 0;
}

void maybeStartWifiNet() {
    if (gNetStarted) return;
    struct nw_wifi_status st = {};
    nw_wifi_status_get(&st);
    if (st.state == NW_STA_OFF) return;
    uint8_t mac[6] = {};
    memcpy(mac, st.mac, 6);
    const bool hasMac = (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0;
    if (!hasMac) {
        boardMac(mac);
        wifiLog("NET_MAC fallback from unique-chip-id %02x:%02x:%02x:%02x:%02x:%02x",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }

    if (!gNetMetaLoaded) {
        void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
        if (!handle) {
            wifiLog("WifiNet preModLoad failed");
            return;
        }
        in2020_wifinet_static_init();
        if (OSMetaClass::postModLoad(handle) != kIOReturnSuccess) {
            wifiLog("WifiNet postModLoad failed");
            return;
        }
        gNetMetaLoaded = true;
    }
    gNetStarted = true;
    publishMacAddr(mac, true);
    wifiLog("NET_START en0 mac=%02x:%02x:%02x:%02x:%02x:%02x",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    sheng_wifi_net_start(mac);
}

bool rddmPrintable(uint8_t c) { return c >= 0x20U && c < 0x7fU; }

bool rddmLooksLikeError(const char *t, size_t n) {
    for (size_t i = 0; i < n; ++i) if (t[i] == '%') return false;
    for (size_t i = 0; i + 3 < n; ++i) {
        if (t[i] == '.' && t[i + 1] == 'c' && t[i + 2] == ':' && t[i + 3] >= '0' && t[i + 3] <= '9') return true;
        if (i + 5 <= n && (!memcmp(t + i, "ssert", 5) || !memcmp(t + i, "SSERT", 5) || !memcmp(t + i, "FATAL", 5))) return true;
        if (i + 8 <= n && !memcmp(t + i, "rr_fatal", 8)) return true;
    }
    return false;
}

void rddmScan() {
    if (!gBar.v || !gSlabCount) return;
    const uint32_t bhie = gBar.r(0x2c);
    if (bhie == 0U || bhie > 0x1000U || (bhie & 3U)) return;
    uint32_t status = 0;
    unsigned waited = 0;
    for (; waited < 200U; ++waited) {
        status = gBar.r(bhie + 0x78U);
        if ((status >> 30) >= 2U) break;
        IOSleep(10);
    }
    const uint64_t vec = uint64_t(gBar.r(bhie + 0x60U)) | (uint64_t(gBar.r(bhie + 0x64U)) << 32);
    const uint32_t vecBytes = gBar.r(bhie + 0x68U);
    wifiLog("RDDM status=0x%08x waited_ms=%u table=0x%llx bytes=%u",
            status, waited * 10U, (unsigned long long)vec, vecBytes);
    auto toVa = [](uint64_t iova, uint64_t n) -> const uint8_t * {
        return arenaBusToVa(iova, size_t(n));
    };
    const uint8_t *table = toVa(vec, vecBytes);
    if (!table || (status >> 30) != 2U) return;
    unsigned found = 0;
    uint32_t seen[32] = {};
    for (uint32_t e = 0; e + 16U <= vecBytes && found < 24U; e += 16U) {
        uint64_t addr = 0, size = 0;
        memcpy(&addr, table + e, 8);
        memcpy(&size, table + e + 8, 8);
        const uint8_t *seg = toVa(addr, size);
        if (!seg) continue;
        for (uint64_t i = 0; i < size && found < 24U;) {
            if (!rddmPrintable(seg[i])) { ++i; continue; }
            uint64_t j = i;
            while (j < size && rddmPrintable(seg[j]) && j - i < 160U) ++j;
            const size_t n = size_t(j - i);
            if (n >= 10U && rddmLooksLikeError(reinterpret_cast<const char *>(seg + i), n)) {
                uint32_t h = 2166136261U;
                for (size_t k = 0; k < n; ++k) h = (h ^ seg[i + k]) * 16777619U;
                bool dup = false;
                for (unsigned k = 0; k < found && k < 32U; ++k) if (seen[k] == h) dup = true;
                if (!dup) {
                    seen[found++] = h;
                    char body[100];
                    const size_t len = n < 96U ? n : 96U;
                    memcpy(body, seg + i, len);
                    body[len] = '\0';
                    wifiLog("RDDM_ERR[%u+%llx] %s", e / 16U, (unsigned long long)i, body);
                }
            }
            i = j + 1U;
        }
    }
}

void dumpHardwareFaults();

void onFirmwareFailOnce() {
    static volatile uint32_t dumped = 0;
    if (__atomic_exchange_n(&dumped, 1U, __ATOMIC_ACQ_REL) != 0U) return;
    dumpHardwareFaults();
    rddmScan();
}

void dumpHardwareFaults() {
    if (gSmmu.v && gSmmuPages) {
        const uint32_t cb = (gSmmuPages + gSmmuBank) * 4096U;
        wifiLog("SMMU_FAULT gfsr=0x%x gfsynr0=0x%x gfsynr1=0x%x cb=%u sctlr=0x%x fsr=0x%x far=0x%x_%08x fsynr0=0x%x cbar=0x%x cba2r=0x%x",
                gSmmu.r(0x48), gSmmu.r(0x50), gSmmu.r(0x54), gSmmuBank,
                gSmmu.r(cb + 0x00), gSmmu.r(cb + 0x58), gSmmu.r(cb + 0x64), gSmmu.r(cb + 0x60),
                gSmmu.r(cb + 0x68), gSmmu.r(0x1000 + 4 * gSmmuBank), gSmmu.r(0x1800 + 4 * gSmmuBank));
    }
    if (gConf.v) {
        wifiLog("EP_DIAG cmd=0x%x dev=0x%x lnk=0x%x aer_ue=0x%x aer_ce=0x%x",
                gConf.r(0x04), gConf.r((gPcieCap + 8U) & ~3U), gConf.r((gPcieCap + 0x10U) & ~3U),
                gConf.r(0x104), gConf.r(0x110));
        wifiLog("EP_AER hdr=%08x %08x %08x %08x msi=%08x/%08x/%08x/%08x",
                gConf.r(0x11c), gConf.r(0x120), gConf.r(0x124), gConf.r(0x128),
                gConf.r(gMsiCap), gConf.r(gMsiCap + 4U), gConf.r(gMsiCap + 8U), gConf.r(gMsiCap + 12U));
    }
    if (gBar.v) {
        const uint32_t bhi = gBar.r(0x28);
        const uint32_t bhie = gBar.r(0x2c);
        const uint32_t ecLo = gBar.r(0x60), ecHi = gBar.r(0x64);
        wifiLog("MHI_DIAG ctrl=0x%x status=0x%x bhi_ee=0x%x bhi_sts=0x%x bhi_err=0x%x bhie_sts=0x%x",
                gBar.r(0x38), gBar.r(0x48),
                (bhi < 0x1000U) ? gBar.r(bhi + 0x28U) : 0U,
                (bhi < 0x1000U) ? gBar.r(bhi + 0x2cU) : 0U,
                (bhi < 0x1000U) ? gBar.r(bhi + 0x30U) : 0U,
                (bhie < 0x1000U) ? gBar.r(bhie + 0x44U) : 0U);
        wifiLog("MHI_CTX cfg=0x%x chdb=0x%x erdb=0x%x cc=0x%x_%08x ec=0x%x_%08x cr=0x%x_%08x",
                gBar.r(0x10), gBar.r(0x18), gBar.r(0x20),
                gBar.r(0x5c), gBar.r(0x58), ecHi, ecLo, gBar.r(0x6c), gBar.r(0x68));
        const uint8_t *ecBytes = (ecHi == 0) ? arenaBusToVa(ecLo, 64U) : nullptr;
        if (ecBytes) {
            const uint32_t *ec = reinterpret_cast<const uint32_t *>(ecBytes);
            const uint64_t rbase = uint64_t(ec[3]) | (uint64_t(ec[4]) << 32);
            const uint64_t rlen  = uint64_t(ec[5]) | (uint64_t(ec[6]) << 32);
            const uint64_t rp    = uint64_t(ec[7]) | (uint64_t(ec[8]) << 32);
            const uint64_t wp    = uint64_t(ec[9]) | (uint64_t(ec[10]) << 32);
            wifiLog("MHI_ER0 intmod=0x%x type=0x%x msi=0x%x rbase=0x%llx rlen=0x%llx rp=0x%llx wp=0x%llx",
                    ec[0], ec[1], ec[2], (unsigned long long)rbase, (unsigned long long)rlen,
                    (unsigned long long)rp, (unsigned long long)wp);
        }
    }
    in2020_pcie_dump_diag();
}

void wifiWorkerThread(void *, wait_result_t) {
    /* Sync Linux shim jiffies BEFORE nw_wifi_start() so PongWait.h wait_event_timeout() never uses stale jiffies=0! */
    const uint64_t t0 = nowMs();
    wifiLog("RUNTIME starting ath11k/MHI/QRTR/QMI at t=%llums jiffies=%lu...",
            (unsigned long long)t0, jiffies);
    const int rc = nw_wifi_start(&gPlatform, &gBoard);
    gLastStartErr = rc;
    wifiLog("nw_wifi_start rc=%d stage=%u", rc, nw_wifi_stats.stage);
    if (rc != 0) {
        onFirmwareFailOnce();
        gRuntimeStarting = false;
        thread_terminate(current_thread());
        return;
    }
    gRuntimeStarted = true;
    gRuntimeStarting = false;
    uint64_t nextLog = nowMs() + 3000;
    for (;;) {
        const int busy = nw_wifi_step();
        if (gNetStarted) sheng_wifi_net_rx_flush();
        if (busy < 0) {
            onFirmwareFailOnce();
            wifiLog("WORKER exiting cleanly after firmware error=%d stage=%u", busy, nw_wifi_stats.stage);
            gRuntimeStarted = false;
            thread_terminate(current_thread());
            return;
        }
        if (!gNetStarted) maybeStartWifiNet();
        const uint64_t now = nowMs();
        if (now >= nextLog) {
            nextLog = now + 5000;
            struct nw_wifi_status st = {};
            nw_wifi_status_get(&st);
            wifiLog("TICK stage=%u state=%u scans=%u bss=%u beacons=%u frames=%u msi=%llu en0=%u err=%d",
                    nw_wifi_stats.stage, st.state, nw_wifi_stats.scans, nw_wifi_stats.bss_seen,
                    nw_wifi_stats.beacons, nw_wifi_stats.frames,
                    (unsigned long long)__atomic_load_n(&gMsiIrqs, __ATOMIC_RELAXED),
                    gNetStarted ? 1U : 0U, nw_wifi_stats.last_err);
        }
        if (busy > 0 || __atomic_exchange_n(&gWakeFlag, 0U, __ATOMIC_ACQ_REL)) {
            IOSleep(1);
        } else {
            IOSleep(5);
        }
    }
}

void wifiProbeThread(void *arg, wait_result_t) {
    const uintptr_t mode = reinterpret_cast<uintptr_t>(arg);
    const bool startRuntime = (mode >= 1U);
    if (mode == 2U) {
        /* Let launchd & early userspace finish booting before PCIe0 + QCA6390 bring-up. */
        IOSleep(3000);
    }
    const int rc = boardOpen();
    if (rc == 0 && startRuntime && !gRuntimeStarted) {
        wifiWorkerThread(nullptr, THREAD_UNINT);
        return;
    }
    gRuntimeStarting = false;
    thread_terminate(current_thread());
    thread_block(THREAD_CONTINUE_NULL);
}

} // namespace

/* ---- Safe kernel_map MMIO helper for IN2020Pcie0.c (never consumes 8 MiB io_submap!) ---- */
extern "C" vm_offset_t in2020_kernel_io_map(uint64_t pa, size_t size) {
    if (!size) return 0;
    const uint64_t off = pa & 4095ULL;
    const uint64_t base = pa & ~4095ULL;
    const size_t span = (size_t(off) + size + 4095U) & ~size_t(4095U);
    IODeviceMemory *mem = IODeviceMemory::withRange(base, span);
    if (!mem) return 0;
    IOMemoryMap *m = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
    mem->release();
    if (!m) return 0;
    return m->getVirtualAddress() + vm_offset_t(off);
}

/* ---- Hooks expected by AliothAth11k & WifiNet.cpp ---- */
extern "C" void AliothWifiRandom(void *out, size_t n) {
    if (out && n) read_random(out, (u_int)n);
}

extern "C" void native_wifi_logf(int level, const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (qcom_usb_debug_write) {
        char out[280];
        const int n = snprintf(out, sizeof(out), "SMWIFINET217[%d] %s\n", level, buf);
        if (n > 0) qcom_usb_debug_write(out, size_t(n) < sizeof(out) ? size_t(n) : sizeof(out) - 1);
    } else {
        printf("SMWIFINET217[%d] %s\n", level, buf);
    }
}

extern "C" int sheng_wifi_file(const char *name, const uint8_t **data, size_t *size) {
    return fwGet(name, data, size);
}

extern "C" void sheng_wifi_wake(void) {
    __atomic_store_n(&gWakeFlag, 1U, __ATOMIC_RELEASE);
}

extern "C" int boot_kthread_report(const char *, char *out, unsigned size) {
    if (out && size) out[0] = '\0';
    return 0;
}

extern "C" unsigned boot_cpu_kick(char *out, unsigned size) {
    if (out && size) out[0] = '\0';
    return 0;
}

extern "C" int boot_log_flush_wait(void) {
    return 0;
}

extern "C" void nw_wifi_control_stats_get(struct nw_control_stats *stats) {
    if (stats) memset(stats, 0, sizeof(*stats));
}

/* Compatibility shims for UniXNU-sheng WifiNet.cpp calls onto AliothAth11k nw_sta.c */
extern "C" int nw_wifi_scan_frequencies(const uint8_t *ssid, size_t len, const uint32_t *, size_t) {
    return nw_wifi_scan(ssid, len);
}

extern "C" int nw_wifi_tx_packet(void *context, size_t length, nw_packet_reader reader, void (*release)(void *)) {
    if (!context || !reader || length == 0 || length > 2048) return -1;
    uint8_t frame[2048];
    if (reader(context, 0, frame, length) != 0) return -1;
    const int rc = nw_wifi_tx(frame, length);
    if (rc == 0 && release) release(context);
    return rc;
}

extern "C" void nw_wifi_power(int enabled) {
    wifiLog("POWER set=%d", enabled);
    if (!enabled) nw_wifi_disconnect();
}

extern "C" void nw_wifi_link_state(char *text, int size) {
    if (text && size > 0) snprintf(text, (size_t)size, "qca6390");
}

/* ---- Boot & CDC entry points ---- */
extern "C" void in2020_wifi_init(void) {
    /* Pre-reserve contiguous 64 MiB WC DMA arena early while RAM is unfragmented. */
    (void)arenaOpen();
    uint32_t mode = 1;
    PE_parse_boot_argn("in2020-wifi", &mode, sizeof(mode));
    wifiLog("ARMED boot_mode=%u (auto-start QCA6390+en0; CDC: modem.ls, wifi.probe, wifi.start, wifi.status, wifi.scan)", mode);
    if (mode >= 1U) {
        gRuntimeStarting = (mode == 1U);
        thread_t t = THREAD_NULL;
        void *arg = reinterpret_cast<void *>(mode == 1U ? uintptr_t(2) : uintptr_t(0));
        if (kernel_thread_start(wifiProbeThread, arg, &t) == KERN_SUCCESS) {
            thread_deallocate(t);
        } else {
            gRuntimeStarting = false;
        }
    }
}

extern "C" void in2020_wifi_cdc_probe(void) {
    thread_t t = THREAD_NULL;
    wifiLog("CDC wifi.probe requested");
    if (kernel_thread_start(wifiProbeThread, nullptr, &t) == KERN_SUCCESS) thread_deallocate(t);
}

extern "C" void in2020_wifi_cdc_start(void) {
    if (gRuntimeStarted || gRuntimeStarting) {
        wifiLog("CDC wifi.start already running (started=%u)", gRuntimeStarted ? 1U : 0U);
        return;
    }
    gRuntimeStarting = true;
    thread_t t = THREAD_NULL;
    wifiLog("CDC wifi.start requested");
    if (kernel_thread_start(wifiProbeThread, reinterpret_cast<void *>(1), &t) == KERN_SUCCESS) {
        thread_deallocate(t);
    } else {
        gRuntimeStarting = false;
    }
}

extern "C" void in2020_wifi_cdc_status(void) {
    struct nw_wifi_status st = {};
    if (gRuntimeStarted) nw_wifi_status_get(&st);
    const uint64_t spiCnt = armcpu_spi_count ? armcpu_spi_count(kMsiSpi) : 0;
    printf("SMWIFI217 STAT open=%u run=%u en0=%u pcie=%u id=0x%08x tcsr=0x%08x msi=%llu/%llu stage=%u state=%u scans=%u bss=%u beacons=%u frames=%u err=%d/%d dma=%zu/%zu/%u exh=%u mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
           gBoardOpen ? 1U : 0U, gRuntimeStarted ? 1U : 0U, gNetStarted ? 1U : 0U,
           alioth_pcie_completed_step(), gEndpointId, gTcsrVer,
           (unsigned long long)__atomic_load_n(&gMsiIrqs, __ATOMIC_RELAXED),
           (unsigned long long)spiCnt,
           nw_wifi_stats.stage, st.state, nw_wifi_stats.scans, nw_wifi_stats.bss_seen,
           nw_wifi_stats.beacons, nw_wifi_stats.frames, gLastStartErr, nw_wifi_stats.last_err,
           gArenaTotalUsed, gArenaTotalBytes, gSlabCount, gArenaExhaustedCount,
           st.mac[0], st.mac[1], st.mac[2], st.mac[3], st.mac[4], st.mac[5]);
}

extern "C" void in2020_wifi_cdc_scan(void) {
    if (!gRuntimeStarted) {
        printf("SMWIFI217 SCAN not_started (run wifi.start first)\n");
        return;
    }
    const int rc = nw_wifi_scan(nullptr, 0);
    sheng_wifi_wake();
    const int cnt = nw_wifi_bss_count();
    printf("SMWIFI217 SCAN trig=%d held_bss=%d\n", rc, cnt);
    for (int i = 0; i < cnt && i < 16; ++i) {
        struct nw_bss_info b = {};
        if (nw_wifi_bss_get(i, &b) == 0) {
            char ssid[33] = {};
            const size_t slen = b.ssid_len < 32 ? b.ssid_len : 32;
            memcpy(ssid, b.ssid, slen);
            ssid[slen] = '\0';
            printf("SMWIFI217 BSS[%d] ssid=\"%s\" bssid=%02x:%02x:%02x:%02x:%02x:%02x freq=%u rssi=%d\n",
                   i, ssid, b.bssid[0], b.bssid[1], b.bssid[2], b.bssid[3], b.bssid[4], b.bssid[5],
                   b.freq_mhz, (int)b.signal_dbm);
        }
    }
}

extern "C" void in2020_wifi_diag_report(uint32_t round) {
    if (gBoardOpen && (round % 4U) == 0U) {
        in2020_wifi_cdc_status();
    }
}
