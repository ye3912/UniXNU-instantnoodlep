// SPDX-License-Identifier: BSD-2-Clause-Patent
// Order 5 Phase 2 (r208): OnePlus 8 Pro (IN2020 / SM8250) Adreno A650 Userspace Metal
// Fixes vs r207:
//   1. Boot-args length kept at 589 bytes (strictly within iOS 16 BOOT_LINE_LENGTH=608 / 607-char cap).
//   2. Order-independent AGXAccelerator registration: succeeds whether bindfs addon mounts before
//      or after A650 GMU/CP/publish finishes (in r207, addon mounted before GopFramebuffer started GPU).
//   3. Default 128 MiB contiguous WC BO pool (halves to 16 MiB if needed; preserves Jetsam headroom).

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <libkern/libkern.h>
#include <mach/vm_prot.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>

#include "Sm8250GpuReadOnly.h"
#include "Sm8250GpuCx.h"
#include "Sm8250AliothGmu.h"

extern "C" {
extern uint64_t gPhysBase;
extern uint64_t gPhysSize;
vm_offset_t ml_static_ptovirt(vm_offset_t pa);

extern volatile uint32_t native_adreno_pool_mib;
extern volatile uint32_t native_adreno_pool_status;
extern volatile uint32_t native_adreno_pool_stats[8];
extern volatile uint32_t native_adreno_wc_enabled;
extern volatile uint32_t native_adreno_pool_wc;

IOReturn native_adreno_new_user_client(IOService *, task_t, void *, UInt32,
                                       OSDictionary *, IOUserClient **, unsigned);
void native_adreno_note_property_read(const char *);

struct NativeAdrenoMetalDiag {
    uint32_t opens, busy, bad, closes, reports, property_reads, foreign_opens, foreign_type;
    uint32_t name_reads, calls, last_selector, last_status, ext_entries, ext_selector, ext_status;
    uint32_t ext_in, ext_out, tunnel_calls, probes, sel_bits[8], mb_maps, mb_calls, marks_total;
    uint32_t marks[16], chk_macf, chk_res, chk_type, type_pass_lo, type_pass_hi, attach_status;
    uint32_t inflight, inflight_since_calls, forced_unmaps;
    char opener[3][17];
    char reader[3][17];
    char name_reader[17];
    char starter[3][17];
    char report[64];
    char report2[64];
    uint32_t grants;
};
extern NativeAdrenoMetalDiag native_adreno_metal_diag;

struct NativeAdrenoOpenRecord {
    char name[20];
    uint32_t type, macf, res, attach, foreign;
};
extern NativeAdrenoOpenRecord native_adreno_open_log[8];
extern volatile uint32_t native_adreno_open_log_count;

struct NativeAdrenoClientRecord {
    char name[20];
    uint32_t opens, refused, closes, slot, peak_mib, last_refusal;
};
extern NativeAdrenoClientRecord native_adreno_client_log[8];

struct NativeAdrenoClientText {
    char name[20];
    char text[2][64];
    uint32_t lines;
};
extern NativeAdrenoClientText native_adreno_client_text[4];

struct NativeAdrenoAskerRecord {
    char name[20];
    uint32_t reads;
};
extern NativeAdrenoAskerRecord native_adreno_metal_askers[12];

extern char native_adreno_metal_rows[48][96];
extern volatile uint32_t native_adreno_metal_rows_seq;
extern volatile uint32_t native_adreno_mount_fail[4];
}

// Exact 20H392 IOAcceleratorES ABI (sizeof == 136 == sizeof(IOService), zero operational overrides).
class IOAcceleratorES : public IOService {
    OSDeclareDefaultStructors(IOAcceleratorES)
};
OSDefineMetaClassAndStructors(IOAcceleratorES, IOService)
static_assert(sizeof(IOAcceleratorES) == 136, "IOAcceleratorES ABI must match 20H392 IOGPUFamily (136 B)");

class AGXAccelerator : public IOAcceleratorES {
    OSDeclareDefaultStructors(AGXAccelerator)
public:
    IOReturn newUserClient(task_t owningTask, void *securityID, UInt32 type,
                           OSDictionary *properties, IOUserClient **handler) APPLE_KEXT_OVERRIDE;
    OSObject *copyProperty(const OSSymbol *key) const APPLE_KEXT_OVERRIDE;
    OSObject *copyProperty(const OSString *key) const APPLE_KEXT_OVERRIDE;
    OSObject *copyProperty(const char *key) const APPLE_KEXT_OVERRIDE;
};
OSDefineMetaClassAndStructors(AGXAccelerator, IOAcceleratorES)
static_assert(sizeof(AGXAccelerator) == 136, "AGXAccelerator size must match IOAcceleratorES (136 B)");

IOReturn
AGXAccelerator::newUserClient(task_t owningTask, void *securityID, UInt32 type,
                              OSDictionary *properties, IOUserClient **handler)
{
    unsigned limit = 40;
    PE_parse_boot_argn("sheng-gpu-metal-opens", &limit, sizeof(limit));
    return native_adreno_new_user_client(this, owningTask, securityID, type, properties, handler, limit);
}

OSObject *
AGXAccelerator::copyProperty(const OSSymbol *key) const
{
    native_adreno_note_property_read(key ? key->getCStringNoCopy() : nullptr);
    return IORegistryEntry::copyProperty(key);
}

OSObject *
AGXAccelerator::copyProperty(const OSString *key) const
{
    native_adreno_note_property_read(key ? key->getCStringNoCopy() : nullptr);
    return IORegistryEntry::copyProperty(key);
}

OSObject *
AGXAccelerator::copyProperty(const char *key) const
{
    native_adreno_note_property_read(key);
    return IORegistryEntry::copyProperty(key);
}

namespace {
volatile uint32_t gIn2020A650BackendReady = 0;
volatile uint32_t gIn2020GpuAddonMounted = 0;
volatile uint32_t gIn2020A650AccelRegistered = 0;
AGXAccelerator *gIn2020Accelerator = nullptr;
} // namespace

extern "C" int
in2020_a650_metal_try_register(void)
{
    const uint32_t backend = __atomic_load_n(&gIn2020A650BackendReady, __ATOMIC_ACQUIRE);
    const uint32_t addon = __atomic_load_n(&gIn2020GpuAddonMounted, __ATOMIC_ACQUIRE);
    if (!backend || !addon) {
        printf("SMGPU208 ACCEL deferred backend=%u addon=%u\n", backend, addon);
        return kIOReturnNotReady;
    }
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gIn2020A650AccelRegistered, &expected, 1U,
                                     false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return kIOReturnSuccess;
    }
    IOService *platform = IOService::getPlatform();
    if (!platform) {
        __atomic_store_n(&gIn2020A650AccelRegistered, 0U, __ATOMIC_RELEASE);
        printf("SMGPU208 ACCEL registered=0 reason=no_platform\n");
        return kIOReturnNotFound;
    }
    AGXAccelerator *accel = new AGXAccelerator;
    if (!accel) {
        __atomic_store_n(&gIn2020A650AccelRegistered, 0U, __ATOMIC_RELEASE);
        printf("SMGPU208 ACCEL registered=0 reason=no_memory\n");
        return kIOReturnNoMemory;
    }
    if (!accel->init() || !accel->attach(platform)) {
        accel->release();
        __atomic_store_n(&gIn2020A650AccelRegistered, 0U, __ATOMIC_RELEASE);
        printf("SMGPU208 ACCEL registered=0 reason=attach_failed\n");
        return kIOReturnNotAttached;
    }
    accel->setProperty("MetalPluginName", "NativeAdrenoMetal");
    accel->setProperty("MetalPluginClassName", "NativeAdrenoMetalDevice");
    accel->setProperty("NativeTurnipDebug", "nocb");
    accel->setProperty("NativeMetalWithhold", "apple-families");
    accel->setProperty(
        "NativeSandboxGrantProcess",
        "backboardd,iconservicesagent,Preferences,CollectionsPoster,AegirPoster,"
        "KaleidoscopePoster,PhotosPosterProvider,PosterBoard,WidgetRenderer_Default,"
        "mediaserverd,SpringBoard");
    accel->registerService();
    gIn2020Accelerator = accel;
    printf("SMGPU208 ACCEL registered=1 class=AGXAccelerator plugin=NativeAdrenoMetal\n");
    return kIOReturnSuccess;
}

extern "C" int
in2020_a650_metal_mark_addon_mounted(void)
{
    __atomic_store_n(&gIn2020GpuAddonMounted, 1U, __ATOMIC_RELEASE);
    return in2020_a650_metal_try_register();
}

extern "C" void
sm8250_alioth_metal_backend_ready(void)
{
    __atomic_store_n(&gIn2020A650BackendReady, 1U, __ATOMIC_RELEASE);
    printf("SMGPU208 BACKEND ready=1\n");
    (void)in2020_a650_metal_try_register();
}

extern "C" void
in2020_a650_gpu_start_r208(void)
{
    static uint32_t started = 0;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&started, &expected, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }
    unsigned mode = 0;
    PE_parse_boot_argn("sm8250-gpu-alioth", &mode, sizeof(mode));

    unsigned poolMib = 128;
    PE_parse_boot_argn("sheng-gpu-pool", &poolMib, sizeof(poolMib));
    if (poolMib > 1024) {
        poolMib = 1024;
    }
    native_adreno_pool_mib = (mode >= 12) ? poolMib : 0U;
    native_adreno_wc_enabled = 1U;

    printf("SMGPU208 BEGIN mode=%u req_pool_mib=%u\n", mode, native_adreno_pool_mib);
    gpuProbeReadOnly();
    gpuProbeCx();
    gpuProbeAliothGmu();
    printf("SMGPU208 DONE mode=%u ready=%u reg=%u pool_mib=%u pool_status=0x%x pool_wc=0x%x\n",
           mode,
           __atomic_load_n(&gIn2020A650BackendReady, __ATOMIC_ACQUIRE),
           __atomic_load_n(&gIn2020A650AccelRegistered, __ATOMIC_ACQUIRE),
           native_adreno_pool_stats[0],
           native_adreno_pool_status,
           native_adreno_pool_wc);
}

extern "C" int
native_ram_block_gpu_addon(const uint8_t **data, uint64_t *bytes)
{
    if (!data || !bytes) {
        return 0;
    }
    *data = nullptr;
    *bytes = 0;
    IORegistryEntry *map = IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane);
    if (!map) {
        return 0;
    }
    OSData *range = OSDynamicCast(OSData, map->getProperty("GpuAddon"));
    uint64_t physical = 0, size = 0;
    if (range && range->getLength() == 16) {
        memcpy(&physical, range->getBytesNoCopy(), 8);
        memcpy(&size, static_cast<const uint8_t *>(range->getBytesNoCopy()) + 8, 8);
    }
    map->release();
    if (!size || size > (UINT64_C(64) << 20) || (physical & 4095ULL) ||
        physical < gPhysBase || size > gPhysSize || physical - gPhysBase > gPhysSize - size) {
        return 0;
    }
    vm_offset_t virt = ml_static_ptovirt(physical);
    if (!virt) {
        return 0;
    }
    *data = reinterpret_cast<const uint8_t *>(virt);
    *bytes = size;
    return 1;
}

extern "C" void
in2020_a650_metal_diag_report(uint32_t round)
{
    const NativeAdrenoMetalDiag &d = native_adreno_metal_diag;
    printf("SMGPU208 DIAG round=%u reg=%u opens=%u grants=%u busy=%u bad=%u closes=%u "
           "calls=%u tunnel=%u prop=%u name=%u reports=%u marks=%u last_sel=%u last_st=0x%x "
           "pool_mib=%u pool_bo=%u pool_fb=%u pool_use=%u pool_peak=%u\n",
           round,
           __atomic_load_n(&gIn2020A650AccelRegistered, __ATOMIC_ACQUIRE),
           d.opens, d.grants, d.busy, d.bad, d.closes,
           d.calls, d.tunnel_calls, d.property_reads, d.name_reads, d.reports,
           d.marks_total, d.last_selector, d.last_status,
           native_adreno_pool_stats[0], native_adreno_pool_stats[1],
           native_adreno_pool_stats[2], native_adreno_pool_stats[3],
           native_adreno_pool_stats[4]);

    if (d.name_reader[0] || d.opener[0][0] || d.starter[0][0]) {
        printf("SMGPU208 ACTORS name_reader=%.16s openers=%.16s,%.16s,%.16s starters=%.16s,%.16s,%.16s\n",
               d.name_reader, d.opener[0], d.opener[1], d.opener[2],
               d.starter[0], d.starter[1], d.starter[2]);
    }
    if (d.report[0] || d.report2[0]) {
        printf("SMGPU208 REPORT r1=%.63s | r2=%.63s\n", d.report, d.report2);
    }
    if (native_adreno_mount_fail[3]) {
        printf("SMGPU208 MFAIL why=%u st=0x%x slot=%u total=%u\n",
               native_adreno_mount_fail[0], native_adreno_mount_fail[1],
               native_adreno_mount_fail[2], native_adreno_mount_fail[3]);
    }
    const uint32_t openCount = native_adreno_open_log_count < 8 ? native_adreno_open_log_count : 8;
    for (uint32_t i = 0; i < openCount; ++i) {
        const NativeAdrenoOpenRecord &o = native_adreno_open_log[i];
        if (o.name[0]) {
            printf("SMGPU208 OPEN[%u] name=%.19s type=0x%x macf=%u res=%u attach=0x%x foreign=%u\n",
                   i, o.name, o.type, o.macf, o.res, o.attach, o.foreign);
        }
    }
    for (uint32_t i = 0; i < 8; ++i) {
        const NativeAdrenoClientRecord &c = native_adreno_client_log[i];
        if (c.name[0]) {
            printf("SMGPU208 CLIENT[%u] name=%.19s opens=%u ref=%u closes=%u slot=%u peak_mib=%u last_ref=0x%x\n",
                   i, c.name, c.opens, c.refused, c.closes, c.slot, c.peak_mib, c.last_refusal);
        }
    }
    for (uint32_t i = 0; i < 4; ++i) {
        const NativeAdrenoClientText &t = native_adreno_client_text[i];
        if (t.name[0]) {
            printf("SMGPU208 CTEXT[%u] name=%.19s lines=%u t0=%.63s | t1=%.63s\n",
                   i, t.name, t.lines, t.text[0], t.text[1]);
        }
    }
    if (round <= 2) {
        for (uint32_t i = 0; i < 12; ++i) {
            const NativeAdrenoAskerRecord &a = native_adreno_metal_askers[i];
            if (a.name[0]) {
                printf("SMGPU208 ASKER[%u] name=%.19s reads=%u\n", i, a.name, a.reads);
            }
        }
    }
    uint32_t printedRows = 0;
    for (uint32_t i = 0; i < 48 && printedRows < 16; ++i) {
        if (native_adreno_metal_rows[i][0]) {
            printf("SMGPU208 ROW[%u] %.95s\n", i, native_adreno_metal_rows[i]);
            ++printedRows;
        }
    }
}
