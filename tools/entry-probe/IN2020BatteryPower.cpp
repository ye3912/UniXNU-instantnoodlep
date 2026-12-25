// SPDX-License-Identifier: BSD-2-Clause-Patent
// Order 7b (r215-sm8250-battery-power):
//   Real hardware battery, fuel gauge, and USB/Wireless charger driver for OnePlus 8 Pro (IN2020 / SM8250):
//     1. Primary Fuel Gauge: TI bq27541 (oplus,bq27541-battery @ I2C 0x55) on QUPv3 Wrap 2 SE 2 (0x00888000),
//        GCC Wrap 2 vote 0x00152010 (core/s_ahb/m_ahb/core_2x/s2), TLMM SOUTH GPIO 48/49 (qup16).
//        Auto-detects bq27541 vs bq27411 register layout; reads live Voltage (mV), Average Current (mA),
//        Temperature (0.1 K -> centi-C), SOC (%), RM (mAh), FCC (mAh), Cycle Count, TTE/TTF, Flags.
//     2. Charger & Power Source (read-only locked SPMI on pm8150b@2, SID=2):
//        - CHGR (PPID 0x210, 0x1000): BATTERY_CHARGER_STATUS_1 (0x1006) & STATUS_2 (0x1007)
//        - USBIN (PPID 0x213, 0x1300): USBIN_INT_RT_STS (0x1310 bit 4 = VBUS plugin),
//          APSD_RESULT_STATUS (0x1308 = SDP/CDP/DCP/FLOAT/QC2/QC3), QC_CHANGE_STATUS (0x1309)
//        - DCIN (PPID 0x214, 0x1400): DCIN_INT_RT_STS (0x1410 bit 4 = wireless Qi plugin)
//        - FG_GEN4 (PPID 0x240/0x241, 0x4000/0x4100): read-only cross-check & fallback VBATT/IBATT/SOC.
//     3. Native XNU IOPMPowerSource subclass (In2020Battery) attached to IOService::getPlatform(),
//        publishing all properties consumed by iOS powerd, SpringBoard status bar, Lock Screen, and Settings > Battery.

#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <kern/clock.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/libkern.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>
#include <vm/memory_types.h>

extern "C" {
#include "GeniI2c.h"
#include "kebab_spmi_bus.h"

extern kmod_info_t g_kernel_kmod_info;
extern vm_offset_t ml_io_map_unmappable(vm_offset_t physical, vm_size_t size, uint32_t flags);
extern void ml_io_unmap(vm_offset_t address, vm_size_t size);
void in2020_battery_static_init(void) __asm__("__GLOBAL__sub_I_IN2020BatteryPower.cpp");
void in2020_battery_power_start(void);
void in2020_battery_diag_report(uint32_t round);
void in2020_battery_status_print(void);
}

namespace {

/* ---------- SM8250 QUPv3 Wrap 2 SE 2 (i2c@888000, bq27541@55) ---------- */
constexpr vm_offset_t kGccWrap2BranchPage = 0x0011e000UL;
constexpr vm_offset_t kGccWrap2CorePage   = 0x00123000UL;
constexpr vm_offset_t kGccVotePage        = 0x00152000UL;
constexpr uint32_t    kGccWrap2VoteOff    = 0x010U;  /* GCC + 0x52010 */
constexpr uint32_t    kGccWrap2VoteBits   = (1U << 0) | (1U << 1) | (1U << 2) | (1U << 3) | (1U << 6);
constexpr uint32_t    kGccWrap2MAhbOff    = 0x004U;  /* 0x11e004 */
constexpr uint32_t    kGccWrap2SAhbOff    = 0x008U;  /* 0x11e008 */
constexpr uint32_t    kGccWrap2S2CbcrOff  = 0x26cU;  /* 0x11e26c */
constexpr uint32_t    kGccWrap2S2CmdOff   = 0x270U;  /* 0x11e270 */
constexpr uint32_t    kGccWrap2S2CfgOff   = 0x274U;  /* 0x11e274 */
constexpr uint32_t    kGccWrap2CoreCbcr   = 0x270U;  /* 0x123270 */
constexpr uint32_t    kGccWrap2Core2xCbcr = 0x278U;  /* 0x123278 */
constexpr uint32_t    kClockOffBit        = (1U << 31);

/* TLMM SOUTH tile = 0x0f500000; GPIO 48 (SDA) = +0x30000, GPIO 49 (SCL) = +0x31000. */
constexpr vm_offset_t kTlmmGpio48Page     = 0x0f530000UL;
constexpr uint32_t    kTlmmPinStride      = 0x1000U;
constexpr uint32_t    kTlmmQup16Ctl       = (1U << 2); /* func=1 (qup16), 2mA, no-pull */
constexpr uint32_t    kTlmmMuxMask        = (0xfU << 2);

/* GENI SE 16 (Wrap 2 SE 2) at 0x00888000, 16 KiB window. */
constexpr vm_offset_t kGeniSe16Pa         = 0x00888000UL;
constexpr vm_size_t   kGeniWindow         = 0x4000U;
constexpr uint32_t    kGeniStatusReg      = 0x40U;
constexpr uint32_t    kGeniActiveMask     = (1U << 0) | (1U << 12);
constexpr uint32_t    kGeniGsiEnableReg   = 0xe18U;
constexpr uint8_t     kBq27541Addr        = 0x55U;

/* OnePlus 8 Pro stock battery design capacity from instantnoodlep DTB (0x119e = 4510 mAh). */
constexpr uint32_t    kDesignCapacityMah  = 4510U;

/* PM8150B SPMI (SID = 2) peripherals. */
constexpr uint32_t    kPm8150bSid         = 2U;
constexpr uint32_t    kPpidChgr           = 0x210U;  /* 0x1000 */
constexpr uint32_t    kPpidUsbin          = 0x213U;  /* 0x1300 */
constexpr uint32_t    kPpidDcin           = 0x214U;  /* 0x1400 */
constexpr uint32_t    kPpidFgSoc          = 0x240U;  /* 0x4000 */
constexpr uint32_t    kPpidFgInfo         = 0x241U;  /* 0x4100 */

/* SMB5 register addresses (PM8150B). */
constexpr uint32_t    kRegChgrStat1       = 0x1006U;
constexpr uint32_t    kRegChgrStat2       = 0x1007U;
constexpr uint32_t    kRegUsbinApsd       = 0x1308U;
constexpr uint32_t    kRegUsbinQc         = 0x1309U;
constexpr uint32_t    kRegUsbinRtSts      = 0x1310U;
constexpr uint32_t    kRegDcinRtSts       = 0x1410U;

/* FG-GEN4 direct register offsets (SID 2, 0x4100). */
constexpr uint32_t    kRegFgSocMonotonic  = 0x4009U;
constexpr uint32_t    kRegFgVbattLsb      = 0x41a0U;
constexpr uint32_t    kRegFgIbattLsb      = 0x41a2U;
constexpr uint32_t    kRegFgVbattLsbCp    = 0x41a6U;
constexpr uint32_t    kRegFgIbattLsbCp    = 0x41a8U;

constexpr uint32_t    kFirstPollMs        = 5000U;
constexpr uint32_t    kPollIntervalMs     = 5000U;

struct BatterySnapshot {
    uint64_t samples;
    uint64_t i2cOk;
    uint64_t i2cErr;
    uint64_t spmiOk;
    uint64_t spmiErr;
    bool     published;
    bool     gaugeReady;
    uint8_t  gaugeKind;     /* 0=none, 1=bq27541, 2=bq27411 */
    bool     present;
    bool     external;
    bool     usbPresent;
    bool     dcPresent;
    bool     charging;
    bool     fullyCharged;
    uint8_t  chgState;      /* SMB5 BATTERY_CHARGER_STATUS_1 [2:0] */
    uint8_t  apsd;          /* SMB5 APSD_RESULT_STATUS */
    uint8_t  qcStat;        /* SMB5 QC_CHANGE_STATUS */
    uint32_t soc;           /* 0..100 % */
    uint32_t voltageMv;     /* mV */
    int32_t  currentMa;     /* mA (+ charging, - discharging) */
    int32_t  tempCentiC;    /* centi-C (e.g. 2850 = 28.50 C) */
    uint32_t rmMah;         /* remaining mAh */
    uint32_t fccMah;        /* full charge capacity mAh */
    uint32_t designMah;     /* 4510 mAh */
    uint32_t cycles;        /* cycle count */
    int32_t  timeRemMin;    /* minutes or 0xffff */
    uint16_t flags;         /* bq27541 FLAGS */
    uint32_t fgVoltMv;      /* PM8150B FG-GEN4 cross-check mV */
    int32_t  fgCurrMa;      /* PM8150B FG-GEN4 cross-check mA */
    uint32_t fgSocRaw;      /* PM8150B FG-GEN4 monotonic SOC raw */
    uint32_t adapterFamily; /* kIOPSFamilyCode */
    uint32_t adapterMv;
    uint32_t adapterMa;
    uint32_t adapterWatts;
};

static IOSimpleLock *gBatLock = nullptr;
static BatterySnapshot gBatSnap = {};
static volatile uint32_t gBatStarted = 0;

static inline uint32_t
mmioRd(void *base, uint32_t off)
{
    const uint32_t v = *reinterpret_cast<const volatile uint32_t *>(reinterpret_cast<uintptr_t>(base) + off);
    __asm__ volatile("dmb sy" ::: "memory");
    return v;
}

static inline void
mmioWr(void *base, uint32_t off, uint32_t val)
{
    *reinterpret_cast<volatile uint32_t *>(reinterpret_cast<uintptr_t>(base) + off) = val;
    __asm__ volatile("dsb sy" ::: "memory");
}

static void
geniPollWr(void *base, uint32_t off, uint32_t val)
{
    /* Polling consumer: never route GENI interrupts into GIC. */
    if (off != GENI_SE_IRQ_EN) {
        mmioWr(base, off, val);
    }
}

static bool
spmiFindApid(uint32_t ppid, uint32_t *apidOut)
{
    struct kebab_spmi_match m = {};
    if (kebab_spmi_scan(ppid, &m, 1) >= 1) {
        *apidOut = m.apid;
        return true;
    }
    return false;
}

static bool
spmiReadByte(uint32_t apid, uint32_t addr, uint8_t *valOut)
{
    return kebab_spmi_obs_read_ex(apid, kPm8150bSid, addr, 1, false, true, valOut) == 0;
}

static bool
spmiReadPairU16(uint32_t apid, uint32_t valAddr, uint32_t cpAddr, uint16_t *out)
{
    for (int tries = 0; tries < 5; ++tries) {
        uint8_t v0 = 0, v1 = 0, c0 = 0, c1 = 0;
        if (!spmiReadByte(apid, valAddr, &v0) || !spmiReadByte(apid, valAddr + 1, &v1)) return false;
        if (!spmiReadByte(apid, cpAddr, &c0) || !spmiReadByte(apid, cpAddr + 1, &c1)) return false;
        if (v0 == c0 && v1 == c1) {
            *out = static_cast<uint16_t>((static_cast<uint16_t>(v1) << 8) | v0);
            return true;
        }
    }
    return false;
}

static int
geniWait(GeniI2c *bus)
{
    for (unsigned window = 0; window < 3; ++window) {
        for (unsigned us = 0; us < 15000; us += 20) {
            const int st = geni_i2c_poll(bus);
            if (st != GeniPending) return st;
            delay(20);
        }
        geni_i2c_timeout(bus);
    }
    return GeniFailed;
}

static bool
geniEnsureIdle(void *se)
{
    if (!(mmioRd(se, kGeniStatusReg) & kGeniActiveMask)) return true;
    mmioWr(se, GENI_M_CMD_CTRL, GENI_CMD_CTRL_ABORT);
    for (unsigned us = 0; us < 20000; us += 20) {
        if (!(mmioRd(se, kGeniStatusReg) & kGeniActiveMask)) {
            const uint32_t irq = mmioRd(se, GENI_M_IRQ_STATUS);
            if (irq) mmioWr(se, GENI_M_IRQ_CLEAR, irq);
            return true;
        }
        delay(20);
    }
    return false;
}

static bool
bqReadU16(void *se, uint8_t reg, uint16_t *out)
{
    if (!geniEnsureIdle(se)) return false;
    const GeniIo io = { mmioRd, geniPollWr, se };
    GeniI2c bus;
    uint32_t cfg = 0;
    if (geni_i2c_prepare(&bus, &io, kBq27541Addr, &cfg) != 0) return false;
    if (geni_i2c_start_read_bytes(&bus, &reg, 1, 2) != 0) return false;
    const int st = geniWait(&bus);
    (void)geniEnsureIdle(se);
    if (st != GeniDone) return false;
    *out = static_cast<uint16_t>(bus.rx & 0xffffU);
    return true;
}

}  // namespace

class In2020Battery : public IOPMPowerSource {
    OSDeclareDefaultStructors(In2020Battery)

    IOWorkLoop *loop = nullptr;
    IOTimerEventSource *pollTimer = nullptr;

    vm_offset_t seMap = 0;
    bool i2cReady = false;
    uint32_t i2cInitTries = 0;
    uint8_t gaugeKind = 0; /* 0=unknown, 1=bq27541, 2=bq27411 */

    bool spmiReady = false;
    bool hasChgr = false, hasUsbin = false, hasDcin = false, hasFgSoc = false, hasFgInfo = false;
    uint32_t apidChgr = 0, apidUsbin = 0, apidDcin = 0, apidFgSoc = 0, apidFgInfo = 0;

    bool published = false;
    bool prevExternal = false;
    bool prevCharging = false;
    uint32_t prevSoc = 999U;
    uint32_t logTick = 0;

    void setNum(const char *key, int64_t value) {
        const OSSymbol *sym = OSSymbol::withCString(key);
        OSNumber *n = OSNumber::withNumber(static_cast<unsigned long long>(value), 32);
        if (sym && n) setPSProperty(sym, n);
        OSSafeReleaseNULL(n);
        OSSafeReleaseNULL(sym);
    }

    void setFlag(const char *key, bool value) {
        const OSSymbol *sym = OSSymbol::withCString(key);
        if (sym) setPSProperty(sym, value ? kOSBooleanTrue : kOSBooleanFalse);
        OSSafeReleaseNULL(sym);
    }

    bool initSpmi() {
        if (!kebab_spmi_bus_ready() && !kebab_spmi_bus_init()) {
            printf("SMBAT215 SPMI init failed\n");
            return false;
        }
        kebab_spmi_bus_lock();
        if (kebab_spmi_bus_ready()) {
            hasChgr   = spmiFindApid(kPpidChgr,   &apidChgr);
            hasUsbin  = spmiFindApid(kPpidUsbin,  &apidUsbin);
            hasDcin   = spmiFindApid(kPpidDcin,   &apidDcin);
            hasFgSoc  = spmiFindApid(kPpidFgSoc,  &apidFgSoc);
            hasFgInfo = spmiFindApid(kPpidFgInfo, &apidFgInfo);
            spmiReady = hasChgr || hasUsbin || hasFgInfo;
        }
        kebab_spmi_bus_unlock();
        printf("SMBAT215 SPMI ready=%u chgr=%u(%x) usbin=%u(%x) dcin=%u(%x) fgsoc=%u(%x) fginfo=%u(%x)\n",
               spmiReady, hasChgr, apidChgr, hasUsbin, apidUsbin, hasDcin, apidDcin,
               hasFgSoc, apidFgSoc, hasFgInfo, apidFgInfo);
        return spmiReady;
    }

    bool initGeniI2c() {
        vm_offset_t br   = ml_io_map_unmappable(kGccWrap2BranchPage, 0x1000U, VM_WIMG_IO);
        vm_offset_t core = ml_io_map_unmappable(kGccWrap2CorePage,   0x1000U, VM_WIMG_IO);
        vm_offset_t vote = ml_io_map_unmappable(kGccVotePage,        0x1000U, VM_WIMG_IO);
        vm_offset_t pins = ml_io_map_unmappable(kTlmmGpio48Page,     0x2000U, VM_WIMG_IO);
        if (!br || !core || !vote || !pins) {
            printf("SMBAT215 I2C map failed br=%u core=%u vote=%u pins=%u\n",
                   br != 0, core != 0, vote != 0, pins != 0);
            if (pins) ml_io_unmap(pins, 0x2000U);
            if (vote) ml_io_unmap(vote, 0x1000U);
            if (core) ml_io_unmap(core, 0x1000U);
            if (br)   ml_io_unmap(br,   0x1000U);
            return false;
        }

        const uint32_t voteBefore = mmioRd((void *)vote, kGccWrap2VoteOff);
        if ((voteBefore & kGccWrap2VoteBits) != kGccWrap2VoteBits) {
            mmioWr((void *)vote, kGccWrap2VoteOff, voteBefore | kGccWrap2VoteBits);
        }

        uint32_t ma = 0, sa = 0, s2 = 0, c1 = 0, c2 = 0;
        for (unsigned tries = 0; tries < 200; ++tries) {
            ma = mmioRd((void *)br, kGccWrap2MAhbOff);
            sa = mmioRd((void *)br, kGccWrap2SAhbOff);
            s2 = mmioRd((void *)br, kGccWrap2S2CbcrOff);
            c1 = mmioRd((void *)core, kGccWrap2CoreCbcr);
            c2 = mmioRd((void *)core, kGccWrap2Core2xCbcr);
            const bool maOn = !(ma & kClockOffBit);
            const bool saOn = !(sa & kClockOffBit) || (sa & 2U);
            const bool s2On = !(s2 & kClockOffBit);
            if (maOn && saOn && s2On) break;
            delay(10);
        }
        const uint32_t voteAfter = mmioRd((void *)vote, kGccWrap2VoteOff);
        const uint32_t rcgCmd    = mmioRd((void *)br, kGccWrap2S2CmdOff);
        const uint32_t rcgCfg    = mmioRd((void *)br, kGccWrap2S2CfgOff);
        const bool clkOk = !(ma & kClockOffBit) && (!(sa & kClockOffBit) || (sa & 2U)) &&
                           !(s2 & kClockOffBit) && !(c1 & kClockOffBit) && !(c2 & kClockOffBit);

        uint32_t g48 = mmioRd((void *)pins, 0);
        uint32_t g49 = mmioRd((void *)pins, kTlmmPinStride);
        if ((g48 & kTlmmMuxMask) != kTlmmQup16Ctl) {
            mmioWr((void *)pins, 0, kTlmmQup16Ctl);
        }
        if ((g49 & kTlmmMuxMask) != kTlmmQup16Ctl) {
            mmioWr((void *)pins, kTlmmPinStride, kTlmmQup16Ctl);
        }
        delay(50);
        g48 = mmioRd((void *)pins, 0);
        g49 = mmioRd((void *)pins, kTlmmPinStride);
        const uint32_t io48 = mmioRd((void *)pins, 4);
        const uint32_t io49 = mmioRd((void *)pins, kTlmmPinStride + 4);

        printf("SMBAT215 I2C clk_ok=%u vote=%x->%x ma=%x sa=%x s2=%x core=%x/%x rcg=%x/%x g48=%x/%x g49=%x/%x\n",
               clkOk, voteBefore, voteAfter, ma, sa, s2, c1, c2, rcgCmd, rcgCfg, g48, io48, g49, io49);

        ml_io_unmap(pins, 0x2000U);
        ml_io_unmap(vote, 0x1000U);
        ml_io_unmap(core, 0x1000U);
        ml_io_unmap(br,   0x1000U);

        /* Never touch 0x00888000 MMIO unless all Wrap2 AHB/Core/SE2 clocks are unhalted! */
        if (!clkOk) return false;

        if (!seMap) {
            seMap = ml_io_map_unmappable(kGeniSe16Pa, kGeniWindow, VM_WIMG_IO);
        }
        if (!seMap) {
            printf("SMBAT215 I2C se16 map failed\n");
            return false;
        }
        void *se = (void *)seMap;
        const uint32_t fw   = mmioRd(se, GENI_FW_REVISION);
        const uint32_t st   = mmioRd(se, kGeniStatusReg);
        const uint32_t ifd  = mmioRd(se, GENI_IF_DISABLE);
        const uint32_t gsi  = mmioRd(se, kGeniGsiEnableReg);
        uint32_t clkCfg     = mmioRd(se, GENI_CLK_CFG);
        uint32_t sclCnt     = mmioRd(se, GENI_SCL_COUNTERS);
        const uint32_t proto = (fw >> 8) & 0xffU;

        if (proto != GENI_PROTO_I2C || (ifd & 1U) || gsi) {
            printf("SMBAT215 I2C refused fw=%x proto=%u st=%x ifd=%x gsi=%x clk=%x scl=%x\n",
                   fw, proto, st, ifd, gsi, clkCfg, sclCnt);
            ml_io_unmap(seMap, kGeniWindow);
            seMap = 0;
            return false;
        }
        if (!(clkCfg & 1U) || sclCnt == 0) {
            /* Configure 100 kHz I2C from 19.2 MHz XO per i2c-qcom-geni.c (div=7, th=10, tl=11, tc=26). */
            mmioWr(se, GENI_CLK_CFG, (7U << 4) | 1U);
            mmioWr(se, GENI_SCL_COUNTERS, (10U << 20) | (11U << 10) | 26U);
            clkCfg = mmioRd(se, GENI_CLK_CFG);
            sclCnt = mmioRd(se, GENI_SCL_COUNTERS);
        }

        /* Probe bq27541 (primary) vs bq27411 register layouts cleanly (read-only). */
        uint16_t r06 = 0, r08 = 0, r0a = 0, r10 = 0, r12 = 0, r14 = 0, r2a = 0, r2c = 0;
        const bool ok541 =
            bqReadU16(se, 0x06, &r06) &&
            bqReadU16(se, 0x08, &r08) &&
            bqReadU16(se, 0x0a, &r0a) &&
            bqReadU16(se, 0x10, &r10) &&
            bqReadU16(se, 0x12, &r12) &&
            bqReadU16(se, 0x14, &r14) &&
            bqReadU16(se, 0x2c, &r2c);
        (void)bqReadU16(se, 0x2a, &r2a);

        if (ok541 && r08 >= 2500U && r08 <= 4800U && r2c <= 100U) {
            gaugeKind = 1;
            i2cReady = true;
            printf("SMBAT215 INIT gauge=bq27541@55 fw=%x clk=%x scl=%x temp=%u volt=%u flags=%x rm=%u fcc=%u ai=%d cc=%u soc=%u\n",
                   fw, clkCfg, sclCnt, r06, r08, r0a, r10, r12, static_cast<int16_t>(r14), r2a, r2c);
            return true;
        }

        /* Fallback probe for bq27411 layout (0x02 temp, 0x04 volt, 0x1c soc). */
        uint16_t r02 = 0, r04 = 0, r1c = 0;
        const bool ok411 =
            bqReadU16(se, 0x02, &r02) &&
            bqReadU16(se, 0x04, &r04) &&
            bqReadU16(se, 0x1c, &r1c);
        if (ok411 && r04 >= 2500U && r04 <= 4800U && r1c <= 100U) {
            gaugeKind = 2;
            i2cReady = true;
            printf("SMBAT215 INIT gauge=bq27411@55 fw=%x clk=%x scl=%x temp=%u volt=%u soc=%u\n",
                   fw, clkCfg, sclCnt, r02, r04, r1c);
            return true;
        }

        printf("SMBAT215 INIT gauge=unmatched fw=%x clk=%x scl=%x ok541=%u r08=%u r2c=%u ok411=%u r04=%u r1c=%u\n",
               fw, clkCfg, sclCnt, ok541, r08, r2c, ok411, r04, r1c);
        /* Keep seMap mapped only if protocol matched; retry later if transient. */
        return false;
    }

    void sampleAndPublish() {
        BatterySnapshot s = {};
        if (gBatLock) {
            IOSimpleLockLock(gBatLock);
            s = gBatSnap;
            IOSimpleLockUnlock(gBatLock);
        }
        s.designMah = kDesignCapacityMah;
        s.gaugeReady = i2cReady;
        s.gaugeKind = gaugeKind;

        /* 1. Read PM8150B SPMI charger, USBIN, DCIN, and FG-GEN4 cross-check (read-only, locked). */
        bool spmiGot = false;
        if (spmiReady && kebab_spmi_bus_ready()) {
            kebab_spmi_bus_lock();
            uint8_t st1 = 0, usbinRt = 0, apsd = 0, qc = 0, dcinRt = 0, fgSocByte = 0;
            uint16_t fgVbattRaw = 0, fgIbattRaw = 0;
            if (hasChgr && spmiReadByte(apidChgr, kRegChgrStat1, &st1)) {
                s.chgState = st1 & 0x07U;
                spmiGot = true;
            }
            if (hasUsbin && spmiReadByte(apidUsbin, kRegUsbinRtSts, &usbinRt)) {
                s.usbPresent = (usbinRt & (1U << 4)) != 0;
                if (spmiReadByte(apidUsbin, kRegUsbinApsd, &apsd)) s.apsd = apsd;
                if (spmiReadByte(apidUsbin, kRegUsbinQc, &qc)) s.qcStat = qc;
                spmiGot = true;
            }
            if (hasDcin && spmiReadByte(apidDcin, kRegDcinRtSts, &dcinRt)) {
                s.dcPresent = (dcinRt & (1U << 4)) != 0;
                spmiGot = true;
            }
            if (hasFgSoc && spmiReadByte(apidFgSoc, kRegFgSocMonotonic, &fgSocByte)) {
                s.fgSocRaw = fgSocByte;
            }
            if (hasFgInfo) {
                if (spmiReadPairU16(apidFgInfo, kRegFgVbattLsb, kRegFgVbattLsbCp, &fgVbattRaw)) {
                    s.fgVoltMv = static_cast<uint32_t>(((static_cast<uint64_t>(fgVbattRaw) * 122070ULL) / 1000000ULL));
                }
                if (spmiReadPairU16(apidFgInfo, kRegFgIbattLsb, kRegFgIbattLsbCp, &fgIbattRaw)) {
                    /* FG-GEN4 current is 488.281 uA/count; keep raw signed mA for diagnostic cross-check. */
                    s.fgCurrMa = static_cast<int32_t>((static_cast<int64_t>(static_cast<int16_t>(fgIbattRaw)) * 488281LL) / 1000000LL);
                }
            }
            kebab_spmi_bus_unlock();
        }
        if (spmiGot) s.spmiOk++; else s.spmiErr++;

        /* 2. Read primary external fuel gauge bq27541 / bq27411 over GENI I2C 0x00888000. */
        bool i2cGot = false;
        if (i2cReady && seMap) {
            void *se = (void *)seMap;
            uint16_t tempRaw = 0, voltRaw = 0, flagsRaw = 0, rmRaw = 0, fccRaw = 0, aiRaw = 0, socRaw = 0;
            uint16_t ccRaw = 0, tteRaw = 0xffffU, ttfRaw = 0xffffU;
            if (gaugeKind == 1) {
                const bool ok =
                    bqReadU16(se, 0x06, &tempRaw) &&
                    bqReadU16(se, 0x08, &voltRaw) &&
                    bqReadU16(se, 0x0a, &flagsRaw) &&
                    bqReadU16(se, 0x10, &rmRaw) &&
                    bqReadU16(se, 0x12, &fccRaw) &&
                    bqReadU16(se, 0x14, &aiRaw) &&
                    bqReadU16(se, 0x2c, &socRaw);
                if (ok && voltRaw >= 2500U && voltRaw <= 4800U && socRaw <= 100U) {
                    (void)bqReadU16(se, 0x2a, &ccRaw);
                    (void)bqReadU16(se, 0x16, &tteRaw);
                    (void)bqReadU16(se, 0x18, &ttfRaw);
                    s.present    = true;
                    s.voltageMv  = voltRaw;
                    s.currentMa  = static_cast<int32_t>(static_cast<int16_t>(aiRaw));
                    /* 0.1 K -> centi-C: (raw - 2731) * 10 */
                    const int32_t tempC = (static_cast<int32_t>(tempRaw) - 2731) * 10;
                    s.tempCentiC = (tempC >= -4000 && tempC <= 9000) ? tempC : 2500;
                    s.flags      = flagsRaw;
                    s.rmMah      = rmRaw;
                    s.fccMah     = (fccRaw > 0 && fccRaw <= 10000U) ? fccRaw : kDesignCapacityMah;
                    s.soc        = socRaw;
                    s.cycles     = ccRaw;
                    i2cGot       = true;
                    s.timeRemMin = 0xffff;
                    if (s.currentMa > 0 && ttfRaw != 0xffffU && ttfRaw < 6000U) s.timeRemMin = ttfRaw;
                    else if (s.currentMa < 0 && tteRaw != 0xffffU && tteRaw < 6000U) s.timeRemMin = tteRaw;
                }
            } else if (gaugeKind == 2) {
                const bool ok =
                    bqReadU16(se, 0x02, &tempRaw) &&
                    bqReadU16(se, 0x04, &voltRaw) &&
                    bqReadU16(se, 0x06, &flagsRaw) &&
                    bqReadU16(se, 0x0c, &rmRaw) &&
                    bqReadU16(se, 0x2c, &fccRaw) &&
                    bqReadU16(se, 0x10, &aiRaw) &&
                    bqReadU16(se, 0x1c, &socRaw);
                if (ok && voltRaw >= 2500U && voltRaw <= 4800U && socRaw <= 100U) {
                    s.present    = true;
                    s.voltageMv  = voltRaw;
                    s.currentMa  = static_cast<int32_t>(static_cast<int16_t>(aiRaw));
                    const int32_t tempC = (static_cast<int32_t>(tempRaw) - 2731) * 10;
                    s.tempCentiC = (tempC >= -4000 && tempC <= 9000) ? tempC : 2500;
                    s.flags      = flagsRaw;
                    s.rmMah      = rmRaw;
                    s.fccMah     = (fccRaw > 0 && fccRaw <= 10000U) ? fccRaw : kDesignCapacityMah;
                    s.soc        = socRaw;
                    s.timeRemMin = 0xffff;
                    i2cGot       = true;
                }
            }
        }
        if (i2cGot) s.i2cOk++; else s.i2cErr++;

        /* Fallback to PM8150B FG-GEN4 only if external bq27541 has never responded yet. */
        if (!i2cGot && s.i2cOk == 0 && s.fgVoltMv >= 2500U && s.fgVoltMv <= 4800U) {
            s.present   = true;
            s.voltageMv = s.fgVoltMv;
            s.currentMa = -s.fgCurrMa;
            /* Estimate rough linear SOC if FG monotonic SOC is 0 (external_gauge board). */
            if (s.fgSocRaw > 0 && s.fgSocRaw <= 255U) {
                s.soc = (s.fgSocRaw * 100U + 127U) / 255U;
            } else {
                const int32_t mv = static_cast<int32_t>(s.fgVoltMv);
                const int32_t est = (mv <= 3400) ? 1 : (mv >= 4350) ? 100 : (1 + ((mv - 3400) * 99) / 950);
                s.soc = static_cast<uint32_t>(est);
            }
            s.tempCentiC = 2800;
            s.fccMah     = kDesignCapacityMah;
            s.rmMah      = (kDesignCapacityMah * s.soc) / 100U;
            s.timeRemMin = 0xffff;
        }

        /* 3. Synthesize external connection, charging state, and USB adapter details. */
        s.external = s.usbPresent || s.dcPresent;
        const bool chgrActive = (s.chgState >= 1U && s.chgState <= 4U);
        const bool chgrTerm   = (s.chgState == 5U);
        const bool bqFull     = i2cGot && ((s.flags & (1U << 9)) != 0);
        s.fullyCharged = s.external && (chgrTerm || bqFull || s.soc >= 100U);
        s.charging     = s.external && !s.fullyCharged && (chgrActive || (i2cGot && s.currentMa > 20));

        if (s.external) {
            if (s.dcPresent && !s.usbPresent) {
                s.adapterFamily = 0xe0004004U; /* Wireless / Dedicated */
                s.adapterMv = 5000U; s.adapterMa = 2000U; s.adapterWatts = 10U;
            } else if (s.apsd & ((1U << 6) | (1U << 5))) { /* QC 3.0 / QC 2.0 */
                s.adapterFamily = 0xe000400aU;
                s.adapterMv = (s.qcStat & (1U << 2)) ? 12000U : (s.qcStat & (1U << 1)) ? 9000U : 5000U;
                s.adapterMa = 2000U;
                s.adapterWatts = (s.adapterMv * s.adapterMa) / 1000000U;
            } else if (s.apsd & (1U << 3)) { /* DCP */
                s.adapterFamily = 0xe0004004U;
                s.adapterMv = 5000U; s.adapterMa = 2000U; s.adapterWatts = 10U;
            } else if (s.apsd & (1U << 2)) { /* CDP */
                s.adapterFamily = 0xe0004005U;
                s.adapterMv = 5000U; s.adapterMa = 1500U; s.adapterWatts = 8U;
            } else if (s.apsd & (1U << 0)) { /* SDP (Host USB) */
                s.adapterFamily = 0xe0004000U;
                s.adapterMv = 5000U; s.adapterMa = 500U; s.adapterWatts = 3U;
            } else { /* FLOAT / Unknown USB */
                s.adapterFamily = 0xe0004007U;
                s.adapterMv = 5000U; s.adapterMa = 500U; s.adapterWatts = 3U;
            }
        } else {
            s.adapterFamily = 0U;
            s.adapterMv = 0U;
            s.adapterMa = 0U;
            s.adapterWatts = 0U;
        }

        s.samples++;

        /* 4. Publish live properties into IOPMPowerSource for powerd / SpringBoard / Settings. */
        if (s.present) {
            setBatteryInstalled(true);
            setExternalConnected(s.external);
            setExternalChargeCapable(s.external);
            setFlag("AppleRawExternalConnected", s.external);
            setIsCharging(s.charging);
            setFlag("FullyCharged", s.fullyCharged);
            setAtWarnLevel(!s.external && s.soc <= 10U);
            setAtCriticalLevel(!s.external && s.soc <= 2U);
            setCurrentCapacity(s.soc);
            setMaxCapacity(100U);
            setVoltage(s.voltageMv);
            setAmperage(s.currentMa);
            setNum("InstantAmperage", s.currentMa);
            setNum("Temperature", s.tempCentiC);
            setNum("DesignCapacity", s.designMah);
            if (s.rmMah > 0) setNum("AppleRawCurrentCapacity", s.rmMah);
            if (s.fccMah > 0) {
                setNum("AppleRawMaxCapacity", s.fccMah);
                setNum("NominalChargeCapacity", s.fccMah);
            }
            if (s.cycles > 0) setCycleCount(s.cycles);
            setTimeRemaining(s.timeRemMin);

            OSDictionary *adapter = OSDictionary::withCapacity(5);
            if (adapter) {
                OSNumber *fam = OSNumber::withNumber(s.adapterFamily, 32);
                if (fam) { adapter->setObject(kIOPMPSAdapterDetailsFamilyKey, fam); fam->release(); }
                if (s.external) {
                    OSNumber *w  = OSNumber::withNumber(s.adapterWatts, 32);
                    OSNumber *mv = OSNumber::withNumber(s.adapterMv, 32);
                    OSNumber *ma = OSNumber::withNumber(s.adapterMa, 32);
                    if (w)  { adapter->setObject(kIOPMPSAdapterDetailsWattsKey, w); w->release(); }
                    if (mv) { adapter->setObject(kIOPMPSAdapterDetailsVoltage, mv); mv->release(); }
                    if (ma) { adapter->setObject(kIOPMPSAdapterDetailsAmperageKey, ma); ma->release(); }
                }
                const OSSymbol *akey = OSSymbol::withCString(kIOPMPSAdapterDetailsKey);
                if (akey) setPSProperty(akey, adapter);
                OSSafeReleaseNULL(akey);
                adapter->release();
            }

            if (!published) {
                published = true;
                registerService();
                printf("SMBAT215 PUBLISH soc=%u%% mv=%u ma=%d temp=%d.%02dC usb=%u dc=%u chg=%u(st=%u) full=%u rm=%u/%u cc=%u apsd=%x\n",
                       s.soc, s.voltageMv, s.currentMa,
                       s.tempCentiC / 100, (s.tempCentiC < 0 ? -s.tempCentiC : s.tempCentiC) % 100,
                       s.usbPresent, s.dcPresent, s.charging, s.chgState, s.fullyCharged,
                       s.rmMah, s.fccMah, s.cycles, s.apsd);
            }
            updateStatus();
            s.published = published;
        }

        if (gBatLock) {
            IOSimpleLockLock(gBatLock);
            gBatSnap = s;
            IOSimpleLockUnlock(gBatLock);
        }

        const bool changed = (s.soc != prevSoc) || (s.external != prevExternal) || (s.charging != prevCharging);
        prevSoc = s.soc;
        prevExternal = s.external;
        prevCharging = s.charging;
        ++logTick;
        if (changed || (logTick % 12U) == 0U) {
            printf("SMBAT215 STAT soc=%u%% mv=%u ma=%d temp=%d.%02dC usb=%u dc=%u chg=%u(st=%u) full=%u rm=%u/%u cc=%u apsd=%x fg=%u/%d i2c=%llu/%llu spmi=%llu/%llu\n",
                   s.soc, s.voltageMv, s.currentMa,
                   s.tempCentiC / 100, (s.tempCentiC < 0 ? -s.tempCentiC : s.tempCentiC) % 100,
                   s.usbPresent, s.dcPresent, s.charging, s.chgState, s.fullyCharged,
                   s.rmMah, s.fccMah, s.cycles, s.apsd, s.fgVoltMv, s.fgCurrMa,
                   s.i2cOk, s.i2cErr, s.spmiOk, s.spmiErr);
        }
    }

    static void pollAction(OSObject *owner, IOTimerEventSource *sender) {
        In2020Battery *self = OSDynamicCast(In2020Battery, owner);
        if (!self) return;
        if (!self->spmiReady) (void)self->initSpmi();
        if (!self->i2cReady && self->i2cInitTries < 5U) {
            ++self->i2cInitTries;
            (void)self->initGeniI2c();
        }
        self->sampleAndPublish();
        if (sender) sender->setTimeoutMS(kPollIntervalMs);
    }

public:
    bool startBattery() {
        setName("In2020Battery");
        loop = IOWorkLoop::workLoop();
        pollTimer = IOTimerEventSource::timerEventSource(this, &In2020Battery::pollAction);
        if (!loop || !pollTimer || loop->addEventSource(pollTimer) != kIOReturnSuccess) {
            printf("SMBAT215 workloop setup failed\n");
            return false;
        }
        pollTimer->setTimeoutMS(kFirstPollMs);
        printf("SMBAT215 ARMED first_ms=%u poll_ms=%u\n", kFirstPollMs, kPollIntervalMs);
        return true;
    }
};

OSDefineMetaClassAndStructors(In2020Battery, IOPMPowerSource)

extern "C" void
in2020_battery_power_start(void)
{
    unsigned enabled = 1U;
    PE_parse_boot_argn("in2020-battery", &enabled, sizeof(enabled));
    if (enabled == 0U) return;
    if (__atomic_exchange_n(&gBatStarted, 1U, __ATOMIC_ACQ_REL) != 0U) return;

    if (!gBatLock) gBatLock = IOSimpleLockAlloc();

    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        printf("SMBAT215 preModLoad failed\n");
        return;
    }
    in2020_battery_static_init();
    if (OSMetaClass::postModLoad(handle) != kIOReturnSuccess) {
        printf("SMBAT215 postModLoad failed\n");
        return;
    }

    In2020Battery *bat = OSTypeAlloc(In2020Battery);
    IOService *platform = IOService::getPlatform();
    if (!bat || !platform || !bat->init() || !bat->attach(platform)) {
        printf("SMBAT215 attach failed\n");
        if (bat) bat->release();
        return;
    }
    if (!bat->startBattery()) {
        bat->detach(platform);
        bat->release();
        return;
    }
    bat->release(); /* platform retains attached service */
}

extern "C" void
in2020_battery_status_print(void)
{
    BatterySnapshot s = {};
    if (gBatLock) {
        IOSimpleLockLock(gBatLock);
        s = gBatSnap;
        IOSimpleLockUnlock(gBatLock);
    }
    printf("SMBAT215 STAT soc=%u%% mv=%u ma=%d temp=%d.%02dC usb=%u dc=%u chg=%u(st=%u) full=%u rm=%u/%u cc=%u apsd=%x fg=%u/%d pub=%u kind=%u i2c=%llu/%llu spmi=%llu/%llu\n",
           s.soc, s.voltageMv, s.currentMa,
           s.tempCentiC / 100, (s.tempCentiC < 0 ? -s.tempCentiC : s.tempCentiC) % 100,
           s.usbPresent, s.dcPresent, s.charging, s.chgState, s.fullyCharged,
           s.rmMah, s.fccMah, s.cycles, s.apsd, s.fgVoltMv, s.fgCurrMa,
           s.published, s.gaugeKind, s.i2cOk, s.i2cErr, s.spmiOk, s.spmiErr);
}

extern "C" void
in2020_battery_diag_report(uint32_t round)
{
    if (round == 0U || (round % 4U) == 0U) {
        in2020_battery_status_print();
    }
}
