/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Order 6b (r218): OnePlus 8 Pro (IN2020 / SM8250) ADSP PIL + SMEM/SMP2P/GLINK + Q6APR + Dual NXP TFA9874 Audio.
 * - Dual TFA9874 smart speaker amps on i2c@884000 (QUPv3 Wrap 2 SE 1, 0x34 ch0 rst=GPIO91S, 0x35 ch1 rst=GPIO99N, VDD=smpa4)
 *   plus FSA4480 audio switch at 0x42.
 * - ADSP PIL (pas-id=1, pil_adsp_region 0x91b00000 + 0x2500000, firmware "modem:adsp" read-only from UFS modem_a),
 *   AOSS QMP (0x0c300000), RPMh proxy votes (cx.lvl & mx.lvl on TCS 1), SMEM (0x80900000 + 0x200000, TCSR mutex 3 0x01f43000),
 *   IPCC (0x00408000, SPI 229), SMP2P (443 in / 429 out, pid=2), GLINK ("apr_audio_svc"), and Q6APR (AprCore.h). */
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <libkern/c++/OSMetaClass.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <mach/kmod.h>
#include <sys/errno.h>

extern "C" {
extern kmod_info_t g_kernel_kmod_info;
#include "GeniI2c.h"
#include "QcomMdt.h"
#include "QcomSmem.h"
#include "QcomSmp2p.h"
#include "QcomGlink.h"
#include "QcomQmp.h"
#include "QcomRpmh.h"
#include "QcomScm.h"
#include "AprCore.h"

kern_return_t kernel_thread_start(void (*)(void *, wait_result_t), void *, thread_t *);
int armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *), void *context,
                      uint32_t *readback, uint64_t *router) __attribute__((weak_import));
bool alioth_rpmh_rail_vote(const char *name, uint32_t millivolts) __attribute__((weak_import));
int sheng_fw_open(const char *path, void **handle, uint64_t *size);
int sheng_fw_read(void *handle, uint64_t offset, void *to, size_t length);
void sheng_fw_close(void *handle);
}

namespace {

/* ---- SM8250 / IN2020 exact DTS hardware addresses ---- */
constexpr uint64_t kSmemPa      = 0x80900000ULL, kSmemSize  = 0x200000ULL;
constexpr uint64_t kMutexPa     = 0x01f40000ULL + 3ULL * 0x1000ULL;
constexpr uint64_t kIpccPa      = 0x00408000ULL;
constexpr uint64_t kAossPa      = 0x0c300000ULL;
constexpr uint64_t kRscDrvPa    = 0x18220000ULL, kRscTcs    = 0xd00ULL;
constexpr uint64_t kCmdDbPa     = 0x80860000ULL, kCmdDbSize = 0x20000ULL;
constexpr uint64_t kAdspBasePa  = 0x91b00000ULL, kAdspSize  = 0x2500000ULL;

constexpr uint32_t kPasAdsp       = 1U;
constexpr uint32_t kRemotePid     = 2U;
constexpr uint32_t kItemIn        = 443U;
constexpr uint32_t kItemOut       = 429U;
constexpr uint32_t kItemCrash     = 423U;
constexpr uint32_t kItemGlinkDesc = 478U;
constexpr uint32_t kItemGlinkTx   = 479U;
constexpr uint32_t kItemGlinkRx   = 480U;
constexpr uint32_t kGlinkFifo     = 0x4000U;
constexpr uint32_t kSpiIpcc       = 229U;
constexpr uint32_t kSpiRsc        = 5U;

constexpr uint32_t kSmp2pFatal    = 1U << 0;
constexpr uint32_t kSmp2pReady    = 1U << 1;
constexpr uint32_t kSmp2pHandover = 1U << 2;

constexpr uint32_t kEvSmp2p = 1U;
constexpr uint32_t kEvGlink = 2U;
constexpr uint32_t kEvAop   = 4U;
constexpr uint32_t kEvRsc   = 8U;
constexpr uint32_t kEvKick  = 16U;

/* Q6APR ADSP_CORE (AVCS) opcodes */
constexpr uint32_t kAvcsGetVersions       = 0x00012905U;
constexpr uint32_t kAvcsGetVersionsRsp    = 0x00012906U;
constexpr uint32_t kAvcsGetState          = 0x0001290CU;
constexpr uint32_t kAvcsGetStateRsp       = 0x0001290DU;
constexpr uint32_t kAvcsGetFwkVersion     = 0x0001292CU;
constexpr uint32_t kAvcsGetFwkVersionRsp  = 0x0001292DU;

/* Dual TFA9874 + FSA4480 on QUPv3 Wrap 2 SE 1 (i2c@884000) */
constexpr uint64_t kGccBasePa     = 0x00100000ULL, kGccSize   = 0x00090000ULL;
constexpr uint32_t kGccWrap2Vote  = 0x52010U;
constexpr uint32_t kGccWrap2Ma    = 0x1e004U;
constexpr uint32_t kGccWrap2Sa    = 0x1e008U;
constexpr uint32_t kGccWrap2S1    = 0x1e13cU;
constexpr uint32_t kGccWrap2S1Rcg = 0x1e140U;
constexpr uint32_t kGccWrap2Core  = 0x23270U;
constexpr uint32_t kGccWrap2Core2 = 0x23278U;
constexpr uint32_t kWrap2S1Mask   = (1U << 0) | (1U << 1) | (1U << 2) | (1U << 3) | (1U << 5);
constexpr uint64_t kSe15Pa        = 0x00884000ULL, kSe15Size  = 0x4000ULL;
constexpr uint64_t kTlmmSouthPa   = 0x0f500000ULL;
constexpr uint64_t kTlmmNorthPa   = 0x0f900000ULL;

struct Window {
    IOMemoryMap *map = nullptr;
    volatile uint8_t *va = nullptr;
    bool open(uint64_t pa, size_t bytes, IOOptionBits cache = kIOMapInhibitCache) {
        if (va) return true;
        IODeviceMemory *mem = IODeviceMemory::withRange(pa, bytes);
        if (!mem) return false;
        map = mem->map(kIOMapAnywhere | cache);
        mem->release();
        va = map ? reinterpret_cast<volatile uint8_t *>(map->getVirtualAddress()) : nullptr;
        return va != nullptr;
    }
    void close() {
        if (map) map->release();
        map = nullptr;
        va = nullptr;
    }
    uint32_t r(size_t o) const {
        uint32_t v = *reinterpret_cast<volatile uint32_t *>(va + o);
        __asm__ volatile("dmb oshld" ::: "memory");
        return v;
    }
    void w(size_t o, uint32_t v) {
        *reinterpret_cast<volatile uint32_t *>(va + o) = v;
        __asm__ volatile("dsb sy" ::: "memory");
    }
};

/* ---- TFA9874 / FSA4480 I2C state ---- */
struct TfaState {
    bool probed = false;
    bool clkOk = false;
    bool amp0Ok = false;
    bool amp1Ok = false;
    bool fsaOk = false;
    uint16_t amp0Rev = 0, amp0Sys = 0, amp0Sts = 0, amp0Batt = 0, amp0Temp = 0;
    uint16_t amp1Rev = 0, amp1Sys = 0, amp1Sts = 0, amp1Batt = 0, amp1Temp = 0;
    uint8_t fsaId = 0;
};
TfaState gTfa;
Window gGcc, gSe15, gTlmmS44, gTlmmS45, gTlmmS91, gTlmmN99;

uint32_t tfaMmioRd(void *ctx, uint32_t off) {
    uint32_t v = *reinterpret_cast<volatile uint32_t *>(reinterpret_cast<uintptr_t>(ctx) + off);
    __asm__ volatile("dmb oshld" ::: "memory");
    return v;
}

void tfaPollWr(void *ctx, uint32_t off, uint32_t val) {
    if (off == GENI_SE_IRQ_EN) return; /* poll-only: never route GENI IRQ to GIC */
    *reinterpret_cast<volatile uint32_t *>(reinterpret_cast<uintptr_t>(ctx) + off) = val;
    __asm__ volatile("dsb sy" ::: "memory");
}

bool tfaGeniEnsureIdle(void *se) {
    if (!(tfaMmioRd(se, 0x40U) & ((1U << 0) | (1U << 12)))) return true;
    tfaPollWr(se, GENI_M_CMD_CTRL, GENI_CMD_CTRL_ABORT);
    for (unsigned us = 0; us < 20000; us += 20) {
        if (!(tfaMmioRd(se, 0x40U) & ((1U << 0) | (1U << 12)))) {
            const uint32_t irq = tfaMmioRd(se, GENI_M_IRQ_STATUS);
            if (irq) tfaPollWr(se, GENI_M_IRQ_CLEAR, irq);
            return true;
        }
        IODelay(20);
    }
    return false;
}

int tfaGeniWait(GeniI2c *bus) {
    for (unsigned win = 0; win < 3; ++win) {
        for (unsigned us = 0; us < 15000; us += 20) {
            const int st = geni_i2c_poll(bus);
            if (st != GeniPending) return st;
            IODelay(20);
        }
        geni_i2c_timeout(bus);
    }
    return GeniFailed;
}

bool tfaReadReg16(void *se, uint8_t addr, uint8_t reg, uint16_t *out) {
    if (!tfaGeniEnsureIdle(se)) return false;
    const GeniIo io = { tfaMmioRd, tfaPollWr, se };
    GeniI2c bus;
    uint32_t cfg = 0;
    if (geni_i2c_prepare(&bus, &io, addr, &cfg) != 0) return false;
    if (geni_i2c_start_read_bytes(&bus, &reg, 1, 2) != 0) return false;
    const int st = tfaGeniWait(&bus);
    (void)tfaGeniEnsureIdle(se);
    if (st != GeniDone) return false;
    /* TFA9874 registers are 16-bit big-endian (first byte on wire = MSB). */
    *out = uint16_t(((bus.rx & 0xffU) << 8) | ((bus.rx >> 8) & 0xffU));
    return true;
}

bool i2cReadReg8(void *se, uint8_t addr, uint8_t reg, uint8_t *out) {
    if (!tfaGeniEnsureIdle(se)) return false;
    const GeniIo io = { tfaMmioRd, tfaPollWr, se };
    GeniI2c bus;
    uint32_t cfg = 0;
    if (geni_i2c_prepare(&bus, &io, addr, &cfg) != 0) return false;
    if (geni_i2c_start_read_bytes(&bus, &reg, 1, 1) != 0) return false;
    const int st = tfaGeniWait(&bus);
    (void)tfaGeniEnsureIdle(se);
    if (st != GeniDone) return false;
    *out = uint8_t(bus.rx & 0xffU);
    return true;
}

void probeTfaAmps() {
    if (alioth_rpmh_rail_vote) {
        (void)alioth_rpmh_rail_vote("smpa4", 1800);
        IOSleep(5);
    }
    if (!gGcc.open(kGccBasePa, kGccSize) ||
        !gTlmmS44.open(kTlmmSouthPa + 44ULL * 0x1000ULL, 0x1000) ||
        !gTlmmS45.open(kTlmmSouthPa + 45ULL * 0x1000ULL, 0x1000) ||
        !gTlmmS91.open(kTlmmSouthPa + 91ULL * 0x1000ULL, 0x1000) ||
        !gTlmmN99.open(kTlmmNorthPa + 99ULL * 0x1000ULL, 0x1000)) {
        printf("SMAUDIO218 TFA map failed\n");
        return;
    }

    /* Enable all 5 QUPv3 Wrap 2 SE 1 clocks and verify CLK_OFF clears BEFORE touching 0x00884000! */
    const uint32_t voteBefore = gGcc.r(kGccWrap2Vote);
    gGcc.w(kGccWrap2Vote, voteBefore | kWrap2S1Mask);
    /* Configure SE1 RCG to 19.2 MHz XO (src=0, div=0) and trigger UPDATE if needed. */
    gGcc.w(kGccWrap2S1Rcg + 4U, 0);
    gGcc.w(kGccWrap2S1Rcg, 1U);
    for (unsigned i = 0; i < 100 && (gGcc.r(kGccWrap2S1Rcg) & 1U); ++i) IODelay(10);

    bool clkOk = false;
    uint32_t ma = 0, sa = 0, s1 = 0, c1 = 0, c2 = 0;
    for (unsigned i = 0; i < 200; ++i) {
        ma = gGcc.r(kGccWrap2Ma);
        sa = gGcc.r(kGccWrap2Sa);
        s1 = gGcc.r(kGccWrap2S1);
        c1 = gGcc.r(kGccWrap2Core);
        c2 = gGcc.r(kGccWrap2Core2);
        /* Note: s_ahb (0x11e008) is hardware-gated (0x80000002), matching SMBAT215 & TOUCH41. */
        if (!((ma | s1 | c1 | c2) & (1U << 31))) {
            clkOk = true;
            break;
        }
        IODelay(50);
    }
    const uint32_t voteAfter = gGcc.r(kGccWrap2Vote);
    gTfa.clkOk = clkOk;
    if (!clkOk) {
        printf("SMAUDIO218 TFA clk_ok=0 vote=%x->%x ma=%x sa=%x s1=%x core=%x/%x\n",
               voteBefore, voteAfter, ma, sa, s1, c1, c2);
        return;
    }

    /* Configure GPIO 44 & 45 (SOUTH) to qup15 (func=1), pull-up, 2mA. */
    constexpr uint32_t kI2cPinCfg = (1U << 2) | 3U; /* func=1, pull-up=3, drive=0 (2mA) */
    gTlmmS44.w(0, kI2cPinCfg);
    gTlmmS45.w(0, kI2cPinCfg);

    /* Ensure TFA9874 reset pins (GPIO 91 SOUTH, GPIO 99 NORTH) are released (output LOW). */
    constexpr uint32_t kGpioOutLowCfg = (1U << 9) | 1U; /* OE=1, func=0, pull-down=1 */
    gTlmmS91.w(4, 0);
    gTlmmS91.w(0, kGpioOutLowCfg);
    gTlmmN99.w(4, 0);
    gTlmmN99.w(0, kGpioOutLowCfg);
    IOSleep(5);

    if (!gSe15.open(kSe15Pa, kSe15Size)) {
        printf("SMAUDIO218 TFA SE15 map failed\n");
        return;
    }
    void *se = const_cast<uint8_t *>(gSe15.va);
    const uint32_t fw   = tfaMmioRd(se, GENI_FW_REVISION);
    const uint32_t ifd  = tfaMmioRd(se, GENI_IF_DISABLE);
    const uint32_t gsi  = tfaMmioRd(se, 0xe18U);
    uint32_t clkCfg     = tfaMmioRd(se, GENI_CLK_CFG);
    uint32_t sclCfg     = tfaMmioRd(se, GENI_SCL_COUNTERS);
    const uint32_t proto = (fw >> 8) & 0xffU;
    if (proto != GENI_PROTO_I2C || (ifd & 1U)) {
        printf("SMAUDIO218 TFA refused fw=%x proto=%u ifd=%x gsi=%x clk=%x scl=%x\n",
               fw, proto, ifd, gsi, clkCfg, sclCfg);
        return;
    }
    if (gsi) {
        /* Switch SE15 from GSI DMA mode to FIFO mode for poll-only I2C probe. */
        tfaPollWr(se, 0xe18U, 0U);
    }
    if (!(clkCfg & 1U) || sclCfg == 0) {
        /* Configure 100 kHz I2C from 19.2 MHz XO per i2c-qcom-geni.c (div=7, th=10, tl=11, tc=26). */
        tfaPollWr(se, GENI_CLK_CFG, (7U << 4) | 1U);
        tfaPollWr(se, GENI_SCL_COUNTERS, (10U << 20) | (11U << 10) | 26U);
        clkCfg = tfaMmioRd(se, GENI_CLK_CFG);
        sclCfg = tfaMmioRd(se, GENI_SCL_COUNTERS);
    }

    gTfa.amp0Ok = tfaReadReg16(se, 0x34, 0x03, &gTfa.amp0Rev);
    gTfa.amp1Ok = tfaReadReg16(se, 0x35, 0x03, &gTfa.amp1Rev);
    if (!gTfa.amp0Ok && !gTfa.amp1Ok) {
        /* Try pulsing reset HIGH 2ms -> LOW 5ms in case amps were held in unknown state. */
        gTlmmS91.w(4, 2U); gTlmmN99.w(4, 2U);
        IOSleep(2);
        gTlmmS91.w(4, 0U); gTlmmN99.w(4, 0U);
        IOSleep(5);
        gTfa.amp0Ok = tfaReadReg16(se, 0x34, 0x03, &gTfa.amp0Rev);
        gTfa.amp1Ok = tfaReadReg16(se, 0x35, 0x03, &gTfa.amp1Rev);
    }
    if (gTfa.amp0Ok) {
        (void)tfaReadReg16(se, 0x34, 0x00, &gTfa.amp0Sys);
        (void)tfaReadReg16(se, 0x34, 0x01, &gTfa.amp0Sts);
        (void)tfaReadReg16(se, 0x34, 0x05, &gTfa.amp0Batt);
        (void)tfaReadReg16(se, 0x34, 0x06, &gTfa.amp0Temp);
    }
    if (gTfa.amp1Ok) {
        (void)tfaReadReg16(se, 0x35, 0x00, &gTfa.amp1Sys);
        (void)tfaReadReg16(se, 0x35, 0x01, &gTfa.amp1Sts);
        (void)tfaReadReg16(se, 0x35, 0x05, &gTfa.amp1Batt);
        (void)tfaReadReg16(se, 0x35, 0x06, &gTfa.amp1Temp);
    }
    gTfa.fsaOk = i2cReadReg8(se, 0x42, 0x00, &gTfa.fsaId);
    gTfa.probed = true;

    printf("SMAUDIO218 TFA clk_ok=1 fw=%x clk=%x scl=%x amp0@34=%u(rev=0x%04x sys=0x%04x sts=0x%04x) amp1@35=%u(rev=0x%04x sys=0x%04x sts=0x%04x) fsa4480@42=%u(id=0x%02x)\n",
           fw, clkCfg, sclCfg,
           gTfa.amp0Ok ? 1U : 0U, gTfa.amp0Rev, gTfa.amp0Sys, gTfa.amp0Sts,
           gTfa.amp1Ok ? 1U : 0U, gTfa.amp1Rev, gTfa.amp1Sys, gTfa.amp1Sts,
           gTfa.fsaOk ? 1U : 0U, gTfa.fsaId);
}

/* ---- SM8250 ADSP PIL + SMEM + SMP2P + AOSS QMP + RPMh + GLINK + Q6APR ---- */
enum AdspStage {
    StIdle = 0, StMapped = 1, StSurveyed = 2, StFirmware = 3, StSmp2p = 4,
    StDoorbells = 5, StLoadState = 6, StRails = 7, StLoaded = 8, StStarted = 9,
    StReady = 10, StGlink = 11, StAprUp = 12, StAprVerified = 13,
};

Window gSmemW, gMutexW, gIpccW, gAossW, gRscW;
QcomSmem gSmem;
QcomSmemPartition gPart;
QcomSmp2p gP2p;
QcomQmp gQmp;
QcomGlink gGlink;
QcomRscLayout gRscLayout;
QcomRpmhResource gCxRes, gMxRes;
QcomGlinkChannel *gAprChan = nullptr;
uint8_t *gAprStorage = nullptr;

volatile int32_t gAdspStage = StIdle;
volatile int32_t gAdspErr = 0;
volatile uint32_t gPendingEv = 0;
volatile uint32_t gRscDone = 0;
volatile uint32_t gSmp2pSlave = 0;
volatile uint32_t gSurveyBits = 0;
volatile uint32_t gIpccIrqCount = 0;
volatile uint32_t gAprRxCount = 0;
volatile uint32_t gAprStateVal = 0xffffffffU;
volatile uint32_t gAprSvcCount = 0;
volatile uint32_t gAprFwkVer = 0;
volatile bool gAdspRunning = false;
volatile bool gAdspStarting = false;
volatile bool gHandedOver = false;
volatile bool gGlinkUp = false;
volatile bool gAprChanUp = false;
int gRscTcsIdx = -1;
uint32_t gRscIrqMask = 0;
int gStopEntry = -1;
int64_t gLastScmX0 = 0;
uint64_t gLastScmX1 = 0;
char gCrashReason[80] = {};

void wakeEv(uint32_t bits) {
    __atomic_fetch_or(&gPendingEv, bits, __ATOMIC_RELEASE);
    thread_wakeup((event_t)&gPendingEv);
}

uint32_t waitEv(uint32_t ms) {
    uint32_t bits = __atomic_exchange_n(&gPendingEv, 0, __ATOMIC_ACQ_REL);
    if (bits) return bits;
    assert_wait_timeout((event_t)&gPendingEv, THREAD_UNINT, ms, kMillisecondScale);
    bits = __atomic_exchange_n(&gPendingEv, 0, __ATOMIC_ACQ_REL);
    if (bits) {
        clear_wait(current_thread(), THREAD_AWAKENED);
        return bits;
    }
    thread_block(THREAD_CONTINUE_NULL);
    return __atomic_exchange_n(&gPendingEv, 0, __ATOMIC_ACQ_REL);
}

void ringIpcc(uint32_t client, uint32_t signal) {
    gIpccW.w(QCOM_IPCC_SEND, qcom_ipcc_id(client, signal));
}
void kickAop(void *) { ringIpcc(QCOM_IPCC_CLIENT_AOP, QCOM_IPCC_SIGNAL_GLINK_QMP); }
void kickGlink(void *) { ringIpcc(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_GLINK_QMP); }
void kickSmp2p() { ringIpcc(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_SMP2P); }

void ipccIsr(void *) {
    uint32_t bits = 0;
    for (unsigned n = 0; n < 32; ++n) {
        const uint32_t id = gIpccW.r(QCOM_IPCC_RECV_ID);
        if (id == QCOM_IPCC_NONE) break;
        gIpccW.w(QCOM_IPCC_RECV_CLEAR, id);
        if (id == qcom_ipcc_id(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_SMP2P)) bits |= kEvSmp2p;
        else if (id == qcom_ipcc_id(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_GLINK_QMP)) bits |= kEvGlink;
        else if (id == qcom_ipcc_id(QCOM_IPCC_CLIENT_AOP, QCOM_IPCC_SIGNAL_GLINK_QMP)) bits |= kEvAop;
    }
    __atomic_fetch_add(&gIpccIrqCount, 1U, __ATOMIC_RELAXED);
    if (bits) wakeEv(bits);
}

void rscIsr(void *) {
    const uint32_t st = gRscW.r(kRscTcs + gRscLayout.irq_status) & gRscIrqMask;
    if (!st) return;
    gRscW.w(kRscTcs + gRscLayout.irq_clear, st);
    __atomic_fetch_or(&gRscDone, st, __ATOMIC_RELEASE);
    wakeEv(kEvRsc);
}

bool lockSmem() {
    for (unsigned i = 0; i < 1000; ++i) {
        gMutexW.w(0, 1U);
        if (gMutexW.r(0) == 1U) return true;
        IODelay(10);
    }
    return false;
}
void unlockSmem() { gMutexW.w(0, 0U); }

int allocSmemItem(uint16_t id, uint32_t size) {
    if (!lockSmem()) return -16;
    const int rc = qcom_smem_alloc(&gSmem, &gPart, id, size);
    unlockSmem();
    return rc == QcomSmemExists ? 0 : rc;
}

volatile uint8_t *findSmemItem(uint16_t id, uint32_t *size) {
    uint32_t at = 0, bytes = 0;
    if (qcom_smem_find(&gSmem, &gPart, id, &at, &bytes)) return nullptr;
    if (size) *size = bytes;
    return gSmemW.va + at;
}

void readCrashReason() {
    QcomSmemPartition glob;
    uint32_t at = 0, sz = 0;
    if (qcom_smem_partition(&gSmem, QCOM_SMEM_HOST_GLOBAL, QCOM_SMEM_HOST_GLOBAL, &glob) ||
        qcom_smem_find(&gSmem, &glob, kItemCrash, &at, &sz) || !sz) return;
    size_t n = 0;
    for (; n < sizeof(gCrashReason) - 1 && n < sz; ++n) {
        const char c = char(gSmemW.va[at + n]);
        if (!c) break;
        gCrashReason[n] = (c >= 32 && c < 127) ? c : '.';
    }
    gCrashReason[n] = '\0';
}

bool readCmdDb(uint8_t *dst) {
    Window w;
    if (!w.open(kCmdDbPa, kCmdDbSize)) return false;
    for (size_t i = 0; i < kCmdDbSize; i += 4) {
        const uint32_t v = w.r(i);
        memcpy(dst + i, &v, 4);
    }
    w.close();
    return true;
}

int voteProxyRails(uint32_t cxIdx, uint32_t mxIdx) {
    if (gRscTcsIdx < 0) {
        gRscTcsIdx = 1; /* TCS 1 (disjoint from PCIe0/Wi-Fi TCS 0) */
        gRscIrqMask = 1U << unsigned(gRscTcsIdx);
        gRscW.w(kRscTcs + 0, gRscW.r(kRscTcs + 0) | gRscIrqMask);
    }
    const uint32_t addrs[2] = {gCxRes.address, gMxRes.address};
    const uint32_t vals[2] = {cxIdx, mxIdx};
    QcomRpmhWrite writes[16];
    const unsigned n = qcom_rpmh_active_request(&gRscLayout, unsigned(gRscTcsIdx), addrs, vals, 2, writes, 16);
    if (!n) return -22;
    __atomic_store_n(&gRscDone, 0, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < n; ++i) gRscW.w(kRscTcs + writes[i].offset, writes[i].value);
    uint64_t dl;
    clock_interval_to_deadline(100, kMillisecondScale, &dl);
    while (!(__atomic_load_n(&gRscDone, __ATOMIC_ACQUIRE) & gRscIrqMask) && mach_absolute_time() < dl) {
        if (gRscW.r(kRscTcs + gRscLayout.irq_status) & gRscIrqMask) break;
        IOSleep(2);
    }
    const unsigned m = qcom_rpmh_finish(&gRscLayout, unsigned(gRscTcsIdx), writes, 16);
    for (unsigned i = 0; i < m; ++i) gRscW.w(kRscTcs + writes[i].offset, writes[i].value);
    return 0;
}

struct ScmRes { int64_t x0; uint64_t x1; };
ScmRes callScm(uint32_t cmd, uint32_t arginfo, uint64_t a, uint64_t b, uint64_t c) {
    ScmRes res = {-1, 0};
    for (unsigned busy = 0; busy < 20; ++busy) {
        uint64_t fn = qcom_scm_fn(QCOM_SCM_SVC_PIL, cmd), sess = 0;
        unsigned resumes = 0;
        for (;;) {
            register uint64_t x0 __asm__("x0") = fn, x1 __asm__("x1") = arginfo, x2 __asm__("x2") = a,
                              x3 __asm__("x3") = b, x4 __asm__("x4") = c, x5 __asm__("x5") = 0,
                              x6 __asm__("x6") = sess, x7 __asm__("x7") = 0;
            __asm__ volatile("smc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7)
                             :: "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
            res = {(int64_t)x0, x1};
            if ((int64_t)x0 != QCOM_SCM_INTERRUPTED || ++resumes > 100000) break;
            fn = QCOM_SCM_INTERRUPTED;
            sess = x6;
        }
        if (res.x0 != QCOM_SCM_V2_EBUSY) break;
        IOSleep(30);
    }
    gLastScmX0 = res.x0;
    gLastScmX1 = res.x1;
    return res;
}
bool scmOk(const ScmRes &r) { return r.x0 == 0 && r.x1 == 0; }

void cleanPoc(const void *start, size_t len) {
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    const uintptr_t line = uintptr_t(4) << ((ctr >> 16) & 15);
    for (uintptr_t a = uintptr_t(start) & ~(line - 1); a < uintptr_t(start) + len; a += line) {
        __asm__ volatile("dc civac, %0" :: "r"(a) : "memory");
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

struct FwImage {
    void *file = nullptr;
    uint64_t size = 0;
    QcomMdtImage mdt = {};
    IOBufferMemoryDescriptor *meta = nullptr;
};
FwImage gAdspImg;

int fwReadCb(void *ctx, uint64_t off, void *to, size_t len) { return sheng_fw_read(ctx, off, to, len); }
void releaseFw(FwImage &im) {
    if (im.file) sheng_fw_close(im.file);
    if (im.meta) im.meta->release();
    im.file = nullptr;
    im.meta = nullptr;
}

int openAdspFw(FwImage &im) {
    static const char *const kSources[] = {"modem:adsp", "/private/var/firmware/adsp.mbn"};
    int rc = ENOENT;
    for (const char *src : kSources) {
        rc = sheng_fw_open(src, &im.file, &im.size);
        if (rc == 0) {
            rc = qcom_mdt_parse(&im.mdt, im.size, fwReadCb, im.file);
            if (rc == 0) {
                printf("SMAUDIO218 FW opened src=%s size=%llu segs=%u reloc=%u\n",
                       src, (unsigned long long)im.size, im.mdt.count, im.mdt.relocatable);
                return 0;
            }
            releaseFw(im);
            return 1000 - rc;
        }
    }
    return rc;
}

int authAndLoadAdsp(FwImage &im) {
    const uint64_t metaBytes = qcom_mdt_metadata_size(&im.mdt);
    im.meta = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous,
        metaBytes, 0xfffffffffffff000ULL);
    if (!im.meta || im.meta->prepare() != kIOReturnSuccess) return -12;
    uint8_t *va = static_cast<uint8_t *>(im.meta->getBytesNoCopy());
    if (qcom_mdt_metadata(&im.mdt, fwReadCb, im.file, va, metaBytes)) return -5;
    cleanPoc(va, metaBytes);
    const uint64_t metaPa = im.meta->getPhysicalSegment(0, nullptr, kIOMemoryMapperNone);
    if (!scmOk(callScm(QCOM_SCM_PAS_INIT_IMAGE, qcom_scm_args(2, QCOM_SCM_VAL, QCOM_SCM_RW, 0),
                       kPasAdsp, metaPa, 0))) return -1;
    if (im.mdt.relocatable) {
        if (!scmOk(callScm(QCOM_SCM_PAS_MEM_SETUP, qcom_scm_args(3, 0, 0, 0),
                           kPasAdsp, kAdspBasePa, qcom_mdt_span(&im.mdt)))) return -2;
    }
    Window carve;
    if (!carve.open(kAdspBasePa, kAdspSize, kIOMapWriteCombineCache)) return -13;
    constexpr size_t kChunk = 256 * 1024;
    uint8_t *bounce = static_cast<uint8_t *>(IOMalloc(kChunk));
    int rc = bounce ? 0 : -12;
    for (unsigned i = 0; !rc && i < im.mdt.count; ++i) {
        const QcomMdtSegment &s = im.mdt.segment[i];
        uint64_t at = 0;
        if (!s.load) continue;
        if (qcom_mdt_place(&im.mdt, i, kAdspBasePa, kAdspSize, &at)) { rc = -7; break; }
        uint8_t *to = const_cast<uint8_t *>(carve.va) + at;
        for (uint64_t done = 0; !rc && done < s.file_size;) {
            const size_t n = (s.file_size - done < kChunk) ? size_t(s.file_size - done) : kChunk;
            if (sheng_fw_read(im.file, s.file_offset + done, bounce, n)) { rc = -5; break; }
            memcpy(to + done, bounce, n);
            done += n;
        }
        if (!rc && s.memory_size > s.file_size) {
            bzero(to + s.file_size, size_t(s.memory_size - s.file_size));
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
    if (bounce) IOFree(bounce, kChunk);
    carve.close();
    return rc;
}

/* ---- Q6APR over GLINK "apr_audio_svc" ---- */
uint32_t gAprToken = 1;
constexpr uint32_t kAprQueryOps[3] = {kAvcsGetState, kAvcsGetVersions, kAvcsGetFwkVersion};
volatile uint32_t gAprQueryIdx = 3; /* 0..2 = pending queries to send once remote RX intent arrives */

bool trySendAprQuery(uint32_t opcode) {
    if (!gAprChan || !gAprChan->up) return false;
    AprPacket p = {};
    p.hdr_field = apr_hdr_field(APR_MSG_SEQ_CMD, APR_HDR_WORDS, APR_PKT_VER);
    p.src_svc = APR_SVC_ADSP_CORE;
    p.src_domain = APR_DOMAIN_APPS;
    p.src_port = 0;
    p.dest_svc = APR_SVC_ADSP_CORE;
    p.dest_domain = APR_DOMAIN_ADSP;
    p.dest_port = 0;
    p.token = gAprToken++;
    p.opcode = opcode;
    uint8_t pkt[64] = {};
    const uint32_t n = apr_encode(pkt, sizeof(pkt), &p, nullptr, 0);
    if (!n) return false;
    const int rc = qcom_glink_send(&gGlink, gAprChan, pkt, n);
    if (rc == QcomGlinkOk) {
        printf("SMAUDIO218 APR_TX op=0x%x len=%u rc=0\n", opcode, n);
        return true;
    }
    return false;
}

void pumpAprQueries() {
    while (gAprQueryIdx < 3 && gAprChan && gAprChan->up) {
        if (!trySendAprQuery(kAprQueryOps[gAprQueryIdx])) break;
        gAprQueryIdx = gAprQueryIdx + 1;
    }
}

void onAprState(void *, QcomGlinkChannel *, int up) {
    gAprChanUp = (up != 0);
    printf("SMAUDIO218 GLINK_CH apr_audio_svc up=%d\n", up);
    if (up) {
        gAdspStage = StAprUp;
        gAprQueryIdx = 0;
        wakeEv(kEvKick);
    }
}

void onAprRx(void *, QcomGlinkChannel *, const uint8_t *data, uint32_t len) {
    __atomic_fetch_add(&gAprRxCount, 1U, __ATOMIC_RELAXED);
    AprPacket p = {};
    const uint8_t *payload = nullptr;
    uint32_t plen = 0;
    const int rc = apr_decode(data, len, &p, &payload, &plen);
    if (rc != AprOk) {
        printf("SMAUDIO218 APR_RX bad rc=%d len=%u\n", rc, len);
        return;
    }
    if (p.opcode == kAvcsGetStateRsp && plen >= 4) {
        gAprStateVal = apr_get32(payload);
        gAdspStage = StAprVerified;
        printf("SMAUDIO218 APR_STATE adsp_state=0x%x\n", gAprStateVal);
    } else if (p.opcode == kAvcsGetVersionsRsp && plen >= 4) {
        const uint32_t cnt = apr_get32(payload);
        gAprSvcCount = cnt;
        gAdspStage = StAprVerified;
        printf("SMAUDIO218 APR_VERSIONS num_services=%u plen=%u\n", cnt, plen);
    } else if (p.opcode == kAvcsGetFwkVersionRsp && plen >= 8) {
        gAprFwkVer = apr_get32(payload + 4);
        printf("SMAUDIO218 APR_FWK build=0x%x ver=0x%x\n", apr_get32(payload), gAprFwkVer);
    } else {
        uint32_t cmd = 0, st = 0;
        if (apr_basic_result(p.opcode, payload, plen, &cmd, &st) == 0) {
            printf("SMAUDIO218 APR_BASIC cmd=0x%x status=0x%x\n", cmd, st);
        } else {
            printf("SMAUDIO218 APR_RX op=0x%x src=%u/%u plen=%u\n", p.opcode, p.src_domain, p.src_svc, plen);
        }
    }
}

void serviceSmp2p() {
    if (!gP2p.in) {
        if (volatile uint8_t *in = findSmemItem(kItemIn, nullptr)) {
            gP2p.in = reinterpret_cast<volatile uint32_t *>(in);
        } else return;
    }
    uint32_t val = 0, chg = 0;
    if (qcom_smp2p_service(&gP2p, "slave-kernel", &val, &chg)) kickSmp2p();
    gSmp2pSlave = val;
    if (chg & val & kSmp2pFatal) readCrashReason();
    if ((val & kSmp2pHandover) && !gHandedOver) {
        gHandedOver = true;
        (void)voteProxyRails(0, 0);
        printf("SMAUDIO218 SMP2P handover=1 (dropped proxy votes)\n");
    }
}

void serviceGlink() {
    if (!gGlinkUp) return;
    if (!gGlink.rx.data) {
        uint32_t sz = 0;
        if (volatile uint8_t *rx = findSmemItem(kItemGlinkRx, &sz)) {
            qcom_glink_set_rx(&gGlink, rx, sz);
        }
    }
    qcom_glink_poll(&gGlink);
    pumpAprQueries();
    if (gGlink.version_agreed && gAdspStage >= StReady && gAdspStage < StGlink) {
        gAdspStage = StGlink;
        printf("SMAUDIO218 GLINK version_agreed=1\n");
    }
}

void serviceAll(uint32_t bits) {
    if (bits & kEvAop) (void)qcom_qmp_step(&gQmp);
    if (bits & (kEvSmp2p | kEvGlink)) serviceSmp2p();
    if (bits & (kEvGlink | kEvKick)) serviceGlink();
}

template <typename Pred>
bool waitUntil(uint32_t ms, Pred done) {
    uint64_t dl;
    clock_interval_to_deadline(ms, kMillisecondScale, &dl);
    while (!done()) {
        const uint64_t now = mach_absolute_time();
        if (now >= dl) return done();
        uint64_t leftNs = 0;
        absolutetime_to_nanoseconds(dl - now, &leftNs);
        uint32_t waitMs = uint32_t(leftNs / 1000000ULL) + 1U;
        if (waitMs > 50) waitMs = 50;
        serviceAll(waitEv(waitMs));
    }
    return true;
}

bool mapAndSurvey() {
    if (!gSmemW.open(kSmemPa, kSmemSize) ||
        !gMutexW.open(kMutexPa, 0x1000) ||
        !gIpccW.open(kIpccPa, 0x1000) ||
        !gAossW.open(kAossPa, 0x1000) ||
        !gRscW.open(kRscDrvPa, 0x10000)) {
        gAdspErr = -12;
        gAdspStage = -StMapped;
        return false;
    }
    gSmem = {gSmemW.va, uint32_t(kSmemSize)};
    gRscLayout = qcom_rsc_layout(gRscW.r(0));
    gAdspStage = StMapped;

    uint32_t bits = 0;
    if (!qcom_smem_partition(&gSmem, QCOM_SMEM_HOST_APPS, kRemotePid, &gPart)) {
        bits |= 1U << 8;
        const uint16_t ids[5] = {kItemIn, kItemOut, kItemGlinkDesc, kItemGlinkTx, kItemGlinkRx};
        for (unsigned i = 0; i < 5; ++i) {
            if (findSmemItem(ids[i], nullptr)) bits |= 1U << i;
        }
    }
    QcomSmemPartition glob;
    if (!qcom_smem_partition(&gSmem, QCOM_SMEM_HOST_GLOBAL, QCOM_SMEM_HOST_GLOBAL, &glob)) bits |= 1U << 9;
    gSurveyBits = bits;
    gAdspStage = StSurveyed;
    printf("SMAUDIO218 SURVEY smem_bits=0x%x rsc_id=0x%x aoss_magic=0x%x\n",
           bits, gRscW.r(0), gAossW.r(0));
    return true;
}

void adspWorker(void *arg, wait_result_t) {
    const bool doStart = (arg != nullptr);
    if (!gTfa.probed) probeTfaAmps();
    if (!mapAndSurvey() || !doStart) {
        gAdspStarting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }

    int rc = openAdspFw(gAdspImg);
    if (rc != 0) {
        gAdspErr = rc; gAdspStage = -StFirmware;
        printf("SMAUDIO218 FAIL stage=fw rc=%d\n", rc);
        gAdspStarting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    gAdspStage = StFirmware;

    rc = allocSmemItem(kItemOut, QCOM_SMP2P_ITEM_BYTES);
    if (rc != 0) {
        gAdspErr = rc; gAdspStage = -StSmp2p; releaseFw(gAdspImg);
        printf("SMAUDIO218 FAIL stage=smp2p rc=%d\n", rc);
        gAdspStarting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    qcom_smp2p_init_out(&gP2p, reinterpret_cast<volatile uint32_t *>(findSmemItem(kItemOut, nullptr)), 0, kRemotePid);
    gStopEntry = qcom_smp2p_add_entry(&gP2p, "master-kernel");
    gAdspStage = StSmp2p;

    if (!armcpu_spi_attach ||
        armcpu_spi_attach(32 + kSpiIpcc, false, ipccIsr, nullptr, nullptr, nullptr) != 0) {
        gAdspErr = -6; gAdspStage = -StDoorbells; releaseFw(gAdspImg);
        printf("SMAUDIO218 FAIL stage=ipcc_irq\n");
        gAdspStarting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    (void)armcpu_spi_attach(32 + kSpiRsc, false, rscIsr, nullptr, nullptr, nullptr);
    const uint32_t en[3] = {
        qcom_ipcc_id(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_SMP2P),
        qcom_ipcc_id(QCOM_IPCC_CLIENT_LPASS, QCOM_IPCC_SIGNAL_GLINK_QMP),
        qcom_ipcc_id(QCOM_IPCC_CLIENT_AOP, QCOM_IPCC_SIGNAL_GLINK_QMP),
    };
    for (uint32_t id : en) gIpccW.w(QCOM_IPCC_RECV_ENABLE, id);
    kickSmp2p();
    gAdspStage = StDoorbells;

    /* AOSS QMP load_state adsp=on */
    qcom_qmp_init(&gQmp, reinterpret_cast<volatile uint32_t *>(gAossW.va), 0x400, kickAop, nullptr);
    for (int p = 0; p < 4 && qcom_qmp_step(&gQmp) > 0 && gQmp.state != QcomQmpOpen; ++p) {
        (void)waitUntil(1000, [] { return qcom_qmp_step(&gQmp) == QcomQmpOpen || gQmp.state < 0; });
    }
    if (gQmp.state == QcomQmpOpen) {
        qcom_qmp_send(&gQmp, "{class: image, res: load_state, name: adsp, val: on}");
        if (!waitUntil(1000, [] { return qcom_qmp_step(&gQmp) == QcomQmpOpen; })) {
            qcom_qmp_abandon(&gQmp);
            printf("SMAUDIO218 QMP load_state timeout (continuing)\n");
        }
    } else {
        printf("SMAUDIO218 QMP state=%d (continuing)\n", gQmp.state);
    }
    gAdspStage = StLoadState;

    /* Proxy power domain votes cx.lvl & mx.lvl */
    uint8_t *db = static_cast<uint8_t *>(IOMalloc(kCmdDbSize));
    uint32_t cxIdx = 0, mxIdx = 0;
    bool voted = false;
    if (db && readCmdDb(db) &&
        qcom_cmd_db_find(db, kCmdDbSize, "cx.lvl", &gCxRes) == 0 &&
        qcom_cmd_db_find(db, kCmdDbSize, "mx.lvl", &gMxRes) == 0 &&
        qcom_rpmh_level_index(&gCxRes, 0x180U, &cxIdx) == 0 &&
        qcom_rpmh_level_index(&gMxRes, 0x180U, &mxIdx) == 0) {
        voted = (voteProxyRails(cxIdx, mxIdx) == 0);
        printf("SMAUDIO218 PROXY_VOTE cx=0x%x(idx=%u) mx=0x%x(idx=%u) ok=%u\n",
               gCxRes.address, cxIdx, gMxRes.address, mxIdx, voted ? 1U : 0U);
    }
    if (db) IOFree(db, kCmdDbSize);
    gAdspStage = StRails;

    /* Authenticate & load ADSP segments via PIL PAS ID 1 */
    rc = authAndLoadAdsp(gAdspImg);
    if (rc != 0) {
        gAdspErr = rc; gAdspStage = -StLoaded;
        if (voted) (void)voteProxyRails(0, 0);
        releaseFw(gAdspImg);
        printf("SMAUDIO218 FAIL stage=load rc=%d scm=0x%llx/0x%llx\n",
               rc, (unsigned long long)gLastScmX0, (unsigned long long)gLastScmX1);
        gAdspStarting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    gAdspStage = StLoaded;

    if (!scmOk(callScm(QCOM_SCM_PAS_AUTH_AND_RESET, qcom_scm_args(1, 0, 0, 0), kPasAdsp, 0, 0))) {
        gAdspErr = -3; gAdspStage = -StStarted;
        if (voted) (void)voteProxyRails(0, 0);
        releaseFw(gAdspImg);
        printf("SMAUDIO218 FAIL stage=auth_reset scm=0x%llx/0x%llx\n",
               (unsigned long long)gLastScmX0, (unsigned long long)gLastScmX1);
        gAdspStarting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    gAdspStage = StStarted;
    printf("SMAUDIO218 PIL_STARTED pas=1 waiting for SMP2P ready...\n");

    const bool ready = waitUntil(5000, [] { return (gSmp2pSlave & (kSmp2pReady | kSmp2pFatal)) != 0; });
    releaseFw(gAdspImg);
    if (!ready || (gSmp2pSlave & kSmp2pFatal)) {
        readCrashReason();
        gAdspErr = ready ? -5 : -60;
        gAdspStage = -StReady;
        (void)callScm(QCOM_SCM_PAS_SHUTDOWN, qcom_scm_args(1, 0, 0, 0), kPasAdsp, 0, 0);
        if (voted && !gHandedOver) (void)voteProxyRails(0, 0);
        printf("SMAUDIO218 FAIL stage=ready slave=0x%x crash=\"%s\"\n", gSmp2pSlave, gCrashReason);
        gAdspStarting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    gAdspStage = StReady;
    printf("SMAUDIO218 ADSP_READY slave=0x%x!\n", gSmp2pSlave);

    /* Bring up GLINK and open "apr_audio_svc" */
    rc = allocSmemItem(kItemGlinkDesc, 32);
    if (!rc) rc = allocSmemItem(kItemGlinkTx, kGlinkFifo);
    uint32_t txSz = 0;
    volatile uint8_t *desc = findSmemItem(kItemGlinkDesc, nullptr);
    volatile uint8_t *txf = findSmemItem(kItemGlinkTx, &txSz);
    if (rc || !desc || !txf) {
        gAdspErr = rc ? rc : -2; gAdspStage = -StGlink;
        gAdspStarting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    volatile uint32_t *dw = reinterpret_cast<volatile uint32_t *>(desc);
    const QcomGlinkFifo tx = {&dw[1], &dw[0], txf, txSz};
    const QcomGlinkFifo rx = {&dw[3], &dw[2], nullptr, 0};
    qcom_glink_init(&gGlink, tx, rx, kickGlink, nullptr);
    gGlinkUp = true;

    gAprStorage = static_cast<uint8_t *>(IOMalloc(512U * 8U));
    const QcomGlinkClient aprClient = {onAprState, onAprRx};
    gAprChan = qcom_glink_channel(&gGlink, "apr_audio_svc", 512U, 8U, gAprStorage, &aprClient, nullptr, 1);
    gAdspRunning = true;
    gAdspStarting = false;

    for (;;) {
        serviceAll(waitEv(250) | kEvGlink);
    }
}

} // namespace

/* ---- Native IOService registration (stripped __mod_init_func) ---- */
class In2020Audio : public IOService {
    OSDeclareDefaultStructors(In2020Audio)
public:
    bool startAudioService() {
        setProperty("IOClass", "In2020Audio");
        setProperty("AudioCodec", "TFA9874x2+ADSP-Q6APR");
        registerService();
        return true;
    }
};
OSDefineMetaClassAndStructors(In2020Audio, IOService)

extern "C" void in2020_audio_static_init(void) __asm__("__GLOBAL__sub_I_IN2020AdspAudio.cpp");

extern "C" void in2020_audio_init(void) {
    static bool registered = false;
    if (!registered) {
        void *h = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
        if (h) {
            in2020_audio_static_init();
            if (OSMetaClass::postModLoad(h) == kIOReturnSuccess) {
                In2020Audio *svc = OSTypeAlloc(In2020Audio);
                IOService *plat = IOService::getPlatform();
                if (svc && plat && svc->init() && svc->attach(plat)) {
                    svc->startAudioService();
                    svc->release();
                } else if (svc) {
                    svc->release();
                }
                registered = true;
            }
        }
    }
    uint32_t mode = 0;
    PE_parse_boot_argn("in2020-audio", &mode, sizeof(mode));
    printf("SMAUDIO218 ARMED boot_mode=%u reg=%u (CDC: audio.probe, audio.start, audio.status, audio.tfa)\n",
           mode, registered ? 1U : 0U);
    if (mode >= 1U) {
        thread_t t = THREAD_NULL;
        void *arg = (mode == 1U) ? reinterpret_cast<void *>(1) : nullptr;
        if (kernel_thread_start(adspWorker, arg, &t) == KERN_SUCCESS) thread_deallocate(t);
    }
}

extern "C" void in2020_audio_cdc_probe(void) {
    printf("SMAUDIO218 CDC audio.probe requested\n");
    thread_t t = THREAD_NULL;
    if (kernel_thread_start(adspWorker, nullptr, &t) == KERN_SUCCESS) thread_deallocate(t);
}

extern "C" void in2020_audio_cdc_start(void) {
    if (gAdspRunning || gAdspStarting) {
        printf("SMAUDIO218 CDC audio.start already active (stage=%d)\n", gAdspStage);
        return;
    }
    gAdspStarting = true;
    printf("SMAUDIO218 CDC audio.start requested\n");
    thread_t t = THREAD_NULL;
    if (kernel_thread_start(adspWorker, reinterpret_cast<void *>(1), &t) == KERN_SUCCESS) {
        thread_deallocate(t);
    } else {
        gAdspStarting = false;
    }
}

extern "C" void in2020_audio_cdc_tfa(void) {
    probeTfaAmps();
}

extern "C" void in2020_audio_cdc_status(void) {
    printf("SMAUDIO218 STAT stage=%d err=%d survey=0x%x slave=0x%x irq=%u glink=%u/%u/%u apr_up=%u apr_rx=%u state=0x%x svcs=%u fwk=0x%x tfa0=%u(0x%04x) tfa1=%u(0x%04x) fsa=%u(0x%02x) crash=\"%s\"\n",
           gAdspStage, gAdspErr, gSurveyBits, gSmp2pSlave, gIpccIrqCount,
           gGlink.version_agreed ? 1U : 0U, gGlink.tx_messages, gGlink.rx_messages,
           gAprChanUp ? 1U : 0U, gAprRxCount, gAprStateVal, gAprSvcCount, gAprFwkVer,
           gTfa.amp0Ok ? 1U : 0U, gTfa.amp0Rev,
           gTfa.amp1Ok ? 1U : 0U, gTfa.amp1Rev,
           gTfa.fsaOk ? 1U : 0U, gTfa.fsaId, gCrashReason);
}

extern "C" void in2020_audio_diag_report(uint32_t round) {
    if ((gAdspStage != StIdle || gTfa.probed) && (round % 4U) == 0U) {
        in2020_audio_cdc_status();
    }
}
