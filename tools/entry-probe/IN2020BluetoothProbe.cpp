/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* OnePlus 8 Pro (IN2020 / SM8250 kona) QCA6390 Bluetooth Board Adapter for UniXNU/QcaBluetooth.
 * Hardware parameters verified against factory-instantnoodlep.dts & ColorOS 4.19.325:
 *   - Controller: QCA6390 (qca,qca6390) on QUPv3_0 SE6 UART @ 0x00998000 (wrapper @ 0x009c0000)
 *   - Apps SMMU: 0x15000000, SID 0x5a3 (pass-through bypass bank shared with UFS/Wi-Fi)
 *   - Interrupts: UART6 GIC SPI 607 -> INTID 639; TLMM summary wake GIC SPI 208 -> INTID 240
 *   - TLMM NORTH tile (0x0f900000): GPIO 16=CTS, 17=RTS, 18=TX, 19=RX/Wake (qup6 func 1),
 *     GPIO 21=BT_EN (output), GPIO 124=SW_CTRL (input)
 *   - GCC (0x00100000): GPLL0 vote 0x52018 BIT(0), QUP0 wrap_0_m_ahb BIT(6)/0x17004,
 *     wrap_0_s_ahb BIT(7)/0x17008, wrap0_core BIT(8)/0x23000, wrap0_core_2x BIT(9)/0x23008,
 *     wrap0_s6 BIT(16)/0x1772c (vote reg 0x52008), RCG2 cmd_rcgr=0x17730 (supports both DFS and direct MND)
 *   - Power rails: shared QCA6390 rails voted by Wi-Fi (smpa6/smpf2/smpa4/smpa5/smpc8/ldoc5) +
 *     ldoa16 (3024 mV, pm8150_l16 vdd-asd antenna switch)
 *   - Firmware: strictly read-only from UFS LUN 4 bluetooth_a (htbtfw20.tlv / htnv20.bin) with modem_a fallback.
 */
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSData.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <stdarg.h>
#include <string.h>
#include "qbt.h"
#include "qbt_geni.h"
#include "qbt_transport.h"
#include "SmmuBypass.h"

extern "C" {
kern_return_t kernel_thread_start(void (*)(void *, wait_result_t), void *, thread_t *);
void thread_deallocate(thread_t);
void thread_set_thread_name(thread_t, const char *);
thread_t current_thread(void);
size_t qcom_usb_debug_write(const void *, size_t) __attribute__((weak_import));
int armcpu_spi_attach(uint32_t, bool, void (*)(void *), void *, uint32_t *, uint64_t *) __attribute__((weak_import));
int armcpu_spi_share(uint32_t, void (*)(void *), void *) __attribute__((weak_import));
int armcpu_spi_mask(uint32_t, bool) __attribute__((weak_import));
bool alioth_rpmh_rail_vote(const char *name, uint32_t millivolts);
int in2020_wifi_board_ready(void) __attribute__((weak_import));
int in2020_bt_read_file(const char *name, uint8_t **out_data, size_t *out_size);
void in2020_bt_free_file(uint8_t *data, size_t size);
extern volatile uint32_t qbt_transport_activity[4];
}

namespace {

constexpr uint64_t kGccPa       = 0x00100000ULL;
constexpr size_t   kGccBytes    = 0x00080000U;
constexpr uint64_t kUartPa      = 0x00998000ULL;
constexpr size_t   kUartBytes   = 0x00004000U;
constexpr uint64_t kWrapperPa   = 0x009c0000ULL;
constexpr size_t   kWrapperBytes= 0x00002000U;
constexpr uint64_t kTlmmNorthPa = 0x0f900000ULL;
constexpr size_t   kTlmmBytes   = 0x00090000U; /* covers NORTH GPIOs 0..143 (incl. 16..19, 21, 124) */
constexpr uint64_t kSmmuPa      = 0x15000000ULL;
constexpr size_t   kSmmuBytes   = 0x000d0000U;

constexpr uint16_t kQup0Sid     = 0x05a3U;
constexpr uint32_t kUartIntId   = 639U; /* GIC SPI 0x25f (607) + 32 */
constexpr uint32_t kTlmmIntId   = 240U; /* GIC SPI 0xd0  (208) + 32 */

constexpr unsigned kPinCts      = 16U;
constexpr unsigned kPinRts      = 17U;
constexpr unsigned kPinTx       = 18U;
constexpr unsigned kPinRx       = 19U;
constexpr unsigned kPinBtEn     = 21U;
constexpr unsigned kPinSwCtrl   = 124U;

/* TLMM GPIO_CFG bits: [1:0]=pull (0=none,1=down,2=keeper,3=up), [5:2]=func (1=qup6), [8:6]=drv (0=2mA), [9]=oe */
constexpr uint32_t kBtEnCfg     = (1U << 9) | 1U; /* output, 2mA, pull-down (matches bt_en_sleep DTS) */
constexpr uint32_t kTargetBaud  = 3000000U;       /* exact 48 MHz / 16 in SM8250 ftbl_gcc_qupv3_wrap0_s2_clk_src (VDD_MIN) */
constexpr uint32_t kDmaBytes    = 32768U;

/* SM8250 GCC offsets (gcc-kona.c) */
constexpr uint32_t kGccGpll0Mode   = 0x00000U;
constexpr uint32_t kGccGpll0Vote   = 0x52018U; /* BIT(0) = GPLL0 */
constexpr uint32_t kGccQup0Vote    = 0x52008U; /* BIT(6)=m_ahb, BIT(7)=s_ahb, BIT(8)=core, BIT(9)=core_2x, BIT(16)=s6 */
constexpr uint32_t kGccMAhbCbcr    = 0x17004U;
constexpr uint32_t kGccSAhbCbcr    = 0x17008U;
constexpr uint32_t kGccCoreCbcr    = 0x23000U;
constexpr uint32_t kGccCore2xCbcr  = 0x23008U;
constexpr uint32_t kGccS6Cbcr      = 0x1772cU;
constexpr uint32_t kGccS6CmdRcgr   = 0x17730U;
constexpr uint32_t kRcgCfgOff      = 0x04U;
constexpr uint32_t kRcgMOff        = 0x08U;
constexpr uint32_t kRcgNOff        = 0x0cU;
constexpr uint32_t kRcgDOff        = 0x10U;
constexpr uint32_t kRcgDfsCmdOff   = 0x14U;
constexpr uint32_t kRcgPerfDfsr0   = 0x1cU;
constexpr uint32_t kRcgPerfMDfsr0  = 0x5cU;
constexpr uint32_t kRcgPerfNDfsr0  = 0x9cU;

struct Region {
    IOMemoryMap *map;
    volatile uint32_t *va;
};

struct BluetoothState {
    Region gcc, uart, wrapper, tlmm, smmu;
    IOService *radio;
    IOBufferMemoryDescriptor *dma;
    struct smmu_plan domain;
    uint64_t dma_address;
    struct qbt_geni geni;
    struct qbt *core;
    uint64_t rx_sequence;
    uint32_t pending, rx_wake, power_request, started;
    uint32_t hw_ver, fw_rev, dfs_enabled, dfs_clk_sel;
    uint32_t dfs_rates[8];
    uint32_t stage, baud;
    uint32_t loop_len, loop_sent, loop_match;
    uint64_t loop_first;
    uint32_t sw_ctrl_off, sw_ctrl_on;
    int32_t  last_err;
    uint32_t bt_state; /* 0=off, 1=booting, 2=ready, 3=error */
    uint8_t  address[6];
    char     last_fw_req[64];
    char     fw_label[64];
    bool     resources, powered, gated, clocked, serial_irq, wake_irq, service, loopback;
    uint8_t  loop_rx[16];
    uint64_t wake_irqs, wake_spurious;
};

/* Zero-initialized POD static -> zero __DATA,__mod_init_func entries! */
BluetoothState bt;

void btLog(const char *fmt, ...) {
    char buf[240];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (qcom_usb_debug_write) {
        char out[264];
        const int n = snprintf(out, sizeof(out), "SMBT317 %s\n", buf);
        if (n > 0) qcom_usb_debug_write(out, (size_t)n < sizeof(out) ? (size_t)n : sizeof(out) - 1);
    } else {
        printf("SMBT317 %s\n", buf);
    }
}

bool mapRegion(Region &r, uint64_t base, size_t bytes) {
    if (r.va) return true;
    IODeviceMemory *mem = IODeviceMemory::withRange(base, bytes);
    r.map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
    if (mem) mem->release();
    r.va = r.map ? reinterpret_cast<volatile uint32_t *>(r.map->getVirtualAddress()) : nullptr;
    return r.va != nullptr;
}

inline void barrier() { __asm__ volatile("dsb sy" ::: "memory"); }

uint64_t nowNs(void *) {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns;
}

void wakeWorker(void *) {
    __atomic_store_n(&bt.pending, 1U, __ATOMIC_RELEASE);
    thread_wakeup((event_t)&bt.pending);
}

void waitUntil(void *, uint64_t deadline) {
    if (__atomic_exchange_n(&bt.pending, 0U, __ATOMIC_ACQ_REL)) return;
    if (deadline == UINT64_MAX) {
        assert_wait((event_t)&bt.pending, THREAD_UNINT);
    } else {
        uint64_t abs = 0;
        nanoseconds_to_absolutetime(deadline, &abs);
        assert_wait_deadline((event_t)&bt.pending, THREAD_UNINT, abs);
    }
    if (__atomic_exchange_n(&bt.pending, 0U, __ATOMIC_ACQ_REL)) {
        clear_wait(current_thread(), THREAD_AWAKENED);
    } else {
        thread_block(THREAD_CONTINUE_NULL);
    }
}

uint32_t grd(uint32_t reg) { return bt.gcc.va[reg / 4]; }
void gwr(uint32_t reg, uint32_t val) { bt.gcc.va[reg / 4] = val; barrier(); }

uint32_t urd(void *, uint32_t reg) {
    if (reg == 0x2004U && bt.hw_ver < 0x30000000U) return 0U;
    return bt.uart.va[reg / 4];
}

void uwr(void *, uint32_t reg, uint32_t val) {
    /* On SM8250 (QUPv3 2.5.x), GENI_DMA_IF_EN (0x2004) does not exist (QUPv3 3.x+). */
    if (reg == 0x2004U && bt.hw_ver < 0x30000000U) return;
    /* When DFS is active on gcc_qupv3_wrap0_s6_clk_src, qbt_geni_set_rate writes G_CLK_SEL=0;
     * transparently steer G_CLK_SEL to the chosen DFS perf level index! */
    if (reg == 0x7cU && bt.dfs_enabled) val = bt.dfs_clk_sel;
    bt.uart.va[reg / 4] = val;
    barrier();
}

void dmaBarrier(void *) { barrier(); }

void dmaSync(void *, const struct qbt_dma_buffer *buffer, size_t bytes, bool device, bool tx) {
    if (bytes && (device || !tx)) {
        uint64_t ctr = 0;
        __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
        const size_t line = 4U << ((ctr >> 16) & 15U);
        uintptr_t at = reinterpret_cast<uintptr_t>(buffer->bytes) & ~(line - 1U);
        const uintptr_t end = reinterpret_cast<uintptr_t>(buffer->bytes) + bytes;
        for (; at < end; at += line) {
            if (tx) __asm__ volatile("dc cvac, %0" :: "r"(at) : "memory");
            else if (device) __asm__ volatile("dc civac, %0" :: "r"(at) : "memory");
            else __asm__ volatile("dc ivac, %0" :: "r"(at) : "memory");
        }
    }
    barrier();
}

uint32_t srd(void *, uint32_t reg) { return bt.smmu.va[reg / 4]; }
void swr(void *, uint32_t reg, uint32_t val) { bt.smmu.va[reg / 4] = val; barrier(); }

void irqMask(void *, bool masked) {
    if (bt.serial_irq && armcpu_spi_mask) (void)armcpu_spi_mask(kUartIntId, masked);
}

void serialIrq(void *) { qbt_geni_irq(&bt.geni); }

void pin(unsigned gpio, uint32_t cfg, int output = -1) {
    volatile uint32_t *base = bt.tlmm.va + (gpio * 4096U) / 4U;
    if (output >= 0) base[1] = output ? 2U : 0U;
    base[0] = cfg;
    barrier();
}

uint32_t pinIn(unsigned gpio) {
    return bt.tlmm.va[(gpio * 4096U + 4U) / 4U] & 1U;
}

uint32_t linePins() {
    static const uint8_t kPins[6] = {kPinCts, kPinRts, kPinTx, kPinRx, kPinBtEn, kPinSwCtrl};
    uint32_t bits = 0;
    for (unsigned i = 0; i < 6U; ++i) bits |= pinIn(kPins[i]) << i;
    return bits;
}

void rxIrq(void *) {
    volatile uint32_t *r = bt.tlmm.va + (kPinRx * 4096U) / 4U;
    if (!(r[3] & 1U)) return;
    if (!(r[2] & 1U)) {
        __atomic_fetch_add(&bt.wake_spurious, 1ULL, __ATOMIC_RELAXED);
        return;
    }
    r[2] &= ~1U;
    r[3] = 0U;
    barrier();
    __atomic_fetch_add(&bt.wake_irqs, 1ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&bt.rx_wake, 1U, __ATOMIC_RELEASE);
    wakeWorker(nullptr);
}

void disarmRxWake() {
    volatile uint32_t *r = bt.tlmm.va + (kPinRx * 4096U) / 4U;
    r[2] &= ~1U;
    r[3] = 0U;
    barrier();
    pin(kPinRx, 3U | (1U << 2)); /* qup6 func 1, pull-up (idle HIGH) */
}

bool waitCbcrOn(uint32_t cbcr, bool allowHwcg) {
    /* Linux clk-branch.c: if HW_CTRL (BIT 1) is enabled, hardware gates the branch when idle,
     * so CLK_OFF (BIT 31) stays 1 even though the vote is active. */
    if (allowHwcg && (grd(cbcr) & (1U << 1))) return true;
    for (unsigned i = 0; i < 1000U; ++i) {
        const uint32_t v = grd(cbcr);
        if (!(v & (1U << 31)) || ((v & (0x7U << 28)) == (0x2U << 28))) return true;
        IODelay(1);
    }
    return false;
}

bool voteWrap0Clocks(bool enableS6) {
    /* Ensure GPLL0 (600 MHz main, 300 MHz even) is enabled (Lucid FSM active BIT 30 or lock BIT 31). */
    gwr(kGccGpll0Vote, grd(kGccGpll0Vote) | 1U);
    for (unsigned i = 0; i < 1000U && !(grd(kGccGpll0Mode) & ((1U << 31) | (1U << 30))); ++i) IODelay(1);
    if (!(grd(kGccGpll0Mode) & ((1U << 31) | (1U << 30)))) {
        btLog("CLK_FAIL gpll0=0x%x vote=0x%x", grd(kGccGpll0Mode), grd(kGccGpll0Vote));
        return false;
    }

    /* Always keep QUP0 wrapper AHB + core clocks voted (QUP0 SE1 Alert Slider also lives on QUP0!). */
    const uint32_t baseMask = (1U << 6) | (1U << 7) | (1U << 8) | (1U << 9);
    const uint32_t s6Bit    = (1U << 16);
    uint32_t v = grd(kGccQup0Vote);
    v |= baseMask;
    if (enableS6) v |= s6Bit;
    else v &= ~s6Bit;
    gwr(kGccQup0Vote, v);
    if (!enableS6) {
        bt.clocked = false;
        return true;
    }
    if (!waitCbcrOn(kGccMAhbCbcr, true) || !waitCbcrOn(kGccSAhbCbcr, true) ||
        !waitCbcrOn(kGccCoreCbcr, true) || !waitCbcrOn(kGccCore2xCbcr, true) ||
        !waitCbcrOn(kGccS6Cbcr, true)) {
        btLog("CLK_FAIL vote=0x%x mahb=0x%x sahb=0x%x core=0x%x core2x=0x%x s6=0x%x rcgr=0x%x",
              grd(kGccQup0Vote), grd(kGccMAhbCbcr), grd(kGccSAhbCbcr),
              grd(kGccCoreCbcr), grd(kGccCore2xCbcr), grd(kGccS6Cbcr), grd(kGccS6CmdRcgr));
        return false;
    }
    bt.clocked = true;
    return true;
}

uint32_t parentRateFromSel(uint32_t srcSel) {
    /* gcc_parent_map_0 in gcc-kona.c: 0=BI_TCXO(19.2MHz), 1=GPLL0_MAIN(600MHz), 6=GPLL0_EVEN(300MHz) */
    switch (srcSel) {
    case 0U: return 19200000U;
    case 1U: return 600000000U;
    case 6U: return 300000000U;
    default: return 0U;
    }
}

void probeDfsTable() {
    const uint32_t dfsr = grd(kGccS6CmdRcgr + kRcgDfsCmdOff);
    bt.dfs_enabled = (dfsr & 1U) ? 1U : 0U;
    if (!bt.dfs_enabled) {
        btLog("CLK_SRC 0x%x direct RCG2 (dfsr=0x%x cfg=0x%x)", kGccS6CmdRcgr, dfsr, grd(kGccS6CmdRcgr + kRcgCfgOff));
        return;
    }
    for (unsigned l = 0; l < 8U; ++l) {
        const uint32_t cfg = grd(kGccS6CmdRcgr + kRcgPerfDfsr0 + 4U * l);
        const uint32_t hid = cfg & 0x1fU;
        const uint32_t preDiv = hid ? hid : 1U; /* half-integer div: 2*rate / (preDiv+1) when hid>1, else rate */
        const uint32_t srcSel = (cfg >> 8) & 7U;
        const uint32_t mode = (cfg >> 12) & 3U;
        const uint64_t prate = parentRateFromSel(srcSel);
        uint64_t rate = 0;
        if (prate) {
            uint64_t num = prate * 2ULL;
            uint64_t den = (hid > 1U) ? (uint64_t)(hid + 1U) : 2ULL;
            if (mode) {
                const uint32_t m = grd(kGccS6CmdRcgr + kRcgPerfMDfsr0 + 4U * l) & 0xffffU;
                const uint32_t nRaw = grd(kGccS6CmdRcgr + kRcgPerfNDfsr0 + 4U * l);
                const uint32_t n = ((~nRaw) & 0xffffU) + m;
                if (n) {
                    num *= m;
                    den *= n;
                }
            }
            rate = den ? (num / den) : 0ULL;
        }
        bt.dfs_rates[l] = (uint32_t)rate;
        (void)preDiv;
    }
    btLog("CLK_SRC DFS enabled (dfsr=0x%x): [%u, %u, %u, %u, %u, %u, %u, %u]",
          dfsr, bt.dfs_rates[0], bt.dfs_rates[1], bt.dfs_rates[2], bt.dfs_rates[3],
          bt.dfs_rates[4], bt.dfs_rates[5], bt.dfs_rates[6], bt.dfs_rates[7]);
}

int configureSourceClock(uint32_t baud, uint32_t *outHz) {
    const uint64_t target = (uint64_t)baud * 16ULL;
    if (bt.dfs_enabled) {
        /* Find best matching DFS perf level whose rate divides cleanly (or within 1%) into baud*16. */
        int bestIdx = -1;
        uint64_t bestErr = UINT64_MAX;
        for (unsigned l = 0; l < 8U; ++l) {
            const uint32_t hz = bt.dfs_rates[l];
            if (!hz || hz < target) continue;
            const uint64_t div = ((uint64_t)hz + target / 2ULL) / target;
            if (!div || div > 4095ULL) continue;
            const uint64_t actual = (uint64_t)hz / div;
            const uint64_t diff = actual > target ? actual - target : target - actual;
            if (diff * 100ULL <= target && diff < bestErr) {
                bestErr = diff;
                bestIdx = (int)l;
                if (diff == 0) break;
            }
        }
        if (bestIdx >= 0) {
            bt.dfs_clk_sel = (uint32_t)bestIdx;
            *outHz = bt.dfs_rates[bestIdx];
            btLog("CLK_SEL DFS baud=%u -> idx=%d hz=%u", baud, bestIdx, *outHz);
            return 0;
        }
        /* No DFS level matched; disable DFS mode so we can program direct RCG2 MND cleanly. */
        btLog("CLK_SEL DFS had no match for baud=%u, falling back to direct RCG2", baud);
        gwr(kGccS6CmdRcgr + kRcgDfsCmdOff, grd(kGccS6CmdRcgr + kRcgDfsCmdOff) & ~1U);
        bt.dfs_enabled = 0U;
    }

    /* Direct RCG2 programming from gcc-kona.c ftbl_gcc_qupv3_wrap0_s2_clk_src:
     *   115200  -> 7,372,800 Hz  (GPLL0_EVEN=6, pre_div=1, M=384, N=15625)
     *   3000000 -> 48,000,000 Hz (GPLL0_EVEN=6, pre_div=1, M=4,   N=25)
     *   3200000 -> 51,200,000 Hz (GPLL0_EVEN=6, pre_div=1, M=64,  N=375)
     *   4000000 -> 64,000,000 Hz (GPLL0_EVEN=6, pre_div=1, M=16,  N=75) */
    uint32_t hz = 0, src = 6U, hid = 1U, m = 0, n = 0;
    switch (baud) {
    case 115200U:  hz = 7372800U;  src = 6U; hid = 1U; m = 384U; n = 15625U; break;
    case 3000000U: hz = 48000000U; src = 6U; hid = 1U; m = 4U;   n = 25U;    break;
    case 3200000U: hz = 51200000U; src = 6U; hid = 1U; m = 64U;  n = 375U;   break;
    case 4000000U: hz = 64000000U; src = 6U; hid = 1U; m = 16U;  n = 75U;    break;
    default: return -EINVAL;
    }

    const uint32_t mask16 = 0xffffU;
    if (n) {
        const uint32_t nMinusM = n - m;
        uint32_t dVal = n;
        if (dVal < m) dVal = m;
        if (dVal > nMinusM * 2U) dVal = nMinusM * 2U;
        gwr(kGccS6CmdRcgr + kRcgMOff, m & mask16);
        gwr(kGccS6CmdRcgr + kRcgNOff, (~nMinusM) & mask16);
        gwr(kGccS6CmdRcgr + kRcgDOff, (~dVal) & mask16);
    }
    uint32_t cfg = (hid & 0x1fU) | ((src & 7U) << 8);
    if (n && m != n) cfg |= (2U << 12); /* dual-edge MND mode */
    gwr(kGccS6CmdRcgr + kRcgCfgOff, cfg);
    gwr(kGccS6CmdRcgr, grd(kGccS6CmdRcgr) | 1U); /* CMD_UPDATE */
    for (unsigned i = 0; i < 1000U && (grd(kGccS6CmdRcgr) & 1U); ++i) IODelay(1);
    if (grd(kGccS6CmdRcgr) & 1U) return -ETIMEDOUT;
    bt.dfs_clk_sel = 0U;
    *outHz = hz;
    btLog("CLK_SEL RCG2 baud=%u -> hz=%u (M=%u N=%u cfg=0x%x)", baud, hz, m, n, cfg);
    return 0;
}

size_t rxBytes(void *, const uint8_t *bytes, size_t n) {
    if (bt.loopback) {
        size_t take = sizeof(bt.loop_rx) - bt.loop_len;
        if (take > n) take = n;
        if (take) {
            memcpy(bt.loop_rx + bt.loop_len, bytes, take);
            bt.loop_len += (uint32_t)take;
        }
        return n;
    }
    bt.rx_sequence += n;
    return qbt_receive(bt.core, bytes, n);
}

size_t nativeRx(void *, const uint8_t *bytes, size_t n) {
    return qbt_transport_receive(bytes, (uint32_t)n);
}

size_t writeUart(void *, const uint8_t *p, size_t n) {
    return qbt_geni_write(&bt.geni, p, n);
}

bool uartDrained(void *) {
    return bt.gated || qbt_geni_drained(&bt.geni);
}

int uartFlow(void *, bool enabled) {
    qbt_geni_set_flow(&bt.geni, enabled);
    return 0;
}

void pump(void *) {
    if (__atomic_exchange_n(&bt.rx_wake, 0U, __ATOMIC_ACQ_REL) && bt.powered) {
        qbt_rx_wake(bt.core);
        const uint8_t wakeByte = 0xfdU;
        bt.rx_sequence++;
        (void)qbt_receive(bt.core, &wakeByte, 1);
    }
    if (!bt.gated) {
        if (qbt_geni_service(&bt.geni)) wakeWorker(nullptr);
        if (bt.geni.state == QBT_GENI_FAILED) qbt_fail(bt.core, bt.geni.error);
    }
}

int quiesce() {
    const uint64_t end = nowNs(nullptr) + 40000000ULL;
    for (;;) {
        const int e = qbt_geni_quiesce(&bt.geni);
        if (!e) return 0;
        if (e != -EINPROGRESS && e != -EBUSY) return e;
        pump(nullptr);
        if (bt.geni.state == QBT_GENI_STOPPED) return 0;
        if (nowNs(nullptr) >= end) return -ETIMEDOUT;
        uint64_t next = qbt_geni_deadline(&bt.geni);
        if (next > end) next = end;
        waitUntil(nullptr, next);
    }
}

int clockVote(void *, bool enabled) {
    if (enabled) {
        if (!bt.gated) return 0;
        if (!voteWrap0Clocks(true)) return -EIO;
        disarmRxWake();
        IODelay(10);
        bt.gated = false;
        return qbt_geni_resume(&bt.geni);
    }
    if (bt.gated) return 0;
    const uint64_t seq = bt.rx_sequence;
    int e = quiesce();
    if (e) return e;
    if (seq != bt.rx_sequence || qbt_transport_tx_pending()) {
        (void)qbt_geni_resume(&bt.geni);
        return -EBUSY;
    }
    volatile uint32_t *r = bt.tlmm.va + (kPinRx * 4096U) / 4U;
    r[2] = 0U;
    r[3] = 0U;
    pin(kPinRx, 3U); /* GPIO input, pull-up */
    /* Arm TLMM falling-edge wake interrupt on GPIO 19 (RX start bit of 0xfd WAKE_IND).
     * SM8250 pinctrl-kona/pinctrl-msm: target=3<<5, raw_en=1<<4, detect=2<<2 (falling), polarity=1<<1, en=1. */
    r[2] = (3U << 5) | (1U << 4) | (2U << 2) | (1U << 1) | 1U;
    barrier();
    if (!(r[1] & 1U) || (r[3] & 1U)) {
        disarmRxWake();
        (void)qbt_geni_resume(&bt.geni);
        return -EBUSY;
    }
    /* Keep RTS asserted (ready) while gated so QCA6390 can transmit WAKE_IND. */
    uwr(nullptr, 0x2acU, 0x80000001U);
    bt.gated = true;
    if (!voteWrap0Clocks(false)) {
        bt.gated = false;
        disarmRxWake();
        (void)qbt_geni_resume(&bt.geni);
        return -EIO;
    }
    return 0;
}

int setRate(void *, uint32_t baud) {
    int e = quiesce();
    if (e) return e;
    uint32_t hz = 0;
    e = configureSourceClock(baud, &hz);
    if (!e) e = qbt_geni_set_rate(&bt.geni, baud, hz, 16U);
    if (!e) e = qbt_geni_resume(&bt.geni);
    if (!e) bt.baud = baud;
    return e;
}

void *qbtAlloc(void *, size_t n) { return IOMalloc(n ? n : 1U); }
void qbtFree(void *, void *p, size_t n) { if (p) IOFree(p, n ? n : 1U); }

int fwGet(void *, const char *name, const uint8_t **data, size_t *size) {
    if (name) strlcpy(bt.last_fw_req, name, sizeof(bt.last_fw_req));
    uint8_t *bytes = nullptr;
    size_t sz = 0;
    const int e = in2020_bt_read_file(name, &bytes, &sz);
    btLog("FW_REQ name=%s rc=%d size=%zu", name ? name : "null", e, sz);
    if (e != 0) return -e;
    *data = bytes;
    *size = sz;
    return 0;
}

void fwPut(void *, const uint8_t *data, size_t size) {
    in2020_bt_free_file(const_cast<uint8_t *>(data), size);
}

void qbtLog(void *, int level, const char *line) {
    btLog("[%d] %s", level, line ? line : "");
}

bool publishAddress() {
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    OSData *id = chosen ? OSDynamicCast(OSData, chosen->getProperty("unique-chip-id")) : nullptr;
    if (!id || id->getLength() < 8) {
        if (chosen) chosen->release();
        return false;
    }
    uint64_t hash = 0xcbf29ce484222325ULL;
    static const char kDomain[] = "unixnu-in2020-bluetooth";
    for (unsigned i = 0; i < sizeof(kDomain) - 1U; ++i)
        hash = (hash ^ (uint8_t)kDomain[i]) * 0x100000001b3ULL;
    const uint8_t *seed = static_cast<const uint8_t *>(id->getBytesNoCopy());
    bool nonzero = false;
    for (unsigned i = 0; i < id->getLength(); ++i) {
        nonzero |= (seed[i] != 0);
        hash = (hash ^ seed[i]) * 0x100000001b3ULL;
    }
    bool ok = false;
    if (nonzero) {
        for (unsigned i = 0; i < 6U; ++i) bt.address[i] = (uint8_t)(hash >> (i * 8U));
        bt.address[0] = (bt.address[0] & 0xfeU) | 0x02U; /* locally administered unicast */
        IORegistryEntry *node = IORegistryEntry::fromPath("/arm-io/bluetooth", gIODTPlane);
        OSData *enc = node ? OSDynamicCast(OSData, node->getProperty("transport-encoding")) : nullptr;
        OSData *spd = node ? OSDynamicCast(OSData, node->getProperty("transport-speed")) : nullptr;
        uint32_t wire = 0, baud = 0;
        if (enc && enc->getLength() == 4) memcpy(&wire, enc->getBytesNoCopy(), 4);
        if (spd && spd->getLength() == 4) memcpy(&baud, spd->getBytesNoCopy(), 4);
        if (node && wire == 1U && baud == kTargetBaud) {
            ok = chosen->setProperty("mac-address-bluetooth0", bt.address, 6) &&
                 node->setProperty("local-mac-address", bt.address, 6);
            if (ok && !bt.radio) {
                IOService *radio = new IOService;
                if (radio && radio->init()) {
                    radio->setName("bluetooth");
                    ok = radio->setProperty("device_type", "bluetooth") &&
                         radio->setProperty("transport-encoding", enc) &&
                         radio->setProperty("transport-speed", spd) &&
                         radio->setProperty("local-mac-address", bt.address, 6);
                    IOService *platform = IOService::getPlatform();
                    if (ok && platform && radio->attach(platform)) {
                        bt.radio = radio;
                        radio->registerService();
                    } else {
                        ok = false;
                        radio->release();
                    }
                } else {
                    ok = false;
                    if (radio) radio->release();
                }
            }
        } else {
            btLog("ADT_CHECK failed node=%p wire=%u baud=%u", node, wire, baud);
        }
        if (node) node->release();
    }
    chosen->release();
    if (ok) {
        btLog("ADDR published %02x:%02x:%02x:%02x:%02x:%02x speed=%u",
              bt.address[0], bt.address[1], bt.address[2],
              bt.address[3], bt.address[4], bt.address[5], kTargetBaud);
    }
    return ok;
}

int initResources() {
    if (bt.resources) return 0;
    if (!mapRegion(bt.gcc, kGccPa, kGccBytes) ||
        !mapRegion(bt.uart, kUartPa, kUartBytes) ||
        !mapRegion(bt.wrapper, kWrapperPa, kWrapperBytes) ||
        !mapRegion(bt.tlmm, kTlmmNorthPa, kTlmmBytes) ||
        !mapRegion(bt.smmu, kSmmuPa, kSmmuBytes)) {
        return -ENOMEM;
    }
    if (!publishAddress()) return -ENOENT;
    const IOOptionBits opts = static_cast<IOOptionBits>(kIODirectionInOut) |
                              static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous) |
                              static_cast<IOOptionBits>(kIOMemoryMapperNone);
    if (!bt.dma) bt.dma = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, opts, kDmaBytes, 4096);
    if (!bt.dma) return -ENOMEM;
    IOByteCount contig = 0;
    const uint64_t pa = bt.dma->getPhysicalSegment(0, &contig, kIOMemoryMapperNone);
    if (!pa || contig < kDmaBytes) return -EIO;

    /* Program Apps SMMU pass-through context bank for QUP0 SID 0x5a3 (after Wi-Fi finishes its SMMU setup). */
    struct smmu_io io = {nullptr, srd, swr};
    bt.domain = smmu_plan_bypass(&io, kQup0Sid, pa, kDmaBytes);
    const char *err = bt.domain.error ? bt.domain.error : smmu_configure_bypass(&io, &bt.domain, kQup0Sid);
    if (err) {
        btLog("SMMU_ERR sid=0x%x slot=%u bank=%u err=%s", kQup0Sid, bt.domain.slot, bt.domain.bank, err);
        return -EIO;
    }
    bt.dma_address = pa;
    btLog("SMMU_OK sid=0x%x slot=%u bank=%u reuse=%d ready=%d pa=0x%llx bytes=%u",
          kQup0Sid, bt.domain.slot, bt.domain.bank, bt.domain.reuse, bt.domain.bank_ready,
          (unsigned long long)pa, kDmaBytes);
    bt.resources = true;
    return 0;
}

int stopEngine() {
    irqMask(nullptr, true);
    uwr(nullptr, 0xe1cU, 0U);
    if ((urd(nullptr, 0x40U) & 0x1001U) || (urd(nullptr, 0xe40U) & 3U)) {
        uwr(nullptr, 0x604U, 2U);
        uwr(nullptr, 0x634U, 2U);
        unsigned i = 0;
        for (; i < 1000U && (urd(nullptr, 0x40U) & 0x1001U); ++i) IODelay(1);
        if (i == 1000U) return -ETIMEDOUT;
        uwr(nullptr, 0xc58U, 1U);
        uwr(nullptr, 0xd58U, 1U);
        for (i = 0; i < 1000U && (urd(nullptr, 0xe40U) & 3U); ++i) IODelay(1);
        if (i == 1000U) return -ETIMEDOUT;
    }
    uwr(nullptr, 0x618U, UINT32_MAX);
    uwr(nullptr, 0x648U, UINT32_MAX);
    uwr(nullptr, 0xc44U, UINT32_MAX);
    uwr(nullptr, 0xd44U, UINT32_MAX);
    bt.geni.state = QBT_GENI_OFF;
    bt.geni.rx_busy = bt.geni.tx_busy = false;
    return 0;
}

int prepareEngine() {
    uint8_t *bytes = static_cast<uint8_t *>(bt.dma->getBytesNoCopy());
    struct qbt_dma_buffer tx = {bytes, bt.dma_address, QBT_GENI_TX_SIZE};
    struct qbt_dma_buffer rx[QBT_GENI_RX_COUNT];
    for (unsigned i = 0; i < QBT_GENI_RX_COUNT; ++i) {
        rx[i] = {bytes + 4096U + i * QBT_GENI_RX_SIZE,
                 bt.dma_address + 4096U + i * QBT_GENI_RX_SIZE,
                 QBT_GENI_RX_SIZE};
    }
    struct qbt_geni_ops ops = {nullptr, urd, uwr, dmaBarrier, dmaSync, nowNs, irqMask, wakeWorker, rxBytes};
    int e = qbt_geni_prepare(&bt.geni, &ops, &tx, rx);
    if (e) return e;
    bt.stage = 5U;
    uint32_t hz = 0;
    e = configureSourceClock(115200U, &hz);
    if (e) return e;
    e = qbt_geni_set_rate(&bt.geni, 115200U, hz, 16U);
    if (e) return e;
    bt.baud = 115200U;
    return 0;
}

int loopbackCheck() {
    static const uint8_t pattern[16] = {
        0x01, 0x55, 0xaa, 0x00, 0xff, 0x04, 0x0e, 0x7e,
        0x81, 0x42, 0x24, 0x18, 0x10, 0x20, 0x40, 0x80
    };
    uwr(nullptr, 0x22cU, 3U);
    bt.loopback = true;
    bt.loop_len = 0U;
    memset(bt.loop_rx, 0, sizeof(bt.loop_rx));
    int e = qbt_geni_start(&bt.geni);
    const size_t sent = e ? 0 : qbt_geni_write(&bt.geni, pattern, sizeof(pattern));
    const uint64_t end = nowNs(nullptr) + 50000000ULL;
    while (sent && bt.loop_len < sizeof(pattern) && bt.geni.state == QBT_GENI_RUN && nowNs(nullptr) < end) {
        if (!qbt_geni_service(&bt.geni)) IOSleep(1);
    }
    uint64_t first = 0;
    memcpy(&first, bt.loop_rx, bt.loop_len < 8U ? bt.loop_len : 8U);
    bt.loop_first = first;
    bt.loop_sent = sent ? 1U : 0U;
    bt.loop_match = (bt.loop_len == sizeof(pattern) && !memcmp(bt.loop_rx, pattern, sizeof(pattern))) ? 1U : 0U;
    btLog("LOOP sent=%zu len=%u match=%u first=0x%016llx irqs=%llu",
          sent, bt.loop_len, bt.loop_match, (unsigned long long)first,
          (unsigned long long)bt.geni.stats.interrupts);
    e = (bt.geni.state == QBT_GENI_RUN) ? quiesce() : -EIO;
    bt.loopback = false;
    uwr(nullptr, 0x22cU, 0U);
    if (!e && bt.geni.state == QBT_GENI_STOPPED) return bt.loop_match ? 0 : -EIO;
    e = stopEngine();
    if (e) return e;
    e = prepareEngine();
    return e ? e : (bt.loop_match ? 0 : -EIO);
}

void voteBtRails() {
    /* Shared QCA6390 supplies (already voted by Wi-Fi, re-voted idempotently) + BT antenna switch ldoa16. */
    static const struct { const char *name; uint32_t mv; } kRails[] = {
        {"smpa6",  950},
        {"smpf2",  950},
        {"smpa4", 1800},
        {"smpa5", 1900},
        {"smpc8", 1350},
        {"ldoc5", 1800},
        {"ldoa16", 3024},
    };
    uint32_t mask = 0;
    for (unsigned i = 0; i < sizeof(kRails) / sizeof(kRails[0]); ++i) {
        if (alioth_rpmh_rail_vote(kRails[i].name, kRails[i].mv)) mask |= (1U << i);
    }
    IOSleep(10);
    btLog("RAILS mask=0x%x/0x7f", mask);
}

int powerOn() {
    if (bt.powered) return 0;
    bt.stage = 1U;
    int e = initResources();
    if (e) return e;

    bt.stage = 2U;
    voteBtRails();
    bt.powered = true;
    bt.gated = true;

    bt.stage = 3U;
    /* Keep UART lines in safe GPIO defaults while asserting BT_EN low for 100 ms discharge/reset. */
    pin(kPinCts, 0U);  /* no-pull */
    pin(kPinRts, 1U);  /* pull-down */
    pin(kPinTx,  3U);  /* pull-up */
    pin(kPinRx,  1U);  /* pull-down */
    pin(kPinSwCtrl, 1U); /* input, pull-down */
    pin(kPinBtEn, kBtEnCfg, 0);
    IOSleep(100);
    bt.sw_ctrl_off = pinIn(kPinSwCtrl);

    if (!voteWrap0Clocks(true)) return -EIO;
    bt.gated = false;
    bt.hw_ver = bt.wrapper.va[1];
    bt.fw_rev = urd(nullptr, 0x68U);
    probeDfsTable();
    btLog("GENI hw_ver=0x%08x fw_rev=0x%08x proto=%u vote=0x%08x",
          bt.hw_ver, bt.fw_rev, (bt.fw_rev >> 8) & 0xffU, grd(kGccQup0Vote));
    bt.stage = 4U;
    if (bt.hw_ver < 0x20000000U) return -ENOTSUP;
    if (((bt.fw_rev >> 8) & 0xffU) != 2U) return -ENXIO;

    e = stopEngine();
    if (e) return e;
    e = prepareEngine();
    if (e) return e;

    if (!bt.serial_irq) {
        if (!armcpu_spi_attach) return -ENOSYS;
        uint32_t rb = 0; uint64_t rtr = 0;
        e = armcpu_spi_attach(kUartIntId, false, serialIrq, nullptr, &rb, &rtr);
        btLog("IRQ uart=%u rc=%d rb=0x%x rtr=0x%llx", kUartIntId, e, rb, (unsigned long long)rtr);
        if (e) return -EIO;
        bt.serial_irq = true;
        irqMask(nullptr, true);
    }
    if (!bt.wake_irq) {
        if (!armcpu_spi_share) return -ENOSYS;
        e = armcpu_spi_share(kTlmmIntId, rxIrq, nullptr);
        btLog("IRQ wake=%u rc=%d", kTlmmIntId, e);
        if (e) return -EIO;
        bt.wake_irq = true;
    }

    e = loopbackCheck();
    if (e) return e;

    /* Release QCA6390 BT from reset and let ROM boot before switching UART pins to qup6 func 1. */
    pin(kPinBtEn, kBtEnCfg, 1);
    IOSleep(60);
    bt.sw_ctrl_on = pinIn(kPinSwCtrl);
    btLog("RESET_UP sw_ctrl=%u->%u pins=0x%x", bt.sw_ctrl_off, bt.sw_ctrl_on, linePins());

    /* Active qup6 (func=1) pinctrl matching factory-instantnoodlep.dts (RX pulled high for IBS wake). */
    pin(kPinCts, (1U << 2) | 0U);
    pin(kPinRts, (1U << 2) | 1U);
    pin(kPinTx,  (1U << 2) | 3U);
    disarmRxWake();

    e = qbt_geni_start(&bt.geni);
    if (e) return e;
    bt.stage = 6U;

    e = qbt_boot(bt.core, kTargetBaud, bt.address);
    if (!e) bt.stage = 7U;
    return e;
}

int powerOff() {
    if (!bt.powered) return 0;
    qbt_set_service(bt.core, false);
    bt.service = false;
    int e = 0;
    if (bt.geni.state != QBT_GENI_OFF) {
        if (bt.gated) { int r = clockVote(nullptr, true); if (!e) e = r; }
        if (bt.clocked) { int s = qbt_shutdown(bt.core); if (!e) e = s; }
    }
    if (bt.clocked && bt.geni.state != QBT_GENI_OFF) {
        int s = quiesce();
        if (!e) e = s;
    }
    irqMask(nullptr, true);
    disarmRxWake();
    pin(kPinBtEn, kBtEnCfg, 0);
    IOSleep(100);
    int retired = bt.clocked ? stopEngine() : 0;
    if (!e) e = retired;
    if (!retired) bt.gated = voteWrap0Clocks(false);
    bt.powered = false;
    __atomic_store_n(&bt.rx_wake, 0U, __ATOMIC_RELEASE);
    return e;
}

int requestPower(void *, bool enabled) {
    uint32_t expected = 0U;
    if (!__atomic_compare_exchange_n(&bt.power_request, &expected, enabled ? 1U : 2U,
                                     false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return EBUSY;
    }
    wakeWorker(nullptr);
    return 0;
}

void reportPowerResult(bool enabled, int error) {
    struct qbt_info info = {};
    qbt_get_info(bt.core, &info);
    const char *label = info.firmware[0] ? info.firmware : "QCA6390";
    strlcpy(bt.fw_label, label, sizeof(bt.fw_label));
    qbt_transport_power_result(enabled, error < 0 ? -error : error, label, info.baud ? info.baud : kTargetBaud);
    bt.bt_state = error ? 3U : (enabled ? 2U : 0U);
    bt.last_err = error;
    btLog("RESULT power=%u err=%d state=%u stage=%u baud=%u prod=0x%x soc=0x%x rom=0x%x patch=0x%x fw=%s",
          enabled ? 1U : 0U, error, bt.bt_state, bt.stage, info.baud,
          info.product, info.soc, info.rom, info.patch, label);
    if (error && bt.geni.error) {
        btLog("UART_FAULT err=%d irq=%x/%x/%x/%x", bt.geni.error,
              bt.geni.fault_irq[0], bt.geni.fault_irq[1], bt.geni.fault_irq[2], bt.geni.fault_irq[3]);
    }
}

void btWorker(void *, wait_result_t) {
    thread_set_thread_name(current_thread(), "in2020-bluetooth");
    struct qbt_platform ops = {
        nullptr, qbtAlloc, qbtFree, nowNs, writeUart, uartDrained, setRate, uartFlow,
        clockVote, pump, waitUntil, nativeRx, fwGet, fwPut, qbtLog, nullptr
    };
    bt.core = qbt_create(&ops);
    if (!bt.core) {
        bt.bt_state = 3U;
        bt.last_err = -ENOMEM;
        return;
    }
    struct qbt_transport_ops transport = {nullptr, wakeWorker, requestPower};
    int e = qbt_transport_init(&transport);
    if (e) {
        bt.bt_state = 3U;
        bt.last_err = -e;
        btLog("TRANSPORT_INIT err=%d", e);
        return;
    }

    /* Wait for QCA6390 Wi-Fi boardOpen() (shared rails + Apps SMMU setup), up to 15s. */
    const uint64_t waitEnd = nowNs(nullptr) + 15000000000ULL;
    while (nowNs(nullptr) < waitEnd) {
        if (in2020_wifi_board_ready && in2020_wifi_board_ready()) break;
        waitUntil(nullptr, nowNs(nullptr) + 100000000ULL);
    }
    btLog("START wifi_ready=%d", in2020_wifi_board_ready ? in2020_wifi_board_ready() : -1);

    e = powerOn();
    if (e) (void)powerOff();
    reportPowerResult(true, e);

    uint64_t closeAt = 0;
    for (;;) {
        const uint32_t cmd = __atomic_exchange_n(&bt.power_request, 0U, __ATOMIC_ACQ_REL);
        if (cmd) {
            if (cmd == 3U) {
                (void)powerOff();
                e = powerOn();
                if (e) (void)powerOff();
                reportPowerResult(true, e);
            } else {
                e = (cmd == 1U) ? powerOn() : powerOff();
                if (e && cmd == 1U) (void)powerOff();
                reportPowerResult(cmd == 1U, e);
            }
        }
        if (bt.powered) {
            pump(nullptr);
            const bool active = qbt_transport_active();
            if (active != bt.service) {
                qbt_set_service(bt.core, active);
                bt.service = active;
                closeAt = active ? 0 : (nowNs(nullptr) + 500000000ULL);
                btLog("SERVICE active=%u", active ? 1U : 0U);
            }
            uint8_t tx[2048];
            size_t room = qbt_transmit_capacity(bt.core);
            if (room > sizeof(tx)) room = sizeof(tx);
            if (room) {
                const uint32_t n = qbt_transport_tx_take(tx, (uint32_t)room);
                if (n) (void)qbt_transmit(bt.core, tx, n);
            }
            qbt_step(bt.core);
            struct qbt_info info = {};
            qbt_get_info(bt.core, &info);
            if (info.state == 3 || bt.geni.state == QBT_GENI_FAILED || (closeAt && nowNs(nullptr) >= closeAt)) {
                const int err = (info.state == 3) ? info.error : bt.geni.error;
                (void)powerOff();
                reportPowerResult(false, err);
                closeAt = 0;
            }
        }
        uint64_t deadline = bt.powered ? qbt_deadline(bt.core) : UINT64_MAX;
        const uint64_t geniDl = (bt.powered && !bt.gated) ? qbt_geni_deadline(&bt.geni) : UINT64_MAX;
        if (geniDl < deadline) deadline = geniDl;
        if (closeAt && closeAt < deadline) deadline = closeAt;
        if (!deadline) {
            thread_yield_to_preemption();
            continue;
        }
        waitUntil(nullptr, deadline);
    }
}

} // namespace

extern "C" void in2020_bluetooth_init(void) {
    uint32_t expected = 0U;
    if (!__atomic_compare_exchange_n(&bt.started, &expected, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
    bt.bt_state = 1U;
    if (!publishAddress()) {
        bt.bt_state = 3U;
        bt.last_err = -ENOENT;
        btLog("INIT publishAddress failed");
        return;
    }
    thread_t t = THREAD_NULL;
    if (kernel_thread_start(btWorker, nullptr, &t) == KERN_SUCCESS) {
        thread_deallocate(t);
    } else {
        bt.bt_state = 3U;
        bt.last_err = -ENOMEM;
    }
}

extern "C" void in2020_bluetooth_cdc_stat(void) {
    struct qbt_info info = {};
    struct qbt_stats st = {};
    if (bt.core) {
        qbt_get_info(bt.core, &info);
        qbt_get_stats(bt.core, &st);
    }
    printf("SMBT317 STAT state=%u err=%d stage=%u pwr=%u gate=%u clk=%u svc=%u baud=%u dfs=%u/%u prod=0x%x soc=0x%x rom=0x%x patch=0x%x fw=%s\n",
           bt.bt_state, bt.last_err, bt.stage, bt.powered ? 1U : 0U, bt.gated ? 1U : 0U,
           bt.clocked ? 1U : 0U, bt.service ? 1U : 0U, bt.baud, bt.dfs_enabled, bt.dfs_clk_sel,
           info.product, info.soc, info.rom, info.patch, bt.fw_label[0] ? bt.fw_label : "-");
    printf("SMBT317 IO tx=%llu rx=%llu irq=%llu txdma=%llu rxdma=%llu line_err=%llu dma_err=%llu to=%llu tlv=%u/%u hwerr=%u/%u loop=%u/%u pins=0x%x sw=%u->%u\n",
           (unsigned long long)st.tx_bytes, (unsigned long long)st.rx_bytes,
           (unsigned long long)bt.geni.stats.interrupts,
           (unsigned long long)bt.geni.stats.tx_dma, (unsigned long long)bt.geni.stats.rx_dma,
           (unsigned long long)bt.geni.stats.line_errors, (unsigned long long)bt.geni.stats.dma_errors,
           (unsigned long long)st.timeouts, st.tlv_sent, st.tlv_acks, st.hardware_errors, st.last_hardware_error,
           bt.loop_len, bt.loop_match, bt.tlmm.va ? linePins() : 0U, bt.sw_ctrl_off, bt.sw_ctrl_on);
    printf("SMBT317 IBS wake_tx=%llu wake_ack=%llu sleep_tx=%llu clk_slp=%llu rev=%llu wake_irq=%llu spur=%llu sk=%u/%u/%u/%u last_fw=%s\n",
           (unsigned long long)st.wake_ind, (unsigned long long)st.wake_ack,
           (unsigned long long)st.sleep_ind, (unsigned long long)st.clock_sleeps,
           (unsigned long long)st.clock_reverts,
           (unsigned long long)__atomic_load_n(&bt.wake_irqs, __ATOMIC_RELAXED),
           (unsigned long long)__atomic_load_n(&bt.wake_spurious, __ATOMIC_RELAXED),
           qbt_transport_activity[0], qbt_transport_activity[1],
           qbt_transport_activity[2], qbt_transport_activity[3],
           bt.last_fw_req[0] ? bt.last_fw_req : "-");
}

extern "C" void in2020_bluetooth_cdc_restart(void) {
    __atomic_store_n(&bt.power_request, 3U, __ATOMIC_RELEASE);
    wakeWorker(nullptr);
    printf("SMBT317 RESTART queued\n");
}
