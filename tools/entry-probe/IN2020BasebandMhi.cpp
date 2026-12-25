/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* OnePlus 8 Pro (IN2020 / SM8250 kona) External SDX55M 5G Baseband PCIe2 + MHI 1.0 Bring-Up.
 * Verified hardware specs from factory-instantnoodlep.dts & ColorOS 4.19.325:
 *   - PCIe2 RC: parf=0x01c10000 (0x3000), phy=0x01c16000 (0x2000), dbi=0x64000000 (elbi +0xf20),
 *     iatu=0x64001000, conf=0x64100000, bar0=0x64300000 (1 MiB), msi_doorbell=0x17a10040
 *   - Apps SMMU: 0x15000000, SIDs 0x1d00 (RC) & 0x1d01 (SDX55M EP, VID 0x17cb DID 0x0306)
 *   - GIC MSI SPIs: 0x340..0x35f (832..863 -> INTIDs 864..895)
 *   - TLMM SOUTH tile (0x0f500000): GPIO1=mdm2ap_errfatal, GPIO3=mdm2ap_status,
 *     GPIO56=ap2mdm_status, GPIO57=ap2mdm_errfatal, GPIO85=PERST#, GPIO86=CLKREQ#(func 1), GPIO87=WAKE#
 *   - GCC (0x00100000): GDSCR=0x6004, BCR=0x6000, PHY_BCR=0x1f01c, vote=0x52010[10..15],
 *     aux_src=0x6038, mdm_clkref=0x8c00c, pcie2_phy_refgen=0x6f034
 *   - PMX55 SPMI PON warm reset: SID 0x08, base 0x0800 (PPID 0x808), regs 0x862/0x863/0x864
 *   - Firmware & EFS: strictly read-only from UFS modem_a (image/sdx55m/*) & LUN 5 (modemst1/2, fsg, fsc). */
#include <IOKit/IOLib.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/c++/OSData.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <libkern/libkern.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/kmod.h>
#include <vm/memory_types.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include "SmmuBypass.h"
#include "IN2020Pcie2PhySeq.h"

extern kmod_info_t g_kernel_kmod_info;
extern "C" {
kern_return_t kernel_thread_start(void (*)(void *, wait_result_t), void *, thread_t *);
void thread_deallocate(thread_t);
void thread_set_thread_name(thread_t, const char *);
thread_t current_thread(void);
size_t qcom_usb_debug_write(const void *, size_t) __attribute__((weak_import));
int armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *), void *context,
                      uint32_t *readback, uint64_t *router) __attribute__((weak_import));
uint64_t armcpu_spi_count(uint32_t intid) __attribute__((weak_import));
void flush_dcache(vm_offset_t addr, unsigned count, int phys);
void pmap_set_cache_attributes(ppnum_t pn, unsigned int cacheattr);
bool alioth_rpmh_rail_vote(const char *name, uint32_t millivolts);
int in2020_wifi_board_ready(void) __attribute__((weak_import));

/* Read-only firmware / EFS helpers (IN2020ModemFat) */
int in2020_modem_read_range(const char *path, uint64_t offset, void *dst, size_t len, size_t *out_total);
int in2020_ufs_part_read_bytes(const char *part_name, uint64_t offset, void *dst, size_t len, size_t *out_total);

/* Official UniXNU/QcomBaseband bridge (coachz_baseband.cpp + coachz_bb_pdp.cpp) */
void in2020_qcom_baseband_ctors(void) __asm__("__GLOBAL__sub_I_coachz_baseband.cpp");
int  coachz_baseband_enabled(void);
void coachz_baseband_configure(void (*send)(uint32_t, uint32_t, uint32_t, const void *, uint32_t),
                               void (*del_client)(uint32_t));
void coachz_baseband_new_server(uint32_t service, uint32_t version_instance, uint32_t node, uint32_t port);
void coachz_baseband_del_server(uint32_t service, uint32_t node, uint32_t port);
int  coachz_baseband_qrtr(uint32_t dst_port, uint32_t src_node, uint32_t src_port, const void *body, uint32_t size);
void coachz_baseband_poll(void);
void coachz_baseband_report(unsigned second);
uint32_t in2020_baseband_qmap_ul_dap(void);
uint32_t in2020_baseband_qmap_dl_dap(void);
extern volatile int32_t in2020_bb_fw_stat[10];

/* Shared SPMI bus arbiter (kebab_spmi_bus.c) */
struct kebab_spmi_match {
    uint32_t apid, ppid, map_raw, own_raw, write_ee, irq_owner, irq_ee;
};
bool kebab_spmi_bus_ready(void) __attribute__((weak_import));
bool kebab_spmi_bus_init(void) __attribute__((weak_import));
void kebab_spmi_bus_lock(void) __attribute__((weak_import));
void kebab_spmi_bus_unlock(void) __attribute__((weak_import));
uint32_t kebab_spmi_scan(uint32_t ppid, struct kebab_spmi_match *matches, uint32_t max_matches) __attribute__((weak_import));
int kebab_spmi_obs_read_ex(uint32_t apid, uint32_t sid, uint32_t addr,
                           uint32_t attempt, bool verbose, bool quiet, uint8_t *value) __attribute__((weak_import));
uint64_t kebab_spmi_bus_channel_physical(uint32_t apid) __attribute__((weak_import));
}

namespace {

/* ---- Hardware addresses (SM8250 kona PCIe2 + SOUTH TLMM + Apps SMMU) ---- */
constexpr uint64_t kGccPa       = 0x00100000ULL;
constexpr size_t   kGccSize     = 0x00100000U;
constexpr uint64_t kParfPa      = 0x01c10000ULL;
constexpr size_t   kParfSize    = 0x00003000U;
constexpr uint64_t kPhyPa       = 0x01c16000ULL;
constexpr size_t   kPhySize     = 0x00002000U;
constexpr uint64_t kDbiPa       = 0x64000000ULL;
constexpr size_t   kDbiSize     = 0x00001000U; /* ELBI starts at +0xf20 */
constexpr uint64_t kIatuPa      = 0x64001000ULL;
constexpr size_t   kIatuSize    = 0x00001000U;
constexpr uint64_t kConfPa      = 0x64100000ULL;
constexpr size_t   kConfSize    = 0x00001000U;
constexpr uint64_t kBar0Pa      = 0x64300000ULL;
constexpr size_t   kBar0Size    = 0x00100000U;
constexpr uint64_t kTlmmSouthPa = 0x0f500000ULL;
constexpr size_t   kTlmmSize    = 0x00060000U; /* covers GPIOs 0..95 */
constexpr uint64_t kSmmuPa      = 0x15000000ULL;
constexpr size_t   kSmmuSize    = 0x000d0000U;

constexpr uint32_t kMsiSysPage  = 0x17a10000U;
constexpr uint32_t kMsiPciPage  = 0x64400000U;
constexpr uint32_t kMsiPciAddr  = 0x64400040U;
constexpr uint32_t kMsiSpiBase  = 832U; /* 0x340 */
constexpr uint32_t kMsiIntBase  = 864U; /* 832 + 32 */
constexpr uint32_t kMsiVecCount = 16U;

constexpr uint16_t kSidRc       = 0x1d00U;
constexpr uint16_t kSidEp       = 0x1d01U;

/* TLMM SOUTH GPIOs */
constexpr unsigned kGpioMdmErrFatal = 1U;
constexpr unsigned kGpioMdmStatus   = 3U;
constexpr unsigned kGpioApStatus    = 56U;
constexpr unsigned kGpioApErrFatal  = 57U;
constexpr unsigned kGpioPerst       = 85U;
constexpr unsigned kGpioClkreq      = 86U;
constexpr unsigned kGpioWake        = 87U;

/* GCC offsets (gcc-kona.c) */
constexpr uint32_t kGccPcie2Bcr        = 0x06000U;
constexpr uint32_t kGccPcie2Gdscr      = 0x06004U;
constexpr uint32_t kGccPcie2AuxSrc     = 0x06038U;
constexpr uint32_t kGccPcie2PhyBcr     = 0x1f01cU;
constexpr uint32_t kGccPcie2Vote       = 0x52010U; /* bits 10..15 */
constexpr uint32_t kGccPciePhyAux      = 0x6f004U;
constexpr uint32_t kGccPcieRefgenSrc   = 0x6f014U;
constexpr uint32_t kGccPcie2PhyRefgen  = 0x6f034U;
constexpr uint32_t kGccPcieMdmClkref   = 0x8c00cU;
constexpr uint32_t kGccDdrssPcieSfTbu  = 0x8d058U;
constexpr uint32_t kGccAggrePcieTbu    = 0x9000cU;

/* DMA slab layout (16 MiB contiguous WCOMB mapped at PCI bus 0xb0000000) */
constexpr uint32_t kDmaBusBase  = 0xb0000000U;
constexpr uint32_t kDmaSize     = 16U * 1024U * 1024U;

/* ---- MHI 1.0 protocol constants (ColorOS mhi_internal.h / include/linux/mhi.h) ---- */
constexpr uint32_t kMhiMaxChan  = 112U;
constexpr uint32_t kMhiNumEr    = 5U; /* ER 0=ctrl, ER 1=sahara/efs, ER 2=ipcr, ER 3=hw_ul, ER 4=hw_dl */
constexpr uint32_t kMhiNumHwEr  = 2U;

constexpr uint32_t kMhiRegLen        = 0x00U;
constexpr uint32_t kMhiVer           = 0x08U;
constexpr uint32_t kMhiCfg           = 0x10U;
constexpr uint32_t kMhiChDbOff       = 0x18U;
constexpr uint32_t kMhiErDbOff       = 0x20U;
constexpr uint32_t kMhiBhiOff        = 0x28U;
constexpr uint32_t kMhiBhieOff       = 0x2cU;
constexpr uint32_t kMhiCtrl          = 0x38U;
constexpr uint32_t kMhiStatus        = 0x48U;
constexpr uint32_t kMhiCcabapLo      = 0x58U;
constexpr uint32_t kMhiCcabapHi      = 0x5cU;
constexpr uint32_t kMhiEcabapLo      = 0x60U;
constexpr uint32_t kMhiEcabapHi      = 0x64U;
constexpr uint32_t kMhiCrcbapLo      = 0x68U;
constexpr uint32_t kMhiCrcbapHi      = 0x6cU;
constexpr uint32_t kMhiCrdbLo        = 0x70U;
constexpr uint32_t kMhiCrdbHi        = 0x74U;
constexpr uint32_t kMhiCtrlBaseLo    = 0x80U;
constexpr uint32_t kMhiCtrlBaseHi    = 0x84U;
constexpr uint32_t kMhiCtrlLimitLo   = 0x88U;
constexpr uint32_t kMhiCtrlLimitHi   = 0x8cU;
constexpr uint32_t kMhiDataBaseLo    = 0x98U;
constexpr uint32_t kMhiDataBaseHi    = 0x9cU;
constexpr uint32_t kMhiDataLimitLo   = 0xa0U;
constexpr uint32_t kMhiDataLimitHi   = 0xa4U;
constexpr uint32_t kMhiSocResetReq   = 0xb0U;

constexpr uint32_t kBhiImgAddrLo     = 0x08U;
constexpr uint32_t kBhiImgAddrHi     = 0x0cU;
constexpr uint32_t kBhiImgSize       = 0x10U;
constexpr uint32_t kBhiImgTxDb       = 0x18U;
constexpr uint32_t kBhiIntVec        = 0x20U;
constexpr uint32_t kBhiExecEnv       = 0x28U;
constexpr uint32_t kBhiStatus        = 0x2cU;
constexpr uint32_t kBhiErrCode       = 0x30U;
constexpr uint32_t kBhiErrDbg1       = 0x34U;
constexpr uint32_t kBhiErrDbg2       = 0x38U;
constexpr uint32_t kBhiErrDbg3       = 0x3cU;
constexpr uint32_t kBhiSerialNu      = 0x40U;
constexpr uint32_t kBhiMsmHwId0      = 0x4cU;

constexpr uint32_t kEePbl   = 0U;
constexpr uint32_t kEeSbl   = 1U;
constexpr uint32_t kEeAmss  = 2U;
constexpr uint32_t kEeRddm  = 3U;
constexpr uint32_t kEePthru = 5U;
constexpr uint32_t kEeEdl   = 6U;

constexpr uint32_t kStateReset = 0U;
constexpr uint32_t kStateReady = 1U;
constexpr uint32_t kStateM0    = 2U;

constexpr uint32_t kChSaharaUl = 2U;
constexpr uint32_t kChSaharaDl = 3U;
constexpr uint32_t kChEfsUl    = 10U;
constexpr uint32_t kChEfsDl    = 11U;
constexpr uint32_t kChIpcrUl   = 20U;
constexpr uint32_t kChIpcrDl   = 21U;
constexpr uint32_t kChIpHwUl   = 100U;
constexpr uint32_t kChIpHwDl   = 101U;

struct __attribute__((packed, aligned(4))) MhiEventCtxt {
    uint32_t cfg;     /* [7:0] rsvd, [15:8] intmodc, [31:16] intmodt */
    uint32_t ertype;  /* 1 = valid */
    uint32_t msivec;
    uint64_t rbase;
    uint64_t rlen;
    uint64_t rp;
    uint64_t wp;
};

struct __attribute__((packed, aligned(4))) MhiChanCtxt {
    uint32_t cfg;     /* [7:0] chstate, [9:8] brstmode, [15:10] pollcfg */
    uint32_t chtype;  /* 1 = OUTBOUND (UL), 2 = INBOUND (DL) */
    uint32_t erindex;
    uint64_t rbase;
    uint64_t rlen;
    uint64_t rp;
    uint64_t wp;
};

struct __attribute__((packed, aligned(4))) MhiCmdCtxt {
    uint32_t rsvd[3];
    uint64_t rbase;
    uint64_t rlen;
    uint64_t rp;
    uint64_t wp;
};

struct MhiTre {
    uint64_t ptr;
    uint32_t dw0;
    uint32_t dw1;
};

static_assert(sizeof(MhiEventCtxt) == 44, "MhiEventCtxt must be 44 bytes");
static_assert(sizeof(MhiChanCtxt) == 44, "MhiChanCtxt must be 44 bytes");
static_assert(sizeof(MhiCmdCtxt) == 44, "MhiCmdCtxt must be 44 bytes");
static_assert(sizeof(MhiTre) == 16, "MhiTre must be 16 bytes");

/* ---- MMIO helper ---- */
struct MmioWin {
    IOMemoryMap *map;
    volatile uint8_t *va;
    size_t len;

    bool open(uint64_t pa, size_t bytes) {
        if (va) return true;
        IODeviceMemory *mem = IODeviceMemory::withRange(pa, bytes);
        if (!mem) return false;
        map = mem->map(kIOMapAnywhere | kIOMapInhibitCache);
        mem->release();
        len = bytes;
        va = map ? reinterpret_cast<volatile uint8_t *>(map->getVirtualAddress()) : nullptr;
        return va != nullptr;
    }
    uint32_t rd(size_t off) const {
        if (!va || off + 4 > len) return 0xffffffffU;
        uint32_t v = *reinterpret_cast<volatile uint32_t *>(va + off);
        __asm__ volatile("dmb oshld" ::: "memory");
        return v;
    }
    void wr(size_t off, uint32_t v) const {
        if (!va || off + 4 > len) return;
        *reinterpret_cast<volatile uint32_t *>(va + off) = v;
        __asm__ volatile("dsb oshst" ::: "memory");
    }
};

struct ChanRing {
    uint32_t chid;
    uint32_t erindex;
    uint32_t chtype; /* 1=UL, 2=DL */
    uint32_t brstmode; /* 2=DISABLE, 3=ENABLE */
    uint32_t els;
    uint32_t buf_size;
    MhiTre  *ring;
    uint64_t ring_bus;
    uint8_t *buf_va;
    uint64_t buf_bus;
    uint32_t wp_idx;
    uint32_t rp_idx;
    uint32_t db_off;
    bool     started;
    uint32_t tx_done;
    uint32_t rx_done;
};

struct EvRing {
    uint32_t idx;
    uint32_t els;
    uint32_t msi;
    uint32_t intmod;
    MhiTre  *ring;
    uint64_t ring_bus;
    uint32_t rp_idx;
    uint32_t db_off;
    uint32_t events;
};

struct QrtrSvc {
    uint32_t svc;
    uint32_t inst;
    uint32_t node;
    uint32_t port;
};

constexpr uint32_t kDlQueueCap = 64U;
struct DlQueuedPkt {
    uint32_t chid;
    uint32_t len;
    uint8_t  data[4096];
};

constexpr uint32_t kIpHwQueueCap = 16U;
struct IpHwQueuedPkt {
    uint32_t len;
    uint8_t  data[16384];
};

struct EfsSlot {
    uint32_t    imgId;
    const char *partName;
    const char *binPath;
    size_t      partSize;
    size_t      effSize;
    bool        hasData;
    bool        needPrepend;
    uint8_t     hdr512[512];
};

struct BasebandState {
    MmioWin gcc, parf, phy, dbi, iatu, conf, bar0, tlmm, smmu, spmiCh;
    IOBufferMemoryDescriptor *dmaDesc;
    uint8_t *dmaVa;
    uint64_t dmaPa;
    uint32_t dmaBump;
    struct smmu_plan smmuRc, smmuEp;

    /* MHI contexts & rings */
    MhiChanCtxt  *chanCtxt;
    uint64_t      chanCtxtBus;
    MhiEventCtxt *erCtxt;
    uint64_t      erCtxtBus;
    MhiCmdCtxt   *cmdCtxt;
    uint64_t      cmdCtxtBus;
    MhiTre       *cmdRing;
    uint64_t      cmdRingBus;
    uint32_t      cmdWpIdx;
    uint32_t      cmdEls;
    volatile uint32_t cmdDoneSeq;
    volatile uint32_t cmdDoneCode;

    EvRing   er[kMhiNumEr];
    ChanRing saharaUl, saharaDl;
    ChanRing efsUl, efsDl;
    ChanRing ipcrUl, ipcrDl;
    ChanRing ipHwUl, ipHwDl;
    EfsSlot  efsSlots[3]; /* id=16, 17, 20 */

    /* Non-recursive DL RX queue (prevents re-entrant ER processing during Sahara UL TX) */
    DlQueuedPkt   dlQ[kDlQueueCap];
    uint32_t      dlQHead;
    uint32_t      dlQTail;
    uint32_t      dlQDrop;
    IpHwQueuedPkt ipHwQ[kIpHwQueueCap];
    uint32_t      ipHwQHead;
    uint32_t      ipHwQTail;
    uint32_t      ipHwQDrop;
    uint8_t       qrtrTxBuf[4096];
    uint8_t       ipHwTxBuf[2048];

    /* BHI & Sahara streaming DMA scratch */
    uint8_t  *bhiBufVa;
    uint64_t  bhiBufBus;
    uint32_t  bhiBufCap;

    uint32_t chdbOff, erdbOff, bhiOff, bhieOff;
    uint32_t mhiVer, mhiCfgOrig, serialNu, hwId0;
    uint32_t epVidDid, linkStts, dllStts, msiCap, msiEnabled, msiCtrlAfter;
    uint32_t phySt, bhiMs, bhiSt, spmiOk;
    uint32_t stage;
    int32_t  lastErr;
    volatile uint32_t curEe;
    volatile uint32_t curMhiState;
    volatile uint32_t msiTotal;
    volatile uint32_t msiCounts[kMsiVecCount];
    volatile uint32_t wakeSeq;

    /* Sahara tracking */
    bool     saharaStarted;
    bool     saharaComplete;
    uint32_t saharaHellos;
    uint32_t saharaReqs;
    uint32_t saharaDoneCount;
    uint32_t saharaLastId;
    uint32_t saharaMissingId;
    uint32_t saharaErrCount;
    uint64_t saharaBytes;
    uint32_t saharaLogCount;

    /* EFS / IPCR / QRTR tracking */
    bool     eeAmssEventRx;
    uint64_t eeAmssPollMs;
    bool     amssStarted;
    uint32_t efsRxPkts;
    uint32_t ipcrRxPkts;
    uint32_t ipcrTxPkts;
    uint32_t qrtrBadPkts;
    uint32_t qrtrCtrlLogs;
    uint32_t qrtrRemoteNode;
    uint8_t  qrtrPeerVer;
    bool     qrtrHelloSent;
    bool     qrtrHelloRx;
    uint32_t qrtrSvcCount;
    QrtrSvc  qrtrSvcs[96];
    bool     dmsProbed;
    bool     uimProbed;
    bool     wdaProbed;
    uint32_t dmsRespCount;
    uint32_t uimRespCount;
    uint32_t wdaRespCount;
    uint32_t dmsImeiLen;
    uint32_t dmsOpMode;
    uint32_t uimSlots;
    uint32_t uimCardSt[2];
    uint32_t uimAppCnt;
    uint32_t ipHwRxPkts;
    uint32_t ipHwTxPkts;
    uint32_t ipHwDeliverPkts;
    uint32_t qcomQrtrTx;
    uint32_t qcomQrtrRx;
    bool     qcomCtorsDone;
    bool     qcomConfigured;
    uint64_t amssStartMs;
    volatile uint32_t dataKickSeq;
    void   (*dataRxCb)(uint32_t mux, const uint8_t *ip, uint32_t length, uint32_t ip_version);
    char     dmsRev[96];
    char     dmsMfr[64];
    char     dmsModel[64];

    /* Runtime control */
    bool     workerStarted;
    volatile bool resetReq;
};

BasebandState bb;

void bbLog(const char *fmt, ...) {
    char body[240];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    if (qcom_usb_debug_write) {
        char out[272];
        const int n = snprintf(out, sizeof(out), "SMBB321 %s\n", body);
        if (n > 0) qcom_usb_debug_write(out, size_t(n) < sizeof(out) ? size_t(n) : sizeof(out) - 1);
    } else {
        printf("SMBB321 %s\n", body);
    }
}

uint64_t nowMs() {
    uint64_t abs = mach_absolute_time(), ns = 0;
    absolutetime_to_nanoseconds(abs, &ns);
    return ns / 1000000ULL;
}

/* ---- TLMM SOUTH helpers ---- */
uint32_t tlmmRdCfg(unsigned pin) { return bb.tlmm.rd(pin * 0x1000U); }
uint32_t tlmmRdIo(unsigned pin)  { return bb.tlmm.rd(pin * 0x1000U + 4U); }
void tlmmSetInput(unsigned pin, uint32_t pull) {
    /* func=0, oe=0, drv=2mA (0) */
    bb.tlmm.wr(pin * 0x1000U, pull & 3U);
}
void tlmmSetFunc(unsigned pin, uint32_t func, uint32_t pull, uint32_t drv2mAUnits) {
    const uint32_t drv = drv2mAUnits ? ((drv2mAUnits - 1U) & 7U) : 0U;
    bb.tlmm.wr(pin * 0x1000U, (pull & 3U) | ((func & 0xfU) << 2) | (drv << 6));
}
void tlmmSetOutput(unsigned pin, int level, uint32_t pull) {
    /* Set level first, then OE=1 so pad never glitches */
    bb.tlmm.wr(pin * 0x1000U + 4U, level ? 2U : 0U);
    bb.tlmm.wr(pin * 0x1000U, (1U << 9) | (pull & 3U));
    bb.tlmm.wr(pin * 0x1000U + 4U, level ? 2U : 0U);
}
uint32_t tlmmIn(unsigned pin) { return tlmmRdIo(pin) & 1U; }

/* ---- Apps SMMU I/O callbacks for SmmuBypass.h ---- */
uint32_t smmuRd(void *, uint32_t off) { return bb.smmu.rd(off); }
void     smmuWr(void *, uint32_t off, uint32_t val) { bb.smmu.wr(off, val); }

/* ---- PMX55 SPMI PON Warm Reset (SID=0x08, base=0x0800, PPID=0x808) ---- */
bool pmx55SpmiWrite(uint32_t regAddr, uint8_t val) {
    if (!bb.spmiCh.va) return false;
    const uint32_t cmd = (regAddr & 0xffU) << 4; /* OP_EXT_WRITEL = 0 */
    bb.spmiCh.wr(0x10U, val);
    bb.spmiCh.wr(0x00U, cmd);
    for (unsigned i = 0; i < 1000U; ++i) {
        const uint32_t st = bb.spmiCh.rd(0x08U);
        if (st & 1U) {
            if (st & 0xeU) {
                bbLog("SPMI_WR_ERR reg=0x%04x val=0x%02x st=0x%x", regAddr, val, st);
                return false;
            }
            return true;
        }
        IODelay(1);
    }
    bbLog("SPMI_WR_TO reg=0x%04x val=0x%02x", regAddr, val);
    return false;
}

bool pmx55WarmReset() {
    if (!kebab_spmi_bus_ready || !kebab_spmi_bus_init || !kebab_spmi_scan ||
        !kebab_spmi_bus_channel_physical || !kebab_spmi_bus_lock || !kebab_spmi_bus_unlock) {
        bbLog("SPMI unavailable (weak imports missing)");
        return false;
    }
    if (!kebab_spmi_bus_ready() && !kebab_spmi_bus_init()) {
        bbLog("SPMI bus init failed");
        return false;
    }
    struct kebab_spmi_match matches[4];
    memset(matches, 0, sizeof(matches));
    kebab_spmi_bus_lock();
    const uint32_t n = kebab_spmi_scan(0x808U, matches, 4);
    if (n == 0) {
        kebab_spmi_bus_unlock();
        bbLog("SPMI PMX55 PPID 0x808 not found");
        return false;
    }
    const uint32_t apid = matches[0].apid;
    const uint32_t writeEe = matches[0].write_ee;
    uint8_t subtype = 0, ponReason = 0;
    if (kebab_spmi_obs_read_ex) {
        (void)kebab_spmi_obs_read_ex(apid, 0x08U, 0x0805U, 1, false, true, &subtype);
        (void)kebab_spmi_obs_read_ex(apid, 0x08U, 0x08c0U, 2, false, true, &ponReason);
    }
    if (writeEe != 0U) {
        kebab_spmi_bus_unlock();
        bbLog("SPMI PMX55 apid=0x%03x write_ee=%u (not EE0)", apid, writeEe);
        return false;
    }
    const uint64_t chPa = kebab_spmi_bus_channel_physical(apid);
    if (!bb.spmiCh.open(chPa, 0x1000U)) {
        kebab_spmi_bus_unlock();
        bbLog("SPMI PMX55 map chPa=0x%llx failed", (unsigned long long)chPa);
        return false;
    }
    /* ColorOS qpnp_pon_modem_pwr_off(PON_POWER_OFF_WARM_RESET = 1):
     * 0x863 = 0, udelay(500), 0x862 = 1, 0x863 = 0x80, udelay(500), 0x864 = 0xa5 */
    bool ok = pmx55SpmiWrite(0x0863U, 0x00U);
    IODelay(500);
    if (ok) ok = pmx55SpmiWrite(0x0862U, 0x01U);
    if (ok) ok = pmx55SpmiWrite(0x0863U, 0x80U);
    IODelay(500);
    if (ok) ok = pmx55SpmiWrite(0x0864U, 0xa5U);
    kebab_spmi_bus_unlock();
    bbLog("SPMI PMX55 warm_reset apid=0x%03x subtype=0x%02x pon=0x%02x ok=%u",
          apid, subtype, ponReason, ok ? 1U : 0U);
    if (ok) IOSleep(150);
    return ok;
}

/* ---- DMA slab bump allocator (16 MiB WCOMB, naturally aligned) ---- */
void *dmaAlloc(uint32_t bytes, uint32_t align, uint64_t *outBus) {
    if (!bb.dmaVa || bytes == 0) return nullptr;
    if (align < 64U) align = 64U;
    const uint32_t off = (bb.dmaBump + align - 1U) & ~(align - 1U);
    if (off + bytes > kDmaSize) return nullptr;
    bb.dmaBump = off + bytes;
    void *p = bb.dmaVa + off;
    memset(p, 0, bytes);
    __asm__ volatile("dsb sy" ::: "memory");
    if (outBus) *outBus = uint64_t(kDmaBusBase) + off;
    return p;
}

bool allocDmaSlab() {
    if (bb.dmaVa) return true;
    const IOOptionBits opts = static_cast<IOOptionBits>(kIODirectionInOut) |
                              static_cast<IOOptionBits>(kIOMemoryMapperNone) |
                              kIOMemoryPhysicallyContiguous;
    IOBufferMemoryDescriptor *d = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, opts, kDmaSize, 0xfffffffffffff000ULL);
    if (!d) { bbLog("DMA alloc failed (%u bytes)", kDmaSize); return false; }
    if (d->prepare() != kIOReturnSuccess) { d->release(); return false; }
    IOByteCount contig = 0;
    const uint64_t pa = static_cast<uint64_t>(d->getPhysicalSegment(0, &contig, kIOMemoryMapperNone));
    uint8_t *va = static_cast<uint8_t *>(d->getBytesNoCopy());
    if (!pa || !va || contig < kDmaSize) {
        d->complete(); d->release();
        bbLog("DMA not contiguous pa=0x%llx contig=%llu", (unsigned long long)pa, (unsigned long long)contig);
        return false;
    }
    flush_dcache(static_cast<vm_offset_t>(pa), kDmaSize, 1);
    for (uint64_t off = 0; off < kDmaSize; off += 4096ULL) {
        pmap_set_cache_attributes(static_cast<ppnum_t>((pa + off) >> 12), VM_WIMG_WCOMB);
    }
    __asm__ volatile("dsb sy\n\tisb" ::: "memory");
    bb.dmaDesc = d;
    bb.dmaVa = va;
    bb.dmaPa = pa;
    bb.dmaBump = 0;
    bbLog("DMA slab ready bytes=%u pa=0x%llx bus=0x%x", kDmaSize, (unsigned long long)pa, kDmaBusBase);
    return true;
}

/* ---- PCIe2 iATU & config space helpers ---- */
void iatuOut(uint32_t idx, uint32_t type, uint32_t hostBase, uint32_t targetLo, uint32_t size) {
    const uint32_t r = idx * 0x200U;
    bb.iatu.wr(r + 0x04U, 0);
    bb.iatu.wr(r + 0x00U, type);
    bb.iatu.wr(r + 0x08U, hostBase);
    bb.iatu.wr(r + 0x0cU, 0);
    bb.iatu.wr(r + 0x10U, hostBase + size - 1U);
    bb.iatu.wr(r + 0x14U, targetLo);
    bb.iatu.wr(r + 0x18U, 0);
    bb.iatu.wr(r + 0x04U, 0x80000000U);
}

bool iatuIn64(uint32_t idx, uint32_t pciBase, uint64_t sysBase, uint32_t size) {
    const uint32_t r = 0x100U + idx * 0x200U;
    const uint32_t sysLo = static_cast<uint32_t>(sysBase & 0xffffffffULL);
    const uint32_t sysHi = static_cast<uint32_t>(sysBase >> 32);
    bb.iatu.wr(r + 0x04U, 0);
    bb.iatu.wr(r + 0x00U, 0);
    bb.iatu.wr(r + 0x08U, pciBase);
    bb.iatu.wr(r + 0x0cU, 0);
    bb.iatu.wr(r + 0x10U, pciBase + size - 1U);
    bb.iatu.wr(r + 0x20U, 0);
    bb.iatu.wr(r + 0x14U, sysLo);
    bb.iatu.wr(r + 0x18U, sysHi);
    bb.iatu.wr(r + 0x04U, 0x80000000U);
    const uint32_t c2 = bb.iatu.rd(r + 0x04U);
    const uint32_t tLo = bb.iatu.rd(r + 0x14U);
    const uint32_t tHi = bb.iatu.rd(r + 0x18U);
    return (c2 & 0x80000000U) && tLo == sysLo && tHi == sysHi;
}

uint32_t confRd32(uint32_t off) { return bb.conf.rd(off & ~3U); }
void     confWr32(uint32_t off, uint32_t v) { bb.conf.wr(off & ~3U, v); }
uint16_t confRd16(uint32_t off) {
    const uint32_t w = confRd32(off);
    return static_cast<uint16_t>((w >> ((off & 2U) * 8U)) & 0xffffU);
}
void confWr16(uint32_t off, uint16_t v) {
    const uint32_t shift = (off & 2U) * 8U;
    const uint32_t w = (confRd32(off) & ~(0xffffU << shift)) | (uint32_t(v) << shift);
    confWr32(off, w);
}

uint8_t crc8Bdf(uint16_t bdf) {
    uint8_t crc = 0;
    const uint8_t bytes[2] = { static_cast<uint8_t>(bdf >> 8), static_cast<uint8_t>(bdf & 0xffU) };
    for (unsigned b = 0; b < 2; ++b) {
        crc ^= bytes[b];
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 0x80U) ? static_cast<uint8_t>((crc << 1) ^ 0x07U) : static_cast<uint8_t>(crc << 1);
        }
    }
    return crc;
}

void msiIrqHandler(void *ctx) {
    const uint32_t vec = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ctx));
    if (vec < kMsiVecCount) bb.msiCounts[vec]++;
    bb.msiTotal++;
    bb.wakeSeq++;
}

/* ---- Stage 1..4: PCIe2 + ESOC + Enumeration + SMMU + MSI ---- */
bool bringupPcie2() {
    bb.stage = 1;
    if (!bb.gcc.open(kGccPa, kGccSize) ||
        !bb.parf.open(kParfPa, kParfSize) ||
        !bb.phy.open(kPhyPa, kPhySize) ||
        !bb.dbi.open(kDbiPa, kDbiSize) ||
        !bb.iatu.open(kIatuPa, kIatuSize) ||
        !bb.conf.open(kConfPa, kConfSize) ||
        !bb.bar0.open(kBar0Pa, kBar0Size) ||
        !bb.tlmm.open(kTlmmSouthPa, kTlmmSize) ||
        !bb.smmu.open(kSmmuPa, kSmmuSize)) {
        bbLog("MMIO map failed");
        bb.lastErr = -12;
        return false;
    }

    /* Inspect & configure SOUTH TLMM ESOC + PCIe2 pins */
    bb.stage = 2;
    const uint32_t initErr = tlmmIn(kGpioMdmErrFatal);
    const uint32_t initSts = tlmmIn(kGpioMdmStatus);
    const uint32_t initPerst = tlmmRdIo(kGpioPerst);
    const uint32_t initWake = tlmmIn(kGpioWake);
    bbLog("ESOC_INIT mdm_sts=%u mdm_err=%u perst_io=0x%x wake=%u", initSts, initErr, initPerst, initWake);

    tlmmSetInput(kGpioMdmErrFatal, 0);
    tlmmSetInput(kGpioMdmStatus, 0);
    tlmmSetOutput(kGpioApErrFatal, 0, 0);
    tlmmSetOutput(kGpioApStatus, 0, 0);
    /* Assert PERST# low before power/clocks/reset */
    tlmmSetOutput(kGpioPerst, 0, 1); /* pull-down, output low */
    tlmmSetFunc(kGpioClkreq, 1U, 3U, 1U); /* pci_e2 func 1, pull-up, 2mA */
    tlmmSetInput(kGpioWake, 3U); /* pull-up */
    IOSleep(2);

    /* Trigger PMX55 warm reset so SDX55M starts cleanly in PBL waiting on PCIe2 */
    bb.spmiOk = pmx55WarmReset() ? 1U : 0U;
    tlmmSetOutput(kGpioApStatus, 1, 0);
    bbLog("ESOC_POST mdm_sts=%u mdm_err=%u", tlmmIn(kGpioMdmStatus), tlmmIn(kGpioMdmErrFatal));

    /* Idempotently vote PCIe PHY rails (already voted by PCIe0 Wi-Fi) */
    bb.stage = 3;
    (void)alioth_rpmh_rail_vote("ldoa5", 880);
    (void)alioth_rpmh_rail_vote("ldoa9", 1200);
    IOSleep(2);

    /* Power on PCIe2 GDSC */
    uint32_t gdscr = bb.gcc.rd(kGccPcie2Gdscr);
    bb.gcc.wr(kGccPcie2Gdscr, gdscr & ~1U);
    uint32_t waited = 0;
    for (; waited < 100U; ++waited) {
        gdscr = bb.gcc.rd(kGccPcie2Gdscr);
        if (gdscr & (1U << 31)) break;
        IOSleep(1);
    }
    if (!(gdscr & (1U << 31))) {
        bbLog("PCIE2 GDSC failed gdscr=0x%x", gdscr);
        bb.lastErr = -5;
        return false;
    }

    /* Configure PCIe2 aux clock src (19.2 MHz XO div 1) & vote PCIe2 clocks (bits 10..14, NOT pipe 15 yet) */
    bb.gcc.wr(kGccPcie2AuxSrc + 4U, 0);
    bb.gcc.wr(kGccPcie2AuxSrc + 8U, 0);
    bb.gcc.wr(kGccPcie2AuxSrc + 12U, 0);
    bb.gcc.wr(kGccPcie2AuxSrc + 16U, 0);
    bb.gcc.wr(kGccPcie2AuxSrc + 0U, 2U);
    IOSleep(1);

    const uint32_t nonPipeVotes = (0x1fU << 10); /* bits 10..14 */
    bb.gcc.wr(kGccPcie2Vote, bb.gcc.rd(kGccPcie2Vote) | nonPipeVotes);
    bb.gcc.wr(kGccPcieMdmClkref, bb.gcc.rd(kGccPcieMdmClkref) | 1U);
    bb.gcc.wr(kGccPciePhyAux, bb.gcc.rd(kGccPciePhyAux) | 1U);
    /* Ensure shared 100 MHz PHY refgen src is running (never reset shared 0x6f000/0x6f010!) */
    if ((bb.gcc.rd(kGccPcieRefgenSrc) & 0x80000000U) != 0U) {
        bb.gcc.wr(kGccPcieRefgenSrc + 4U, 0x105U);
        bb.gcc.wr(kGccPcieRefgenSrc, 2U);
        IOSleep(1);
    }
    bb.gcc.wr(kGccPcie2PhyRefgen, bb.gcc.rd(kGccPcie2PhyRefgen) | 1U);
    bb.gcc.wr(kGccAggrePcieTbu, bb.gcc.rd(kGccAggrePcieTbu) | 1U);
    bb.gcc.wr(kGccDdrssPcieSfTbu, bb.gcc.rd(kGccDdrssPcieSfTbu) | 1U);
    IOSleep(2);

    bbLog("PCIE2_CLK gdscr=0x%x(%ums) vote=0x%x aux=0x%x slv=0x%x mstr=0x%x cfg=0x%x refgen=0x%x mdmref=0x%x",
          gdscr, waited, bb.gcc.rd(kGccPcie2Vote), bb.gcc.rd(0x6028U), bb.gcc.rd(0x6014U),
          bb.gcc.rd(0x601cU), bb.gcc.rd(0x6024U), bb.gcc.rd(kGccPcie2PhyRefgen), bb.gcc.rd(kGccPcieMdmClkref));

    /* Pulse PCIe2 core reset & configure PARF (ColorOS pci-msm.c:4520-4566) */
    bb.gcc.wr(kGccPcie2Bcr, 1U);
    IOSleep(1);
    bb.gcc.wr(kGccPcie2Bcr, 0U);
    IOSleep(2);

    bb.parf.wr(0x1000U, 4U); /* PARF_DEVICE_TYPE = RC */
    bb.parf.wr(0x0020U, bb.parf.rd(0x0020U) & ~(1U << 5)); /* PM_CTRL: allow L1 */
    bb.parf.wr(0x0040U, bb.parf.rd(0x0040U) & ~1U); /* PHY_CTRL */
    bb.parf.wr(0x004cU, bb.parf.rd(0x004cU) & ~(1U << 12)); /* PHY_REFCLK */
    bb.parf.wr(0x0350U, 0U); /* DBI_BASE_ADDR */
    if (bb.parf.rd(0x0350U) != 0U) {
        bbLog("PCIE2 PARF DBI_BASE readback=0x%x", bb.parf.rd(0x0350U));
        bb.lastErr = -5;
        return false;
    }
    bb.parf.wr(0x0000U, 0x365eU); /* PARF_SYS_CTRL */
    bb.parf.wr(0x0174U, bb.parf.rd(0x0174U) | (1U << 4)); /* MHI_CLOCK_RESET_CTRL */
    bb.parf.wr(0x022cU, 0U); /* INT_ALL_MASK = 0 */
    bb.parf.wr(0x0228U, 0xffffffffU); /* INT_ALL_CLEAR */
    bb.parf.wr(0x0358U, 0x4000000U); /* SLV_ADDR_SPACE_SIZE = 64 MiB */
    bb.parf.wr(0x01a8U, bb.parf.rd(0x01a8U) | (1U << 31)); /* AXI_MSTR_WR_ADDR_HALT */

    /* Pulse PCIe2 PHY reset, write 136-entry Gen3 x2 QMP PHY sequence, enable pipe clk, wait status bit 6 == 0 */
    bb.gcc.wr(kGccPcie2PhyBcr, 1U);
    IOSleep(1);
    bb.gcc.wr(kGccPcie2PhyBcr, 0U);
    IOSleep(10);
    bb.gcc.wr(kGccPciePhyAux, bb.gcc.rd(kGccPciePhyAux) | 1U);
    bb.gcc.wr(kGccPcie2PhyRefgen, bb.gcc.rd(kGccPcie2PhyRefgen) | 1U);

    for (unsigned i = 0; i < sizeof(kPcie2PhySeq) / sizeof(kPcie2PhySeq[0]); ++i) {
        bb.phy.wr(kPcie2PhySeq[i].reg, kPcie2PhySeq[i].val);
    }
    __asm__ volatile("dsb sy" ::: "memory");
    IOSleep(2);

    /* Enable pcie_2_pipe_clk (bit 15) AFTER phy-sequence */
    bb.gcc.wr(kGccPcie2Vote, bb.gcc.rd(kGccPcie2Vote) | (1U << 15));
    uint32_t phySt = 0;
    uint32_t phyWait = 0;
    for (; phyWait < 100U; ++phyWait) {
        phySt = bb.phy.rd(0xa14U);
        if ((phySt & (1U << 6)) == 0U) break; /* ColorOS pci-msm.c:3699: ready when bit 6 == 0! */
        IOSleep(1);
    }
    bb.phySt = phySt;
    bbLog("PCIE2_PHY status=0x%x ready=%u wait=%ums pipe_halt=0x%x",
          phySt, ((phySt & (1U << 6)) == 0U) ? 1U : 0U, phyWait, bb.gcc.rd(0x602cU));
    if ((phySt & (1U << 6)) != 0U) {
        bb.lastErr = -60;
        return false;
    }

    /* Release PERST# (ep_latency = 10 ms) & train link */
    bb.stage = 4;
    IOSleep(10);
    tlmmSetOutput(kGpioPerst, 1, 1); /* PERST# released */
    IOSleep(10);

    uint32_t v = bb.dbi.rd(0x080cU);
    bb.dbi.wr(0x080cU, (v & ~0x1f00U) | (1U << 8));
    bb.dbi.wr(0x08a8U, bb.dbi.rd(0x08a8U) | 0x20U);
    bb.dbi.wr(0x0890U, bb.dbi.rd(0x0890U) & ~1U);
    const uint32_t misc = bb.dbi.rd(0x08bcU);
    bb.dbi.wr(0x08bcU, misc | 1U);
    bb.dbi.wr(0x0154U, 0x55555555U);
    bb.dbi.wr(0x08bcU, misc & ~1U);
    v = bb.dbi.rd(0x0078U);
    bb.dbi.wr(0x0078U, (v & ~0x7000U) | (5U << 12));

    bb.parf.wr(0x01b0U, bb.parf.rd(0x01b0U) | (1U << 8)); /* LTSSM_EN */

    bool linkUp = false;
    uint32_t elbi = 0, dll = 0;
    for (uint32_t ms = 0; ms < 1000U; ms += 5U) {
        elbi = bb.dbi.rd(0x0f28U);
        dll  = bb.dbi.rd(0x0080U);
        if ((elbi & 0x400U) && (dll & (1U << 29))) {
            linkUp = true;
            bbLog("PCIE2_LINK UP ms=%u elbi=0x%x dll=0x%x speed=Gen%u width=x%u ltssm=0x%x",
                  ms, elbi, dll, (dll >> 16) & 0xfU, (dll >> 20) & 0x3fU, bb.parf.rd(0x01b0U));
            break;
        }
        IOSleep(5);
    }
    bb.linkStts = elbi;
    bb.dllStts = dll;
    if (!linkUp) {
        bbLog("PCIE2_LINK TIMEOUT elbi=0x%x(st=0x%x) dll=0x%x ltssm=0x%x mdm_sts=%u mdm_err=%u",
              elbi, (elbi >> 12) & 0x3fU, dll, bb.parf.rd(0x01b0U),
              tlmmIn(kGpioMdmStatus), tlmmIn(kGpioMdmErrFatal));
        bb.lastErr = -60;
        return false;
    }

    /* Configure RC header (bus 0/1/ff, Type-1 mem window = BAR0 only so inbound DMA/MSI go upstream!) */
    bb.stage = 5;
    const uint32_t m0 = bb.dbi.rd(0x08bcU);
    bb.dbi.wr(0x08bcU, m0 | 1U);
    bb.dbi.wr(0x0004U, (bb.dbi.rd(0x0004U) & 0xffff0000U) | 0x0007U);
    bb.dbi.wr(0x0010U, 0U);
    bb.dbi.wr(0x0014U, 0U);
    bb.dbi.wr(0x0018U, (bb.dbi.rd(0x0018U) & 0xff000000U) | 0x00ff0100U);
    bb.dbi.wr(0x0020U, 0x64306430U); /* BAR0 0x64300000..0x643fffff only */
    bb.dbi.wr(0x0024U, 0x0000fff0U);
    bb.dbi.wr(0x0028U, 0U);
    bb.dbi.wr(0x002cU, 0U);
    bb.dbi.wr(0x08bcU, m0 & ~1U);
    bb.dbi.wr(0x0104U, bb.dbi.rd(0x0104U));
    bb.dbi.wr(0x0110U, bb.dbi.rd(0x0110U));
    bb.dbi.wr(0x0078U, (bb.dbi.rd(0x0078U) & 0xffffU) | (0x000fU << 16));

    /* PARF BDF->SID hash table: 0x0000 -> sid_off 0 (0x1d00), 0x0100 -> sid_off 1 (0x1d01) */
    for (unsigned i = 0; i < 256U; ++i) bb.parf.wr(0x2000U + 4U * i, 0U);
    bb.parf.wr(0x2c00U, bb.parf.rd(0x2c00U) & ~1U);
    const uint8_t bdfHash = crc8Bdf(0x0100U);
    bb.parf.wr(0x2000U + 4U * bdfHash, (0x0100U << 16) | (1U << 8));

    /* Outbound iATU0 -> CFG0 bus 1 dev 0 fn 0 */
    iatuOut(0, 4U, static_cast<uint32_t>(kConfPa), (1U << 24), 0x100000U);
    uint32_t id = 0xffffffffU;
    for (unsigned ms = 0; ms < 200U; ms += 5U) {
        id = confRd32(0x00U);
        if (id != 0xffffffffU && id != 0U) break;
        IOSleep(5);
    }
    bb.epVidDid = id;
    if ((id & 0xffffU) != 0x17cbU) {
        bbLog("PCIE2_ENUM unexpected id=0x%08x", id);
        bb.lastErr = -19;
        return false;
    }

    /* Probe BAR0 size, assign 0x64300000, enable MEM + BusMaster + outbound iATU1 */
    confWr32(0x10U, 0xffffffffU);
    const uint32_t barMask = confRd32(0x10U);
    confWr32(0x10U, static_cast<uint32_t>(kBar0Pa));
    confWr32(0x14U, 0U);
    confWr16(0x04U, 0x0006U); /* MEM | BusMaster */
    iatuOut(1, 0U, static_cast<uint32_t>(kBar0Pa), static_cast<uint32_t>(kBar0Pa), static_cast<uint32_t>(kBar0Size));
    bbLog("PCIE2_ENUM id=0x%08x bar0=0x%x(mask=0x%x) cmd=0x%04x hash=0x%02x",
          id, confRd32(0x10U), barMask, confRd16(0x04U), bdfHash);

    /* Allocate 16 MiB WCOMB DMA slab & configure Apps SMMU pass-through for SIDs 0x1d00 and 0x1d01 */
    bb.stage = 6;
    if (!allocDmaSlab()) { bb.lastErr = -12; return false; }

    struct smmu_io sio = {nullptr, smmuRd, smmuWr};
    bb.smmuRc = smmu_plan_bypass(&sio, kSidRc, bb.dmaPa, kDmaSize);
    const char *eRc = bb.smmuRc.error ? bb.smmuRc.error : smmu_configure_bypass(&sio, &bb.smmuRc, kSidRc);
    bb.smmuEp = smmu_plan_bypass(&sio, kSidEp, bb.dmaPa, kDmaSize);
    const char *eEp = bb.smmuEp.error ? bb.smmuEp.error : smmu_configure_bypass(&sio, &bb.smmuEp, kSidEp);
    bbLog("PCIE2_SMMU rc(0x%x)=slot%u/cb%u(%s) ep(0x%x)=slot%u/cb%u(%s)",
          kSidRc, bb.smmuRc.slot, bb.smmuRc.bank, eRc ? eRc : "ok",
          kSidEp, bb.smmuEp.slot, bb.smmuEp.bank, eEp ? eEp : "ok");
    if (eRc || eEp) { bb.lastErr = -5; return false; }

    /* Inbound iATU0 (MSI doorbell) & iATU1 (16 MiB DMA slab) */
    const bool okMsiAtu = iatuIn64(0, kMsiPciPage, kMsiSysPage, 0x1000U);
    const bool okDmaAtu = iatuIn64(1, kDmaBusBase, bb.dmaPa, kDmaSize);
    bbLog("PCIE2_IATU_IN msi=%u(0x%x->0x%x) dma=%u(0x%x->0x%llx)",
          okMsiAtu ? 1U : 0U, kMsiPciPage, kMsiSysPage,
          okDmaAtu ? 1U : 0U, kDmaBusBase, (unsigned long long)bb.dmaPa);
    if (!okMsiAtu || !okDmaAtu) { bb.lastErr = -5; return false; }

    /* Attach GIC SPIs 864..879 and enable endpoint MSI */
    uint32_t cap = confRd32(0x34U) & 0xffU;
    uint32_t msiCap = 0;
    for (int hops = 0; hops < 16 && cap >= 0x40U && cap < 0x100U; ++hops) {
        const uint32_t w = confRd32(cap);
        if ((w & 0xffU) == 0x05U) { msiCap = cap; break; }
        const uint32_t nxt = (w >> 8) & 0xffU;
        if (!nxt || nxt == cap) break;
        cap = nxt;
    }
    bb.msiCap = msiCap;
    if (msiCap && armcpu_spi_attach) {
        const uint16_t ctrl = confRd16(msiCap + 2U);
        const uint32_t mmc = (ctrl >> 1) & 7U;
        const uint32_t mme = (mmc > 4U) ? 4U : mmc; /* up to 16 vectors */
        const uint32_t nvec = 1U << mme;
        uint32_t attached = 0;
        for (uint32_t i = 0; i < nvec && i < kMsiVecCount; ++i) {
            uint32_t rb = 0; uint64_t rtr = 0;
            if (armcpu_spi_attach(kMsiIntBase + i, true, msiIrqHandler,
                                  reinterpret_cast<void *>(static_cast<uintptr_t>(i)), &rb, &rtr) == 0) {
                ++attached;
            }
        }
        confWr32(msiCap + 4U, kMsiPciAddr);
        const bool is64 = (ctrl & 0x0080U) != 0U;
        if (is64) confWr32(msiCap + 8U, 0U);
        /* GICD_SETSPI_NSR (0x17a10040) takes GIC INTID (864 = 0x360, 32-aligned) matching armcpu_spi_attach! */
        confWr16(msiCap + (is64 ? 0x0cU : 0x08U), static_cast<uint16_t>(kMsiIntBase));
        if (ctrl & 0x0100U) { /* Per-Vector Masking capable: unmask all vectors */
            confWr32(msiCap + (is64 ? 0x10U : 0x0cU), 0U);
        }
        confWr16(msiCap + 2U, static_cast<uint16_t>((ctrl & ~0x0070U) | (mme << 4) | 1U));
        confWr16(0x04U, 0x0406U); /* INTx disable | BusMaster | MEM */
        bb.msiEnabled = nvec;
        bb.msiCtrlAfter = confRd16(msiCap + 2U);
        bbLog("PCIE2_MSI cap=0x%x ctrl=0x%x->0x%x vecs=%u attached=%u addr=0x%x data=%u",
              msiCap, ctrl, bb.msiCtrlAfter, nvec, attached,
              confRd32(msiCap + 4U), confRd16(msiCap + (is64 ? 0x0cU : 0x08U)));
    }
    return true;
}

/* ---- MHI 1.0 low-level primitives ---- */
void mhiWriteDb(uint32_t dbOff, uint64_t wp) {
    __asm__ volatile("dsb sy" ::: "memory");
    bb.bar0.wr(dbOff + 4U, static_cast<uint32_t>(wp >> 32));
    bb.bar0.wr(dbOff + 0U, static_cast<uint32_t>(wp & 0xffffffffULL));
}

uint32_t mhiReadEe() {
    return bb.bar0.rd(bb.bhiOff + kBhiExecEnv);
}

uint32_t mhiReadState() {
    return (bb.bar0.rd(kMhiStatus) >> 8) & 0xffU;
}

void mhiSetState(uint32_t st) {
    uint32_t v = bb.bar0.rd(kMhiCtrl);
    v = (v & ~0x0000ff00U) | ((st & 0xffU) << 8);
    bb.bar0.wr(kMhiCtrl, v);
}

bool initMhiRings() {
    bb.chanCtxt = static_cast<MhiChanCtxt *>(dmaAlloc(sizeof(MhiChanCtxt) * kMhiMaxChan, 4096U, &bb.chanCtxtBus));
    bb.erCtxt   = static_cast<MhiEventCtxt *>(dmaAlloc(sizeof(MhiEventCtxt) * kMhiNumEr, 4096U, &bb.erCtxtBus));
    bb.cmdCtxt  = static_cast<MhiCmdCtxt *>(dmaAlloc(sizeof(MhiCmdCtxt), 4096U, &bb.cmdCtxtBus));
    bb.cmdEls   = 128U;
    bb.cmdRing  = static_cast<MhiTre *>(dmaAlloc(bb.cmdEls * sizeof(MhiTre), 4096U, &bb.cmdRingBus));
    bb.bhiBufCap = 1024U * 1024U; /* 1 MiB for sbl1.mbn + Sahara chunk streaming */
    bb.bhiBufVa  = static_cast<uint8_t *>(dmaAlloc(bb.bhiBufCap, 4096U, &bb.bhiBufBus));
    if (!bb.chanCtxt || !bb.erCtxt || !bb.cmdCtxt || !bb.cmdRing || !bb.bhiBufVa) return false;

    bb.cmdCtxt->rbase = bb.cmdRingBus;
    bb.cmdCtxt->rlen  = uint64_t(bb.cmdEls) * sizeof(MhiTre);
    bb.cmdCtxt->rp    = bb.cmdRingBus;
    bb.cmdCtxt->wp    = bb.cmdRingBus;
    bb.cmdWpIdx = 0;

    static const struct { uint32_t els, msi, intmod; } kErCfg[kMhiNumEr] = {
        {  64U, 1U, 0U }, /* ER 0: ctrl / cmd / EE / state */
        { 256U, 2U, 0U }, /* ER 1: SAHARA (2/3) + EFS (10/11) */
        { 256U, 3U, 0U }, /* ER 2: IPCR QRTR (20/21) */
        { 256U, 5U, 5U }, /* ER 3: HW IP_HW0 UL (100) */
        { 256U, 6U, 5U }, /* ER 4: HW IP_HW0 DL (101) */
    };
    for (uint32_t i = 0; i < kMhiNumEr; ++i) {
        EvRing &e = bb.er[i];
        e.idx = i;
        e.els = kErCfg[i].els;
        e.msi = kErCfg[i].msi;
        e.intmod = kErCfg[i].intmod;
        const uint32_t bytes = e.els * sizeof(MhiTre);
        e.ring = static_cast<MhiTre *>(dmaAlloc(bytes, bytes < 4096U ? 4096U : bytes, &e.ring_bus));
        if (!e.ring) return false;
        e.rp_idx = 0;
        e.events = 0;

        MhiEventCtxt &c = bb.erCtxt[i];
        c.cfg    = (e.intmod << 16);
        c.ertype = 1U; /* VALID */
        c.msivec = e.msi;
        c.rbase  = e.ring_bus;
        c.rlen   = bytes;
        c.rp     = e.ring_bus;
        c.wp     = e.ring_bus;
    }

    auto allocChan = [](ChanRing &ch, uint32_t id, uint32_t erIdx, uint32_t dir, uint32_t brst, uint32_t els, uint32_t bufSz) -> bool {
        ch.chid = id;
        ch.erindex = erIdx;
        ch.chtype = dir;
        ch.brstmode = brst;
        ch.els = els;
        ch.buf_size = bufSz;
        const uint32_t ringBytes = els * sizeof(MhiTre);
        ch.ring = static_cast<MhiTre *>(dmaAlloc(ringBytes, ringBytes < 4096U ? 4096U : ringBytes, &ch.ring_bus));
        ch.buf_va = static_cast<uint8_t *>(dmaAlloc(els * bufSz, 4096U, &ch.buf_bus));
        if (!ch.ring || !ch.buf_va) return false;
        ch.wp_idx = 0;
        ch.rp_idx = 0;
        ch.started = false;
        MhiChanCtxt &cc = bb.chanCtxt[id];
        cc.cfg     = (brst << 8); /* DISABLED, brstmode */
        cc.chtype  = dir;
        cc.erindex = erIdx;
        return true;
    };

    if (!allocChan(bb.saharaUl, kChSaharaUl, 1U, 1U, 2U, 64U, 4096U) ||
        !allocChan(bb.saharaDl, kChSaharaDl, 1U, 2U, 2U, 32U, 4096U) ||
        !allocChan(bb.efsUl,    kChEfsUl,    1U, 1U, 2U, 32U, 4096U) ||
        !allocChan(bb.efsDl,    kChEfsDl,    1U, 2U, 2U, 32U, 4096U) ||
        !allocChan(bb.ipcrUl,   kChIpcrUl,   2U, 1U, 2U, 64U, 4096U) ||
        !allocChan(bb.ipcrDl,   kChIpcrDl,   2U, 2U, 2U, 64U, 4096U) ||
        !allocChan(bb.ipHwUl,   kChIpHwUl,   3U, 1U, 3U, 64U, 2048U) ||
        !allocChan(bb.ipHwDl,   kChIpHwDl,   4U, 2U, 3U, 64U, 16384U)) {
        return false;
    }
    return true;
}

bool mhiBhiLoadSbl() {
    size_t totalSz = 0;
    int rc = in2020_modem_read_range("image/sdx55m/sbl1.mbn", 0, nullptr, 0, &totalSz);
    if (rc != 0 || totalSz == 0 || totalSz > bb.bhiBufCap) {
        bbLog("BHI_SBL stat failed rc=%d size=%zu", rc, totalSz);
        bb.lastErr = rc ? -rc : -2;
        return false;
    }
    rc = in2020_modem_read_range("image/sdx55m/sbl1.mbn", 0, bb.bhiBufVa, totalSz, &totalSz);
    if (rc != 0) {
        bbLog("BHI_SBL read failed rc=%d size=%zu", rc, totalSz);
        bb.lastErr = -rc;
        return false;
    }
    __asm__ volatile("dsb sy" ::: "memory");
    const uint32_t bhi = bb.bhiOff;
    bb.bar0.wr(bhi + kBhiStatus, 0U);
    bb.bar0.wr(bhi + kBhiImgAddrHi, static_cast<uint32_t>(bb.bhiBufBus >> 32));
    bb.bar0.wr(bhi + kBhiImgAddrLo, static_cast<uint32_t>(bb.bhiBufBus & 0xffffffffULL));
    bb.bar0.wr(bhi + kBhiImgSize, static_cast<uint32_t>(totalSz));
    bb.bar0.wr(bhi + kBhiImgTxDb, 1U);
    bbLog("BHI_SBL start size=%zu bus=0x%llx", totalSz, (unsigned long long)bb.bhiBufBus);

    for (unsigned ms = 0; ms < 5000U; ms += 5U) {
        const uint32_t st = bb.bar0.rd(bhi + kBhiStatus);
        const uint32_t code = (st >> 30) & 3U;
        if (code == 2U) {
            bb.bhiMs = ms;
            bb.bhiSt = st;
            bbLog("BHI_SBL SUCCESS ms=%u st=0x%x ee=%u msi=%u", ms, st, mhiReadEe(), bb.msiTotal);
            return true;
        }
        if (code == 3U) {
            bbLog("BHI_SBL ERROR ms=%u st=0x%x err=0x%x dbg=%x/%x/%x",
                  ms, st, bb.bar0.rd(bhi + kBhiErrCode),
                  bb.bar0.rd(bhi + kBhiErrDbg1), bb.bar0.rd(bhi + kBhiErrDbg2), bb.bar0.rd(bhi + kBhiErrDbg3));
            bb.lastErr = -5;
            return false;
        }
        IOSleep(5);
    }
    bbLog("BHI_SBL TIMEOUT st=0x%x ee=%u", bb.bar0.rd(bhi + kBhiStatus), mhiReadEe());
    bb.lastErr = -60;
    return false;
}

bool mhiProgramMmioAndEnterM0() {
    /* Wait for RESET=0 and READY=1 */
    bool ready = false;
    for (unsigned ms = 0; ms < 5000U; ms += 5U) {
        const uint32_t ctrl = bb.bar0.rd(kMhiCtrl);
        const uint32_t st = bb.bar0.rd(kMhiStatus);
        if ((ctrl & 2U) == 0U && (st & 1U) != 0U) {
            ready = true;
            bbLog("MHI_READY ms=%u ctrl=0x%x st=0x%x ee=%u", ms, ctrl, st, mhiReadEe());
            break;
        }
        IOSleep(5);
    }
    if (!ready) {
        bbLog("MHI_READY TIMEOUT ctrl=0x%x st=0x%x ee=%u",
              bb.bar0.rd(kMhiCtrl), bb.bar0.rd(kMhiStatus), mhiReadEe());
        bb.lastErr = -60;
        return false;
    }

    bb.chdbOff = bb.bar0.rd(kMhiChDbOff);
    bb.erdbOff = bb.bar0.rd(kMhiErDbOff);
    for (uint32_t i = 0; i < kMhiNumEr; ++i) bb.er[i].db_off = bb.erdbOff + 8U * i;
    bb.saharaUl.db_off = bb.chdbOff + 8U * kChSaharaUl;
    bb.saharaDl.db_off = bb.chdbOff + 8U * kChSaharaDl;
    bb.efsUl.db_off    = bb.chdbOff + 8U * kChEfsUl;
    bb.efsDl.db_off    = bb.chdbOff + 8U * kChEfsDl;
    bb.ipcrUl.db_off   = bb.chdbOff + 8U * kChIpcrUl;
    bb.ipcrDl.db_off   = bb.chdbOff + 8U * kChIpcrDl;
    bb.ipHwUl.db_off   = bb.chdbOff + 8U * kChIpHwUl;
    bb.ipHwDl.db_off   = bb.chdbOff + 8U * kChIpHwDl;

    /* Clear WAKE DB (127) */
    mhiWriteDb(bb.chdbOff + 8U * 127U, 0ULL);

    /* Program MMIO pointers & MHICFG */
    bb.bar0.wr(kMhiCcabapHi, static_cast<uint32_t>(bb.chanCtxtBus >> 32));
    bb.bar0.wr(kMhiCcabapLo, static_cast<uint32_t>(bb.chanCtxtBus & 0xffffffffULL));
    bb.bar0.wr(kMhiEcabapHi, static_cast<uint32_t>(bb.erCtxtBus >> 32));
    bb.bar0.wr(kMhiEcabapLo, static_cast<uint32_t>(bb.erCtxtBus & 0xffffffffULL));
    bb.bar0.wr(kMhiCrcbapHi, static_cast<uint32_t>(bb.cmdCtxtBus >> 32));
    bb.bar0.wr(kMhiCrcbapLo, static_cast<uint32_t>(bb.cmdCtxtBus & 0xffffffffULL));

    uint32_t cfg = bb.bar0.rd(kMhiCfg);
    cfg = (cfg & 0x0000ffffU) | (kMhiNumEr << 16) | (kMhiNumHwEr << 24);
    bb.bar0.wr(kMhiCfg, cfg);

    const uint64_t dmaEnd = uint64_t(kDmaBusBase) + kDmaSize - 1ULL;
    bb.bar0.wr(kMhiCtrlBaseHi,  0U);
    bb.bar0.wr(kMhiCtrlBaseLo,  kDmaBusBase);
    bb.bar0.wr(kMhiCtrlLimitHi, 0U);
    bb.bar0.wr(kMhiCtrlLimitLo, static_cast<uint32_t>(dmaEnd));
    bb.bar0.wr(kMhiDataBaseHi,  0U);
    bb.bar0.wr(kMhiDataBaseLo,  kDmaBusBase);
    bb.bar0.wr(kMhiDataLimitHi, 0U);
    bb.bar0.wr(kMhiDataLimitLo, static_cast<uint32_t>(dmaEnd));

    /* Prime SW Event Rings (ER 0, 1, 2): wp = rbase + rlen - 16 */
    for (uint32_t i = 0; i < (kMhiNumEr - kMhiNumHwEr); ++i) {
        EvRing &e = bb.er[i];
        const uint64_t wp = e.ring_bus + uint64_t(e.els - 1U) * sizeof(MhiTre);
        bb.erCtxt[i].wp = wp;
        mhiWriteDb(e.db_off, wp);
    }

    /* Request transition to M0 */
    mhiSetState(kStateM0);
    bbLog("MHI_M0_REQ chdb=0x%x erdb=0x%x cfg=0x%x->0x%x ccabap=0x%llx ecabap=0x%llx",
          bb.chdbOff, bb.erdbOff, bb.mhiCfgOrig, bb.bar0.rd(kMhiCfg),
          (unsigned long long)bb.chanCtxtBus, (unsigned long long)bb.erCtxtBus);
    return true;
}

void processCtrlEvents();

bool mhiSendCmd(uint32_t cmdType, uint32_t chid) {
    const uint32_t seqBefore = bb.cmdDoneSeq;
    MhiTre &t = bb.cmdRing[bb.cmdWpIdx];
    t.ptr = 0;
    t.dw0 = 0;
    t.dw1 = ((chid & 0xffU) << 24) | ((cmdType & 0xffU) << 16);
    bb.cmdWpIdx = (bb.cmdWpIdx + 1U) % bb.cmdEls;
    const uint64_t wp = bb.cmdRingBus + uint64_t(bb.cmdWpIdx) * sizeof(MhiTre);
    bb.cmdCtxt->wp = wp;
    mhiWriteDb(kMhiCrdbLo, wp);

    for (unsigned ms = 0; ms < 2000U; ms += 2U) {
        processCtrlEvents();
        if (bb.cmdDoneSeq != seqBefore) {
            const uint32_t cc = bb.cmdDoneCode;
            if (cc != 1U) {
                bbLog("MHI_CMD_FAIL type=%u ch=%u cc=%u", cmdType, chid, cc);
                return false;
            }
            return true;
        }
        IOSleep(2);
    }
    bbLog("MHI_CMD_TIMEOUT type=%u ch=%u st=0x%x ee=%u", cmdType, chid, bb.bar0.rd(kMhiStatus), mhiReadEe());
    return false;
}

bool mhiStartChannel(ChanRing &ch) {
    if (ch.started) return true;
    MhiChanCtxt &cc = bb.chanCtxt[ch.chid];
    cc.cfg     = 1U | ((ch.brstmode ? ch.brstmode : 2U) << 8); /* ENABLED(1), brstmode */
    cc.chtype  = ch.chtype;
    cc.erindex = ch.erindex;
    cc.rbase   = ch.ring_bus;
    cc.rlen    = uint64_t(ch.els) * sizeof(MhiTre);
    cc.rp      = ch.ring_bus;
    cc.wp      = ch.ring_bus;
    ch.wp_idx = 0;
    ch.rp_idx = 0;
    __asm__ volatile("dsb sy" ::: "memory");
    if (!mhiSendCmd(18U /* MHI_CMD_TYPE_START */, ch.chid)) return false;
    ch.started = true;
    return true;
}

void mhiQueueDlNext(ChanRing &ch) {
    /* Ring element wp_idx permanently owns buf[wp_idx] so ring[k].ptr == buf_bus + k*buf_size ALWAYS! */
    const uint32_t slot = ch.wp_idx;
    MhiTre &t = ch.ring[slot];
    t.ptr = ch.buf_bus + uint64_t(slot) * ch.buf_size;
    t.dw0 = ch.buf_size & 0xffffU;
    t.dw1 = (2U << 16) | (1U << 9); /* TRANSFER | IEOT */
    ch.wp_idx = (ch.wp_idx + 1U) % ch.els;
    const uint64_t wp = ch.ring_bus + uint64_t(ch.wp_idx) * sizeof(MhiTre);
    bb.chanCtxt[ch.chid].wp = wp;
    mhiWriteDb(ch.db_off, wp);
}

void mhiPrimeDl(ChanRing &ch) {
    for (uint32_t i = 0; i < ch.els - 1U; ++i) {
        mhiQueueDlNext(ch);
    }
}

void processXferEvents(EvRing &er);

bool mhiSendUlBuffer(ChanRing &ch, uint64_t dmaBus, uint32_t len, uint32_t timeoutMs) {
    if (!ch.started || len == 0 || len > 0xffffU) return false;
    const uint32_t doneBefore = ch.tx_done;
    MhiTre &t = ch.ring[ch.wp_idx];
    t.ptr = dmaBus;
    t.dw0 = len & 0xffffU;
    t.dw1 = (2U << 16) | (1U << 9); /* TRANSFER | IEOT */
    ch.wp_idx = (ch.wp_idx + 1U) % ch.els;
    const uint64_t wp = ch.ring_bus + uint64_t(ch.wp_idx) * sizeof(MhiTre);
    bb.chanCtxt[ch.chid].wp = wp;
    mhiWriteDb(ch.db_off, wp);

    const uint64_t deadline = nowMs() + timeoutMs;
    while (ch.tx_done == doneBefore) {
        processXferEvents(bb.er[ch.erindex]);
        processCtrlEvents();
        if (ch.tx_done != doneBefore) return true;
        if (nowMs() >= deadline) {
            bbLog("MHI_UL_TO ch=%u len=%u rp=%u wp=%u ee=%u", ch.chid, len, ch.rp_idx, ch.wp_idx, mhiReadEe());
            return false;
        }
        IODelay(20);
    }
    return true;
}

bool mhiSendUlCopy(ChanRing &ch, const void *data, uint32_t len) {
    if (!ch.started || len == 0 || len > ch.buf_size) return false;
    const uint32_t slot = ch.wp_idx;
    uint8_t *dst = ch.buf_va + uint64_t(slot) * ch.buf_size;
    memcpy(dst, data, len);
    __asm__ volatile("dsb sy" ::: "memory");
    return mhiSendUlBuffer(ch, ch.buf_bus + uint64_t(slot) * ch.buf_size, len, 3000U);
}

/* ---- Sahara v2 Server (over MHI chan 2/3, streaming RO from modem_a & LUN 5) ---- */
struct SaharaMapEntry {
    uint32_t    id;
    const char *path;     /* modem_a path, or nullptr */
    const char *ufsPart;  /* RO UFS partition name (LUN 5), or nullptr */
};

/* Standard Qualcomm SDX55M kickstart (-s ID:file) mapping table */
static const SaharaMapEntry kSaharaMap[] = {
    {  6U, "image/sdx55m/apps.mbn",            nullptr    },
    {  8U, "image/sdx55m/qdsp6sw.mbn",         nullptr    },
    {  9U, "image/sdx55m/mdmddr.mbn",          nullptr    },
    { 16U, "image/sdx55m/efs1.bin",            "modemst1" },
    { 17U, "image/sdx55m/efs2.bin",            "modemst2" },
    { 20U, "image/sdx55m/efs3.bin",            "fsg"      },
    { 21U, "image/sdx55m/sbl1.mbn",            nullptr    },
    { 23U, "image/sdx55m/aop.mbn",             nullptr    },
    { 25U, "image/sdx55m/tz.mbn",              nullptr    },
    { 28U, "image/sdx55m/apps.mbn",            nullptr    },
    { 29U, "image/sdx55m/acdb.mbn",            nullptr    },
    { 31U, "image/sdx55m/modemr.jsn",          nullptr    },
    { 32U, "image/sdx55m/sec.elf",             nullptr    },
    { 33U, "image/sdx55m/hyp.mbn",             nullptr    },
    { 34U, "image/sdx55m/mdmddr.mbn",          nullptr    },
    { 36U, "image/sdx55m/multi_image_qti.mbn", nullptr    },
    { 37U, "image/sdx55m/multi_image.mbn",     nullptr    },
    { 38U, "image/sdx55m/xbl_cfg.elf",         nullptr    },
    { 39U, "image/sdx55m/devcfg.mbn",          nullptr    },
    { 40U, "image/sdx55m/apdp.mbn",            nullptr    },
    { 41U, "image/sdx55m/devcfg.mbn",          nullptr    },
    { 42U, "image/sdx55m/sec.elf",             nullptr    },
    { 51U, "image/sdx55m/modemr.jsn",          nullptr    },
    { 53U, "image/sdx55m/multi_image_qti.mbn", nullptr    },
};

const SaharaMapEntry *findSaharaImage(uint32_t id) {
    for (unsigned i = 0; i < sizeof(kSaharaMap) / sizeof(kSaharaMap[0]); ++i) {
        if (kSaharaMap[i].id == id) return &kSaharaMap[i];
    }
    return nullptr;
}

static uint16_t rdLe16(const uint8_t *p) {
    return uint16_t(p[0]) | (uint16_t(p[1]) << 8);
}
static uint32_t rdLe32(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
static uint64_t rdLe64(const uint8_t *p) {
    return uint64_t(rdLe32(p)) | (uint64_t(rdLe32(p + 4)) << 32);
}
static void wrLe32(uint8_t *p, uint32_t v) {
    p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); p[2] = uint8_t(v >> 16); p[3] = uint8_t(v >> 24);
}

static EfsSlot *findEfsSlot(uint32_t imgId) {
    for (unsigned i = 0; i < 3U; ++i) {
        if (bb.efsSlots[i].imgId == imgId) return &bb.efsSlots[i];
    }
    return nullptr;
}

void probeEfsPartitions() {
    static const struct {
        uint32_t    imgId;
        const char *binPath;
        const char *cands[4];
    } kEfsDefs[3] = {
        { 16U, "image/sdx55m/efs1.bin", { "mdm1m9kefs1", "m9kefs1", "modemst1", nullptr } },
        { 17U, "image/sdx55m/efs2.bin", { "mdm1m9kefs2", "m9kefs2", "modemst2", nullptr } },
        { 20U, "image/sdx55m/efs3.bin", { "mdm1m9kefs3", "m9kefs3", "fsg",      nullptr } },
    };
    uint8_t page[4096];
    for (unsigned s = 0; s < 3U; ++s) {
        EfsSlot &slot = bb.efsSlots[s];
        memset(&slot, 0, sizeof(slot));
        slot.imgId = kEfsDefs[s].imgId;
        slot.binPath = kEfsDefs[s].binPath;
        for (unsigned c = 0; kEfsDefs[s].cands[c]; ++c) {
            const char *pname = kEfsDefs[s].cands[c];
            size_t totalSz = 0;
            if (in2020_ufs_part_read_bytes(pname, 0, page, sizeof(page), &totalSz) != 0 || totalSz == 0) {
                continue;
            }
            /* Scan up to first 64 KiB (strictly RO) to see if partition holds non-zero EFS data */
            int firstNz = -1;
            uint32_t w0 = 0, w1 = 0, w2 = 0, w3 = 0, w4 = 0, w5 = 0;
            for (uint64_t off = 0; off < 65536ULL && off < totalSz && firstNz < 0; off += sizeof(page)) {
                if (off > 0 && in2020_ufs_part_read_bytes(pname, off, page, sizeof(page), &totalSz) != 0) break;
                for (uint32_t b = 0; b + 4U <= sizeof(page); b += 4U) {
                    if (rdLe32(page + b) != 0U) {
                        firstNz = static_cast<int>(off + b);
                        w0 = rdLe32(page + b);
                        w1 = (b + 8U <= sizeof(page)) ? rdLe32(page + b + 4U) : 0U;
                        w2 = (b + 12U <= sizeof(page)) ? rdLe32(page + b + 8U) : 0U;
                        w3 = (b + 16U <= sizeof(page)) ? rdLe32(page + b + 12U) : 0U;
                        w4 = (b + 20U <= sizeof(page)) ? rdLe32(page + b + 16U) : 0U;
                        w5 = (b + 24U <= sizeof(page)) ? rdLe32(page + b + 20U) : 0U;
                        break;
                    }
                }
            }
            bbLog("EFS_PROBE id=%u part=%s sz=%zu first_nz=%d w=%08x %08x %08x %08x %08x %08x",
                  slot.imgId, pname, totalSz, firstNz, w0, w1, w2, w3, w4, w5);
            if (!slot.partName || (!slot.hasData && firstNz >= 0)) {
                slot.partName = pname;
                slot.partSize = totalSz;
                slot.hasData = (firstNz >= 0);
                /* Re-check offset 0 for an existing valid MBN v3 header */
                uint8_t h0[40];
                memset(h0, 0, sizeof(h0));
                (void)in2020_ufs_part_read_bytes(pname, 0, h0, sizeof(h0), &totalSz);
                const bool hasMbn = (rdLe32(h0 + 0) == slot.imgId && rdLe32(h0 + 4) == 3U && rdLe32(h0 + 16) > 0U);
                if (hasMbn) {
                    slot.needPrepend = false;
                    slot.effSize = totalSz;
                } else if (slot.hasData) {
                    size_t bsz = 0;
                    if (in2020_modem_read_range(slot.binPath, 0, slot.hdr512, sizeof(slot.hdr512), &bsz) == 0 && bsz == 512U) {
                        const uint32_t cap = (totalSz <= 0x200000U) ? static_cast<uint32_t>(totalSz) : 0x200000U;
                        wrLe32(slot.hdr512 + 16, cap); /* image_size */
                        wrLe32(slot.hdr512 + 20, cap); /* code_size */
                        slot.needPrepend = true;
                        slot.effSize = 512U + cap;
                    }
                }
            }
        }
        bbLog("EFS_SELECT id=%u part=%s sz=%zu data=%u prepend=%u eff=%zu",
              slot.imgId, slot.partName ? slot.partName : "none", slot.partSize,
              slot.hasData ? 1U : 0U, slot.needPrepend ? 1U : 0U, slot.effSize);
    }
    /* Also check fsc/mdm1m9kefsc presence */
    static const char *const kFsc[4] = { "mdm1m9kefsc", "m9kefsc", "fsc", nullptr };
    for (unsigned c = 0; kFsc[c]; ++c) {
        size_t sz = 0;
        if (in2020_ufs_part_read_bytes(kFsc[c], 0, page, 64U, &sz) == 0 && sz > 0) {
            bbLog("EFS_PROBE fsc=%s sz=%zu w=%08x %08x", kFsc[c], sz, rdLe32(page), rdLe32(page + 4));
        }
    }
}

void handleSaharaReadData(uint32_t imgId, uint64_t off, uint64_t len) {
    bb.saharaReqs++;
    const bool newImg = (bb.saharaLastId != imgId);
    bb.saharaLastId = imgId;
    const SaharaMapEntry *ent = findSaharaImage(imgId);
    if (!ent) {
        bb.saharaMissingId = imgId;
        bbLog("SAHARA UNMAPPED id=%u off=0x%llx len=0x%llx",
              imgId, (unsigned long long)off, (unsigned long long)len);
        return;
    }
    EfsSlot *efs = findEfsSlot(imgId);
    const char *label = (efs && efs->partName) ? efs->partName : (ent->ufsPart ? ent->ufsPart : ent->path);
    if (newImg || bb.saharaLogCount < 24U) {
        bb.saharaLogCount++;
        bbLog("SAHARA READ id=%u(%s) off=0x%llx len=0x%llx",
              imgId, label, (unsigned long long)off, (unsigned long long)len);
    }

    uint64_t rem = len;
    uint64_t curOff = off;
    while (rem > 0) {
        const uint32_t batch = (rem > bb.bhiBufCap) ? bb.bhiBufCap : static_cast<uint32_t>(rem);
        size_t totalSz = 0;
        int rc = -2;
        if (efs && efs->partName) {
            if (efs->needPrepend) {
                uint32_t done = 0;
                rc = 0;
                if (curOff < 512ULL) {
                    const uint32_t take = (512ULL - curOff < batch) ? static_cast<uint32_t>(512ULL - curOff) : batch;
                    memcpy(bb.bhiBufVa, efs->hdr512 + curOff, take);
                    done += take;
                }
                if (done < batch) {
                    const uint64_t pOff = (curOff + done >= 512ULL) ? (curOff + done - 512ULL) : 0ULL;
                    rc = in2020_ufs_part_read_bytes(efs->partName, pOff, bb.bhiBufVa + done, batch - done, &totalSz);
                }
            } else {
                rc = in2020_ufs_part_read_bytes(efs->partName, curOff, bb.bhiBufVa, batch, &totalSz);
            }
        } else if (ent->ufsPart) {
            rc = in2020_ufs_part_read_bytes(ent->ufsPart, curOff, bb.bhiBufVa, batch, &totalSz);
        }
        if (rc != 0 && ent->path) {
            rc = in2020_modem_read_range(ent->path, curOff, bb.bhiBufVa, batch, &totalSz);
        }
        if (rc != 0) {
            bbLog("SAHARA READ_ERR id=%u off=0x%llx batch=%u rc=%d total=%zu",
                  imgId, (unsigned long long)curOff, batch, rc, totalSz);
            return;
        }
        __asm__ volatile("dsb sy" ::: "memory");
        uint32_t sent = 0;
        while (sent < batch) {
            const uint32_t chunk = (batch - sent > 0x8000U) ? 0x8000U : (batch - sent);
            if (!mhiSendUlBuffer(bb.saharaUl, bb.bhiBufBus + sent, chunk, 5000U)) {
                bbLog("SAHARA TX_ERR id=%u off=0x%llx chunk=%u", imgId, (unsigned long long)(curOff + sent), chunk);
                return;
            }
            sent += chunk;
            bb.saharaBytes += chunk;
        }
        curOff += batch;
        rem -= batch;
    }
}

void handleSaharaPacket(const uint8_t *pkt, uint32_t len) {
    if (len < 8U) return;
    const uint32_t cmd = rdLe32(pkt);
    const uint32_t plen = rdLe32(pkt + 4);
    if (cmd == 1U && len >= 48U) { /* HELLO */
        const uint32_t ver = rdLe32(pkt + 8);
        const uint32_t minVer = rdLe32(pkt + 12);
        const uint32_t maxPkt = rdLe32(pkt + 16);
        const uint32_t mode = rdLe32(pkt + 20);
        bb.saharaHellos++;
        bbLog("SAHARA HELLO #%u ver=%u min=%u max=%u mode=%u", bb.saharaHellos, ver, minVer, maxPkt, mode);
        uint8_t resp[48];
        memset(resp, 0, sizeof(resp));
        wrLe32(resp + 0, 2U); /* HELLO_RESP */
        wrLe32(resp + 4, 48U);
        wrLe32(resp + 8, 2U); /* version 2 */
        wrLe32(resp + 12, 1U); /* min version 1 */
        wrLe32(resp + 16, 0U); /* status OK */
        wrLe32(resp + 20, mode);
        (void)mhiSendUlCopy(bb.saharaUl, resp, sizeof(resp));
    } else if (cmd == 3U && len >= 20U) { /* READ_DATA (32-bit) */
        handleSaharaReadData(rdLe32(pkt + 8), rdLe32(pkt + 12), rdLe32(pkt + 16));
    } else if (cmd == 0x12U && len >= 32U) { /* READ_DATA_64 */
        handleSaharaReadData(static_cast<uint32_t>(rdLe64(pkt + 8)), rdLe64(pkt + 16), rdLe64(pkt + 24));
    } else if (cmd == 4U && len >= 16U) { /* END_IMAGE_TX */
        const uint32_t imgId = rdLe32(pkt + 8);
        const uint32_t status = rdLe32(pkt + 12);
        if (status == 0U || bb.saharaErrCount < 8U) {
            bbLog("SAHARA END_TX id=%u status=0x%x total_bytes=%llu",
                  imgId, status, (unsigned long long)bb.saharaBytes);
        }
        if (status == 0U) {
            uint8_t done[8];
            wrLe32(done + 0, 5U); /* DONE */
            wrLe32(done + 4, 8U);
            (void)mhiSendUlCopy(bb.saharaUl, done, sizeof(done));
        } else {
            bb.saharaErrCount++;
        }
    } else if (cmd == 6U && len >= 12U) { /* DONE_RESP */
        const uint32_t more = rdLe32(pkt + 8);
        bb.saharaDoneCount++;
        bbLog("SAHARA DONE_RESP #%u status=%u (%s)",
              bb.saharaDoneCount, more, more == 0U ? "ALL_DONE" : "NEXT_IMAGE");
        if (more == 0U) bb.saharaComplete = true;
    } else if (cmd == 0x0bU) { /* SAHARA_CMD_READY -> switch back to IMAGE_TX_PENDING (mode=0) */
        bbLog("SAHARA CMD_READY -> sending SWITCH_MODE(0)");
        uint8_t sw[12];
        wrLe32(sw + 0, 0x0cU); /* SAHARA_CMD_SWITCH_MODE */
        wrLe32(sw + 4, 12U);
        wrLe32(sw + 8, 0U);    /* SAHARA_MODE_IMAGE_TX_PENDING */
        (void)mhiSendUlCopy(bb.saharaUl, sw, sizeof(sw));
    } else {
        bbLog("SAHARA PKT cmd=0x%x plen=%u len=%u", cmd, plen, len);
    }
}

/* ---- QRTR v1/v2 over MHI IPCR (chan 20/21) + QcomBaseband bridge ---- */
void qrtrSendPacket(uint32_t type, uint32_t fromPort, uint32_t dstNode, uint32_t dstPort,
                    const uint8_t *payload, uint32_t payLen) {
    const uint32_t padded = (payLen + 3U) & ~3U;
    if (32U + padded > sizeof(bb.qrtrTxBuf)) return;
    uint8_t *pkt = bb.qrtrTxBuf;
    memset(pkt, 0, 32U + padded);
    /* ColorOS net/qrtr/qrtr.c always transmits QRTR_PROTO_VER_1 (32-byte header) */
    wrLe32(pkt + 0, 1U); /* QRTR v1 */
    wrLe32(pkt + 4, type);
    wrLe32(pkt + 8, 1U); /* local_node = 1 */
    wrLe32(pkt + 12, fromPort);
    wrLe32(pkt + 16, 0U);
    wrLe32(pkt + 20, payLen);
    wrLe32(pkt + 24, dstNode);
    wrLe32(pkt + 28, dstPort);
    if (payload && payLen) memcpy(pkt + 32U, payload, payLen);
    if (mhiSendUlCopy(bb.ipcrUl, pkt, 32U + padded)) bb.ipcrTxPkts++;
}

void qrtrSendCtrlTo(uint32_t dstNode, uint32_t cmd, uint32_t w0, uint32_t w1, uint32_t w2, uint32_t w3) {
    uint8_t body[20];
    wrLe32(body + 0, cmd);
    wrLe32(body + 4, w0);
    wrLe32(body + 8, w1);
    wrLe32(body + 12, w2);
    wrLe32(body + 16, w3);
    qrtrSendPacket(cmd, 0xfffffffeU, dstNode, 0xfffffffeU, body, sizeof(body));
}

void qrtrSendCtrl(uint32_t cmd, uint32_t w0, uint32_t w1, uint32_t w2, uint32_t w3) {
    qrtrSendCtrlTo(bb.qrtrRemoteNode, cmd, w0, w1, w2, w3);
}

void bbQcomSend(uint32_t local_port, uint32_t node, uint32_t port, const void *message, uint32_t length) {
    bb.qcomQrtrTx++;
    qrtrSendPacket(1U /* DATA */, local_port, node, port, static_cast<const uint8_t *>(message), length);
}

void bbQcomDelClient(uint32_t local_port) {
    /* Announce DEL_CLIENT {local_node=1, local_port} to SDX55M QRTR router */
    qrtrSendCtrlTo(bb.qrtrRemoteNode, 6U /* DEL_CLIENT */, 1U, local_port, 0, 0);
}

void bbStartQcomBasebandBridge() {
    if (bb.qcomConfigured) return;
    bb.qcomConfigured = true;
    if (!bb.qcomCtorsDone) {
        bb.qcomCtorsDone = true;
        bbLog("QCOM_BB ctors begin");
        void *mh = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
        if (mh) {
            in2020_qcom_baseband_ctors();
            const kern_return_t pk = OSMetaClass::postModLoad(mh);
            bbLog("QCOM_BB ctors done postModLoad=0x%x", (unsigned)pk);
            if (pk != KERN_SUCCESS) return;
        } else {
            bbLog("QCOM_BB preModLoad failed");
            return;
        }
    }
    const int en = coachz_baseband_enabled();
    bbLog("QCOM_BB configuring enabled=%d cached_svcs=%u", en, bb.qrtrSvcCount);
    if (!en) return;
    coachz_baseband_configure(bbQcomSend, bbQcomDelClient);
    for (uint32_t i = 0; i < bb.qrtrSvcCount; ++i) {
        coachz_baseband_new_server(bb.qrtrSvcs[i].svc, bb.qrtrSvcs[i].inst,
                                   bb.qrtrSvcs[i].node, bb.qrtrSvcs[i].port);
    }
    bbLog("QCOM_BB ready replayed_svcs=%u", bb.qrtrSvcCount);
}

void handleIpHwDlPacket(const uint8_t *buf, uint32_t len) {
    bb.ipHwRxPkts++;
    if (!bb.dataRxCb || len < 4U) return;
    const bool csumV4 = (in2020_baseband_qmap_dl_dap() == 8U);
    uint32_t pos = 0;
    while (pos + 4U <= len) {
        const uint8_t *p = buf + pos;
        const uint32_t pktLen = (uint32_t(p[2]) << 8) | p[3];
        if (pktLen == 0) break;
        const uint32_t frameLen = 4U + pktLen + (csumV4 ? 8U : 0U);
        if (pos + frameLen > len) break;
        const bool isCmd = (p[0] & 0x80U) != 0;
        const uint8_t pad = p[0] & 0x3fU;
        const uint32_t mux = p[1];
        if (!isCmd && pktLen > pad && mux > 0 && mux <= 4U) {
            const uint8_t *ip = p + 4U;
            uint32_t ipLen = pktLen - pad;
            const uint32_t ver = ip[0] >> 4;
            if (ver == 4U && ipLen >= 20U) {
                const uint32_t tot = (uint32_t(ip[2]) << 8) | ip[3];
                if (tot >= 20U && tot <= ipLen) ipLen = tot;
                bb.ipHwDeliverPkts++;
                bb.dataRxCb(mux, ip, ipLen, 4U);
            } else if (ver == 6U && ipLen >= 40U) {
                const uint32_t tot = 40U + ((uint32_t(ip[4]) << 8) | ip[5]);
                if (tot >= 40U && tot <= ipLen) ipLen = tot;
                bb.ipHwDeliverPkts++;
                bb.dataRxCb(mux, ip, ipLen, 6U);
            }
        }
        pos += frameLen;
    }
}

void qrtrProbeDms(uint32_t node, uint32_t port) {
    if (bb.dmsProbed) return;
    bb.dmsProbed = true;
    /* QMI DMS: 0x0021 MFR, 0x0022 MODEL, 0x0023 REV_ID, 0x0025 SERIAL_NUMBERS, 0x002d GET_OP_MODE */
    const uint16_t msgs[5] = { 0x0021U, 0x0022U, 0x0023U, 0x0025U, 0x002dU };
    for (uint16_t i = 0; i < 5U; ++i) {
        uint8_t q[7] = {
            0x00, uint8_t(i + 1U), 0x00,
            uint8_t(msgs[i] & 0xffU), uint8_t(msgs[i] >> 8),
            0x00, 0x00
        };
        qrtrSendPacket(1U /* DATA */, 0x4001U, node, port, q, sizeof(q));
    }
    bbLog("QMI_DMS probe sent to node=%u port=%u", node, port);
}

void qrtrProbeUim(uint32_t node, uint32_t port) {
    if (bb.uimProbed) return;
    bb.uimProbed = true;
    /* QMI UIM: 0x002f GET_CARD_STATUS */
    uint8_t q[7] = { 0x00, 0x01, 0x00, 0x2f, 0x00, 0x00, 0x00 };
    qrtrSendPacket(1U /* DATA */, 0x4002U, node, port, q, sizeof(q));
    bbLog("QMI_UIM probe sent to node=%u port=%u", node, port);
}

void qrtrProbeWda(uint32_t node, uint32_t port) {
    if (bb.wdaProbed) return;
    bb.wdaProbed = true;
    /* QMI WDA_GET_DATA_FORMAT (0x0021) for PCIe ep {3, 4} (txn 1) and {3, 1} (txn 2) */
    const uint32_t ifaces[2] = { 4U, 1U };
    for (uint16_t i = 0; i < 2U; ++i) {
        uint8_t q[18];
        q[0] = 0x00; q[1] = uint8_t(i + 1U); q[2] = 0x00;
        q[3] = 0x21; q[4] = 0x00; /* WDA_GET_DATA_FORMAT */
        q[5] = 11U;  q[6] = 0x00; /* TLV len */
        q[7] = 0x10; q[8] = 8U; q[9] = 0x00; /* TLV 0x10: ep_id */
        wrLe32(q + 10, 3U); /* DATA_EP_TYPE_PCIE */
        wrLe32(q + 14, ifaces[i]);
        qrtrSendPacket(1U /* DATA */, 0x4003U, node, port, q, sizeof(q));
    }
    bbLog("QMI_WDA probe sent to node=%u port=%u", node, port);
}

void handleQrtrPacket(const uint8_t *pkt, uint32_t len) {
    bb.ipcrRxPkts++;
    if (len < 16U) return;

    const uint8_t ver = pkt[0];
    uint32_t hdrLen = 0, type = 0, srcNode = 0, srcPort = 0, dstNode = 0, dstPort = 0, payLen = 0;
    bool confirm = false;

    if (ver == 1U /* QRTR_PROTO_VER_1 */) {
        if (len < 32U || rdLe32(pkt) != 1U) {
            bb.qrtrBadPkts++;
            return;
        }
        hdrLen  = 32U;
        type    = rdLe32(pkt + 4);
        srcNode = rdLe32(pkt + 8);
        srcPort = rdLe32(pkt + 12);
        confirm = rdLe32(pkt + 16) != 0U;
        payLen  = rdLe32(pkt + 20);
        dstNode = rdLe32(pkt + 24);
        dstPort = rdLe32(pkt + 28);
    } else if (ver == 3U /* QRTR_PROTO_VER_2 */) {
        const uint8_t optLen = pkt[3];
        hdrLen = 16U + uint32_t(optLen);
        if (len < hdrLen) {
            bb.qrtrBadPkts++;
            return;
        }
        type    = pkt[1];
        confirm = (pkt[2] & 1U) != 0U;
        payLen  = rdLe32(pkt + 4);
        srcNode = rdLe16(pkt + 8);
        srcPort = rdLe16(pkt + 10);
        dstNode = rdLe16(pkt + 12);
        dstPort = rdLe16(pkt + 14);
        if (srcPort == 0xfffeU) srcPort = 0xfffffffeU;
        if (dstPort == 0xfffeU || dstPort == 0xffffU) dstPort = 0xfffffffeU;
        if (srcNode == 0xffffU) srcNode = 0xffffffffU;
        if (dstNode == 0xffffU) dstNode = 0xffffffffU;
    } else {
        bb.qrtrBadPkts++;
        if (bb.qrtrBadPkts <= 6U) {
            bbLog("QRTR_BAD #%u ver=%u len=%u w=%08x %08x %08x %08x",
                  bb.qrtrBadPkts, ver, len,
                  rdLe32(pkt + 0), rdLe32(pkt + 4), rdLe32(pkt + 8), rdLe32(pkt + 12));
        }
        return;
    }
    (void)dstNode;
    if (payLen > len - hdrLen) {
        bb.qrtrBadPkts++;
        if (bb.qrtrBadPkts <= 6U) {
            bbLog("QRTR_TRUNC ver=%u type=%u pay=%u rem=%u", ver, type, payLen, len - hdrLen);
        }
        return;
    }
    bb.qrtrPeerVer = ver;
    const uint8_t *data = pkt + hdrLen;

    if (type == 2U /* HELLO */) {
        bb.qrtrRemoteNode = srcNode;
        bb.qrtrHelloRx = true;
        bbLog("QRTR HELLO(v%u) rx from node=%u", ver, srcNode);
        if (!bb.qrtrHelloSent) {
            bb.qrtrHelloSent = true;
            qrtrSendCtrl(2U, 0, 0, 0, 0);
        }
        return;
    }
    if (type == 4U /* NEW_SERVER */ && payLen >= 20U) {
        const uint32_t svc  = rdLe32(data + 4);
        const uint32_t inst = rdLe32(data + 8);
        const uint32_t node = rdLe32(data + 12);
        const uint32_t port = rdLe32(data + 16);
        if (svc || inst || node || port) {
            bool dup = false;
            for (uint32_t i = 0; i < bb.qrtrSvcCount; ++i) {
                if (bb.qrtrSvcs[i].node == node && bb.qrtrSvcs[i].port == port && bb.qrtrSvcs[i].svc == svc) {
                    dup = true; break;
                }
            }
            if (!dup && bb.qrtrSvcCount < 96U) {
                bb.qrtrSvcs[bb.qrtrSvcCount++] = { svc, inst, node, port };
                bbLog("QRTR NEW_SERVER #%u svc=0x%x inst=0x%x node=%u port=%u",
                      bb.qrtrSvcCount, svc, inst, node, port);
            }
            if (bb.qcomConfigured) {
                coachz_baseband_new_server(svc, inst, node, port);
            }
            if (svc == 2U /* QMI DMS */) qrtrProbeDms(node, port);
            if (svc == 11U /* QMI UIM */) qrtrProbeUim(node, port);
            if (svc == 0x1aU /* QMI WDA */) qrtrProbeWda(node, port);
        }
        return;
    }
    if (type == 5U /* DEL_SERVER */ && payLen >= 20U) {
        const uint32_t svc  = rdLe32(data + 4);
        const uint32_t node = rdLe32(data + 12);
        const uint32_t port = rdLe32(data + 16);
        if (bb.qcomConfigured) coachz_baseband_del_server(svc, node, port);
        return;
    }
    if (type != 1U /* non-DATA ctrl */) {
        if (bb.qrtrCtrlLogs < 16U) {
            bb.qrtrCtrlLogs++;
            const uint32_t w1 = payLen >= 8U ? rdLe32(data + 4) : 0U;
            const uint32_t w2 = payLen >= 12U ? rdLe32(data + 8) : 0U;
            bbLog("QRTR CTRL type=%u src=%u:%u pay=%u w=%x/%x", type, srcNode, srcPort, payLen, w1, w2);
        }
        return;
    }

    /* DATA */
    if (confirm) {
        uint8_t rtx[20];
        wrLe32(rtx + 0, 7U /* RESUME_TX */);
        wrLe32(rtx + 4, 1U /* local_node */);
        wrLe32(rtx + 8, dstPort);
        wrLe32(rtx + 12, 0U);
        wrLe32(rtx + 16, 0U);
        qrtrSendPacket(7U, dstPort, srcNode, srcPort, rtx, sizeof(rtx));
    }
    if (bb.qcomConfigured && coachz_baseband_qrtr(dstPort, srcNode, srcPort, data, payLen)) {
        bb.qcomQrtrRx++;
        return;
    }
    if (dstPort == 0x4001U && payLen >= 7U) {
        const uint8_t qType = data[0];
        const uint16_t msgId = rdLe16(data + 3);
        const uint16_t tlvLen = rdLe16(data + 5);
        bb.dmsRespCount++;
        uint16_t qRes = 0xffffU, qErr = 0xffffU;
        const uint8_t *p = data + 7U;
        const uint8_t *end = data + (7U + tlvLen <= payLen ? 7U + tlvLen : payLen);
        while (p + 3 <= end) {
            const uint8_t t = p[0];
            const uint16_t l = rdLe16(p + 1);
            p += 3;
            if (p + l > end) break;
            if (t == 0x02U && l >= 4U) {
                qRes = rdLe16(p + 0);
                qErr = rdLe16(p + 2);
            } else if (t == 0x01U && l > 0) {
                if (msgId == 0x0023U) {
                    const uint32_t c = l < sizeof(bb.dmsRev) - 1U ? l : sizeof(bb.dmsRev) - 1U;
                    memcpy(bb.dmsRev, p, c); bb.dmsRev[c] = '\0';
                } else if (msgId == 0x0021U) {
                    const uint32_t c = l < sizeof(bb.dmsMfr) - 1U ? l : sizeof(bb.dmsMfr) - 1U;
                    memcpy(bb.dmsMfr, p, c); bb.dmsMfr[c] = '\0';
                } else if (msgId == 0x0022U) {
                    const uint32_t c = l < sizeof(bb.dmsModel) - 1U ? l : sizeof(bb.dmsModel) - 1U;
                    memcpy(bb.dmsModel, p, c); bb.dmsModel[c] = '\0';
                }
            } else if (msgId == 0x0025U && t == 0x11U) {
                /* Do not log raw IMEI digits; record length only */
                bb.dmsImeiLen = l;
            } else if (msgId == 0x002dU && t == 0x01U && l >= 1U) {
                bb.dmsOpMode = p[0];
            }
            p += l;
        }
        bbLog("QMI_DMS RESP type=%u msg=0x%04x res=%u/%u mfr='%s' model='%s' rev='%s' imei_len=%u opmode=%u",
              qType, msgId, qRes, qErr, bb.dmsMfr, bb.dmsModel, bb.dmsRev, bb.dmsImeiLen, bb.dmsOpMode);
    } else if (dstPort == 0x4002U && payLen >= 7U) {
        const uint8_t qType = data[0];
        const uint16_t msgId = rdLe16(data + 3);
        const uint16_t tlvLen = rdLe16(data + 5);
        bb.uimRespCount++;
        uint16_t qRes = 0xffffU, qErr = 0xffffU;
        const uint8_t *p = data + 7U;
        const uint8_t *end = data + (7U + tlvLen <= payLen ? 7U + tlvLen : payLen);
        while (p + 3 <= end) {
            const uint8_t t = p[0];
            const uint16_t l = rdLe16(p + 1);
            p += 3;
            if (p + l > end) break;
            if (t == 0x02U && l >= 4U) {
                qRes = rdLe16(p + 0);
                qErr = rdLe16(p + 2);
            } else if (msgId == 0x002fU && t == 0x10U && l >= 9U) {
                /* Card Status TLV: idx_gw(2) idx_1x(2) idx_gw2(2) idx_1x2(2) num_cards(1) [card_info...] */
                const uint8_t numCards = p[8];
                bb.uimSlots = numCards;
                const uint8_t *c = p + 9;
                for (uint8_t si = 0; si < numCards && c + 5 <= p + l; ++si) {
                    const uint8_t cardState = c[0]; /* 0=absent, 1=present, 2=error */
                    const uint8_t numApps = c[4];
                    if (si < 2U) bb.uimCardSt[si] = cardState;
                    bb.uimAppCnt += numApps;
                    c += 5;
                    for (uint8_t ai = 0; ai < numApps && c + 12 <= p + l; ++ai) {
                        const uint8_t aidLen = c[6];
                        if (c + 7 + aidLen > p + l) break;
                        const uint8_t *a2 = c + 7 + aidLen;
                        if (a2 + 1 > p + l) break;
                        const uint8_t lblLen = a2[0];
                        if (a2 + 1 + lblLen + 11 > p + l) break;
                        c = a2 + 1 + lblLen + 11;
                    }
                }
            }
            p += l;
        }
        bbLog("QMI_UIM RESP type=%u msg=0x%04x res=%u/%u slots=%u card_st=%u/%u apps=%u",
              qType, msgId, qRes, qErr, bb.uimSlots, bb.uimCardSt[0], bb.uimCardSt[1], bb.uimAppCnt);
    } else if (dstPort == 0x4003U && payLen >= 7U) {
        const uint16_t txn = rdLe16(data + 1);
        const uint16_t msgId = rdLe16(data + 3);
        const uint16_t tlvLen = rdLe16(data + 5);
        bb.wdaRespCount++;
        uint16_t qRes = 0xffffU, qErr = 0xffffU;
        uint32_t llp = 0, ul = 0, dl = 0, dlMax = 0;
        const uint8_t *p = data + 7U;
        const uint8_t *end = data + (7U + tlvLen <= payLen ? 7U + tlvLen : payLen);
        while (p + 3 <= end) {
            const uint8_t t = p[0];
            const uint16_t l = rdLe16(p + 1);
            p += 3;
            if (p + l > end) break;
            if (t == 0x02U && l >= 4U) { qRes = rdLe16(p); qErr = rdLe16(p + 2); }
            else if (t == 0x11U && l >= 4U) llp = rdLe32(p);
            else if (t == 0x12U && l >= 4U) ul = rdLe32(p);
            else if (t == 0x13U && l >= 4U) dl = rdLe32(p);
            else if (t == 0x16U && l >= 4U) dlMax = rdLe32(p);
            p += l;
        }
        bbLog("QMI_WDA RESP txn=%u msg=0x%04x res=%u/%u llp=%u ul=%u dl=%u dlmax=%u",
              txn, msgId, qRes, qErr, llp, ul, dl, dlMax);
    }
}

void handleEfsPacket(const uint8_t *pkt, uint32_t len) {
    bb.efsRxPkts++;
    if (bb.efsRxPkts <= 12U) {
        const uint32_t w0 = len >= 4U ? rdLe32(pkt) : 0U;
        const uint32_t w1 = len >= 8U ? rdLe32(pkt + 4) : 0U;
        const uint32_t w2 = len >= 12U ? rdLe32(pkt + 8) : 0U;
        bbLog("EFS_RX #%u len=%u w=%08x %08x %08x", bb.efsRxPkts, len, w0, w1, w2);
    }
}

/* ---- MHI Event Ring Polling ---- */
void processCtrlEvents() {
    EvRing &e = bb.er[0];
    if (!e.ring) return;
    for (unsigned guard = 0; guard < e.els; ++guard) {
        __asm__ volatile("dmb sy" ::: "memory");
        const uint64_t devRp = bb.erCtxt[0].rp;
        if (devRp < e.ring_bus || devRp >= e.ring_bus + uint64_t(e.els) * sizeof(MhiTre)) return;
        const uint32_t devIdx = static_cast<uint32_t>((devRp - e.ring_bus) / sizeof(MhiTre));
        if (e.rp_idx == devIdx) return;
        const MhiTre ev = e.ring[e.rp_idx];
        e.rp_idx = (e.rp_idx + 1U) % e.els;
        e.events++;
        const uint32_t wpIdx = (e.rp_idx + e.els - 1U) % e.els;
        const uint64_t wp = e.ring_bus + uint64_t(wpIdx) * sizeof(MhiTre);
        bb.erCtxt[0].wp = wp;
        mhiWriteDb(e.db_off, wp);

        const uint32_t evType = (ev.dw1 >> 16) & 0xffU;
        const uint32_t evCode = (ev.dw0 >> 24) & 0xffU;
        if (evType == 0x20U) { /* STATE_CHANGE */
            bb.curMhiState = evCode;
            bbLog("MHI_EV STATE=%u (ee=%u)", evCode, mhiReadEe());
        } else if (evType == 0x40U) { /* EE_EVENT */
            bb.curEe = evCode;
            if (evCode == kEeAmss) bb.eeAmssEventRx = true;
            bbLog("MHI_EV EE=%u (mdm_sts=%u mdm_err=%u)", evCode, tlmmIn(kGpioMdmStatus), tlmmIn(kGpioMdmErrFatal));
        } else if (evType == 0x21U) { /* CMD_COMPLETION */
            bb.cmdDoneCode = evCode;
            bb.cmdDoneSeq++;
        } else {
            bbLog("MHI_EV type=0x%x code=0x%x dw0=0x%x dw1=0x%x", evType, evCode, ev.dw0, ev.dw1);
        }
    }
}

ChanRing *findChan(uint32_t chid) {
    if (chid == kChSaharaUl) return &bb.saharaUl;
    if (chid == kChSaharaDl) return &bb.saharaDl;
    if (chid == kChEfsUl)    return &bb.efsUl;
    if (chid == kChEfsDl)    return &bb.efsDl;
    if (chid == kChIpcrUl)   return &bb.ipcrUl;
    if (chid == kChIpcrDl)   return &bb.ipcrDl;
    if (chid == kChIpHwUl)   return &bb.ipHwUl;
    if (chid == kChIpHwDl)   return &bb.ipHwDl;
    return nullptr;
}

void enqueueDlPkt(uint32_t chid, const uint8_t *data, uint32_t len) {
    if (chid == kChIpHwDl) {
        const uint32_t nextTail = (bb.ipHwQTail + 1U) % kIpHwQueueCap;
        if (nextTail == bb.ipHwQHead) {
            bb.ipHwQDrop++;
            return;
        }
        IpHwQueuedPkt &q = bb.ipHwQ[bb.ipHwQTail];
        q.len = (len <= sizeof(q.data)) ? len : static_cast<uint32_t>(sizeof(q.data));
        memcpy(q.data, data, q.len);
        bb.ipHwQTail = nextTail;
        return;
    }
    const uint32_t nextTail = (bb.dlQTail + 1U) % kDlQueueCap;
    if (nextTail == bb.dlQHead) {
        bb.dlQDrop++;
        return;
    }
    DlQueuedPkt &q = bb.dlQ[bb.dlQTail];
    q.chid = chid;
    q.len = (len <= sizeof(q.data)) ? len : static_cast<uint32_t>(sizeof(q.data));
    memcpy(q.data, data, q.len);
    bb.dlQTail = nextTail;
}

void drainDlQueue() {
    while (bb.dlQHead != bb.dlQTail) {
        const uint32_t idx = bb.dlQHead;
        bb.dlQHead = (bb.dlQHead + 1U) % kDlQueueCap;
        const DlQueuedPkt &q = bb.dlQ[idx];
        if (q.chid == kChSaharaDl)     handleSaharaPacket(q.data, q.len);
        else if (q.chid == kChIpcrDl)  handleQrtrPacket(q.data, q.len);
        else if (q.chid == kChEfsDl)   handleEfsPacket(q.data, q.len);
    }
    while (bb.ipHwQHead != bb.ipHwQTail) {
        const uint32_t idx = bb.ipHwQHead;
        bb.ipHwQHead = (bb.ipHwQHead + 1U) % kIpHwQueueCap;
        const IpHwQueuedPkt &q = bb.ipHwQ[idx];
        handleIpHwDlPacket(q.data, q.len);
    }
}

void processXferEvents(EvRing &e) {
    if (!e.ring) return;
    for (unsigned guard = 0; guard < e.els; ++guard) {
        __asm__ volatile("dmb sy" ::: "memory");
        const uint64_t devRp = bb.erCtxt[e.idx].rp;
        if (devRp < e.ring_bus || devRp >= e.ring_bus + uint64_t(e.els) * sizeof(MhiTre)) return;
        const uint32_t devIdx = static_cast<uint32_t>((devRp - e.ring_bus) / sizeof(MhiTre));
        if (e.rp_idx == devIdx) return;
        const MhiTre ev = e.ring[e.rp_idx];
        e.rp_idx = (e.rp_idx + 1U) % e.els;
        e.events++;
        const uint32_t evType = (ev.dw1 >> 16) & 0xffU;
        const uint32_t chid   = (ev.dw1 >> 24) & 0xffU;
        const uint32_t evCode = (ev.dw0 >> 24) & 0xffU;
        const uint32_t evLen  = ev.dw0 & 0xffffU;

        const uint32_t wpIdx = (e.rp_idx + e.els - 1U) % e.els;
        const uint64_t wp = e.ring_bus + uint64_t(wpIdx) * sizeof(MhiTre);
        bb.erCtxt[e.idx].wp = wp;
        mhiWriteDb(e.db_off, wp);

        if (evType == 0x22U) { /* TX_EVENT */
            ChanRing *ch = findChan(chid);
            if (!ch) continue;
            if (evCode == 2U /* EOT */ || evCode == 4U /* EOB */ || evCode == 3U /* OVERFLOW */) {
                if (ev.ptr < ch->ring_bus || ev.ptr >= ch->ring_bus + uint64_t(ch->els) * sizeof(MhiTre)) continue;
                const uint32_t evTreIdx = static_cast<uint32_t>((ev.ptr - ch->ring_bus) / sizeof(MhiTre));
                const uint32_t stopIdx = (evTreIdx + 1U) % ch->els;
                while (ch->rp_idx != stopIdx) {
                    const uint32_t idx = ch->rp_idx;
                    ch->rp_idx = (ch->rp_idx + 1U) % ch->els;
                    if (ch->chtype == 1U) {
                        ch->tx_done++;
                    } else {
                        ch->rx_done++;
                        const uint32_t rxLen = (idx == evTreIdx) ? evLen : ch->buf_size;
                        const uint64_t pBus = ch->ring[idx].ptr;
                        const uint8_t *buf = (pBus >= ch->buf_bus && pBus + ch->buf_size <= ch->buf_bus + uint64_t(ch->els) * ch->buf_size)
                            ? (ch->buf_va + (pBus - ch->buf_bus))
                            : (ch->buf_va + uint64_t(idx) * ch->buf_size);
                        __asm__ volatile("dmb sy" ::: "memory");
                        enqueueDlPkt(chid, buf, rxLen);
                        mhiQueueDlNext(*ch);
                    }
                }
            } else if (evCode == 5U /* OOB */ || evCode == 6U /* DB_MODE */) {
                if (ch->wp_idx != ch->rp_idx) {
                    mhiWriteDb(ch->db_off, ch->ring_bus + uint64_t(ch->wp_idx) * sizeof(MhiTre));
                }
            }
        }
    }
}

void startSaharaChannels() {
    if (bb.saharaStarted) return;
    bbLog("SAHARA starting MHI channels 2/3");
    if (!mhiStartChannel(bb.saharaUl) || !mhiStartChannel(bb.saharaDl)) {
        bbLog("SAHARA channel start failed");
        return;
    }
    mhiPrimeDl(bb.saharaDl);
    bb.saharaStarted = true;
    bbLog("SAHARA channels 2/3 RUNNING");
}

void startAmssChannels() {
    if (bb.amssStarted) return;
    bb.amssStarted = true;
    bb.stage = 9;
    bbLog("AMSS MISSION MODE! mdm_sts=%u mdm_err=%u starting IPCR(20/21) then EFS(10/11)",
          tlmmIn(kGpioMdmStatus), tlmmIn(kGpioMdmErrFatal));

    if (mhiStartChannel(bb.ipcrUl) && mhiStartChannel(bb.ipcrDl)) {
        mhiPrimeDl(bb.ipcrDl);
        bb.qrtrRemoteNode = 0xffffffffU;
        bb.qrtrHelloSent = true;
        qrtrSendCtrl(2U /* HELLO */, 0, 0, 0, 0);
        bbLog("IPCR channels 20/21 RUNNING, QRTR HELLO sent");
    }
    if (mhiStartChannel(bb.efsUl) && mhiStartChannel(bb.efsDl)) {
        mhiPrimeDl(bb.efsDl);
        bbLog("EFS channels 10/11 RUNNING");
    }
    /* Prime HW Event Rings (ER 3/4) on AMSS entry (ColorOS mhi_pm.c:530), then start IP_HW0 (100/101) */
    for (uint32_t i = (kMhiNumEr - kMhiNumHwEr); i < kMhiNumEr; ++i) {
        EvRing &e = bb.er[i];
        const uint64_t wp = e.ring_bus + uint64_t(e.els - 1U) * sizeof(MhiTre);
        bb.erCtxt[i].wp = wp;
        mhiWriteDb(e.db_off, wp);
    }
    if (mhiStartChannel(bb.ipHwUl) && mhiStartChannel(bb.ipHwDl)) {
        mhiPrimeDl(bb.ipHwDl);
        bbLog("IP_HW0 channels 100/101 RUNNING");
    }
    bb.amssStartMs = nowMs();
}

void basebandWorker(void *, wait_result_t) {
    thread_set_thread_name(current_thread(), "in2020-sdx55-mhi");

    /* Wait for PCIe0 Wi-Fi bring-up so shared rails/clocks/SMMU are quiescent */
    for (unsigned i = 0; i < 200U; ++i) {
        if (in2020_wifi_board_ready && in2020_wifi_board_ready() != 0) break;
        IOSleep(100);
    }
    IOSleep(600);
    bbLog("START wifi_ready=%d", in2020_wifi_board_ready ? in2020_wifi_board_ready() : -1);

    if (!bringupPcie2()) {
        bbLog("ABORT stage=%u err=%d", bb.stage, bb.lastErr);
        return;
    }

    /* Inspect MHI & BHI registers */
    bb.stage = 7;
    const uint32_t regLen = bb.bar0.rd(kMhiRegLen);
    bb.mhiVer     = bb.bar0.rd(kMhiVer);
    bb.mhiCfgOrig = bb.bar0.rd(kMhiCfg);
    bb.bhiOff     = bb.bar0.rd(kMhiBhiOff);
    bb.bhieOff    = bb.bar0.rd(kMhiBhieOff);
    const uint32_t mhiSt = bb.bar0.rd(kMhiStatus);
    if (bb.bhiOff >= kBar0Size || bb.mhiVer == 0xffffffffU) {
        bbLog("MHI_BAD_BAR reglen=0x%x ver=0x%x bhi=0x%x", regLen, bb.mhiVer, bb.bhiOff);
        bb.lastErr = -5;
        return;
    }
    bb.serialNu = bb.bar0.rd(bb.bhiOff + kBhiSerialNu);
    bb.hwId0    = bb.bar0.rd(bb.bhiOff + kBhiMsmHwId0);
    bb.curEe    = mhiReadEe();
    bb.bar0.wr(bb.bhiOff + kBhiIntVec, 0U);
    bbLog("MHI_ID ver=0x%x reglen=0x%x cfg=0x%x bhi=0x%x bhie=0x%x st=0x%x ee=%u ser=0x%08x hwid=0x%08x",
          bb.mhiVer, regLen, bb.mhiCfgOrig, bb.bhiOff, bb.bhieOff, mhiSt, bb.curEe, bb.serialNu, bb.hwId0);

    if (!initMhiRings()) {
        bbLog("MHI_RINGS alloc failed");
        bb.lastErr = -12;
        return;
    }

    /* If stuck in SYSERR from prior boot, issue MHI RESET */
    if (((mhiSt >> 8) & 0xffU) == 0xffU) {
        bbLog("MHI clearing SYSERR via RESET");
        bb.bar0.wr(kMhiCtrl, 2U);
        IOSleep(100);
    }

    /* Probe RO UFS EFS partitions (mdm1m9kefs1..3 / modemst1..2 / fsg) before Sahara */
    probeEfsPartitions();

    /* Load sbl1.mbn via BHI when in PBL */
    bb.curEe = mhiReadEe();
    if (bb.curEe == kEePbl) {
        if (!mhiBhiLoadSbl()) return;
    }

    /* Program MMIO contexts & transition READY -> M0 */
    bb.stage = 8;
    if (!mhiProgramMmioAndEnterM0()) return;

    /* Main event loop: drive SBL Sahara -> AMSS Mission Mode -> EFS + QRTR/QMI */
    uint64_t lastPollLog = nowMs();
    for (;;) {
        processCtrlEvents();
        processXferEvents(bb.er[1]);
        processXferEvents(bb.er[2]);
        if (bb.amssStarted) {
            processXferEvents(bb.er[3]);
            processXferEvents(bb.er[4]);
        }
        drainDlQueue();

        const uint32_t hwEe = mhiReadEe();
        if (hwEe <= kEeEdl && hwEe != bb.curEe) {
            bb.curEe = hwEe;
            bbLog("MHI_POLL EE=%u st=0x%x mdm_sts=%u", hwEe, bb.bar0.rd(kMhiStatus), tlmmIn(kGpioMdmStatus));
        }
        if (bb.curEe == kEeSbl && !bb.saharaStarted) {
            startSaharaChannels();
        }
        if (bb.curEe == kEeAmss && !bb.amssStarted) {
            if (bb.eeAmssPollMs == 0) bb.eeAmssPollMs = nowMs();
            if (bb.eeAmssEventRx || (nowMs() - bb.eeAmssPollMs >= 300ULL)) {
                IOSleep(50);
                startAmssChannels();
            }
        }

        if (bb.amssStarted && !bb.qcomConfigured) {
            const bool svcsReady = (bb.qrtrSvcCount >= 35U && bb.dmsRespCount > 0 && bb.uimRespCount > 0 && bb.wdaRespCount > 0);
            if (svcsReady || (bb.amssStartMs && (nowMs() - bb.amssStartMs >= 3500ULL))) {
                bbStartQcomBasebandBridge();
            }
        }
        if (bb.qcomConfigured) {
            coachz_baseband_poll();
        }

        const uint64_t now = nowMs();
        if (now - lastPollLog >= 10000ULL) {
            lastPollLog = now;
            if (!bb.amssStarted) {
                bbLog("WAIT stage=%u ee=%u mhi_st=0x%x msi=%u sahara=%u/%u/%llu",
                      bb.stage, bb.curEe, bb.bar0.rd(kMhiStatus), bb.msiTotal,
                      bb.saharaReqs, bb.saharaLastId, (unsigned long long)bb.saharaBytes);
            } else if (bb.qcomConfigured) {
                coachz_baseband_report(static_cast<unsigned>(now / 1000ULL));
            }
        }
        IOSleep((bb.saharaStarted && !bb.amssStarted) || bb.qcomConfigured ? 1 : 5);
    }
}

} /* namespace */

extern "C" int
coachz_modem_data_send(uint32_t mux, const uint8_t *ip, uint32_t length)
{
    if (!bb.ipHwUl.started || !ip || length == 0 || length > 1600U || mux == 0 || mux > 254U) {
        return -5; /* EIO */
    }
    const bool csumV4 = (in2020_baseband_qmap_ul_dap() == 8U);
    const uint32_t extra = csumV4 ? 4U : 0U;
    const uint32_t total = 4U + extra + length;
    if (total > sizeof(bb.ipHwTxBuf)) return -22;
    uint8_t *out = bb.ipHwTxBuf;
    out[0] = 0U;
    out[1] = static_cast<uint8_t>(mux);
    out[2] = static_cast<uint8_t>(length >> 8);
    out[3] = static_cast<uint8_t>(length & 0xffU);
    if (extra) memset(out + 4, 0, extra);
    memcpy(out + 4 + extra, ip, length);
    if (!mhiSendUlCopy(bb.ipHwUl, out, total)) return -16; /* EBUSY */
    bb.ipHwTxPkts++;
    return 0;
}

extern "C" void
coachz_modem_data_receiver(void (*receiver)(uint32_t mux, const uint8_t *ip, uint32_t length, uint32_t ip_version))
{
    bb.dataRxCb = receiver;
}

extern "C" void
coachz_modem_data_kick(void)
{
    __atomic_add_fetch(&bb.dataKickSeq, 1U, __ATOMIC_RELAXED);
}

extern "C" int
in2020_bb_get_boot_manifest_hash(char *out, size_t cap)
{
    if (!out || cap < 97U) return -1;
    out[0] = '\0';
    IORegistryEntry *entry = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    if (!entry) return -2;
    OSData *val = OSDynamicCast(OSData, entry->getProperty("boot-manifest-hash"));
    if (!val) {
        entry->release();
        return -3;
    }
    const unsigned int len = val->getLength();
    const uint8_t *bytes = static_cast<const uint8_t *>(val->getBytesNoCopy());
    if (!bytes || len == 0U || len > 48U) {
        entry->release();
        return -4;
    }
    static const char hex[] = "0123456789ABCDEF";
    for (unsigned int i = 0U; i < len; ++i) {
        out[2U * i + 0U] = hex[(bytes[i] >> 4) & 0xfU];
        out[2U * i + 1U] = hex[bytes[i] & 0xfU];
    }
    out[2U * len] = '\0';
    entry->release();
    return static_cast<int>(len);
}

extern "C" void
in2020_baseband_mhi_start(void)
{
    if (bb.workerStarted) return;
    bb.workerStarted = true;
    thread_t th = nullptr;
    if (kernel_thread_start(basebandWorker, nullptr, &th) == KERN_SUCCESS && th) {
        thread_deallocate(th);
    }
}

extern "C" void
in2020_baseband_cdc_stat(void)
{
    bbLog("STAT stage=%u err=%d id=0x%08x link=0x%x dll=0x%x spmi=%u phy=0x%x bhi=%ums/0x%x msi_c=0x%x(%u) st=0x%x ee=%u mdm=%u/%u",
          bb.stage, bb.lastErr, bb.epVidDid, bb.linkStts, bb.dllStts, bb.spmiOk, bb.phySt,
          bb.bhiMs, bb.bhiSt, bb.msiCtrlAfter, bb.msiEnabled,
          bb.bar0.va ? bb.bar0.rd(kMhiStatus) : 0U, bb.curEe,
          bb.tlmm.va ? tlmmIn(kGpioMdmStatus) : 0U, bb.tlmm.va ? tlmmIn(kGpioMdmErrFatal) : 0U);
    bbLog("STAT_MHI msi=%u(0:%u 1:%u 2:%u 3:%u) er=%u/%u/%u dlq=%u/%u/%u sahara=%u(h=%u req=%u last=%u miss=%u err=%u done=%u B=%llu)",
          bb.msiTotal, bb.msiCounts[0], bb.msiCounts[1], bb.msiCounts[2], bb.msiCounts[3],
          bb.er[0].events, bb.er[1].events, bb.er[2].events,
          bb.dlQHead, bb.dlQTail, bb.dlQDrop,
          bb.saharaStarted ? 1U : 0U, bb.saharaHellos, bb.saharaReqs,
          bb.saharaLastId, bb.saharaMissingId, bb.saharaErrCount, bb.saharaDoneCount,
          (unsigned long long)bb.saharaBytes);
    bbLog("STAT_QRTR amss=%u efs_rx=%u ipcr=%u/%u bad=%u ver=%u hello=%u/%u node=%u svcs=%u dms=%u('%s'/'%s'/'%s' imei=%u op=%u) uim=%u(sl=%u st=%u/%u app=%u) wda=%u iphw=%u/%u",
          bb.amssStarted ? 1U : 0U, bb.efsRxPkts, bb.ipcrTxPkts, bb.ipcrRxPkts,
          bb.qrtrBadPkts, bb.qrtrPeerVer,
          bb.qrtrHelloSent ? 1U : 0U, bb.qrtrHelloRx ? 1U : 0U, bb.qrtrRemoteNode,
          bb.qrtrSvcCount, bb.dmsRespCount, bb.dmsMfr, bb.dmsModel, bb.dmsRev, bb.dmsImeiLen, bb.dmsOpMode,
          bb.uimRespCount, bb.uimSlots, bb.uimCardSt[0], bb.uimCardSt[1], bb.uimAppCnt,
          bb.wdaRespCount, bb.ipHwUl.started ? 1U : 0U, bb.ipHwDl.started ? 1U : 0U);
    bbLog("STAT_QCOM cfg=%u en=%d qtx=%u qrx=%u data=%u/%u/%u fw=%d/%d/%d/%d(%d) mnt=%d/%d/%d/%d ver=%d",
          bb.qcomConfigured ? 1U : 0U, bb.qcomConfigured ? coachz_baseband_enabled() : -1,
          bb.qcomQrtrTx, bb.qcomQrtrRx, bb.ipHwTxPkts, bb.ipHwRxPkts, bb.ipHwDeliverPkts,
          in2020_bb_fw_stat[0], in2020_bb_fw_stat[1], in2020_bb_fw_stat[2], in2020_bb_fw_stat[3],
          in2020_bb_fw_stat[4], in2020_bb_fw_stat[5], in2020_bb_fw_stat[6],
          in2020_bb_fw_stat[7], in2020_bb_fw_stat[8], in2020_bb_fw_stat[9]);
    if (bb.qcomConfigured) {
        coachz_baseband_report(static_cast<unsigned>(nowMs() / 1000ULL));
    }
    for (uint32_t i = 0; i < bb.qrtrSvcCount; ++i) {
        bbLog("STAT_SVC[%u] svc=0x%x inst=0x%x node=%u port=%u",
              i, bb.qrtrSvcs[i].svc, bb.qrtrSvcs[i].inst, bb.qrtrSvcs[i].node, bb.qrtrSvcs[i].port);
    }
}
