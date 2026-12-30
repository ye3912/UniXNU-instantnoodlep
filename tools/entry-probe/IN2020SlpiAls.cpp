#define IN2020_SLPI_VERBOSE 0
/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* r418: OnePlus 8 Pro (IN2020 / SM8250) SLPI bring-up, EROFS compact+LZ4 reader,
 * SERVREG (0x42) PDR listener, apps_smmu cb13 (0x541) FastRPC probe & SSC client.
 * Hardware values verified from factory-instantnoodlep.dts:
 *   - qcom,ssc@5c00000: pas-id=12, smem-id=424 (0x1a8), pil_slpi_region 0x90600000+0x1500000 (21 MiB)
 *   - qcom,smp2p-dsps: smem in=481 (0x1e1, SLPI->APSS), out=430 (0x1ae, APSS->SLPI), remote-pid=3, IPCC client=4 sig=2
 *   - qcom,glink/dsps: remote-pid=3, IPCC client=4 sig=0, items 478/479/480,
 *     channels "IPCRTR" (QRTR net-id=2) and "fastrpcglink-apps-dsp".
 *   - apps_smmu@0x15000000 (1 MiB, 4K pages, 128 global pages, 74 CBs)
 *   - qcom,msm_fastrpc_compute_cb13: label="sdsprpc-smd", sid=0x541, dma-addr-pool=0x80000000+0x78000000, dma-coherent
 */
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <stdint.h>

extern "C" {
#include "QcomMdt.h"
#include "QcomSmem.h"
#include "QcomSmp2p.h"
#include "QcomGlink.h"
#include "QcomQrtr.h"
#include "QcomScm.h"
#include "SmmuBypass.h"

kern_return_t kernel_thread_start(void (*)(void *, wait_result_t), void *, thread_t *);
int sheng_fw_open(const char *path, void **handle, uint64_t *size);
int sheng_fw_read(void *handle, uint64_t offset, void *to, size_t length);
void sheng_fw_close(void *handle);
int native_ufs_part_find(const char *name, uint32_t *lun, uint64_t *first, uint64_t *blocks) __attribute__((weak_import));
int native_ufs_part_read(uint32_t lun, uint64_t lba, uint32_t blocks, void *dst) __attribute__((weak_import));
int in2020_modem_read_range(const char *path, size_t offset, void *dst, size_t cap, size_t *out_total) __attribute__((weak_import));

/* Shared single-owner IPC hooks exported by IN2020AdspAudio.cpp */
typedef void (*in2020_slpi_ipcc_cb_t)(uint32_t bits);
bool in2020_ipc_slpi_ready(void);
void in2020_ipc_slpi_register(in2020_slpi_ipcc_cb_t cb);
void in2020_ipc_slpi_kick(uint32_t signal);
int in2020_ipc_smem_alloc(uint16_t remote_pid, uint16_t id, uint32_t size);
volatile uint8_t *in2020_ipc_smem_find(uint16_t remote_pid, uint16_t id, uint32_t *out_size);
volatile uint8_t *in2020_ipc_smem_global_find(uint16_t id, uint32_t *out_size);
void in2020_ipc_read_crash(uint16_t crash_item, char *out_buf, size_t out_cap);
int in2020_ipc_slpi_qmp_load(void);
int in2020_ipc_slpi_vote_rails(bool on);
uint32_t in2020_ipc_slpi_irq_hist(uint32_t *out, uint32_t cap);
}

namespace {

constexpr uint64_t kSlpiBasePa    = 0x90600000ULL;
constexpr uint64_t kSlpiSize      = 0x01500000ULL;
constexpr uint32_t kPasSlpi       = 12U;
constexpr uint16_t kRemotePid     = 3U;
constexpr uint16_t kItemIn        = 481U; /* 0x1e1: SLPI -> APSS */
constexpr uint16_t kItemOut       = 430U; /* 0x1ae: APSS -> SLPI */
constexpr uint16_t kItemCrash     = 424U;
constexpr uint16_t kItemGlinkDesc = 478U;
constexpr uint16_t kItemGlinkTx   = 479U;
constexpr uint16_t kItemGlinkRx   = 480U;
constexpr uint32_t kGlinkFifo     = 0x4000U;

constexpr uint32_t kSmp2pFatal    = 1U << 0;
constexpr uint32_t kSmp2pReady    = 1U << 1;
constexpr uint32_t kSmp2pHandover = 1U << 2;

constexpr uint32_t kEvSmp2p = 1U;
constexpr uint32_t kEvGlink = 2U;
constexpr uint32_t kEvKick  = 16U;

constexpr uint32_t kQrtrLocalNode  = 1U;
constexpr uint32_t kPortSscClient  = 0x5001U;
constexpr uint32_t kPortServreg    = 0x5002U;
constexpr uint32_t kSvcSscClient   = 0x0190U; /* 400 */
constexpr uint32_t kSvcServregNot  = 0x0042U; /* 66 */
constexpr uint32_t kSvcServregLoc  = 0x0040U; /* 64 */
constexpr uint32_t kServregStateUp = 0x1fffffffU;
constexpr const char *kSensorPdPath = "msm/slpi/sensor_pd";

/* apps_smmu@0x15000000 constants */
constexpr uint64_t kAppsSmmuPa    = 0x15000000ULL;
constexpr uint64_t kAppsSmmuSize  = 0x000d0000ULL;
constexpr uint32_t kFrpcSids[3]   = { 0x0541U, 0x0542U, 0x0543U };
constexpr uint64_t kFrpcLowPa     = 0x99100000ULL; /* free low DRAM gap [0x98700000,0x9c000000), 1 MiB past audio 0x99000000 */
constexpr uint64_t kFrpcCbTag     = (1ULL << 32);  /* SM8250 adsprpc.c: (iommuspec.args[0] & 0xf) << 32 for SID 0x541 */
constexpr size_t   kFrpcDmaBytes  = 16U * 4096U; /* 64 KiB */
constexpr uint32_t kFrpcPdAudio   = 1U;
constexpr uint32_t kFrpcPdSensors = 2U;

#define FRPC_SCALARS(method, inb, outb) \
    ((((uint32_t)(method) & 0x1fU) << 24) | (((uint32_t)(inb) & 0xffU) << 16) | (((uint32_t)(outb) & 0xffU) << 8))

struct __attribute__((packed)) FastrpcMsg {
    int32_t pid;
    int32_t tid;
    uint64_t ctx;
    uint32_t handle;
    uint32_t sc;
    uint64_t addr;
    uint64_t size;
};

struct __attribute__((packed)) FastrpcRemoteBuf {
    uint64_t pv;
    uint64_t len;
};

struct __attribute__((packed)) FastrpcInvokeBuf {
    uint32_t num;
    uint32_t pgidx;
};

struct __attribute__((packed)) FastrpcPhyPage {
    uint64_t addr;
    uint64_t size;
};

struct __attribute__((packed)) FastrpcInvokeRsp {
    uint64_t ctx;
    int32_t retval;
};

struct __attribute__((packed)) FastrpcInvokeRspV2 {
    uint64_t ctx;
    int32_t retval;
    uint32_t flags;
    uint32_t earlyWakeTime;
    uint32_t version;
};

enum SlpiStage {
    SlIdle = 0, SlWaitIpc = 1, SlFirmware = 2, SlSmp2p = 3, SlDoorbells = 4,
    SlLoadState = 5, SlRails = 6, SlLoaded = 7, SlStarted = 8, SlReady = 9,
    SlGlink = 10, SlQrtrUp = 11, SlSscFound = 12, SlFrpcAttached = 13,
};

struct SlpiState {
    volatile int32_t stage = SlIdle;
    volatile int32_t err = 0;
    volatile uint32_t pendingEv = 0;
    volatile uint32_t slaveBits = 0;
    volatile uint32_t ipccCount = 0;
    volatile uint32_t qrtrRxCnt = 0;
    volatile uint32_t sscRxCnt = 0;
    volatile uint32_t servregRxCnt = 0;
    volatile uint32_t fastrpcRxCnt = 0;
    volatile uint32_t fastrpcUp = 0;
    volatile uint32_t ipcrtrUp = 0;
    volatile uint32_t probeReq = 0;
    volatile uint32_t sweepReq = 0;
    volatile uint32_t frpcReq = 0; /* bitmask: 1=int, 2=bad, 4=att, 8=cap, 16=smmu, 32=lstn */
    volatile uint32_t frpcAutoTried = 0;
    volatile uint32_t frpcRspDone = 0;
    volatile uint64_t frpcLastCtx = 0;
    volatile int32_t frpcLastRet = -9999;
    struct FrpcRspEntry {
        volatile uint32_t done;
        volatile uint64_t ctx;
        volatile int32_t ret;
        volatile uint32_t fl;
        volatile uint32_t ew;
        volatile uint32_t ver;
    } frpcRsp[64] = {};
    volatile uint32_t servregState = 0;
    volatile uint32_t servregUp = 0;
    /* r430: non-blocking adsp_listener_next2 + apps_std RAM FS state */
    bool n2Active = false;
    bool n2FsReady = false;
    bool n2OpenSent = false;
    bool n2OpenDone = false;
    bool n2RegSent = false;
    bool n2RegDone = false;
    uint32_t n2RegHandle = 0;
    bool n2PendingReply = false;
    int32_t n2PrevRes = 0;
    uint32_t n2PrevCtx = 0;
    uint32_t n2PrevLen = 0;
    uint32_t n2Calls = 0;
    uint32_t n2Ok = 0;
    uint32_t n2Err = 0;
    uint32_t n2Unk = 0;
    uint32_t n2OpenSz = 0;
    uint32_t n2OpenOutO[2] = {};
    uint32_t n2MsgSz = 0;
    uint32_t n2OutO[2] = {};
    uint32_t n2LastCallMs = 0;
    uint32_t n2PostOpenSuidSent = 0;
    uint32_t socId = 356U;
    uint32_t socVer = 0x20001U;
    uint32_t socHwp = 8U;
    uint32_t socSub = 0U;
    uint8_t *n2PrevBuf = nullptr;
    uint8_t *n2OutScratch = nullptr;
    uint32_t n2PrevCap = 16384U;
    uint32_t n2Logs = 0;
    uint32_t n2RoBytes = 0;
    uint32_t n2RwBytes = 0;
    uint32_t n2RwCreates = 0;
    uint32_t n2RwWrites = 0;
    uint32_t n2RwRenames = 0;
    uint32_t n2RoReads = 0;
    uint32_t n2DirsOpened = 0;
    uint32_t n2UnkLogs = 0;
    uint64_t alsSuidLo = 0;
    uint64_t alsSuidHi = 0;
    bool alsSubSent = false;
    uint32_t alsEvents = 0;
    uint32_t alsRawLuxMilli = 0;
    uint32_t alsRaw1 = 0;
    uint32_t alsRaw2 = 0;
    volatile bool autoBringup = false;
    uint32_t smp2pLogs = 0;
    volatile bool starting = false;
    volatile bool running = false;
    bool handedOver = false;
    bool sscAnnounced = false;
    bool sscProbed = false;
    bool servregAnnounced = false;
    bool servregRegSent = false;
    bool smmuMapped = false;
    int32_t smmuSmrSlot = -1;
    int32_t smmuCbIdx = -1;
    uint32_t sscNode = 0;
    uint32_t sscPort = 0;
    uint32_t servregNode = 0;
    uint32_t servregPort = 0;
    uint32_t qrtrLoggedCnt = 0;
    int64_t lastScmX0 = 0;
    uint64_t lastScmX1 = 0;
    uint64_t span = 0;
    uint32_t segCount = 0;
    uint8_t reloc = 0;
    uint16_t sscTxn = 1;
    uint16_t servregTxn = 1;
    char crash[80] = {};
    QcomSmp2p p2p = {};
    QcomGlink glink = {};
    QcomQrtr qrtr = {};
    QcomGlinkChannel *ipcrtrCh = nullptr;
    QcomGlinkChannel *fastrpcCh = nullptr;
    uint8_t *ipcrtrStor = nullptr;
    uint8_t *fastrpcStor = nullptr;
    /* Persistent SMMU table + FastRPC DMA buffer */
    IOBufferMemoryDescriptor *ptDesc = nullptr;
    IOBufferMemoryDescriptor *frpcDesc = nullptr;
    uint64_t ptPa = 0;
    IOMemoryMap *frpcMap = nullptr;
    uint64_t frpcPa = 0;
    uint8_t *frpcVa = nullptr;
};
static SlpiState gSlpi;

void slpiWake(uint32_t bits) {
    if (bits & (kEvSmp2p | kEvGlink)) {
        __atomic_fetch_add(&gSlpi.ipccCount, 1U, __ATOMIC_RELAXED);
    }
    __atomic_fetch_or(&gSlpi.pendingEv, bits, __ATOMIC_RELEASE);
    thread_wakeup((event_t)&gSlpi.pendingEv);
}

uint32_t slpiWait(uint32_t ms) {
    uint32_t bits = __atomic_exchange_n(&gSlpi.pendingEv, 0U, __ATOMIC_ACQ_REL);
    if (bits) return bits;
    assert_wait_timeout((event_t)&gSlpi.pendingEv, THREAD_UNINT, ms, kMillisecondScale);
    bits = __atomic_exchange_n(&gSlpi.pendingEv, 0U, __ATOMIC_ACQ_REL);
    if (bits) {
        clear_wait(current_thread(), THREAD_AWAKENED);
        return bits;
    }
    thread_block(THREAD_CONTINUE_NULL);
    return __atomic_exchange_n(&gSlpi.pendingEv, 0U, __ATOMIC_ACQ_REL);
}

void slpiKickGlink(void *) { in2020_ipc_slpi_kick(QCOM_IPCC_SIGNAL_GLINK_QMP); }
void slpiKickSmp2p(void) { in2020_ipc_slpi_kick(QCOM_IPCC_SIGNAL_SMP2P); }

struct ScmRes { int64_t x0; uint64_t x1; };
ScmRes slpiCallScm(uint32_t cmd, uint32_t arginfo, uint64_t a, uint64_t b, uint64_t c) {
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
    gSlpi.lastScmX0 = res.x0;
    gSlpi.lastScmX1 = res.x1;
    return res;
}
bool slpiScmOk(const ScmRes &r) { return r.x0 == 0 && r.x1 == 0; }

void slpiCleanPoc(const void *start, size_t len) {
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    const uintptr_t line = uintptr_t(4) << ((ctr >> 16) & 15);
    for (uintptr_t a = uintptr_t(start) & ~(line - 1); a < uintptr_t(start) + len; a += line) {
        __asm__ volatile("dc civac, %0" :: "r"(a) : "memory");
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

int slpiFwReadCb(void *ctx, uint64_t off, void *to, size_t len) { return sheng_fw_read(ctx, off, to, len); }

int slpiLoadFw(void *file, const QcomMdtImage &mdt, IOBufferMemoryDescriptor **outMeta) {
    const uint64_t metaBytes = qcom_mdt_metadata_size(&mdt);
    IOBufferMemoryDescriptor *meta = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous,
        metaBytes, 0xfffffffffffff000ULL);
    if (!meta || meta->prepare() != kIOReturnSuccess) {
        if (meta) meta->release();
        return -12;
    }
    uint8_t *va = static_cast<uint8_t *>(meta->getBytesNoCopy());
    if (qcom_mdt_metadata(&mdt, slpiFwReadCb, file, va, metaBytes)) {
        meta->release();
        return -5;
    }
    slpiCleanPoc(va, metaBytes);
    const uint64_t metaPa = meta->getPhysicalSegment(0, nullptr, kIOMemoryMapperNone);
    if (!slpiScmOk(slpiCallScm(QCOM_SCM_PAS_INIT_IMAGE, qcom_scm_args(2, QCOM_SCM_VAL, QCOM_SCM_RW, 0),
                               kPasSlpi, metaPa, 0))) {
        meta->release();
        return -1;
    }
    if (mdt.relocatable) {
        if (!slpiScmOk(slpiCallScm(QCOM_SCM_PAS_MEM_SETUP, qcom_scm_args(3, 0, 0, 0),
                                   kPasSlpi, kSlpiBasePa, qcom_mdt_span(&mdt)))) {
            meta->release();
            return -2;
        }
    }
    IODeviceMemory *mem = IODeviceMemory::withRange(kSlpiBasePa, kSlpiSize);
    IOMemoryMap *map = mem ? mem->map(kIOMapAnywhere | kIOMapWriteCombineCache) : nullptr;
    if (mem) mem->release();
    if (!map || !map->getVirtualAddress()) {
        if (map) map->release();
        meta->release();
        return -13;
    }
    uint8_t *base = reinterpret_cast<uint8_t *>(map->getVirtualAddress());
    constexpr size_t kChunk = 256 * 1024;
    uint8_t *bounce = static_cast<uint8_t *>(IOMalloc(kChunk));
    int rc = bounce ? 0 : -12;
    for (unsigned i = 0; !rc && i < mdt.count; ++i) {
        const QcomMdtSegment &s = mdt.segment[i];
        if (!s.load) continue;
        uint64_t at = 0;
        if (qcom_mdt_place(&mdt, i, kSlpiBasePa, kSlpiSize, &at)) { rc = -7; break; }
        uint8_t *to = base + at;
        for (uint64_t done = 0; !rc && done < s.file_size;) {
            const size_t n = (s.file_size - done < kChunk) ? size_t(s.file_size - done) : kChunk;
            if (sheng_fw_read(file, s.file_offset + done, bounce, n)) { rc = -5; break; }
            memcpy(to + done, bounce, n);
            done += n;
        }
        if (!rc && s.memory_size > s.file_size) {
            bzero(to + s.file_size, size_t(s.memory_size - s.file_size));
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
    if (bounce) IOFree(bounce, kChunk);
    map->release();
    if (rc) {
        meta->release();
        return rc;
    }
    *outMeta = meta;
    return 0;
}

static uint16_t le16(const uint8_t *p) { return uint16_t(p[0]) | (uint16_t(p[1]) << 8); }
static uint32_t le32(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
static uint64_t le64(const uint8_t *p) { return uint64_t(le32(p)) | (uint64_t(le32(p + 4)) << 32); }
static void wr16(uint8_t *p, uint16_t v) { p[0] = uint8_t(v & 0xffU); p[1] = uint8_t((v >> 8) & 0xffU); }
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = uint8_t(v & 0xffU); p[1] = uint8_t((v >> 8) & 0xffU);
    p[2] = uint8_t((v >> 16) & 0xffU); p[3] = uint8_t((v >> 24) & 0xffU);
}

static void slpiLogHex(const char *tag, const uint8_t *p, uint32_t len, uint32_t cap) {
    const uint32_t show = len < cap ? len : cap;
    char hb[160] = {};
    size_t hp = 0;
    for (uint32_t i = 0; i < show && hp + 3 < sizeof(hb); ++i) {
        int wn = snprintf(hb + hp, sizeof(hb) - hp, "%02x", p[i]);
        if (wn > 0) hp += size_t(wn);
    }
    printf("SMSLPI459 %s len=%u hex=%s\n", tag, len, hb);
}

/* ---- apps_smmu@0x15000000 helper for sdsprpc-smd (cb13, sid=0x541) ---- */
static inline uint32_t smmuRd32(volatile uint8_t *base, size_t off) {
    uint32_t v = *reinterpret_cast<const volatile uint32_t *>(base + off);
    __asm__ volatile("dsb sy" ::: "memory");
    return v;
}
static inline void smmuWr32(volatile uint8_t *base, size_t off, uint32_t v) {
    *reinterpret_cast<volatile uint32_t *>(base + off) = v;
    __asm__ volatile("dsb sy" ::: "memory");
}
static inline void smmuWr64(volatile uint8_t *base, size_t off, uint64_t v) {
    smmuWr32(base, off, uint32_t(v & 0xffffffffULL));
    smmuWr32(base, off + 4U, uint32_t(v >> 32));
}

static void slpiAuditSmmu(const char *tag) {
    IOMemoryDescriptor *d = IOMemoryDescriptor::withPhysicalAddress(kAppsSmmuPa, kAppsSmmuSize, kIODirectionInOut);
    IOMemoryMap *m = d ? d->map(kIOMapInhibitCache) : nullptr;
    if (!m || !m->getVirtualAddress()) {
        printf("SMSLPI459 SMMU_%s map_fail=1\n", tag);
        if (m) m->release();
        if (d) d->release();
        return;
    }
    volatile uint8_t *b = reinterpret_cast<volatile uint8_t *>(m->getVirtualAddress());
    const uint32_t scr0 = smmuRd32(b, 0x00U);
    const uint32_t id0  = smmuRd32(b, 0x20U);
    const uint32_t id1  = smmuRd32(b, 0x24U);
    const uint32_t id2  = smmuRd32(b, 0x28U);
    const uint32_t gfsr = smmuRd32(b, 0x48U);
    const uint32_t syn0 = smmuRd32(b, 0x50U);
    const uint32_t syn1 = smmuRd32(b, 0x54U);
    const uint32_t syn2 = smmuRd32(b, 0x58U);
    const uint32_t pgShift = (id1 & (1U << 31)) ? 16U : 12U;
    const uint32_t numPg = 1U << (((id1 >> 28) & 7U) + 1U);
    const uint32_t numCb = id1 & 0xffU;
    const uint32_t numSmr = (id0 & 0xffU) < 128U ? (id0 & 0xffU) : 128U;
    printf("SMSLPI459 SMMU_%s scr0=0x%x id1=0x%x id2=0x%x pgsh=%u npg=%u ncb=%u nsmr=%u gfsr=0x%x syn=[%x %x %x]\n",
           tag, scr0, id1, id2, pgShift, numPg, numCb, numSmr, gfsr, syn0, syn1, syn2);
    for (uint32_t i = 0; i < numSmr; ++i) {
        const uint32_t smr = smmuRd32(b, 0x800U + 4U * i);
        if (smr & 0x80000000U) {
            const uint32_t s2cr = smmuRd32(b, 0xc00U + 4U * i);
            printf("SMSLPI459 SMMU_%s SMR[%u]=0x%08x sid=0x%x mask=0x%x S2CR=0x%08x\n",
                   tag, i, smr, smr & 0x7fffU, (smr >> 16) & 0x7fffU, s2cr);
        }
    }
    if (gSlpi.smmuCbIdx >= 0 && uint32_t(gSlpi.smmuCbIdx) < numCb) {
        const size_t cbOff = (size_t(numPg) + size_t(gSlpi.smmuCbIdx)) << pgShift;
        if (cbOff + 0x100U <= kAppsSmmuSize) {
            const uint32_t sctlr = smmuRd32(b, cbOff + 0x00U);
            const uint32_t fsr   = smmuRd32(b, cbOff + 0x58U);
            const uint32_t farLo = smmuRd32(b, cbOff + 0x60U);
            const uint32_t farHi = smmuRd32(b, cbOff + 0x64U);
            const uint32_t fsyn  = smmuRd32(b, cbOff + 0x68U);
            printf("SMSLPI459 SMMU_%s CB[%d] sctlr=0x%x fsr=0x%x far=0x%x%08x fsyn=0x%x\n",
                   tag, gSlpi.smmuCbIdx, sctlr, fsr, farHi, farLo, fsyn);
        }
    }
    m->release();
    d->release();
}

static uint32_t smmuCbRd(void *ctx, unsigned off) {
    return smmuRd32(reinterpret_cast<volatile uint8_t *>(ctx), off);
}
static void smmuCbWr(void *ctx, unsigned off, uint32_t val) {
    smmuWr32(reinterpret_cast<volatile uint8_t *>(ctx), off, val);
}

static bool slpiEnsureFrpcDmaAndSmmu(void) {
    if (!gSlpi.frpcMap) {
        /* Map 64 KiB conventional low DRAM (< 4 GiB, identical pattern to IN2020AdspAudio 0x99000000) */
        IODeviceMemory *dev = IODeviceMemory::withRange(kFrpcLowPa, kFrpcDmaBytes);
        IOMemoryMap *map = dev ? dev->map(kIOMapAnywhere | kIOMapWriteCombineCache) : nullptr;
        if (dev) dev->release();
        if (!map || !map->getVirtualAddress()) {
            printf("SMSLPI459 FRPC map low DRAM 0x%llx failed\n", (unsigned long long)kFrpcLowPa);
            if (map) map->release();
            return false;
        }
        gSlpi.frpcMap = map;
        gSlpi.frpcVa = reinterpret_cast<uint8_t *>(map->getVirtualAddress());
        gSlpi.frpcPa = kFrpcLowPa;
        bzero(gSlpi.frpcVa, kFrpcDmaBytes);
        slpiCleanPoc(gSlpi.frpcVa, kFrpcDmaBytes);
        printf("SMSLPI459 FRPC LOWBUF pa=0x%llx sz=0x%zx wc=1\n", (unsigned long long)gSlpi.frpcPa, kFrpcDmaBytes);
    }
    if (gSlpi.smmuMapped) return true;

    /* Reuse board-proven SmmuBypass.h (shared CB[73], SCTLR=0, CBAR=0x10000, CBA2R=1),
     * identical to ADSP 0x1801, SDX55M 0x1d00/0x1d01, Wi-Fi 0x1c00/0x1c01, BT 0x5a3, UFS 0xe0. */
    IOMemoryDescriptor *d = IOMemoryDescriptor::withPhysicalAddress(kAppsSmmuPa, kAppsSmmuSize, kIODirectionInOut);
    IOMemoryMap *m = d ? d->map(kIOMapInhibitCache) : nullptr;
    if (!m || !m->getVirtualAddress()) {
        printf("SMSLPI459 SMMU map failed\n");
        if (m) m->release();
        if (d) d->release();
        return false;
    }
    struct smmu_io io = { reinterpret_cast<void *>(m->getVirtualAddress()), smmuCbRd, smmuCbWr };
    bool allOk = true;
    for (unsigned i = 0; i < 3U; ++i) {
        const uint16_t sid = uint16_t(kFrpcSids[i]);
        struct smmu_plan plan = smmu_plan_bypass(&io, sid, gSlpi.frpcPa, kFrpcDmaBytes);
        const char *err = plan.error ? plan.error : smmu_configure_bypass(&io, &plan, sid);
        printf("SMSLPI459 SMMU_BYPASS sid=0x%x slot=%u bank=%u reuse=%d ready=%d err=%s\n",
               unsigned(sid), plan.slot, plan.bank, plan.reuse, plan.bank_ready, err ? err : "ok");
        if (err) { allOk = false; break; }
        if (i == 0U) { gSlpi.smmuSmrSlot = int32_t(plan.slot); gSlpi.smmuCbIdx = int32_t(plan.bank); }
    }
    m->release();
    d->release();
    gSlpi.smmuMapped = allOk;
    if (allOk) IOSleep(100);
    return allOk;
}

/* ---- Minimal FastRPC sender (handle 2 caps + handle 1 INIT_ATTACH_SNS + handle 3 probe) ---- */
static bool slpiFrpcInvoke(uint32_t slot, uint32_t pd, uint32_t handle, uint32_t sc, uint32_t inCnt, uint32_t outCnt,
                           const void *const *inPtrs, const uint32_t *inLens, const uint32_t *outLens,
                           uint32_t *outOffs, uint32_t waitMs) {
    if (!gSlpi.fastrpcCh || !gSlpi.fastrpcCh->up || !gSlpi.frpcVa) return false;
    const uint32_t n = inCnt + outCnt;
    bzero(gSlpi.frpcVa, kFrpcDmaBytes);
    auto *rpra = reinterpret_cast<FastrpcRemoteBuf *>(gSlpi.frpcVa);
    auto *list = reinterpret_cast<FastrpcInvokeBuf *>(rpra + n);
    auto *pages = reinterpret_cast<FastrpcPhyPage *>(list + n);
    /* fdlist (16 * 8 = 128) + crclist (64 * 4 = 256) + earlyHint (4) per SM8250 adsprpc.c */
    const uint32_t metalen = uint32_t(reinterpret_cast<uint8_t *>(pages + n) - gSlpi.frpcVa) + 128U + 256U + 4U;
    uint32_t off = (metalen + 127U) & ~127U;
    for (uint32_t i = 0; i < n; ++i) {
        const uint32_t len = (i < inCnt) ? inLens[i] : outLens[i - inCnt];
        rpra[i].pv = 0ULL;
        rpra[i].len = len;
        list[i].num = len ? 1U : 0U;
        list[i].pgidx = i;
        if (!len) continue;
        off = (off + 127U) & ~127U;
        if (off + len > kFrpcDmaBytes) return false;
        rpra[i].pv = gSlpi.frpcPa + off;
        pages[i].addr = kFrpcCbTag | ((gSlpi.frpcPa + off) & ~0xfffULL);
        pages[i].size = (((off + len - 1U) & ~0xfffULL) - (off & ~0xfffULL)) + 4096ULL;
        if (i < inCnt && inPtrs[i]) {
            memcpy(gSlpi.frpcVa + off, inPtrs[i], len);
        } else if (i >= inCnt && outOffs) {
            outOffs[i - inCnt] = off;
        }
        off += len;
    }
    const uint32_t msgSz = (off + 4095U) & ~4095U;
    slpiCleanPoc(gSlpi.frpcVa, msgSz);

    FastrpcMsg msg = {};
    msg.pid = 0;
    msg.tid = 1;
    msg.ctx = (uint64_t(slot) << 4) | uint64_t(pd);
    msg.handle = handle;
    msg.sc = sc;
    msg.addr = kFrpcCbTag | gSlpi.frpcPa;
    msg.size = msgSz;
    __atomic_store_n(&gSlpi.frpcRspDone, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&gSlpi.frpcLastRet, -9999, __ATOMIC_RELEASE);
    uint32_t remInt = 0;
    for (unsigned k = 0; k < QCOM_GLINK_MAX_REMOTE_INTENTS; ++k) {
        if (gSlpi.fastrpcCh->remote[k].valid && !gSlpi.fastrpcCh->remote[k].busy) remInt++;
    }
    printf("SMSLPI459 FRPC_PREP slot=%u pd=%u h=0x%x sc=0x%08x ctx=0x%llx addr=0x%llx sz=0x%x intents=%u tx_avail=%u\n",
           slot, pd, handle, sc, (unsigned long long)msg.ctx, (unsigned long long)msg.addr, msgSz, remInt,
           qcom_glink_tx_avail(&gSlpi.glink.tx));
    slpiLogHex("FRPC_MSG", reinterpret_cast<const uint8_t *>(&msg), sizeof(msg), sizeof(msg));
    IOSleep(150);
    int rc = QcomGlinkAgain;
    uint64_t sdl = 0;
    clock_interval_to_deadline(2000U, kMillisecondScale, &sdl);
    while (mach_absolute_time() < sdl) {
        qcom_glink_poll(&gSlpi.glink);
        rc = qcom_glink_send(&gSlpi.glink, gSlpi.fastrpcCh, reinterpret_cast<const uint8_t *>(&msg), sizeof(msg));
        if (rc != QcomGlinkAgain) break;
        (void)slpiWait(20U);
    }
    printf("SMSLPI459 FRPC_TX slot=%u h=0x%x rc=%d\n", slot, handle, rc);
    if (rc != QcomGlinkOk) return false;

    uint64_t dl = 0;
    clock_interval_to_deadline(waitMs, kMillisecondScale, &dl);
    while (!__atomic_load_n(&gSlpi.frpcRspDone, __ATOMIC_ACQUIRE)) {
        if (mach_absolute_time() >= dl) {
            printf("SMSLPI459 FRPC_TIMEOUT slot=%u h=%u\n", slot, handle);
            return false;
        }
        (void)slpiWait(20U);
        qcom_glink_poll(&gSlpi.glink);
    }
    slpiCleanPoc(gSlpi.frpcVa, msgSz);
    return true;
}

static bool slpiFrpcInvokeRaw(uint32_t slot, uint32_t pd, uint32_t pid, uint32_t handle, uint32_t sc, uint64_t addr, uint64_t sz, uint32_t waitMs) {
    if (!gSlpi.fastrpcCh || !gSlpi.fastrpcCh->up) return false;
    FastrpcMsg msg = {};
    msg.pid = int32_t(pid);
    msg.tid = int32_t(slot + 1U); /* Distinct DSP caller thread per concurrent FastRPC invoke */
    msg.ctx = (uint64_t(slot) << 4) | uint64_t(pd);
    msg.handle = handle;
    msg.sc = sc;
    msg.addr = addr;
    msg.size = sz;
    __atomic_store_n(&gSlpi.frpcRspDone, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&gSlpi.frpcLastRet, -9999, __ATOMIC_RELEASE);
    uint32_t remInt = 0;
    for (unsigned k = 0; k < QCOM_GLINK_MAX_REMOTE_INTENTS; ++k) {
        if (gSlpi.fastrpcCh->remote[k].valid && !gSlpi.fastrpcCh->remote[k].busy) remInt++;
    }
    printf("SMSLPI459 FRPC_RAW_PREP slot=%u pd=%u pid=%u h=0x%x sc=0x%08x ctx=0x%llx addr=0x%llx sz=0x%llx intents=%u\n",
           slot, pd, pid, handle, sc, (unsigned long long)msg.ctx, (unsigned long long)addr, (unsigned long long)sz, remInt);
    int rc = QcomGlinkAgain;
    uint64_t sdl = 0;
    clock_interval_to_deadline(2000U, kMillisecondScale, &sdl);
    while (mach_absolute_time() < sdl) {
        qcom_glink_poll(&gSlpi.glink);
        rc = qcom_glink_send(&gSlpi.glink, gSlpi.fastrpcCh, reinterpret_cast<const uint8_t *>(&msg), sizeof(msg));
        if (rc != QcomGlinkAgain) break;
        (void)slpiWait(20U);
    }
    if (rc != QcomGlinkOk) { printf("SMSLPI459 FRPC_RAW_TX slot=%u h=0x%x rc=%d\n", slot, handle, rc); return false; }
    uint64_t dl = 0;
    clock_interval_to_deadline(waitMs, kMillisecondScale, &dl);
    while (!__atomic_load_n(&gSlpi.frpcRspDone, __ATOMIC_ACQUIRE)) {
        if (mach_absolute_time() >= dl) {
            printf("SMSLPI459 FRPC_RAW_TIMEOUT slot=%u h=0x%x sc=0x%08x\n", slot, handle, sc);
            return false;
        }
        (void)slpiWait(20U);
        qcom_glink_poll(&gSlpi.glink);
    }
    return true;
}

static bool slpiFrpcInvokePid(uint32_t slot, uint32_t pd, uint32_t pid, uint32_t handle, uint32_t sc, uint32_t inCnt, uint32_t outCnt,
                              const void *const *inPtrs, const uint32_t *inLens, const uint32_t *outLens,
                              uint32_t *outOffs, uint32_t waitMs) {
    if (!gSlpi.fastrpcCh || !gSlpi.fastrpcCh->up || !gSlpi.frpcVa) return false;
    const uint32_t n = inCnt + outCnt;
    bzero(gSlpi.frpcVa, kFrpcDmaBytes);
    auto *rpra = reinterpret_cast<FastrpcRemoteBuf *>(gSlpi.frpcVa);
    auto *list = reinterpret_cast<FastrpcInvokeBuf *>(rpra + n);
    auto *pages = reinterpret_cast<FastrpcPhyPage *>(list + n);
    const uint32_t metalen = uint32_t(reinterpret_cast<uint8_t *>(pages + n) - gSlpi.frpcVa) + 128U + 256U + 4U;
    uint32_t off = (metalen + 127U) & ~127U;
    for (uint32_t i = 0; i < n; ++i) {
        const uint32_t len = (i < inCnt) ? inLens[i] : outLens[i - inCnt];
        rpra[i].pv = 0ULL;
        rpra[i].len = len;
        list[i].num = len ? 1U : 0U;
        list[i].pgidx = i;
        if (!len) continue;
        off = (off + 127U) & ~127U;
        if (off + len > kFrpcDmaBytes) return false;
        rpra[i].pv = gSlpi.frpcPa + off;
        pages[i].addr = kFrpcCbTag | ((gSlpi.frpcPa + off) & ~0xfffULL);
        pages[i].size = (((off + len - 1U) & ~0xfffULL) - (off & ~0xfffULL)) + 4096ULL;
        if (i < inCnt && inPtrs[i]) {
            memcpy(gSlpi.frpcVa + off, inPtrs[i], len);
        } else if (i >= inCnt && outOffs) {
            outOffs[i - inCnt] = off;
        }
        off += len;
    }
    const uint32_t msgSz = (off + 4095U) & ~4095U;
    slpiCleanPoc(gSlpi.frpcVa, msgSz);

    FastrpcMsg msg = {};
    msg.pid = int32_t(pid);
    msg.tid = int32_t(slot + 1U); /* Distinct DSP caller thread per concurrent FastRPC invoke */
    msg.ctx = (uint64_t(slot) << 4) | uint64_t(pd);
    msg.handle = handle;
    msg.sc = sc;
    msg.addr = kFrpcCbTag | gSlpi.frpcPa;
    msg.size = msgSz;
    __atomic_store_n(&gSlpi.frpcRspDone, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&gSlpi.frpcLastRet, -9999, __ATOMIC_RELEASE);
    int rc = QcomGlinkAgain;
    uint64_t sdl = 0;
    clock_interval_to_deadline(2000U, kMillisecondScale, &sdl);
    while (mach_absolute_time() < sdl) {
        qcom_glink_poll(&gSlpi.glink);
        rc = qcom_glink_send(&gSlpi.glink, gSlpi.fastrpcCh, reinterpret_cast<const uint8_t *>(&msg), sizeof(msg));
        if (rc != QcomGlinkAgain) break;
        (void)slpiWait(20U);
    }
    if (rc != QcomGlinkOk) { printf("SMSLPI459 FRPC_PID_TX h=0x%x rc=%d\n", handle, rc); return false; }
    uint64_t dl = 0;
    clock_interval_to_deadline(waitMs, kMillisecondScale, &dl);
    while (!__atomic_load_n(&gSlpi.frpcRspDone, __ATOMIC_ACQUIRE)) {
        if (mach_absolute_time() >= dl) {
            printf("SMSLPI459 FRPC_PID_TIMEOUT slot=%u h=0x%x sc=0x%08x\n", slot, handle, sc);
            return false;
        }
        (void)slpiWait(20U);
        qcom_glink_poll(&gSlpi.glink);
    }
    slpiCleanPoc(gSlpi.frpcVa, msgSz);
    return true;
}

static bool slpiFrpcSendAt(uint32_t sliceOff, uint32_t sliceCap, uint32_t slot, uint32_t pd, uint32_t pid,
                           uint32_t handle, uint32_t sc, uint32_t inCnt, uint32_t outCnt,
                           const void *const *inPtrs, const uint32_t *inLens,
                           const uint32_t *outLens, uint32_t *outOffs, uint32_t *outMsgSz, bool quiet) {
    if (!gSlpi.fastrpcCh || !gSlpi.fastrpcCh->up || !gSlpi.frpcVa || sliceOff + sliceCap > kFrpcDmaBytes) return false;
    uint8_t *baseVa = gSlpi.frpcVa + sliceOff;
    const uint64_t basePa = gSlpi.frpcPa + uint64_t(sliceOff);
    const uint32_t n = inCnt + outCnt;
    bzero(baseVa, sliceCap);
    auto *rpra = reinterpret_cast<FastrpcRemoteBuf *>(baseVa);
    auto *list = reinterpret_cast<FastrpcInvokeBuf *>(rpra + n);
    auto *pages = reinterpret_cast<FastrpcPhyPage *>(list + n);
    const uint32_t metalen = uint32_t(reinterpret_cast<uint8_t *>(pages + n) - baseVa) + 128U + 256U + 4U;
    uint32_t off = (metalen + 127U) & ~127U;
    for (uint32_t i = 0; i < n; ++i) {
        const uint32_t len = (i < inCnt) ? inLens[i] : outLens[i - inCnt];
        rpra[i].pv = 0ULL;
        rpra[i].len = len;
        list[i].num = len ? 1U : 0U;
        list[i].pgidx = i;
        if (!len) continue;
        off = (off + 127U) & ~127U;
        if (off + len > sliceCap) {
            printf("SMSLPI459 SLICE_OVF off=%u len=%u cap=%u\n", off, len, sliceCap);
            return false;
        }
        rpra[i].pv = basePa + off;
        pages[i].addr = kFrpcCbTag | ((basePa + off) & ~0xfffULL);
        pages[i].size = (((off + len - 1U) & ~0xfffULL) - (off & ~0xfffULL)) + 4096ULL;
        if (i < inCnt && inPtrs[i]) {
            memcpy(baseVa + off, inPtrs[i], len);
        } else if (i >= inCnt && outOffs) {
            outOffs[i - inCnt] = sliceOff + off;
        }
        off += len;
    }
    const uint32_t msgSz = (off + 4095U) & ~4095U;
    if (msgSz > sliceCap) return false;
    if (outMsgSz) *outMsgSz = msgSz;
    slpiCleanPoc(baseVa, msgSz);

    const uint32_t idx = slot & 63U;
    __atomic_store_n(&gSlpi.frpcRsp[idx].done, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&gSlpi.frpcRsp[idx].ret, -9999, __ATOMIC_RELEASE);
    __atomic_store_n(&gSlpi.frpcRspDone, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&gSlpi.frpcLastRet, -9999, __ATOMIC_RELEASE);

    FastrpcMsg msg = {};
    msg.pid = int32_t(pid);
    msg.tid = int32_t(slot + 1U); /* Distinct DSP caller thread per concurrent FastRPC invoke */
    msg.ctx = (uint64_t(slot) << 4) | uint64_t(pd);
    msg.handle = handle;
    msg.sc = sc;
    msg.addr = kFrpcCbTag | basePa;
    msg.size = msgSz;
    int rc = QcomGlinkAgain;
    uint64_t sdl = 0;
    clock_interval_to_deadline(2000U, kMillisecondScale, &sdl);
    while (mach_absolute_time() < sdl) {
        qcom_glink_poll(&gSlpi.glink);
        rc = qcom_glink_send(&gSlpi.glink, gSlpi.fastrpcCh, reinterpret_cast<const uint8_t *>(&msg), sizeof(msg));
        if (rc != QcomGlinkAgain) break;
        (void)slpiWait(20U);
    }
    if (!quiet || rc != QcomGlinkOk) {
        printf("SMSLPI459 ASYNC_TX off=0x%x slot=%u pd=%u pid=%u h=0x%x sc=0x%08x pa=0x%llx sz=0x%x rc=%d\n",
               sliceOff, slot, pd, pid, handle, sc, (unsigned long long)msg.addr, msgSz, rc);
    }
    return (rc == QcomGlinkOk);
}

static bool slpiFrpcSendSlice(uint32_t slice, uint32_t slot, uint32_t pd, uint32_t pid, uint32_t handle, uint32_t sc,
                              uint32_t inCnt, uint32_t outCnt, const void *const *inPtrs, const uint32_t *inLens,
                              const uint32_t *outLens, uint32_t *outOffs, uint32_t *outMsgSz) {
    if (slice >= 4U) return false;
    return slpiFrpcSendAt(slice * 0x4000U, 0x4000U, slot, pd, pid, handle, sc, inCnt, outCnt,
                          inPtrs, inLens, outLens, outOffs, outMsgSz, false);
}

static bool slpiFrpcWaitSlot(uint32_t slot, uint32_t waitMs, int32_t *outRet) {
    const uint32_t idx = slot & 63U;
    uint64_t dl = 0;
    clock_interval_to_deadline(waitMs, kMillisecondScale, &dl);
    while (!__atomic_load_n(&gSlpi.frpcRsp[idx].done, __ATOMIC_ACQUIRE)) {
        if (mach_absolute_time() >= dl) return false;
        (void)slpiWait(20U);
        qcom_glink_poll(&gSlpi.glink);
    }
    if (outRet) *outRet = __atomic_load_n(&gSlpi.frpcRsp[idx].ret, __ATOMIC_ACQUIRE);
    return true;
}

static void slpiStartNext2Server(void);
static void slpiPollNext2Server(void);

static void slpiRunFrpcMask(uint32_t mask) {
    if (mask & 1U) {
        if (!gSlpi.fastrpcCh) { printf("SMSLPI459 INT no ch\n"); return; }
        uint32_t cnt = 0;
        for (unsigned k = 0; k < QCOM_GLINK_MAX_REMOTE_INTENTS; ++k) {
            if (gSlpi.fastrpcCh->remote[k].valid) {
                printf("SMSLPI459 INT[%u] id=%u sz=%u busy=%u\n", cnt++, gSlpi.fastrpcCh->remote[k].id,
                       gSlpi.fastrpcCh->remote[k].size, gSlpi.fastrpcCh->remote[k].busy);
            }
        }
        printf("SMSLPI459 INT total=%u up=%u tx_avail=%u tx_m=%u rx_m=%u\n",
               cnt, gSlpi.fastrpcCh->up, qcom_glink_tx_avail(&gSlpi.glink.tx),
               gSlpi.glink.tx_messages, gSlpi.glink.rx_messages);
    }
    if (mask & 16U) {
        slpiAuditSmmu("PRE");
        (void)slpiEnsureFrpcDmaAndSmmu();
    }
    if (mask & 2U) {
        /* Invalid-handle zero-DMA wire test: verifies GLINK + smq_msg + smq_invoke_rspv2 with zero memory access */
        if (slpiFrpcInvokeRaw(1U, kFrpcPdSensors, 0U, 0xdeadU, 0U, 0ULL, 0ULL, 3000U)) {
            printf("SMSLPI459 FRPC_BAD ret=0x%x\n", (unsigned)__atomic_load_n(&gSlpi.frpcLastRet, __ATOMIC_ACQUIRE));
        }
    }
    if (mask & 8U) {
        /* SM8250 adsprpc.c fastrpc_get_info_from_dsp(): fl->pd=1, attrLen = FASTRPC_MAX_DSP_ATTRIBUTES - 1 = 6 */
        if (!slpiEnsureFrpcDmaAndSmmu()) return;
        uint32_t attrLen = 6U;
        const void *capIn[1] = { &attrLen };
        uint32_t capInLen[1] = { sizeof(attrLen) };
        uint32_t capOutLen[1] = { attrLen * 4U };
        uint32_t capOutOff[1] = {};
        if (slpiFrpcInvoke(3U, kFrpcPdAudio, 2U, FRPC_SCALARS(0, 1, 1), 1U, 1U, capIn, capInLen, capOutLen, capOutOff, 3000U)) {
            const int32_t ret = __atomic_load_n(&gSlpi.frpcLastRet, __ATOMIC_ACQUIRE);
            const uint32_t *av = reinterpret_cast<const uint32_t *>(gSlpi.frpcVa + capOutOff[0]);
            printf("SMSLPI459 FRPC_CAPS ret=0x%x a=[%x %x %x %x %x %x]\n",
                   (unsigned)ret, av[0], av[1], av[2], av[3], av[4], av[5]);
        }
        slpiAuditSmmu("CAP");
    }
    if (mask & 4U) {
        /* SM8250 adsprpc.c fastrpc_init_process(FASTRPC_INIT_ATTACH_SENSORS): fl->pd=2 */
        if (!slpiEnsureFrpcDmaAndSmmu()) return;
        uint32_t tgid = 101U;
        const void *attIn[1] = { &tgid };
        uint32_t attInLen[1] = { sizeof(tgid) };
        if (slpiFrpcInvoke(2U, kFrpcPdSensors, 1U, FRPC_SCALARS(0, 1, 0), 1U, 0U, attIn, attInLen, nullptr, nullptr, 3000U)) {
            const int32_t ret = __atomic_load_n(&gSlpi.frpcLastRet, __ATOMIC_ACQUIRE);
            printf("SMSLPI459 FRPC_ATTACH ret=0x%x\n", (unsigned)ret);
            if (ret == 0) gSlpi.stage = SlFrpcAttached;
        }
        slpiAuditSmmu("ATT");
    }
    if (mask & 32U) {
        if (slpiFrpcInvokeRaw(4U, kFrpcPdSensors, 101U, 3U, FRPC_SCALARS(0, 0, 0), 0ULL, 0ULL, 3000U)) {
            printf("SMSLPI459 FRPC_LSTN ret=0x%x\n", (unsigned)__atomic_load_n(&gSlpi.frpcLastRet, __ATOMIC_ACQUIRE));
        }
    }
    if (mask & 64U) {
        /* Probe adsp_listener (handle 3) init / init2 method indices with both pid=101 and pid=0 */
        for (uint32_t pass = 0; pass < 2U; ++pass) {
            const uint32_t pid = pass ? 0U : 101U;
            for (uint32_t m = 0; m < 7U; ++m) {
                const uint32_t slot = 5U + pass * 8U + m;
                const uint32_t sc = FRPC_SCALARS(m, 0, 0);
                const bool ok = slpiFrpcInvokeRaw(slot, kFrpcPdSensors, pid, 3U, sc, 0ULL, 0ULL, 1500U);
                const int32_t ret = __atomic_load_n(&gSlpi.frpcLastRet, __ATOMIC_ACQUIRE);
                printf("SMSLPI459 LP pid=%u m=%u sc=0x%08x ok=%d ret=0x%x\n", pid, m, sc, ok ? 1 : 0, (unsigned)ret);
            }
        }
        /* Also test remotectl_open (handle 0, method 0, in=2, out=2 -> sc=0x00020200) for adsp_listener */
        if (slpiEnsureFrpcDmaAndSmmu()) {
            const char *uri = "file:///libadsp_listener_skel.so?adsp_listener_skel_handle_invoke&_modver=1.0";
            const uint32_t ulen = uint32_t(strlen(uri) + 1U);
            const uint32_t dlLen = 128U;
            uint32_t in0[2] = { ulen, dlLen };
            const void *inP[2] = { in0, uri };
            uint32_t inL[2] = { sizeof(in0), ulen };
            uint32_t outL[2] = { 8U, dlLen };
            uint32_t outO[2] = {};
            if (slpiFrpcInvokePid(24U, kFrpcPdSensors, 101U, 0U, FRPC_SCALARS(0, 2, 2), 2U, 2U, inP, inL, outL, outO, 2000U)) {
                const int32_t ret = __atomic_load_n(&gSlpi.frpcLastRet, __ATOMIC_ACQUIRE);
                const uint32_t *o0 = reinterpret_cast<const uint32_t *>(gSlpi.frpcVa + outO[0]);
                const char *dl = reinterpret_cast<const char *>(gSlpi.frpcVa + outO[1]);
                printf("SMSLPI459 RCTL_OPEN ret=0x%x h=0x%x dlerr=0x%x dl=\"%.60s\"\n", (unsigned)ret, o0[0], o0[1], dl);
            }
        }
    }
    if (mask & 128U) {
        /* r430: Start non-blocking adsp_listener_next2 + apps_std RAM FS loop inside slpiServiceGlink()! */
        slpiStartNext2Server();
    }
}

static void slpiRunFrpcSequence(void) { slpiRunFrpcMask(1U | 16U | 4U | 8U); }

/* ---- Minimal Protobuf encoder for QMI sns_client (0x190) SUID lookup ---- */
static size_t pbVarint(uint8_t *out, size_t cap, uint64_t v) {
    size_t n = 0;
    do {
        if (n >= cap) return 0;
        uint8_t b = uint8_t(v & 0x7fU);
        v >>= 7;
        if (v) b |= 0x80U;
        out[n++] = b;
    } while (v);
    return n;
}
static size_t pbBytesField(uint8_t *out, size_t cap, uint32_t field, const uint8_t *data, size_t len) {
    size_t n = pbVarint(out, cap, (uint64_t(field) << 3) | 2ULL);
    if (!n) return 0;
    size_t m = pbVarint(out + n, cap - n, len);
    if (!m || n + m + len > cap) return 0;
    memcpy(out + n + m, data, len);
    return n + m + len;
}
static size_t pbFixed64Field(uint8_t *out, size_t cap, uint32_t field, uint64_t v) {
    size_t n = pbVarint(out, cap, (uint64_t(field) << 3) | 1ULL);
    if (!n || n + 8 > cap) return 0;
    for (unsigned i = 0; i < 8; ++i) out[n + i] = uint8_t((v >> (8U * i)) & 0xffU);
    return n + 8;
}
static size_t pbFixed32Field(uint8_t *out, size_t cap, uint32_t field, uint32_t v) {
    size_t n = pbVarint(out, cap, (uint64_t(field) << 3) | 5ULL);
    if (!n || n + 4 > cap) return 0;
    wr32(out + n, v);
    return n + 4;
}
static size_t pbVarintField(uint8_t *out, size_t cap, uint32_t field, uint64_t v) {
    size_t n = pbVarint(out, cap, (uint64_t(field) << 3) | 0ULL);
    if (!n) return 0;
    size_t m = pbVarint(out + n, cap - n, v);
    return m ? (n + m) : 0;
}

static uint32_t gSuidTxLogs = 0U;

static void slpiSendSuidLookupEx(const char *dataType, bool fixed32Msg, bool swapSusp,
                                 uint32_t deliv, uint32_t proc, uint32_t regUpd, int defOnly,
                                 bool addBatch, int jumbo, uint16_t txnOverride, bool forceLog) {
    if (!gSlpi.sscPort || !gSlpi.ipcrtrUp) return;
    uint8_t suidReq[96]; size_t sr = 0;
    sr += pbBytesField(suidReq + sr, sizeof(suidReq) - sr, 1U,
                       reinterpret_cast<const uint8_t *>(dataType), strlen(dataType));
    sr += pbVarintField(suidReq + sr, sizeof(suidReq) - sr, 2U, regUpd);
    if (defOnly >= 0) sr += pbVarintField(suidReq + sr, sizeof(suidReq) - sr, 3U, uint64_t(defOnly));
    uint8_t stdReq[128]; size_t rq = 0;
    if (addBatch) {
        uint8_t batch[8]; size_t bc = 0;
        bc += pbVarintField(batch + bc, sizeof(batch) - bc, 1U, 0U);
        rq += pbBytesField(stdReq + rq, sizeof(stdReq) - rq, 1U, batch, bc);
    }
    rq += pbBytesField(stdReq + rq, sizeof(stdReq) - rq, 2U, suidReq, sr);
    uint8_t susp[16]; size_t sc = 0;
    if (swapSusp) {
        sc += pbVarintField(susp + sc, sizeof(susp) - sc, 1U, proc);
        sc += pbVarintField(susp + sc, sizeof(susp) - sc, 2U, deliv);
    } else {
        sc += pbVarintField(susp + sc, sizeof(susp) - sc, 1U, deliv);
        sc += pbVarintField(susp + sc, sizeof(susp) - sc, 2U, proc);
    }
    uint8_t suid[24]; size_t su = 0;
    su += pbFixed64Field(suid + su, sizeof(suid) - su, 1U, 0xababababababababULL);
    su += pbFixed64Field(suid + su, sizeof(suid) - su, 2U, 0xababababababababULL);
    uint8_t pb[220]; size_t pn = 0;
    pn += pbBytesField(pb + pn, sizeof(pb) - pn, 1U, suid, su);
    if (fixed32Msg) pn += pbFixed32Field(pb + pn, sizeof(pb) - pn, 2U, 512U);
    else pn += pbVarintField(pb + pn, sizeof(pb) - pn, 2U, 512U);
    pn += pbBytesField(pb + pn, sizeof(pb) - pn, 3U, susp, sc);
    pn += pbBytesField(pb + pn, sizeof(pb) - pn, 4U, stdReq, rq);
    uint8_t qmi[256];
    const uint16_t fieldLen = uint16_t(2U + pn);
    uint16_t tlvLen = uint16_t(3U + fieldLen);
    if (jumbo >= 0) tlvLen = uint16_t(tlvLen + 4U);
    const uint16_t txn = txnOverride ? txnOverride : gSlpi.sscTxn++;
    qmi[0] = 0x00; wr16(qmi + 1, txn); wr16(qmi + 3, 0x0020U); wr16(qmi + 5, tlvLen);
    qmi[7] = 0x01; wr16(qmi + 8, fieldLen); wr16(qmi + 10, uint16_t(pn));
    memcpy(qmi + 12, pb, pn);
    uint32_t totalLen = 12U + uint32_t(pn);
    if (jumbo >= 0) {
        qmi[totalLen++] = 0x10;
        qmi[totalLen++] = 0x01; qmi[totalLen++] = 0x00;
        qmi[totalLen++] = jumbo ? 0x01 : 0x00;
    }
    const int rc = qcom_qrtr_send_data(&gSlpi.qrtr, kPortSscClient, gSlpi.sscNode, gSlpi.sscPort, qmi, totalLen);
    printf("SMSLPI459 SUID_TX txn=0x%04x type=%s f32=%d sw=%d d=%u p=%u reg=%u def=%d b=%d j=%d pb=%zu rc=%d dst=%u:%u\n",
           txn, dataType, fixed32Msg ? 1 : 0, swapSusp ? 1 : 0, deliv, proc, regUpd, defOnly, addBatch ? 1 : 0, jumbo,
           pn, rc, gSlpi.sscNode, gSlpi.sscPort);
    if (forceLog || gSuidTxLogs < 4U) {
        gSuidTxLogs++;
        slpiLogHex("SUID_PB", pb, uint32_t(pn), 72U);
    }
}

static void slpiSendSuidLookup(const char *dataType) {
    /* Qualcomm sns_client.proto: required fixed32 msg_id = 2; default susp_config: deliv=0 (WAKEUP), proc=1 (APSS). */
    slpiSendSuidLookupEx(dataType, true, false, 0U, 1U, 1U, 0, false, -1, 0U, false);
}

static void slpiRunSuidSweep(void) {
    struct Variant {
        uint8_t f32, sw, deliv, proc, reg, batch;
        int8_t defOnly, jumbo;
    };
    static const Variant kVars[] = {
        { 1, 0, 0, 1, 1, 0,  0, -1 }, /* v0: f32, deliv=0, proc=1 */
        { 1, 0, 1, 1, 1, 0,  0, -1 }, /* v1: f32, deliv=1, proc=1 */
        { 1, 0, 0, 0, 1, 0,  0, -1 }, /* v2: f32, deliv=0, proc=0 */
        { 1, 0, 1, 0, 1, 0,  0, -1 }, /* v3: f32, deliv=1, proc=0 */
        { 1, 0, 1, 2, 1, 0,  0, -1 }, /* v4: f32, deliv=1, proc=2 */
        { 1, 1, 0, 1, 1, 0,  0, -1 }, /* v5: f32, swap(proc=1,deliv=0) */
        { 1, 1, 1, 1, 1, 0,  0, -1 }, /* v6: f32, swap(proc=1,deliv=1) */
        { 1, 1, 2, 1, 1, 0,  0, -1 }, /* v7: f32, swap(proc=1,deliv=2) */
        { 1, 0, 0, 1, 1, 0,  1, -1 }, /* v8: f32, defOnly=1 */
        { 1, 0, 0, 1, 1, 1,  0, -1 }, /* v9: f32, batching{0} */
        { 1, 0, 0, 1, 1, 0,  0,  1 }, /* v10: f32, TLV 0x10 jumbo=1 */
        { 1, 0, 0, 1, 1, 0,  0,  0 }, /* v11: f32, TLV 0x10 jumbo=0 */
        { 1, 0, 0, 1, 1, 0, -1, -1 }, /* v12: f32, omit defOnly */
        { 1, 1, 1, 1, 1, 1,  1,  1 }, /* v13: f32, swap+batch+def+jumbo */
        { 0, 0, 1, 1, 1, 0,  0, -1 }, /* v14: varint control, deliv=1, proc=1 */
        { 0, 1, 1, 1, 1, 0,  0, -1 }, /* v15: varint + swap */
    };
    const uint32_t cnt = uint32_t(sizeof(kVars) / sizeof(kVars[0]));
    printf("SMSLPI459 SWEEP_BEGIN n=%u ssc=%u:%u\n", cnt, gSlpi.sscNode, gSlpi.sscPort);
    for (uint32_t i = 0; i < cnt; ++i) {
        const Variant &v = kVars[i];
        slpiSendSuidLookupEx("timer", v.f32 != 0, v.sw != 0, v.deliv, v.proc, v.reg, v.defOnly,
                             v.batch != 0, v.jumbo, uint16_t(0x0100U + i), i < 2U);
        uint64_t dl = 0;
        clock_interval_to_deadline(220U, kMillisecondScale, &dl);
        while (mach_absolute_time() < dl) {
            (void)slpiWait(10U);
            qcom_glink_poll(&gSlpi.glink);
            if (gSlpi.n2Active) slpiPollNext2Server();
        }
    }
    printf("SMSLPI459 SWEEP_END ssc_rx=%u\n", gSlpi.sscRxCnt);
}

/* ---- SERVREG (0x42) QMI listener ---- */
static void slpiSendServregRegister(const char *path) {
    if (!gSlpi.servregPort || !gSlpi.ipcrtrUp) return;
    const uint16_t plen = uint16_t(strlen(path));
    uint8_t qmi[128];
    const uint16_t tlvLen = uint16_t(4U + 3U + plen);
    qmi[0] = 0x00; wr16(qmi + 1, gSlpi.servregTxn++); wr16(qmi + 3, 0x0020U); wr16(qmi + 5, tlvLen);
    qmi[7] = 0x01; wr16(qmi + 8, 1U); qmi[10] = 1U;
    qmi[11] = 0x02; wr16(qmi + 12, plen);
    memcpy(qmi + 14, path, plen);
    const int rc = qcom_qrtr_send_data(&gSlpi.qrtr, kPortServreg, gSlpi.servregNode, gSlpi.servregPort, qmi, 14U + plen);
    printf("SMSLPI459 SERVREG_REG path=\"%s\" rc=%d dst=%u:%u\n", path, rc, gSlpi.servregNode, gSlpi.servregPort);
}

static void slpiSendServregAck(uint32_t node, uint32_t port, const char *path, uint16_t indTxn) {
    const uint16_t plen = uint16_t(strlen(path));
    uint8_t qmi[128];
    const uint16_t tlvLen = uint16_t(3U + plen + 5U);
    qmi[0] = 0x00; wr16(qmi + 1, gSlpi.servregTxn++); wr16(qmi + 3, 0x0023U); wr16(qmi + 5, tlvLen);
    qmi[7] = 0x01; wr16(qmi + 8, plen);
    memcpy(qmi + 10, path, plen);
    qmi[10U + plen] = 0x02; wr16(qmi + 11U + plen, 2U); wr16(qmi + 13U + plen, indTxn);
    const int rc = qcom_qrtr_send_data(&gSlpi.qrtr, kPortServreg, node, port, qmi, 15U + plen);
    printf("SMSLPI459 SERVREG_ACK path=\"%s\" txn=%u rc=%d\n", path, indTxn, rc);
}

void slpiOnServregRx(void *, QcomQrtr *, uint32_t, uint32_t node, uint32_t port, const uint8_t *data, uint32_t len) {
    __atomic_fetch_add(&gSlpi.servregRxCnt, 1U, __ATOMIC_RELAXED);
    if (len < 7U) return;
    const uint8_t tp = data[0];
    const uint16_t mid = le16(data + 3);
    const uint16_t tlen = le16(data + 5);
    const uint32_t end = (7U + tlen <= len) ? (7U + tlen) : len;
    printf("SMSLPI459 SERVREG_RX tp=%u msg=0x%04x len=%u from=%u:%u\n", tp, mid, len, node, port);
    slpiLogHex("SREG_PAY", data, len, 64U);
    if (tp == 2U && mid == 0x0020U) {
        uint16_t res = 0xffffU, err = 0xffffU;
        uint32_t st = 0;
        for (uint32_t at = 7U; at + 3U <= end;) {
            const uint8_t t = data[at]; const uint16_t l = le16(data + at + 1U); at += 3U;
            if (l > end - at) break;
            if (t == 0x02U && l >= 4U) { res = le16(data + at); err = le16(data + at + 2U); }
            else if (t == 0x10U && l >= 4U) { st = le32(data + at); }
            at += l;
        }
        printf("SMSLPI459 SERVREG_REG_RSP res=%u err=0x%x state=0x%x\n", res, err, st);
        if (res == 0U && st != 0U) {
            gSlpi.servregState = st;
            if (st == kServregStateUp) { gSlpi.servregUp = 1U; slpiWake(kEvKick); }
        }
    } else if (tp == 4U && mid == 0x0022U) {
        uint32_t st = 0; uint16_t txnid = 0; char path[80] = {};
        for (uint32_t at = 7U; at + 3U <= end;) {
            const uint8_t t = data[at]; const uint16_t l = le16(data + at + 1U); at += 3U;
            if (l > end - at) break;
            if (t == 0x01U && l >= 4U) st = le32(data + at);
            else if (t == 0x02U) { const uint32_t cl = l < 79U ? l : 79U; memcpy(path, data + at, cl); path[cl] = '\0'; }
            else if (t == 0x03U && l >= 2U) txnid = le16(data + at);
            at += l;
        }
        printf("SMSLPI459 SERVREG_IND state=0x%x path=\"%s\" txn=%u\n", st, path, txnid);
        if (path[0]) slpiSendServregAck(node, port, path, txnid);
        gSlpi.servregState = st;
        if (st == kServregStateUp) { gSlpi.servregUp = 1U; slpiWake(kEvKick); }
    }
}

int slpiQrtrSendCb(void *, const uint8_t *pkt, uint32_t len) {
    if (!gSlpi.ipcrtrCh || !gSlpi.ipcrtrCh->up) return -1;
    return qcom_glink_send(&gSlpi.glink, gSlpi.ipcrtrCh, pkt, len) == QcomGlinkOk ? 0 : -1;
}

extern "C" {
void in2020_bl_als_kick(void) __attribute__((weak_import));
void in2020_bl_als_set_auto(uint32_t en) __attribute__((weak_import));
void in2020_bl_als_status(void) __attribute__((weak_import));
void in2020_bl_als_reset_anchor(void) __attribute__((weak_import));
void in2020_als_es_start(void) __attribute__((weak_import));
}

static volatile int32_t gAlsOverrideLux = -1;

static void slpiAlsEsStarter(void *, wait_result_t) {
    if (in2020_als_es_start) in2020_als_es_start();
    thread_terminate(current_thread());
    thread_block(THREAD_CONTINUE_NULL);
}
static void slpiNotifyBlAls(void) {
    if (in2020_bl_als_kick) in2020_bl_als_kick();
    static volatile uint32_t sEsTriggered = 0;
    uint32_t exp = 0;
    if (__atomic_compare_exchange_n(&sEsTriggered, &exp, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        thread_t t = THREAD_NULL;
        if (kernel_thread_start(slpiAlsEsStarter, nullptr, &t) == KERN_SUCCESS) thread_deallocate(t);
    }
}

static void slpiSendSuidLookup(const char *dataType);
static void slpiSendSensorSub(uint64_t suidLo, uint64_t suidHi, uint32_t msgId, const uint8_t *reqMsg, size_t reqLen);

static uint64_t pbReadVarint(const uint8_t *buf, size_t len, size_t *pos) {
    uint64_t v = 0; uint32_t sh = 0;
    while (*pos < len && sh < 64U) {
        const uint8_t b = buf[(*pos)++];
        v |= uint64_t(b & 0x7fU) << sh;
        if (!(b & 0x80U)) break;
        sh += 7U;
    }
    return v;
}

static bool pbParseSuid(const uint8_t *buf, size_t len, uint64_t *outLo, uint64_t *outHi) {
    size_t pos = 0; bool h1 = false, h2 = false;
    while (pos < len) {
        const uint64_t tag = pbReadVarint(buf, len, &pos);
        const uint32_t fn = uint32_t(tag >> 3), wt = uint32_t(tag & 7U);
        if (wt == 1U && pos + 8U <= len) {
            const uint64_t val = le64(buf + pos); pos += 8U;
            if (fn == 1U) { *outLo = val; h1 = true; }
            else if (fn == 2U) { *outHi = val; h2 = true; }
        } else if (wt == 0U) { (void)pbReadVarint(buf, len, &pos); }
        else if (wt == 2U) { const uint64_t l = pbReadVarint(buf, len, &pos); if (l > len - pos) break; pos += size_t(l); }
        else if (wt == 5U && pos + 4U <= len) { pos += 4U; }
        else break;
    }
    return h1 && h2 && (*outLo != 0ULL || *outHi != 0ULL);
}

static void slpiParseSscEventMsg(const uint8_t *pb, size_t pbLen) {
    size_t pos = 0;
    uint64_t srcLo = 0, srcHi = 0;
    bool isAlsSrc = false;
    while (pos < pbLen) {
        const uint64_t tag = pbReadVarint(pb, pbLen, &pos);
        const uint32_t fn = uint32_t(tag >> 3), wt = uint32_t(tag & 7U);
        if (wt == 2U) {
            const uint64_t l = pbReadVarint(pb, pbLen, &pos);
            if (l > pbLen - pos) break;
            const uint8_t *sub = pb + pos; pos += size_t(l);
            if (fn == 1U) {
                (void)pbParseSuid(sub, size_t(l), &srcLo, &srcHi);
                isAlsSrc = (gSlpi.alsSuidLo != 0ULL || gSlpi.alsSuidHi != 0ULL) &&
                           (srcLo == gSlpi.alsSuidLo && srcHi == gSlpi.alsSuidHi);
            } else if (fn == 2U) {
                /* repeated sns_client_event_msg.sns_client_event */
                size_t ep = 0; uint32_t msgId = 0; uint64_t ts = 0;
                const uint8_t *pay = nullptr; size_t payLen = 0;
                while (ep < size_t(l)) {
                    const uint64_t etag = pbReadVarint(sub, size_t(l), &ep);
                    const uint32_t efn = uint32_t(etag >> 3), ewt = uint32_t(etag & 7U);
                    if (ewt == 0U) {
                        const uint64_t v = pbReadVarint(sub, size_t(l), &ep);
                        if (efn == 1U) msgId = uint32_t(v);
                        else if (efn == 2U) ts = v;
                    } else if (ewt == 2U) {
                        const uint64_t pl = pbReadVarint(sub, size_t(l), &ep);
                        if (pl > size_t(l) - ep) break;
                        if (efn == 3U) { pay = sub + ep; payLen = size_t(pl); }
                        ep += size_t(pl);
                    } else if (ewt == 1U && ep + 8U <= size_t(l)) {
                        const uint64_t v = le64(sub + ep); ep += 8U;
                        if (efn == 2U) ts = v;
                    } else if (ewt == 5U && ep + 4U <= size_t(l)) {
                        const uint32_t v = le32(sub + ep); ep += 4U;
                        if (efn == 1U) msgId = v;
                    } else break;
                }
                if (msgId == 768U && pay && payLen) {
                    /* sns_suid_event: field 1 = data_type string, field 2 = repeated suid */
                    size_t sp = 0; char dt[40] = {};
                    while (sp < payLen) {
                        const uint64_t stag = pbReadVarint(pay, payLen, &sp);
                        const uint32_t sfn = uint32_t(stag >> 3), swt = uint32_t(stag & 7U);
                        if (swt == 2U) {
                            const uint64_t sl = pbReadVarint(pay, payLen, &sp);
                            if (sl > payLen - sp) break;
                            if (sfn == 1U) {
                                const size_t cl = size_t(sl) < sizeof(dt) - 1U ? size_t(sl) : sizeof(dt) - 1U;
                                memcpy(dt, pay + sp, cl); dt[cl] = '\0';
                            } else if (sfn == 2U) {
                                uint64_t lo = 0, hi = 0;
                                if (pbParseSuid(pay + sp, size_t(sl), &lo, &hi)) {
                                    printf("SMSLPI459 SUID_FOUND type=\"%s\" lo=0x%016llx hi=0x%016llx\n",
                                           dt, (unsigned long long)lo, (unsigned long long)hi);
                                    if (strcmp(dt, "ambient_light") == 0 && !gSlpi.alsSubSent) {
                                        gSlpi.alsSuidLo = lo; gSlpi.alsSuidHi = hi;
                                        gSlpi.alsSubSent = true;
                                        /* Query attributes (msg=1) and subscribe ON_CHANGE (msg=514) */
                                        slpiSendSensorSub(lo, hi, 1U, nullptr, 0U);
                                        slpiSendSensorSub(lo, hi, 514U, nullptr, 0U);
                                    }
                                }
                            }
                            sp += size_t(sl);
                        } else if (swt == 0U) (void)pbReadVarint(pay, payLen, &sp);
                        else if (swt == 1U && sp + 8U <= payLen) sp += 8U;
                        else if (swt == 5U && sp + 4U <= payLen) sp += 4U;
                        else break;
                    }
                } else if (isAlsSrc && msgId == 1025U && pay && payLen) {
                    /* sns_std_sensor_event: field 1 = repeated float data (fixed32 or packed) */
                    size_t dp = 0; uint32_t vals[4] = {}; uint32_t nv = 0; uint32_t status = 0;
                    while (dp < payLen) {
                        const uint64_t dtag = pbReadVarint(pay, payLen, &dp);
                        const uint32_t dfn = uint32_t(dtag >> 3), dwt = uint32_t(dtag & 7U);
                        if (dfn == 1U && dwt == 5U && dp + 4U <= payLen) {
                            if (nv < 4U) vals[nv++] = le32(pay + dp);
                            dp += 4U;
                        } else if (dfn == 1U && dwt == 2U) {
                            const uint64_t dl = pbReadVarint(pay, payLen, &dp);
                            if (dl > payLen - dp) break;
                            for (size_t k = 0; k + 4U <= size_t(dl) && nv < 4U; k += 4U) vals[nv++] = le32(pay + dp + k);
                            dp += size_t(dl);
                        } else if (dfn == 2U && dwt == 0U) {
                            status = uint32_t(pbReadVarint(pay, payLen, &dp));
                        } else if (dwt == 0U) (void)pbReadVarint(pay, payLen, &dp);
                        else if (dwt == 1U && dp + 8U <= payLen) dp += 8U;
                        else if (dwt == 2U) { const uint64_t dl = pbReadVarint(pay, payLen, &dp); if (dl > payLen - dp) break; dp += size_t(dl); }
                        else if (dwt == 5U && dp + 4U <= payLen) dp += 4U;
                        else break;
                    }
                    if (nv >= 1U) {
                        /* Integer-only IEEE-754 float -> milli-lux (no FP regs in kernel!) */
                        const uint32_t bits = vals[0];
                        const int32_t exp = int32_t((bits >> 23) & 0xffU) - 127;
                        const uint32_t mant = (bits & 0x7fffffU) | (exp >= -126 ? 0x800000U : 0U);
                        uint64_t milli = 0;
                        if (!(bits & 0x80000000U) && exp >= -10 && exp < 20) {
                            const uint64_t scaled = uint64_t(mant) * 1000ULL;
                            const int32_t sh = 23 - exp;
                            milli = (sh >= 0) ? (scaled >> sh) : (scaled << (-sh));
                        }
                        gSlpi.alsRawLuxMilli = uint32_t(milli);
                        gSlpi.alsRaw1 = nv > 1U ? vals[1] : 0U;
                        gSlpi.alsRaw2 = nv > 2U ? vals[2] : 0U;
                        const uint32_t evn = __atomic_add_fetch(&gSlpi.alsEvents, 1U, __ATOMIC_RELEASE);
                        if (evn == 1U) slpiNotifyBlAls();
                        if (evn <= 10U || (evn % 50U) == 0U) {
                            printf("SMSLPI459 ALS_EVENT n=%u lux_m=%u (raw0=0x%08x raw1=0x%08x raw2=0x%08x) st=%u ts=%llu\n",
                                   evn, gSlpi.alsRawLuxMilli, vals[0], gSlpi.alsRaw1, gSlpi.alsRaw2,
                                   status, (unsigned long long)ts);
                        }
                    }
                } else if (isAlsSrc && msgId != 1025U) {
                    static uint32_t sAlsMetaLogs = 0U;
                    if (sAlsMetaLogs < 16U) {
                        sAlsMetaLogs++;
                        printf("SMSLPI459 ALS_META msgId=%u len=%zu ts=%llu\n", msgId, payLen, (unsigned long long)ts);
                        if (pay && payLen) {
                            char ab[128] = {}; size_t ap = 0;
                            const size_t show = payLen < 120U ? payLen : 120U;
                            for (size_t k = 0; k < show && ap + 2 < sizeof(ab); ++k) {
                                const uint8_t c = pay[k];
                                ab[ap++] = (c >= 32 && c < 127) ? char(c) : '.';
                            }
                            printf("SMSLPI459 ALS_META_TXT \"%s\"\n", ab);
                        }
                    }
                } else if (!isAlsSrc && msgId != 768U) {
                    static uint32_t sOtherLogs = 0U;
                    if (sOtherLogs < 8U) {
                        sOtherLogs++;
                        printf("SMSLPI459 SSC_EVT lo=0x%016llx msgId=%u len=%zu\n",
                               (unsigned long long)srcLo, msgId, payLen);
                    }
                }
            }
        } else if (wt == 0U) (void)pbReadVarint(pb, pbLen, &pos);
        else if (wt == 1U && pos + 8U <= pbLen) pos += 8U;
        else if (wt == 5U && pos + 4U <= pbLen) pos += 4U;
        else break;
    }
}

static void slpiSendSensorSub(uint64_t suidLo, uint64_t suidHi, uint32_t msgId, const uint8_t *reqMsg, size_t reqLen) {
    if (!gSlpi.sscPort || !gSlpi.ipcrtrUp) return;
    uint8_t stdReq[96]; size_t rq = 0;
    uint8_t batch[8]; size_t bc = 0;
    bc += pbVarintField(batch + bc, sizeof(batch) - bc, 1U, 0U); /* batch_period = 0 */
    rq += pbBytesField(stdReq + rq, sizeof(stdReq) - rq, 1U, batch, bc);
    if (reqMsg && reqLen) rq += pbBytesField(stdReq + rq, sizeof(stdReq) - rq, 2U, reqMsg, reqLen);
    uint8_t susp[16]; size_t sc = 0;
    sc += pbVarintField(susp + sc, sizeof(susp) - sc, 1U, 0U); /* SNS_CLIENT_DELIVERY_WAKEUP = 0 */
    sc += pbVarintField(susp + sc, sizeof(susp) - sc, 2U, 1U); /* SNS_STD_CLIENT_PROCESSOR_APSS = 1 */
    uint8_t suid[24]; size_t su = 0;
    su += pbFixed64Field(suid + su, sizeof(suid) - su, 1U, suidLo);
    su += pbFixed64Field(suid + su, sizeof(suid) - su, 2U, suidHi);
    uint8_t pb[180]; size_t pn = 0;
    pn += pbBytesField(pb + pn, sizeof(pb) - pn, 1U, suid, su);
    pn += pbFixed32Field(pb + pn, sizeof(pb) - pn, 2U, msgId);
    pn += pbBytesField(pb + pn, sizeof(pb) - pn, 3U, susp, sc);
    pn += pbBytesField(pb + pn, sizeof(pb) - pn, 4U, stdReq, rq);
    uint8_t qmi[220];
    const uint16_t fieldLen = uint16_t(2U + pn);
    const uint16_t tlvLen = uint16_t(3U + fieldLen);
    qmi[0] = 0x00; wr16(qmi + 1, gSlpi.sscTxn++); wr16(qmi + 3, 0x0020U); wr16(qmi + 5, tlvLen);
    qmi[7] = 0x01; wr16(qmi + 8, fieldLen); wr16(qmi + 10, uint16_t(pn));
    memcpy(qmi + 12, pb, pn);
    const int rc = qcom_qrtr_send_data(&gSlpi.qrtr, kPortSscClient, gSlpi.sscNode, gSlpi.sscPort, qmi, 12U + uint32_t(pn));
    printf("SMSLPI459 SUB_TX lo=0x%016llx hi=0x%016llx msg=%u pb=%zu rc=%d\n",
           (unsigned long long)suidLo, (unsigned long long)suidHi, msgId, pn, rc);
}

void slpiOnSscRx(void *, QcomQrtr *, uint32_t, uint32_t node, uint32_t port, const uint8_t *data, uint32_t len) {
    const uint32_t n = __atomic_fetch_add(&gSlpi.sscRxCnt, 1U, __ATOMIC_RELAXED);
    const uint16_t rxMid = (len >= 5U) ? le16(data + 3U) : 0U;
    if (len >= 7U && data[0] == 0x04U && (rxMid == 0x0021U || rxMid == 0x0022U)) {
        static uint32_t sIndLogs = 0U;
        if (sIndLogs < 20U) {
            sIndLogs++;
            printf("SMSLPI459 SSC_IND n=%u mid=0x%04x len=%u\n", n, rxMid, len);
            if (IN2020_SLPI_VERBOSE) {
            slpiLogHex("IND_PAY", data, len, 128U);
            }
        }
        const uint16_t tlen = le16(data + 5U);
        const uint32_t end = (7U + tlen <= len) ? (7U + tlen) : len;
        for (uint32_t at = 7U; at + 3U <= end;) {
            const uint8_t t = data[at]; const uint16_t l = le16(data + at + 1U); at += 3U;
            if (l > end - at) break;
            if ((t == 0x02U || t == 0x01U) && l >= 2U) {
                const uint16_t pl = le16(data + at);
                if (t == 0x02U && 2U + pl <= l) slpiParseSscEventMsg(data + at + 2U, pl);
            }
            at += l;
        }
        return;
    }
    if (n < 64U) {
        const uint16_t txn = (len >= 3U) ? le16(data + 1U) : 0U;
        printf("SMSLPI459 SSC_RX n=%u txn=0x%04x mid=0x%04x from=%u:%u len=%u\n", n, txn, rxMid, node, port, len);
        slpiLogHex("SSC_PAY", data, len, 64U);
    }
}

void slpiOnIpcrtrState(void *, QcomGlinkChannel *, int up) {
    gSlpi.ipcrtrUp = up ? 1U : 0U;
    printf("SMSLPI459 GLINK_CH IPCRTR up=%d\n", up);
    if (up) {
        gSlpi.stage = SlQrtrUp;
        qcom_qrtr_start(&gSlpi.qrtr);
        slpiWake(kEvKick);
    }
}

void slpiOnIpcrtrRx(void *, QcomGlinkChannel *, const uint8_t *data, uint32_t len) {
    const uint32_t qn = __atomic_fetch_add(&gSlpi.qrtrRxCnt, 1U, __ATOMIC_RELAXED);
    if (len >= 32U && le32(data + 4U) == 1U && qn < 24U) {
        printf("SMSLPI459 QRTR_DATA n=%u src=%u:%u dst=:%u cf=%u sz=%u\n",
               qn, le32(data + 8U), le32(data + 12U), le32(data + 28U), le32(data + 16U), le32(data + 20U));
    }
    (void)qcom_qrtr_receive(&gSlpi.qrtr, data, len);
    while (gSlpi.qrtrLoggedCnt < gSlpi.qrtr.remote_count && gSlpi.qrtrLoggedCnt < 24U) {
        const uint32_t i = gSlpi.qrtrLoggedCnt++;
        printf("SMSLPI459 QRTR_SVC[%u] svc=0x%x inst=0x%x node=%u port=%u\n",
               i, gSlpi.qrtr.remote[i].service, gSlpi.qrtr.remote[i].instance,
               gSlpi.qrtr.remote[i].node, gSlpi.qrtr.remote[i].port);
    }
    if (!gSlpi.servregAnnounced) {
        const int idx = qcom_qrtr_find_remote(&gSlpi.qrtr, kSvcServregNot);
        if (idx >= 0) {
            gSlpi.servregAnnounced = true;
            gSlpi.servregNode = gSlpi.qrtr.remote[idx].node;
            gSlpi.servregPort = gSlpi.qrtr.remote[idx].port;
            printf("SMSLPI459 SERVREG_FOUND inst=0x%x node=%u port=%u\n",
                   gSlpi.qrtr.remote[idx].instance, gSlpi.servregNode, gSlpi.servregPort);
            slpiWake(kEvKick);
        }
    }
    if (!gSlpi.sscAnnounced) {
        const int idx = qcom_qrtr_find_remote(&gSlpi.qrtr, kSvcSscClient);
        if (idx >= 0) {
            gSlpi.sscAnnounced = true;
            gSlpi.sscNode = gSlpi.qrtr.remote[idx].node;
            gSlpi.sscPort = gSlpi.qrtr.remote[idx].port;
            if (gSlpi.stage < SlSscFound) gSlpi.stage = SlSscFound;
            printf("SMSLPI459 SSC_FOUND svc=0x%x inst=0x%x node=%u port=%u total=%u\n",
                   gSlpi.qrtr.remote[idx].service, gSlpi.qrtr.remote[idx].instance,
                   gSlpi.sscNode, gSlpi.sscPort, gSlpi.qrtr.remote_count);
            slpiWake(kEvKick);
        }
    }
}

void slpiOnFastrpcState(void *, QcomGlinkChannel *, int up) {
    gSlpi.fastrpcUp = up ? 1U : 0U;
    printf("SMSLPI459 GLINK_CH fastrpc up=%d\n", up);
    if (up) slpiWake(kEvKick);
}

void slpiOnFastrpcRx(void *, QcomGlinkChannel *, const uint8_t *data, uint32_t len) {
    const uint32_t n = __atomic_fetch_add(&gSlpi.fastrpcRxCnt, 1U, __ATOMIC_RELAXED);
    if (n < 16U) {
        printf("SMSLPI459 FASTRPC_RX n=%u len=%u\n", n, len);
        slpiLogHex("FRPC_PAY", data, len, 64U);
    }
    if (len >= sizeof(FastrpcMsg)) {
        FastrpcMsg rev = {};
        memcpy(&rev, data, sizeof(rev));
        printf("SMSLPI459 FRPC_REV n=%u pid=%d tid=%d ctx=0x%llx h=0x%x sc=0x%08x addr=0x%llx sz=0x%llx\n",
               n, rev.pid, rev.tid, (unsigned long long)rev.ctx, rev.handle, rev.sc,
               (unsigned long long)rev.addr, (unsigned long long)rev.size);
        return;
    }
    if (len >= sizeof(FastrpcInvokeRspV2)) {
        FastrpcInvokeRspV2 rsp = {};
        memcpy(&rsp, data, sizeof(rsp));
        if (n < 24U || rsp.retval != 0 || (n % 100U) == 0U) {
            if (IN2020_SLPI_VERBOSE) {
            printf("SMSLPI459 FRPC_RSP2 n=%u ctx=0x%llx ret=0x%x fl=0x%x ew=%u ver=%u\n",
                   n, (unsigned long long)rsp.ctx, (unsigned)rsp.retval, rsp.flags, rsp.earlyWakeTime, rsp.version);
            }
        }
        const uint32_t ridx = uint32_t((rsp.ctx >> 4) & 63U);
        __atomic_store_n(&gSlpi.frpcRsp[ridx].ctx, rsp.ctx, __ATOMIC_RELAXED);
        __atomic_store_n(&gSlpi.frpcRsp[ridx].ret, rsp.retval, __ATOMIC_RELAXED);
        __atomic_store_n(&gSlpi.frpcRsp[ridx].fl, rsp.flags, __ATOMIC_RELAXED);
        __atomic_store_n(&gSlpi.frpcRsp[ridx].ew, rsp.earlyWakeTime, __ATOMIC_RELAXED);
        __atomic_store_n(&gSlpi.frpcRsp[ridx].ver, rsp.version, __ATOMIC_RELAXED);
        __atomic_store_n(&gSlpi.frpcRsp[ridx].done, 1U, __ATOMIC_RELEASE);
        __atomic_store_n(&gSlpi.frpcLastCtx, rsp.ctx, __ATOMIC_RELEASE);
        __atomic_store_n(&gSlpi.frpcLastRet, rsp.retval, __ATOMIC_RELEASE);
        __atomic_store_n(&gSlpi.frpcRspDone, 1U, __ATOMIC_RELEASE);
        slpiWake(kEvKick);
    } else if (len >= sizeof(FastrpcInvokeRsp)) {
        FastrpcInvokeRsp rsp = {};
        memcpy(&rsp, data, sizeof(rsp));
        printf("SMSLPI459 FRPC_RSP n=%u ctx=0x%llx ret=0x%x len=%u\n",
               n, (unsigned long long)rsp.ctx, (unsigned)rsp.retval, len);
        const uint32_t ridx = uint32_t((rsp.ctx >> 4) & 63U);
        __atomic_store_n(&gSlpi.frpcRsp[ridx].ctx, rsp.ctx, __ATOMIC_RELAXED);
        __atomic_store_n(&gSlpi.frpcRsp[ridx].ret, rsp.retval, __ATOMIC_RELAXED);
        __atomic_store_n(&gSlpi.frpcRsp[ridx].done, 1U, __ATOMIC_RELEASE);
        __atomic_store_n(&gSlpi.frpcLastCtx, rsp.ctx, __ATOMIC_RELEASE);
        __atomic_store_n(&gSlpi.frpcLastRet, rsp.retval, __ATOMIC_RELEASE);
        __atomic_store_n(&gSlpi.frpcRspDone, 1U, __ATOMIC_RELEASE);
        slpiWake(kEvKick);
    }
}

void slpiDumpSmp2pState(const char *tag) {
    uint32_t hist[8] = {};
    const uint32_t ic = in2020_ipc_slpi_irq_hist(hist, 8U);
    printf("SMSLPI459 IRQ_HIST total=%u [%x %x %x %x %x %x %x %x]\n",
           ic, hist[0], hist[1], hist[2], hist[3], hist[4], hist[5], hist[6], hist[7]);
    uint32_t inSz = 0, outSz = 0;
    volatile uint8_t *inB = in2020_ipc_smem_find(kRemotePid, kItemIn, &inSz);
    volatile uint8_t *outB = in2020_ipc_smem_find(kRemotePid, kItemOut, &outSz);
    const volatile uint32_t *inW = reinterpret_cast<const volatile uint32_t *>(inB);
    const volatile uint32_t *outW = reinterpret_cast<const volatile uint32_t *>(outB);
    const int chk = inW ? qcom_smp2p_check_in(inW, 0, kRemotePid) : -99;
    if (inW) {
        printf("SMSLPI459 P2P_%s inSz=%u chk=%d in=[%08x %08x %08x %08x %08x] neg=%u ack=%u\n",
               tag, inSz, chk, inW[0], inW[1], inW[2], inW[3], inW[4], gSlpi.p2p.negotiated, gSlpi.p2p.ssr_acked);
    } else {
        printf("SMSLPI459 P2P_%s in=NULL inSz=%u out=%p outSz=%u\n", tag, inSz, (void *)outB, outSz);
    }
    if (outW) {
        printf("SMSLPI459 P2P_OUT outSz=%u out=[%08x %08x %08x %08x %08x]\n",
               outSz, outW[0], outW[1], outW[2], outW[3], outW[4]);
    }
}

void slpiServiceSmp2p(void) {
    if (!gSlpi.p2p.in) {
        uint32_t sz = 0;
        if (volatile uint8_t *in = in2020_ipc_smem_find(kRemotePid, kItemIn, &sz)) {
            gSlpi.p2p.in = reinterpret_cast<volatile uint32_t *>(in);
        } else {
            if (gSlpi.smp2pLogs < 3U) { gSlpi.smp2pLogs++; slpiDumpSmp2pState("MISS"); }
            return;
        }
    }
    uint32_t val = 0, chg = 0;
    const int ring = qcom_smp2p_service(&gSlpi.p2p, "slave-kernel", &val, &chg);
    if (ring) slpiKickSmp2p();
    if (gSlpi.smp2pLogs < 6U && (chg || ring || gSlpi.smp2pLogs == 0U)) {
        gSlpi.smp2pLogs++;
        slpiDumpSmp2pState("SVC");
    }
    gSlpi.slaveBits = val;
    if (chg & val & kSmp2pFatal) in2020_ipc_read_crash(kItemCrash, gSlpi.crash, sizeof(gSlpi.crash));
    if ((val & kSmp2pHandover) && !gSlpi.handedOver) {
        gSlpi.handedOver = true;
        (void)in2020_ipc_slpi_vote_rails(false);
        printf("SMSLPI459 SMP2P handover=1 (dropped proxy votes)\n");
    }
}

void slpiServiceGlink(void) {
    if (gSlpi.stage < SlGlink) return;
    if (!gSlpi.glink.rx.data) {
        uint32_t sz = 0;
        if (volatile uint8_t *rx = in2020_ipc_smem_find(kRemotePid, kItemGlinkRx, &sz)) {
            qcom_glink_set_rx(&gSlpi.glink, rx, sz);
        }
    }
    qcom_glink_poll(&gSlpi.glink);
    if (gSlpi.servregAnnounced && !gSlpi.servregRegSent && gSlpi.ipcrtrUp) {
        gSlpi.servregRegSent = true;
        slpiSendServregRegister(kSensorPdPath);
    }
    if (gSlpi.sscAnnounced && !gSlpi.sscProbed) {
        gSlpi.sscProbed = true;
        slpiSendSuidLookup("timer");
        slpiSendSuidLookup("ambient_light");
    }
    /* FastRPC auto-probe disabled in r421 so slpi.start verifies SmmuBypass + <4GiB DMA safely first;
     * run slpi.frpc explicitly over CDC. */
    {
        const uint32_t fm = __atomic_exchange_n(&gSlpi.frpcReq, 0U, __ATOMIC_ACQ_REL);
        if (fm) slpiRunFrpcMask(fm);
    }
    if (__atomic_exchange_n(&gSlpi.probeReq, 0U, __ATOMIC_ACQ_REL) && gSlpi.sscPort) {
        slpiSendSuidLookup("timer");
        slpiSendSuidLookup("registry");
        slpiSendSuidLookup("ambient_light");
        slpiSendSuidLookup("accel");
        slpiSendSuidLookup("gyro");
        slpiSendSuidLookup("proximity");
    }
    if (__atomic_exchange_n(&gSlpi.sweepReq, 0U, __ATOMIC_ACQ_REL) && gSlpi.sscPort) {
        slpiRunSuidSweep();
    }
    if (gSlpi.n2Active) slpiPollNext2Server();
}

template <typename Pred>
bool slpiWaitUntil(uint32_t ms, Pred done) {
    uint64_t dl = 0;
    clock_interval_to_deadline(ms, kMillisecondScale, &dl);
    while (!done()) {
        const uint64_t now = mach_absolute_time();
        if (now >= dl) return done();
        uint64_t leftNs = 0;
        absolutetime_to_nanoseconds(dl - now, &leftNs);
        uint32_t wms = uint32_t(leftNs / 1000000ULL) + 1U;
        if (wms > 50U) wms = 50U;
        const uint32_t bits = slpiWait(wms);
        slpiServiceSmp2p();
        if (bits & (kEvGlink | kEvKick)) slpiServiceGlink();
    }
    return true;
}

void slpiWorker(void *, wait_result_t) {
    gSlpi.stage = SlWaitIpc;
    if (!in2020_ipc_slpi_ready()) {
        gSlpi.err = -11;
        printf("SMSLPI459 FAIL stage=wait_ipc (ADSP IPC not ready)\n");
        gSlpi.starting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }

    void *file = nullptr;
    uint64_t fwSize = 0;
    int rc = sheng_fw_open("modem:slpi", &file, &fwSize);
    if (rc != 0) {
        gSlpi.err = rc; gSlpi.stage = -SlFirmware;
        printf("SMSLPI459 FAIL stage=fw_open rc=%d\n", rc);
        gSlpi.starting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    QcomMdtImage mdt = {};
    rc = qcom_mdt_parse(&mdt, fwSize, slpiFwReadCb, file);
    if (rc != 0) {
        sheng_fw_close(file);
        gSlpi.err = 1000 - rc; gSlpi.stage = -SlFirmware;
        printf("SMSLPI459 FAIL stage=mdt_parse rc=%d size=%llu\n", rc, (unsigned long long)fwSize);
        gSlpi.starting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    gSlpi.segCount = mdt.count;
    gSlpi.reloc = mdt.relocatable;
    gSlpi.span = qcom_mdt_span(&mdt);
    gSlpi.stage = SlFirmware;
    printf("SMSLPI459 FW opened src=modem:slpi size=%llu segs=%u reloc=%u span=0x%llx limit=0x%llx\n",
           (unsigned long long)fwSize, mdt.count, mdt.relocatable,
           (unsigned long long)gSlpi.span, (unsigned long long)kSlpiSize);

    if (gSlpi.span > kSlpiSize) {
        sheng_fw_close(file);
        gSlpi.err = -28; gSlpi.stage = -SlFirmware;
        printf("SMSLPI459 FAIL span_exceeds_carveout\n");
        gSlpi.starting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }

    rc = in2020_ipc_smem_alloc(kRemotePid, kItemOut, QCOM_SMP2P_ITEM_BYTES);
    volatile uint8_t *outItem = in2020_ipc_smem_find(kRemotePid, kItemOut, nullptr);
    if (rc != 0 || !outItem) {
        sheng_fw_close(file);
        gSlpi.err = rc ? rc : -2; gSlpi.stage = -SlSmp2p;
        printf("SMSLPI459 FAIL stage=smp2p_alloc rc=%d\n", rc);
        gSlpi.starting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    qcom_smp2p_init_out(&gSlpi.p2p, reinterpret_cast<volatile uint32_t *>(outItem), 0, kRemotePid);
    (void)qcom_smp2p_add_entry(&gSlpi.p2p, "master-kernel");
    gSlpi.stage = SlSmp2p;

    in2020_ipc_slpi_register(slpiWake);
    slpiKickSmp2p();
    gSlpi.stage = SlDoorbells;

    const int qmpRc = in2020_ipc_slpi_qmp_load();
    printf("SMSLPI459 QMP load_state slpi rc=%d\n", qmpRc);
    gSlpi.stage = SlLoadState;

    const int voteRc = in2020_ipc_slpi_vote_rails(true);
    printf("SMSLPI459 PROXY_VOTE on rc=%d\n", voteRc);
    gSlpi.stage = SlRails;

    IOBufferMemoryDescriptor *meta = nullptr;
    rc = slpiLoadFw(file, mdt, &meta);
    sheng_fw_close(file);
    if (rc != 0) {
        if (voteRc == 0) (void)in2020_ipc_slpi_vote_rails(false);
        gSlpi.err = rc; gSlpi.stage = -SlLoaded;
        printf("SMSLPI459 FAIL stage=load rc=%d scm=0x%llx/0x%llx\n",
               rc, (unsigned long long)gSlpi.lastScmX0, (unsigned long long)gSlpi.lastScmX1);
        gSlpi.starting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    gSlpi.stage = SlLoaded;

    const bool authOk = slpiScmOk(slpiCallScm(QCOM_SCM_PAS_AUTH_AND_RESET, qcom_scm_args(1, 0, 0, 0), kPasSlpi, 0, 0));
    if (meta) meta->release();
    if (!authOk) {
        if (voteRc == 0) (void)in2020_ipc_slpi_vote_rails(false);
        gSlpi.err = -3; gSlpi.stage = -SlStarted;
        printf("SMSLPI459 FAIL stage=auth_reset scm=0x%llx/0x%llx\n",
               (unsigned long long)gSlpi.lastScmX0, (unsigned long long)gSlpi.lastScmX1);
        gSlpi.starting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    gSlpi.stage = SlStarted;
    printf("SMSLPI459 PIL_STARTED pas=12 waiting for SMP2P ready...\n");

    const bool ready = slpiWaitUntil(5000U, [] { return (gSlpi.slaveBits & (kSmp2pReady | kSmp2pFatal)) != 0; });
    if (!ready || (gSlpi.slaveBits & kSmp2pFatal)) {
        slpiDumpSmp2pState("FAIL");
        in2020_ipc_read_crash(kItemCrash, gSlpi.crash, sizeof(gSlpi.crash));
        gSlpi.err = ready ? -5 : -60;
        gSlpi.stage = -SlReady;
        (void)slpiCallScm(QCOM_SCM_PAS_SHUTDOWN, qcom_scm_args(1, 0, 0, 0), kPasSlpi, 0, 0);
        if (voteRc == 0 && !gSlpi.handedOver) (void)in2020_ipc_slpi_vote_rails(false);
        printf("SMSLPI459 FAIL stage=ready slave=0x%x crash=\"%s\"\n", gSlpi.slaveBits, gSlpi.crash);
        gSlpi.starting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    gSlpi.stage = SlReady;
    printf("SMSLPI459 SLPI_READY slave=0x%x!\n", gSlpi.slaveBits);

    rc = in2020_ipc_smem_alloc(kRemotePid, kItemGlinkDesc, 32U);
    if (!rc) rc = in2020_ipc_smem_alloc(kRemotePid, kItemGlinkTx, kGlinkFifo);
    uint32_t txSz = 0;
    volatile uint8_t *desc = in2020_ipc_smem_find(kRemotePid, kItemGlinkDesc, nullptr);
    volatile uint8_t *txf = in2020_ipc_smem_find(kRemotePid, kItemGlinkTx, &txSz);
    if (rc || !desc || !txf) {
        gSlpi.err = rc ? rc : -2; gSlpi.stage = -SlGlink;
        printf("SMSLPI459 FAIL stage=glink_alloc rc=%d\n", gSlpi.err);
        gSlpi.starting = false;
        thread_terminate(current_thread());
        thread_block(THREAD_CONTINUE_NULL);
    }
    volatile uint32_t *dw = reinterpret_cast<volatile uint32_t *>(desc);
    const QcomGlinkFifo tx = {&dw[1], &dw[0], txf, txSz};
    const QcomGlinkFifo rx = {&dw[3], &dw[2], nullptr, 0};
    qcom_glink_init(&gSlpi.glink, tx, rx, slpiKickGlink, nullptr);
    qcom_qrtr_init(&gSlpi.qrtr, kQrtrLocalNode, slpiQrtrSendCb, nullptr);
    (void)qcom_qrtr_add_service(&gSlpi.qrtr, 0U, 0U, kPortSscClient, slpiOnSscRx, nullptr);
    (void)qcom_qrtr_add_service(&gSlpi.qrtr, 0U, 0U, kPortServreg, slpiOnServregRx, nullptr);
    gSlpi.stage = SlGlink;

    gSlpi.ipcrtrStor = static_cast<uint8_t *>(IOMalloc(2048U * 4U));
    const QcomGlinkClient ipcClient = {slpiOnIpcrtrState, slpiOnIpcrtrRx};
    gSlpi.ipcrtrCh = qcom_glink_channel(&gSlpi.glink, "IPCRTR", 2048U, 4U, gSlpi.ipcrtrStor, &ipcClient, nullptr, 1);

    gSlpi.fastrpcStor = static_cast<uint8_t *>(IOMalloc(1024U * 4U));
    const QcomGlinkClient frpcClient = {slpiOnFastrpcState, slpiOnFastrpcRx};
    gSlpi.fastrpcCh = qcom_glink_channel(&gSlpi.glink, "fastrpcglink-apps-dsp", 1024U, 4U, gSlpi.fastrpcStor, &frpcClient, nullptr, 1);

    gSlpi.running = true;
    gSlpi.starting = false;
    bool autoDone = false;
    uint64_t autoReadyAt = 0;
    for (;;) {
        const uint32_t bits = slpiWait(gSlpi.n2Active ? 4U : 100U);
        if (bits & (kEvSmp2p | kEvGlink)) slpiServiceSmp2p();
        slpiServiceGlink();
        if (gSlpi.autoBringup && !autoDone && gSlpi.fastrpcUp && gSlpi.servregUp && gSlpi.sscAnnounced) {
            if (!autoReadyAt) {
                clock_interval_to_deadline(1500U, kMillisecondScale, &autoReadyAt);
            } else if (mach_absolute_time() >= autoReadyAt) {
                autoDone = true;
                printf("SMSLPI459 AUTO_BRINGUP starting SMMU+CAPS+ATTACH+N2\n");
                slpiRunFrpcMask(1U | 16U | 8U | 4U | 128U);
            }
        }
    }
}

/* ---- Raw LZ4 block decompressor (for EROFS zero-padded pclusters) ---- */
static int lz4DecompressPartial(const uint8_t *src, size_t srcLen, uint8_t *dst, size_t dstCap, size_t *outLen) {
    const uint8_t *ip = src;
    const uint8_t *iend = src + srcLen;
    uint8_t *op = dst;
    uint8_t *oend = dst + dstCap;
    while (ip < iend && op < oend) {
        const uint8_t tok = *ip++;
        size_t lit = tok >> 4;
        if (lit == 15U) {
            uint8_t s;
            do {
                if (ip >= iend) return -1;
                s = *ip++;
                lit += s;
            } while (s == 255U);
        }
        if (lit > size_t(iend - ip) || lit > size_t(oend - op)) return -2;
        if (lit) { memcpy(op, ip, lit); ip += lit; op += lit; }
        if (ip >= iend || op >= oend) break;
        if (size_t(iend - ip) < 2U) return -3;
        const uint16_t off = uint16_t(ip[0]) | (uint16_t(ip[1]) << 8);
        ip += 2;
        if (off == 0U || off > size_t(op - dst)) return -4;
        size_t mlen = size_t(tok & 0x0fU) + 4U;
        if ((tok & 0x0fU) == 15U) {
            uint8_t s;
            do {
                if (ip >= iend) return -5;
                s = *ip++;
                mlen += s;
            } while (s == 255U);
        }
        if (mlen > size_t(oend - op)) mlen = size_t(oend - op);
        const uint8_t *mp = op - off;
        for (size_t k = 0; k < mlen; ++k) *op++ = *mp++;
    }
    *outLen = size_t(op - dst);
    return 0;
}

struct ErofsInode {
    uint64_t nid = 0;
    uint64_t size = 0;
    uint64_t inlineOff = 0;
    uint32_t rawBlk = 0;
    uint16_t mode = 0;
    uint8_t ver = 0;
    uint8_t layout = 0;
    bool ok = false;
};

struct ErofsRo {
    uint32_t lun = 0;
    uint64_t baseLba = 0;
    uint64_t maxBlks = 0;
    uint32_t metaBlk = 0;
    uint32_t totalBlks = 0;
    uint32_t incompat = 0;
    uint16_t rootNid = 0;
    bool ok = false;

    bool readBlk(uint64_t blk, uint8_t *dst) const {
        if (!ok || !native_ufs_part_read || blk >= maxBlks) return false;
        return native_ufs_part_read(lun, baseLba + blk, 1U, dst) != 0;
    }
    bool mountRo(uint32_t uLun, uint64_t uFirst, uint64_t uBlocks) {
        lun = uLun; baseLba = uFirst; maxBlks = uBlocks; ok = false;
        if (!native_ufs_part_read || maxBlks < 4ULL) return false;
        uint8_t page[4096];
        if (!native_ufs_part_read(lun, baseLba, 1U, page)) return false;
        const uint8_t *sb = page + 1024;
        if (le32(sb + 0x00) != 0xe0f5e1e2U || sb[0x0c] != 12U) {
            printf("SMSLPI459 EROFS bad magic=0x%08x bits=%u\n", le32(sb), sb[0x0c]);
            return false;
        }
        rootNid = le16(sb + 0x0e);
        totalBlks = le32(sb + 0x24);
        metaBlk = le32(sb + 0x28);
        incompat = le32(sb + 0x50);
        ok = true;
        printf("SMSLPI459 EROFS_OK lba=0x%llx root=%u meta=%u blks=%u incompat=0x%x\n",
               (unsigned long long)baseLba, rootNid, metaBlk, totalBlks, incompat);
        return true;
    }
    bool readInode(uint64_t nid, ErofsInode &out) const {
        out = {};
        if (!ok) return false;
        const uint64_t byteOff = uint64_t(metaBlk) * 4096ULL + nid * 32ULL;
        const uint64_t blk = byteOff / 4096ULL;
        const uint32_t off = uint32_t(byteOff % 4096ULL);
        if (off + 32U > 4096U) return false;
        uint8_t page[4096];
        if (!readBlk(blk, page)) return false;
        const uint8_t *in = page + off;
        const uint16_t fmt = le16(in + 0x00);
        const uint16_t xic = le16(in + 0x02);
        out.nid = nid;
        out.ver = uint8_t(fmt & 1U);
        out.layout = uint8_t((fmt >> 1) & 7U);
        out.mode = le16(in + 0x04);
        if (out.ver == 0U) {
            out.size = le32(in + 0x08);
            out.rawBlk = le32(in + 0x10);
        } else {
            if (off + 64U > 4096U) return false;
            out.size = le64(in + 0x08);
            out.rawBlk = le32(in + 0x10);
        }
        const uint32_t xattrSz = xic ? (12U + 4U * uint32_t(xic - 1U)) : 0U;
        out.inlineOff = byteOff + (out.ver ? 64ULL : 32ULL) + xattrSz;
        out.ok = true;
        return true;
    }
    static uint32_t decodeCompactedBits(uint32_t lobits, const uint8_t *in, uint32_t pos, uint8_t *type) {
        const uint32_t v = le32(in + pos / 8U) >> (pos & 7U);
        const uint32_t lo = v & ((1U << lobits) - 1U);
        *type = uint8_t((v >> lobits) & 3U);
        return lo;
    }
    bool loadCompactCluster(uint64_t ebase, uint32_t totalIdx, uint16_t zAdvise, uint32_t lcbits, uint32_t lcn,
                            uint8_t *outType, uint16_t *outOfs, uint16_t *outD0, uint32_t *outPblk, uint32_t *outCblks) const {
        if (lcn >= totalIdx || lcbits > 14U) return false;
        uint32_t c4Init = (32U - uint32_t(ebase % 32ULL)) / 4U;
        if (c4Init == 8U) c4Init = 0U;
        uint32_t c2 = ((zAdvise & 1U) && c4Init < totalIdx) ? ((totalIdx - c4Init) & ~15U) : 0U;
        uint64_t pos = ebase;
        uint32_t shift = 2U;
        uint32_t rem = lcn;
        if (rem < c4Init) { shift = 2U; }
        else {
            pos += uint64_t(c4Init) * 4ULL; rem -= c4Init;
            if (rem < c2) { shift = 1U; }
            else { pos += uint64_t(c2) * 2ULL; rem -= c2; shift = 2U; }
        }
        pos += uint64_t(rem) << shift;
        uint8_t *page = static_cast<uint8_t *>(IOMalloc(4096U));
        if (!page) return false;
        if (!readBlk(pos / 4096ULL, page)) { IOFree(page, 4096U); return false; }
        const uint32_t vcnt = (shift == 2U) ? 2U : 16U;
        const uint32_t packBytes = vcnt << shift;
        const uint32_t lobits = lcbits > 12U ? lcbits : 12U;
        const uint32_t encBits = ((packBytes - 4U) * 8U) / vcnt;
        const uint32_t eofs = uint32_t(pos % 4096ULL);
        const uint32_t base = eofs & ~(packBytes - 1U);
        const uint8_t *in = page + base;
        int idx = int((eofs - base) >> shift);
        uint8_t type = 0;
        uint32_t lo = decodeCompactedBits(lobits, in, encBits * uint32_t(idx), &type);
        *outType = type; *outOfs = 0; *outD0 = 0; *outPblk = 0; *outCblks = 0;
        const bool bigPc = (zAdvise & 2U) != 0U;
        if (type == 2U) {
            *outOfs = uint16_t(1U << lcbits);
            if (lo & (1U << 11)) {
                if (!bigPc) { IOFree(page, 4096U); return false; }
                *outCblks = lo & ~(1U << 11);
                *outD0 = 1U;
                IOFree(page, 4096U);
                return true;
            }
            if (idx + 1 != int(vcnt)) { *outD0 = uint16_t(lo); IOFree(page, 4096U); return true; }
            lo = decodeCompactedBits(lobits, in, encBits * uint32_t(idx - 1), &type);
            if (type != 2U) lo = 0U;
            else if (lo & (1U << 11)) lo = 1U;
            *outD0 = uint16_t(lo + 1U);
            IOFree(page, 4096U);
            return true;
        }
        *outOfs = uint16_t(lo);
        uint32_t nblk = bigPc ? 0U : 1U;
        while (idx > 0) {
            --idx;
            lo = decodeCompactedBits(lobits, in, encBits * uint32_t(idx), &type);
            if (type == 2U) {
                if (bigPc) {
                    if (lo & (1U << 11)) { --idx; nblk += lo & ~(1U << 11); continue; }
                    if (lo <= 1U) { IOFree(page, 4096U); return false; }
                    idx -= int(lo - 2U);
                    continue;
                } else {
                    idx -= int(lo);
                }
            }
            if (idx >= 0 || bigPc) nblk++;
        }
        *outPblk = le32(in + packBytes - 4U) + nblk;
        IOFree(page, 4096U);
        return true;
    }
    bool readCompressedFile(const ErofsInode &in, uint8_t *dst, uint32_t cap, uint32_t *outBytes) const {
        if (in.layout != 3U || in.size > cap) return false;
        const uint64_t hOff = (in.inlineOff + 7ULL) & ~7ULL;
        uint8_t *page = static_cast<uint8_t *>(IOMalloc(4096U));
        uint8_t *compBuf = static_cast<uint8_t *>(IOMalloc(4096U * 4U));
        uint8_t *outBuf = static_cast<uint8_t *>(IOMalloc(4096U * 8U));
        if (!page || !compBuf || !outBuf) {
            if (page) IOFree(page, 4096U);
            if (compBuf) IOFree(compBuf, 4096U * 4U);
            if (outBuf) IOFree(outBuf, 4096U * 8U);
            return false;
        }
        bool okRet = false;
        do {
            if (!readBlk(hOff / 4096ULL, page)) break;
            const uint32_t hRel = uint32_t(hOff % 4096ULL);
            if (hRel + 8U > 4096U) break;
            const uint8_t *mh = page + hRel;
            const uint16_t zAdvise = le16(mh + 4);
            const uint8_t alg0 = mh[6] & 0x0fU;
            const uint32_t lcbits = 12U + (mh[7] & 0x07U);
            if (alg0 != 0U || (mh[7] & 0x80U) || lcbits != 12U) {
                printf("SMSLPI459 EROFS_Z unsupported adv=0x%x alg=%u lcb=%u\n", zAdvise, alg0, lcbits);
                break;
            }
            const uint64_t ebase = hOff + 8ULL;
            const uint32_t totalIdx = uint32_t((in.size + 4095ULL) / 4096ULL);
            uint32_t written = 0;
            bool failed = false;
            for (uint32_t lcn = 0; lcn < totalIdx; ) {
                uint8_t t = 0; uint16_t ofs = 0, d0 = 0; uint32_t pblk = 0, cblks = 0;
                if (!loadCompactCluster(ebase, totalIdx, zAdvise, lcbits, lcn, &t, &ofs, &d0, &pblk, &cblks) || t == 2U) { failed = true; break; }
                uint32_t pClusterBlks = 1U;
                if (((t == 1U) && (zAdvise & 2U)) || ((t == 3U) && (zAdvise & 4U))) {
                    if (lcn + 1U < totalIdx) {
                        uint8_t nt = 0; uint16_t nofs = 0, nd0 = 0; uint32_t npblk = 0, ncblks = 0;
                        if (!loadCompactCluster(ebase, totalIdx, zAdvise, lcbits, lcn + 1U, &nt, &nofs, &nd0, &npblk, &ncblks)) { failed = true; break; }
                        if (nt == 2U && nd0 == 1U && ncblks > 0U) pClusterBlks = ncblks;
                    }
                }
                if (pClusterBlks > 4U) { failed = true; break; }
                for (uint32_t k = 0; k < pClusterBlks; ++k) {
                    if (!readBlk(uint64_t(pblk) + k, compBuf + k * 4096U)) { failed = true; break; }
                }
                if (failed) break;
                uint32_t extEnd = lcn + 1U;
                uint32_t tailWant = 4096U;
                while (extEnd < totalIdx) {
                    uint8_t nt = 0; uint16_t nofs = 0, nd0 = 0; uint32_t npblk = 0, ncblks = 0;
                    if (!loadCompactCluster(ebase, totalIdx, zAdvise, lcbits, extEnd, &nt, &nofs, &nd0, &npblk, &ncblks)) { failed = true; break; }
                    if (nt != 2U) { tailWant = nofs; break; }
                    extEnd++;
                }
                if (failed) break;
                const uint32_t outSpan = uint32_t((extEnd - lcn) * 4096U - ofs + (extEnd < totalIdx ? tailWant : 0U));
                const uint32_t availLeft = uint32_t(in.size) - written;
                const uint32_t wantOut = outSpan < availLeft ? outSpan : availLeft;
                if (t == 0U) {
                    const uint32_t cp = wantOut < pClusterBlks * 4096U ? wantOut : pClusterBlks * 4096U;
                    memcpy(dst + written, compBuf, cp);
                    written += cp;
                } else {
                    if (wantOut > 4096U * 8U) { failed = true; break; }
                    const uint32_t rawIn = pClusterBlks * 4096U;
                    uint32_t skip = 0;
                    if (incompat & 1U) { while (skip < rawIn && compBuf[skip] == 0U) skip++; }
                    size_t got = 0;
                    const int rc = lz4DecompressPartial(compBuf + skip, rawIn - skip, outBuf, wantOut, &got);
                    if (rc != 0 || got == 0U) {
                        printf("SMSLPI459 LZ4_FAIL rc=%d skip=%u raw=%u want=%u got=%zu\n", rc, skip, rawIn, wantOut, got);
                        failed = true; break;
                    }
                    const uint32_t cp = uint32_t(got) < availLeft ? uint32_t(got) : availLeft;
                    memcpy(dst + written, outBuf, cp);
                    written += cp;
                }
                lcn = extEnd;
            }
            if (!failed) { *outBytes = written; okRet = true; }
        } while (false);
        IOFree(page, 4096U);
        IOFree(compBuf, 4096U * 4U);
        IOFree(outBuf, 4096U * 8U);
        return okRet;
    }
    bool readDataBlk(const ErofsInode &in, uint64_t lidx, uint8_t *out, uint32_t *outValid) const {
        const uint64_t fullBlks = in.size / 4096ULL;
        const uint32_t tailBytes = uint32_t(in.size % 4096ULL);
        if (lidx < fullBlks) {
            if (in.layout != 0U && in.layout != 2U) return false;
            *outValid = 4096U;
            return readBlk(uint64_t(in.rawBlk) + lidx, out);
        }
        if (lidx == fullBlks && tailBytes > 0U) {
            *outValid = tailBytes;
            if (in.layout == 0U) return readBlk(uint64_t(in.rawBlk) + lidx, out);
            if (in.layout == 2U) {
                const uint64_t blk = in.inlineOff / 4096ULL;
                const uint32_t off = uint32_t(in.inlineOff % 4096ULL);
                if (off + tailBytes > 4096U) return false;
                uint8_t page[4096];
                if (!readBlk(blk, page)) return false;
                memcpy(out, page + off, tailBytes);
                return true;
            }
        }
        return false;
    }
    bool readWholeFile(uint64_t nid, uint8_t *dst, uint32_t cap, uint32_t *outBytes) const {
        ErofsInode in;
        if (!readInode(nid, in) || in.size > cap) return false;
        if (in.layout == 3U) return readCompressedFile(in, dst, cap, outBytes);
        if (in.layout != 0U && in.layout != 2U) return false;
        uint32_t written = 0;
        const uint64_t nBlks = (in.size + 4095ULL) / 4096ULL;
        for (uint64_t b = 0; b < nBlks; ++b) {
            uint32_t valid = 0;
            uint8_t page[4096];
            if (!readDataBlk(in, b, page, &valid)) return false;
            memcpy(dst + written, page, valid);
            written += valid;
        }
        *outBytes = written;
        return true;
    }
    uint64_t findChild(uint64_t dirNid, const char *name) const {
        ErofsInode in;
        if (!readInode(dirNid, in) || (in.layout != 0U && in.layout != 2U)) return 0;
        const size_t wantLen = strlen(name);
        const uint64_t nBlks = (in.size + 4095ULL) / 4096ULL;
        uint8_t buf[4096];
        for (uint64_t b = 0; b < nBlks; ++b) {
            uint32_t valid = 0;
            if (!readDataBlk(in, b, buf, &valid) || valid < 12U) break;
            const uint16_t nameOff0 = le16(buf + 8);
            const uint32_t ndir = nameOff0 / 12U;
            if (!ndir || nameOff0 > valid) break;
            for (uint32_t i = 0; i < ndir; ++i) {
                const uint8_t *de = buf + i * 12U;
                const uint64_t cnid = le64(de + 0);
                const uint16_t noff = le16(de + 8);
                const uint16_t nend = (i + 1U < ndir) ? le16(buf + (i + 1U) * 12U + 8) : uint16_t(valid);
                if (noff >= nend || nend > valid) continue;
                uint32_t nlen = uint32_t(nend - noff);
                while (nlen && buf[noff + nlen - 1U] == '\0') nlen--;
                if (nlen == wantLen && memcmp(buf + noff, name, nlen) == 0) return cnid;
            }
        }
        return 0;
    }
    void listDir(const char *tag, uint64_t dirNid, const char *filterSub) const {
        ErofsInode in;
        if (!readInode(dirNid, in) || (in.layout != 0U && in.layout != 2U)) return;
        const uint64_t nBlks = (in.size + 4095ULL) / 4096ULL;
        uint8_t buf[4096];
        char nm[96];
        for (uint64_t b = 0; b < nBlks; ++b) {
            uint32_t valid = 0;
            if (!readDataBlk(in, b, buf, &valid) || valid < 12U) break;
            const uint16_t nameOff0 = le16(buf + 8);
            const uint32_t ndir = nameOff0 / 12U;
            if (!ndir || nameOff0 > valid) break;
            for (uint32_t i = 0; i < ndir; ++i) {
                const uint8_t *de = buf + i * 12U;
                const uint16_t noff = le16(de + 8);
                const uint16_t nend = (i + 1U < ndir) ? le16(buf + (i + 1U) * 12U + 8) : uint16_t(valid);
                if (noff >= nend || nend > valid) continue;
                uint32_t nlen = uint32_t(nend - noff);
                while (nlen && buf[noff + nlen - 1U] == '\0') nlen--;
                if (!nlen || nlen >= sizeof(nm)) continue;
                memcpy(nm, buf + noff, nlen); nm[nlen] = '\0';
                bool match = !filterSub;
                if (!match) {
                    const size_t flen = strlen(filterSub);
                    for (uint32_t j = 0; j + flen <= nlen; ++j) {
                        if (memcmp(nm + j, filterSub, flen) == 0) { match = true; break; }
                    }
                }
                if (match) {
                    printf("SMSLPI459 DIR_%s: %s\n", tag, nm);
                }
            }
        }
    }
    void dumpFileHead(const char *tag, uint64_t nid, uint32_t maxBytes) const {
        ErofsInode in;
        if (!readInode(nid, in)) return;
        printf("SMSLPI459 FILE_%s sz=%llu lay=%u\n", tag, (unsigned long long)in.size, in.layout);
        const uint32_t cap = 16384U;
        uint8_t *buf = static_cast<uint8_t *>(IOMalloc(cap));
        if (!buf) return;
        uint32_t got = 0;
        if (readWholeFile(nid, buf, cap, &got)) {
            const uint32_t n = got < maxBytes ? got : maxBytes;
            char line[160]; size_t lp = 0;
            for (uint32_t i = 0; i < n; ++i) {
                const char c = char(buf[i]);
                if (c == '\r') continue;
                if (c == '\n' || lp + 2 >= sizeof(line)) {
                    line[lp] = '\0';
                    if (lp && line[0] != '#') printf("SMSLPI459 %s: %s\n", tag, line);
                    lp = 0;
                } else {
                    line[lp++] = (c >= 32 && c < 127) ? c : '.';
                }
            }
            if (lp && line[0] != '#') { line[lp] = '\0'; printf("SMSLPI459 %s: %s\n", tag, line); }
        } else {
            printf("SMSLPI459 FILE_%s READ_FAIL\n", tag);
        }
        IOFree(buf, cap);
    }
};

/* ============================================================================
 * r430: In-RAM Sensor VFS + adsp_listener_next2 + apps_std reverse-RPC server
 * ZERO writes to UFS / persist. All mutable registry files stay in RAM.
 * ============================================================================ */
constexpr uint32_t kNext2SliceOff = 0x0000U;
constexpr uint32_t kNext2SliceCap = 0xc000U; /* 48 KiB */
constexpr uint32_t kOpenSliceOff  = 0xc000U;
constexpr uint32_t kOpenSliceCap  = 0x4000U; /* 16 KiB */
constexpr uint32_t kNext2BufCap   = 16384U;
constexpr uint32_t kHandleAppsStd = 0x1001U;
constexpr uint32_t kHandleAppsMem = 0x1002U;
constexpr uint32_t kAeeSuccess    = 0x00000000U;
constexpr uint32_t kAeeEBadParm   = 0x80000404U;
constexpr uint32_t kAeeENoSuch    = 0x8000040dU;
constexpr uint32_t kAeeEFailed    = 0xffffffffU;
constexpr uint32_t kAeeEUnsuppApi = 0x80000414U;

constexpr uint32_t kMaxRoFiles   = 256U;
constexpr uint32_t kMaxRwFiles   = 1024U;
constexpr uint32_t kMaxVfsDirs   = 64U;
constexpr uint32_t kMaxOpenFiles = 32U;
constexpr uint32_t kMaxOpenDirs  = 8U;
constexpr uint32_t kMaxDirEnts   = 256U;
constexpr uint32_t kRoPoolCap    = 2048U * 1024U;
constexpr uint32_t kRwPoolCap    = 2048U * 1024U;
constexpr uint32_t kRwFileMax    = 2048U;

struct VfsFile {
    bool used;
    char path[128];
    uint8_t *data;
    uint32_t size;
    uint32_t cap;
};
struct VfsDir {
    bool used;
    char path[128];
};
struct OpenFd {
    bool used;
    bool isRw;
    bool writable;
    int32_t idx;
    uint32_t pos;
    bool eof;
};
struct OpenDir {
    bool used;
    char path[128];
    uint32_t cursor;
    char names[kMaxDirEnts][64];
    uint32_t count;
};

static VfsFile *gRoFiles = nullptr;
static uint32_t gRoCount = 0;
static uint8_t *gRoPool = nullptr;
static uint32_t gRoUsed = 0;

static VfsFile *gRwFiles = nullptr;
static uint32_t gRwCount = 0;
static uint8_t *gRwPool = nullptr;
static uint32_t gRwUsed = 0;

static VfsDir *gVfsDirs = nullptr;
static uint32_t gDirCount = 0;

static OpenFd gOpenFds[kMaxOpenFiles];
static OpenDir *gOpenDirs = nullptr;

static bool strContainsSub(const char *hay, const char *needle) {
    if (!hay || !needle) return false;
    const size_t hl = strlen(hay), nl = strlen(needle);
    if (!nl || nl > hl) return false;
    for (size_t i = 0; i + nl <= hl; ++i) {
        if (memcmp(hay + i, needle, nl) == 0) return true;
    }
    return false;
}

static void vfsNormPath(const char *in, char *out, size_t cap) {
    if (!in || cap < 2U) { if (cap) out[0] = '\0'; return; }
    const bool abs = (in[0] == '/');
    char segs[16][64];
    uint32_t nseg = 0U;
    const char *p = in;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        char seg[64];
        size_t sl = 0U;
        while (*p && *p != '/' && sl + 1U < sizeof(seg)) seg[sl++] = *p++;
        while (*p && *p != '/') p++;
        seg[sl] = '\0';
        if (strcmp(seg, ".") == 0) continue;
        if (strcmp(seg, "..") == 0) { if (nseg > 0U) nseg--; continue; }
        if (nseg < 16U) strlcpy(segs[nseg++], seg, sizeof(segs[0]));
    }
    size_t op = 0U;
    if (abs) out[op++] = '/';
    for (uint32_t i = 0U; i < nseg; ++i) {
        if (i > 0U && op + 1U < cap) out[op++] = '/';
        const size_t sl = strlen(segs[i]);
        if (op + sl >= cap) break;
        memcpy(out + op, segs[i], sl);
        op += sl;
    }
    out[op] = '\0';
    if (op == 0U && cap >= 2U) { out[0] = '.'; out[1] = '\0'; }
}

static void vfsAddDir(const char *rawPath) {
    char p[128];
    vfsNormPath(rawPath, p, sizeof(p));
    if (!p[0]) return;
    for (uint32_t i = 0; i < gDirCount; ++i) {
        if (gVfsDirs[i].used && strcmp(gVfsDirs[i].path, p) == 0) return;
    }
    if (gDirCount >= kMaxVfsDirs) return;
    gVfsDirs[gDirCount].used = true;
    strlcpy(gVfsDirs[gDirCount].path, p, sizeof(gVfsDirs[gDirCount].path));
    gDirCount++;
}

static bool vfsHasDir(const char *rawPath) {
    char p[128];
    vfsNormPath(rawPath, p, sizeof(p));
    for (uint32_t i = 0; i < gDirCount; ++i) {
        if (gVfsDirs[i].used && strcmp(gVfsDirs[i].path, p) == 0) return true;
    }
    return false;
}

static bool vfsAddRoFile(const char *rawPath, const uint8_t *data, uint32_t len) {
    if (gRoCount >= kMaxRoFiles || !gRoPool) return false;
    const uint32_t aligned = (len + 7U) & ~7U;
    if (gRoUsed + aligned > kRoPoolCap) {
        printf("SMSLPI459 VFS_RO_FULL path=%s len=%u\n", rawPath, len);
        return false;
    }
    char p[128];
    vfsNormPath(rawPath, p, sizeof(p));
    VfsFile &f = gRoFiles[gRoCount++];
    f.used = true;
    strlcpy(f.path, p, sizeof(f.path));
    f.data = gRoPool + gRoUsed;
    f.size = len;
    f.cap = aligned;
    if (len && data) memcpy(f.data, data, len);
    gRoUsed += aligned;
    gSlpi.n2RoBytes += len;
    return true;
}

static int32_t vfsFindRo(const char *rawPath) {
    char p[128];
    vfsNormPath(rawPath, p, sizeof(p));
    for (uint32_t i = 0; i < gRoCount; ++i) {
        if (gRoFiles[i].used && strcmp(gRoFiles[i].path, p) == 0) return int32_t(i);
    }
    return -1;
}

static int32_t vfsFindRw(const char *rawPath) {
    char p[128];
    vfsNormPath(rawPath, p, sizeof(p));
    for (uint32_t i = 0; i < kMaxRwFiles; ++i) {
        if (gRwFiles[i].used && strcmp(gRwFiles[i].path, p) == 0) return int32_t(i);
    }
    return -1;
}

static int32_t vfsCreateRw(const char *rawPath) {
    const int32_t ex = vfsFindRw(rawPath);
    if (ex >= 0) return ex;
    char p[128];
    vfsNormPath(rawPath, p, sizeof(p));
    if (strncmp(p, "/ram/", 5U) != 0) {
        /* Refuse writes outside /ram/ (never touch UFS or persist) */
        return -1;
    }
    for (uint32_t i = 0; i < kMaxRwFiles; ++i) {
        if (!gRwFiles[i].used) {
            constexpr uint32_t kInitCap = 1024U;
            uint8_t *buf = static_cast<uint8_t *>(IOMalloc(kInitCap));
            if (!buf) {
                printf("SMSLPI459 VFS_RW_OOM p=%s\n", p);
                return -1;
            }
            bzero(buf, kInitCap);
            gRwFiles[i].used = true;
            strlcpy(gRwFiles[i].path, p, sizeof(gRwFiles[i].path));
            gRwFiles[i].data = buf;
            gRwFiles[i].cap = kInitCap;
            gRwFiles[i].size = 0U;
            if (i + 1U > gRwCount) gRwCount = i + 1U;
            gSlpi.n2RwCreates++;
            return int32_t(i);
        }
    }
    printf("SMSLPI459 VFS_RW_SLOTS_FULL p=%s\n", p);
    return -1;
}

static uint64_t erofsFindPath(const ErofsRo &fs, const char *relPath) {
    uint64_t cur = fs.rootNid;
    char seg[64];
    const char *p = relPath;
    while (*p == '/') p++;
    while (*p && cur) {
        size_t n = 0;
        while (*p && *p != '/' && n + 1U < sizeof(seg)) seg[n++] = *p++;
        seg[n] = '\0';
        while (*p == '/') p++;
        if (n) cur = fs.findChild(cur, seg);
    }
    return cur;
}

static void vfsAddRoDirContentsFiltered(const ErofsRo &fs, uint64_t dirNid, const char *vdir,
                                        const char *matchSub, uint32_t maxFileSz, bool logNames) {
    ErofsInode in;
    if (!fs.readInode(dirNid, in) || (in.layout != 0U && in.layout != 2U)) return;
    vfsAddDir(vdir);
    uint8_t *tmp = static_cast<uint8_t *>(IOMalloc(maxFileSz));
    uint8_t *dbuf = static_cast<uint8_t *>(IOMalloc(4096U));
    if (!tmp || !dbuf) {
        if (tmp) IOFree(tmp, maxFileSz);
        if (dbuf) IOFree(dbuf, 4096U);
        return;
    }
    uint32_t added = 0U, listed = 0U;
    const uint64_t nBlks = (in.size + 4095ULL) / 4096ULL;
    for (uint64_t b = 0; b < nBlks; ++b) {
        uint32_t valid = 0;
        if (!fs.readDataBlk(in, b, dbuf, &valid) || valid < 12U) break;
        const uint16_t nameOff0 = le16(dbuf + 8);
        const uint32_t ndir = nameOff0 / 12U;
        if (!ndir || nameOff0 > valid) break;
        for (uint32_t i = 0; i < ndir; ++i) {
            const uint8_t *de = dbuf + i * 12U;
            const uint64_t cnid = le64(de + 0);
            const uint16_t noff = le16(de + 8);
            const uint8_t ftype = de[10];
            const uint16_t nend = (i + 1U < ndir) ? le16(dbuf + (i + 1U) * 12U + 8) : uint16_t(valid);
            if (noff >= nend || nend > valid) continue;
            uint32_t nlen = uint32_t(nend - noff);
            while (nlen && dbuf[noff + nlen - 1U] == '\0') nlen--;
            if (!nlen || nlen > 63U) continue;
            char nm[64]; memcpy(nm, dbuf + noff, nlen); nm[nlen] = '\0';
            if (strcmp(nm, ".") == 0 || strcmp(nm, "..") == 0) continue;
            if (logNames && listed < 24U) {
                listed++;
                ErofsInode ci; fs.readInode(cnid, ci);
                printf("SMSLPI459 DIRENT %s/%s t=%u sz=%llu lay=%u\n", vdir, nm, ftype, (unsigned long long)ci.size, ci.layout);
            }
            if (ftype != 1U) continue; /* regular files only */
            if (matchSub && !strContainsSub(nm, matchSub)) continue;
            uint32_t got = 0;
            char full[128];
            snprintf(full, sizeof(full), "%s/%s", vdir, nm);
            if (fs.readWholeFile(cnid, tmp, maxFileSz, &got)) {
                if (vfsAddRoFile(full, tmp, got)) added++;
            } else {
                ErofsInode ci; fs.readInode(cnid, ci);
                printf("SMSLPI459 VFS_RO_SKIP path=%s sz=%llu lay=%u\n", full, (unsigned long long)ci.size, ci.layout);
            }
        }
    }
    if (added || logNames) printf("SMSLPI459 VFS_DIR %s added=%u\n", vdir, added);
    IOFree(dbuf, 4096U);
    IOFree(tmp, maxFileSz);
}

static void vfsAddRoDirContents(const ErofsRo &fs, uint64_t dirNid, const char *vdir) {
    vfsAddRoDirContentsFiltered(fs, dirNid, vdir, nullptr, 65536U, false);
}

/* ---- Minimal read-only Ext4 reader for SM8250 dsp_a partition (/vendor/dsp) ---- */
struct Ext4Ro {
    uint32_t lun = 0;
    uint64_t baseLba = 0;
    uint64_t maxUfsBlks = 0;
    uint32_t blkSize = 4096U;
    uint32_t blksPerGrp = 0;
    uint32_t inodesPerGrp = 0;
    uint16_t inodeSize = 256U;
    uint16_t descSize = 32U;
    uint32_t gdtOff = 4096U;
    bool ok = false;

    bool readBytes(uint64_t byteOff, void *dst, uint32_t len) const {
        if (!ok || !native_ufs_part_read) return false;
        uint8_t page[4096];
        uint8_t *op = static_cast<uint8_t *>(dst);
        uint32_t done = 0U;
        while (done < len) {
            const uint64_t pos = byteOff + done;
            const uint64_t ublk = pos / 4096ULL;
            const uint32_t rel = uint32_t(pos % 4096ULL);
            if (ublk >= maxUfsBlks) return false;
            if (!native_ufs_part_read(lun, baseLba + ublk, 1U, page)) return false;
            uint32_t take = 4096U - rel;
            if (take > len - done) take = len - done;
            memcpy(op + done, page + rel, take);
            done += take;
        }
        return true;
    }
    bool mountRo(uint32_t uLun, uint64_t uFirst, uint64_t uBlocks) {
        lun = uLun; baseLba = uFirst; maxUfsBlks = uBlocks; ok = false;
        if (!native_ufs_part_read || maxUfsBlks < 8ULL) return false;
        uint8_t *page = static_cast<uint8_t *>(IOMalloc(4096U));
        if (!page) return false;
        if (!native_ufs_part_read(lun, baseLba, 1U, page)) { IOFree(page, 4096U); return false; }
        const uint8_t *sb = page + 1024U;
        const uint16_t magic = le16(sb + 0x38U);
        if (magic != 0xef53U) {
            printf("SMSLPI459 EXT4 bad magic=0x%04x\n", magic);
            IOFree(page, 4096U);
            return false;
        }
        const uint32_t logBs = le32(sb + 0x18U);
        if (logBs > 4U) { IOFree(page, 4096U); return false; }
        blkSize = 1024U << logBs;
        blksPerGrp = le32(sb + 0x20U);
        inodesPerGrp = le32(sb + 0x28U);
        inodeSize = le16(sb + 0x58U);
        if (inodeSize < 128U || inodeSize > 1024U || !inodesPerGrp) { IOFree(page, 4096U); return false; }
        const uint32_t incompat = le32(sb + 0x60U);
        descSize = ((incompat & 0x80U) && le16(sb + 0xfeU) >= 64U) ? le16(sb + 0xfeU) : 32U;
        gdtOff = (blkSize == 1024U) ? 2048U : blkSize;
        IOFree(page, 4096U);
        ok = true;
        printf("SMSLPI459 EXT4_OK lba=0x%llx blks=%llu bs=%u ipg=%u isz=%u dsz=%u\n",
               (unsigned long long)baseLba, (unsigned long long)maxUfsBlks, blkSize, inodesPerGrp, inodeSize, descSize);
        return true;
    }
    bool readInode(uint32_t ino, uint8_t *outIno, uint16_t *outMode, uint64_t *outSize, uint32_t *outFlags) const {
        if (!ok || !ino) return false;
        const uint32_t grp = (ino - 1U) / inodesPerGrp;
        const uint32_t idx = (ino - 1U) % inodesPerGrp;
        uint8_t bgd[64] = {};
        if (!readBytes(uint64_t(gdtOff) + uint64_t(grp) * descSize, bgd, descSize > 64U ? 64U : descSize)) return false;
        uint64_t itab = le32(bgd + 0x08U);
        if (descSize >= 64U) itab |= uint64_t(le32(bgd + 0x28U)) << 32;
        if (!readBytes(itab * blkSize + uint64_t(idx) * inodeSize, outIno, 128U)) return false;
        *outMode = le16(outIno + 0x00U);
        *outFlags = le32(outIno + 0x20U);
        uint64_t sz = le32(outIno + 0x04U);
        if ((*outMode & 0xf000U) == 0x8000U) sz |= uint64_t(le32(outIno + 0x6cU)) << 32;
        *outSize = sz;
        return true;
    }
    bool mapExtentBlk(const uint8_t *eh, uint32_t lbn, uint64_t *outPbn, bool *outUnwritten, uint32_t depthLeft) const {
        if (le16(eh) != 0xf30aU || depthLeft == 0U) return false;
        const uint16_t entries = le16(eh + 2U);
        const uint16_t depth = le16(eh + 6U);
        if (depth == 0U) {
            for (uint16_t i = 0; i < entries && i < 340U; ++i) {
                const uint8_t *e = eh + 12U + i * 12U;
                const uint32_t start = le32(e + 0U);
                uint16_t elen = le16(e + 4U);
                bool unwr = false;
                if (elen > 0x8000U) { unwr = true; elen = uint16_t(elen - 0x8000U); }
                if (lbn >= start && lbn < start + elen) {
                    const uint64_t p0 = (uint64_t(le16(e + 6U)) << 32) | le32(e + 8U);
                    *outPbn = p0 + (lbn - start);
                    *outUnwritten = unwr;
                    return true;
                }
            }
            return false;
        }
        int32_t chosen = -1;
        for (uint16_t i = 0; i < entries && i < 340U; ++i) {
            const uint8_t *e = eh + 12U + i * 12U;
            if (lbn >= le32(e + 0U)) chosen = int32_t(i);
            else break;
        }
        if (chosen < 0) return false;
        const uint8_t *ce = eh + 12U + uint32_t(chosen) * 12U;
        const uint64_t childBlk = (uint64_t(le16(ce + 8U)) << 32) | le32(ce + 4U);
        uint8_t *node = static_cast<uint8_t *>(IOMalloc(blkSize));
        if (!node) return false;
        const bool okR = readBytes(childBlk * blkSize, node, blkSize) &&
                         mapExtentBlk(node, lbn, outPbn, outUnwritten, depthLeft - 1U);
        IOFree(node, blkSize);
        return okR;
    }
    bool readFile(uint32_t ino, uint8_t *dst, uint32_t cap, uint32_t *outBytes) const {
        uint8_t ibuf[128]; uint16_t mode = 0; uint64_t sz = 0; uint32_t flags = 0;
        if (!readInode(ino, ibuf, &mode, &sz, &flags) || sz > cap) return false;
        uint32_t written = 0U;
        const uint32_t nblks = uint32_t((sz + blkSize - 1ULL) / blkSize);
        for (uint32_t b = 0; b < nblks; ++b) {
            uint64_t pbn = 0; bool unwr = false;
            if (flags & 0x80000U) {
                if (!mapExtentBlk(ibuf + 0x28U, b, &pbn, &unwr, 4U)) return false;
            } else if (b < 12U) {
                pbn = le32(ibuf + 0x28U + b * 4U);
            } else { return false; }
            uint32_t take = uint32_t(sz) - written;
            if (take > blkSize) take = blkSize;
            if (unwr || pbn == 0ULL) bzero(dst + written, take);
            else if (!readBytes(pbn * blkSize, dst + written, take)) return false;
            written += take;
        }
        *outBytes = written;
        return true;
    }
    void scanDir(uint32_t dirIno, const char *vdir, uint32_t depth) const {
        if (depth > 3U) return;
        uint8_t *dbuf = static_cast<uint8_t *>(IOMalloc(65536U));
        if (!dbuf) return;
        uint32_t dlen = 0U;
        if (readFile(dirIno, dbuf, 65536U, &dlen)) {
            uint32_t pos = 0U, listed = 0U;
            while (pos + 8U <= dlen) {
                const uint32_t cino = le32(dbuf + pos);
                const uint16_t rlen = le16(dbuf + pos + 4U);
                const uint8_t nlen = dbuf[pos + 6U];
                const uint8_t ftype = dbuf[pos + 7U];
                if (rlen < 8U || pos + rlen > dlen) break;
                if (cino && nlen && nlen < 64U && pos + 8U + nlen <= dlen) {
                    char nm[64]; memcpy(nm, dbuf + pos + 8U, nlen); nm[nlen] = '\0';
                    if (strcmp(nm, ".") != 0 && strcmp(nm, "..") != 0) {
                        char full[128];
                        snprintf(full, sizeof(full), "%s/%s", vdir, nm);
                        uint8_t cib[128]; uint16_t cm = 0; uint64_t cs = 0; uint32_t cf = 0;
                        readInode(cino, cib, &cm, &cs, &cf);
                        const bool isDir = (ftype == 2U) || (ftype == 0U && (cm & 0xf000U) == 0x4000U);
                        const bool isReg = (ftype == 1U) || (ftype == 0U && (cm & 0xf000U) == 0x8000U);
                        if (false && listed < 32U) {
                            listed++;
                            printf("SMSLPI459 DSP_ENT %s t=%u sz=%llu\n", full, ftype, (unsigned long long)cs);
                        }
                        if (isDir && (strcmp(nm, "adsp") == 0 || strcmp(nm, "sdsp") == 0 || strcmp(nm, "cdsp") == 0 || depth == 0U)) {
                            scanDir(cino, full, depth + 1U);
                        } else if (isReg && strContainsSub(nm, "listener")) {
                            uint8_t *fb = static_cast<uint8_t *>(IOMalloc(524288U));
                            uint32_t fgot = 0U;
                            if (fb && readFile(cino, fb, 524288U, &fgot)) {
                                if (vfsAddRoFile(full, fb, fgot)) {
                                    printf("SMSLPI459 DSP_LOADED %s bytes=%u\n", full, fgot);
                                }
                            }
                            if (fb) IOFree(fb, 524288U);
                        }
                    }
                }
                pos += rlen;
            }
        }
        IOFree(dbuf, 65536U);
    }
};

static void slpiVfsLoadFromUfs(void) {
    if (gSlpi.n2FsReady) return;
    const bool rwExisted = (gRwFiles != nullptr);
    if (!gRoFiles) gRoFiles = static_cast<VfsFile *>(IOMalloc(sizeof(VfsFile) * kMaxRoFiles));
    if (!gRwFiles) gRwFiles = static_cast<VfsFile *>(IOMalloc(sizeof(VfsFile) * kMaxRwFiles));
    if (!gVfsDirs) gVfsDirs = static_cast<VfsDir *>(IOMalloc(sizeof(VfsDir) * kMaxVfsDirs));
    if (!gRoPool) gRoPool = static_cast<uint8_t *>(IOMalloc(kRoPoolCap));
    if (!gOpenDirs) gOpenDirs = static_cast<OpenDir *>(IOMalloc(sizeof(OpenDir) * kMaxOpenDirs));
    if (!gSlpi.n2PrevBuf) gSlpi.n2PrevBuf = static_cast<uint8_t *>(IOMalloc(gSlpi.n2PrevCap));
    if (!gSlpi.n2OutScratch) gSlpi.n2OutScratch = static_cast<uint8_t *>(IOMalloc(kNext2BufCap + 1024U));
    if (!gRoFiles || !gRwFiles || !gVfsDirs || !gRoPool || !gOpenDirs || !gSlpi.n2PrevBuf || !gSlpi.n2OutScratch) {
        printf("SMSLPI459 VFS alloc failed\n");
        return;
    }
    if (rwExisted) {
        for (uint32_t i = 0; i < kMaxRwFiles; ++i) {
            if (gRwFiles[i].used && gRwFiles[i].data && gRwFiles[i].cap) IOFree(gRwFiles[i].data, gRwFiles[i].cap);
        }
    }
    bzero(gRoFiles, sizeof(VfsFile) * kMaxRoFiles); gRoCount = 0; gRoUsed = 0;
    bzero(gRwFiles, sizeof(VfsFile) * kMaxRwFiles); gRwCount = 0; gRwUsed = 0;
    bzero(gVfsDirs, sizeof(VfsDir) * kMaxVfsDirs); gDirCount = 0;
    bzero(gOpenFds, sizeof(gOpenFds));
    bzero(gOpenDirs, sizeof(OpenDir) * kMaxOpenDirs);
    gSlpi.n2RoBytes = 0;

    /* 1. Refresh socinfo from SMEM 137 */
    uint32_t siSz = 0;
    volatile uint8_t *si = in2020_ipc_smem_global_find(137U, &siSz);
    if (si && siSz >= 64U) {
        gSlpi.socId  = le32(const_cast<const uint8_t *>(si + 4));
        gSlpi.socVer = le32(const_cast<const uint8_t *>(si + 8));
        gSlpi.socHwp = le32(const_cast<const uint8_t *>(si + 52));
        gSlpi.socSub = (siSz >= 68U) ? le32(const_cast<const uint8_t *>(si + 64)) : 0U;
    }
    vfsAddDir("/sys"); vfsAddDir("/sys/devices"); vfsAddDir("/sys/devices/soc0");
    char bHwp[32], bSub[16], bVer[24], bId[24], bRev[24];
    snprintf(bHwp, sizeof(bHwp), "%s\n", (gSlpi.socHwp == 8U) ? "MTP" : "Unknown");
    snprintf(bSub, sizeof(bSub), "%u\n", gSlpi.socSub);
    snprintf(bVer, sizeof(bVer), "%u\n", gSlpi.socVer);
    snprintf(bId,  sizeof(bId),  "%u\n", gSlpi.socId);
    snprintf(bRev, sizeof(bRev), "%u.%u\n", (gSlpi.socVer >> 16) & 0xffffU, gSlpi.socVer & 0xffffU);
    vfsAddRoFile("/sys/devices/soc0/hw_platform", reinterpret_cast<const uint8_t *>(bHwp), uint32_t(strlen(bHwp)));
    vfsAddRoFile("/sys/devices/soc0/platform_subtype", reinterpret_cast<const uint8_t *>("Unknown\n"), 8U);
    vfsAddRoFile("/sys/devices/soc0/platform_subtype_id", reinterpret_cast<const uint8_t *>(bSub), uint32_t(strlen(bSub)));
    vfsAddRoFile("/sys/devices/soc0/platform_version", reinterpret_cast<const uint8_t *>(bVer), uint32_t(strlen(bVer)));
    vfsAddRoFile("/sys/devices/soc0/soc_id", reinterpret_cast<const uint8_t *>(bId), uint32_t(strlen(bId)));
    vfsAddRoFile("/sys/devices/soc0/revision", reinterpret_cast<const uint8_t *>(bRev), uint32_t(strlen(bRev)));

    /* 2. Pre-create RAM registry parent dirs (ZERO persist writes!) */
    vfsAddDir("/ram");
    vfsAddDir("/ram/sensors");
    vfsAddDir("/ram/sensors/registry");
    vfsAddDir("/ram/sensors/registry/registry");
    vfsAddDir("/odm"); vfsAddDir("/odm/etc"); vfsAddDir("/odm/etc/sensor");
    vfsAddDir("/vendor"); vfsAddDir("/vendor/etc"); vfsAddDir("/vendor/etc/sensors");

    /* 3. Load odm_a/etc/sensor/config/* + vendor_a/etc/sensors/sns_reg_config (rewritten to /ram) */
    if (native_ufs_part_find && native_ufs_part_read) {
        uint32_t superLun = 0; uint64_t superFirst = 0, superBlocks = 0;
        if (native_ufs_part_find("super", &superLun, &superFirst, &superBlocks) && superBlocks >= 16ULL) {
            uint8_t *buf = static_cast<uint8_t *>(IOMalloc(4096U * 8U));
            if (buf && native_ufs_part_read(superLun, superFirst, 8U, buf)) {
                const uint8_t *hdr = buf + 4096U * 2U;
                if (le32(hdr) != 0x414c5030U) hdr = buf + 4096U * 3U;
                if (le32(hdr) == 0x414c5030U) {
                    const uint32_t hSz = le32(hdr + 8);
                    const uint32_t pOff = le32(hdr + 80), pCnt = le32(hdr + 84), pEnt = le32(hdr + 88);
                    const uint32_t eOff = le32(hdr + 92), eCnt = le32(hdr + 96), eEnt = le32(hdr + 100);
                    const uint8_t *tbl = hdr + hSz;
                    if (hSz < 4096U && pEnt >= 52U && eEnt >= 24U && size_t(tbl - buf) + pOff + pCnt * pEnt <= 4096U * 8U) {
                        char sParts[200] = {}; size_t spp = 0;
                        for (uint32_t i = 0; i < pCnt && i < 64U; ++i) {
                            const uint8_t *pe = tbl + pOff + i * pEnt;
                            char pnm[37] = {}; memcpy(pnm, pe, 36);
                            if (pnm[0] && spp + strlen(pnm) + 2 < sizeof(sParts)) {
                                spp += size_t(snprintf(sParts + spp, sizeof(sParts) - spp, "%s,", pnm));
                            }
                        }
                        printf("SMSLPI459 SUPER_PARTS %s\n", sParts);
                        for (uint32_t i = 0; i < pCnt && i < 64U; ++i) {
                            const uint8_t *pe = tbl + pOff + i * pEnt;
                            char pnm[37] = {}; memcpy(pnm, pe, 36);
                            const uint32_t fExt = le32(pe + 40), nExt = le32(pe + 44);
                            if (!nExt || fExt >= eCnt || size_t(tbl - buf) + eOff + (fExt + 1U) * eEnt > 4096U * 8U) continue;
                            const uint8_t *ee = tbl + eOff + fExt * eEnt;
                            const uint64_t lba = superFirst + (le64(ee + 12) / 8ULL);
                            if (strcmp(pnm, "odm_a") == 0) {
                                ErofsRo fs;
                                if (fs.mountRo(superLun, lba, le64(ee + 0) / 8ULL)) {
                                    const uint64_t cfgN = erofsFindPath(fs, "etc/sensor/config");
                                    if (cfgN) vfsAddRoDirContents(fs, cfgN, "/odm/etc/sensor/config");
                                    const uint64_t rfsaO = erofsFindPath(fs, "lib/rfsa/adsp");
                                    if (rfsaO) vfsAddRoDirContentsFiltered(fs, rfsaO, "/odm/lib/rfsa/adsp", "listener", 262144U, true);
                                }
                            } else if (strcmp(pnm, "vendor_a") == 0) {
                                ErofsRo fs;
                                if (fs.mountRo(superLun, lba, le64(ee + 0) / 8ULL)) {
                                    const uint64_t etcN = fs.findChild(fs.rootNid, "etc");
                                    const uint64_t sN = etcN ? fs.findChild(etcN, "sensors") : 0ULL;
                                    if (sN) {
                                        const uint64_t rcN = fs.findChild(sN, "sns_reg_config");
                                        if (rcN) {
                                            uint8_t *raw = static_cast<uint8_t *>(IOMalloc(2048U));
                                            char *rewritten = static_cast<char *>(IOMalloc(2048U));
                                            uint32_t got = 0;
                                            if (raw && rewritten && fs.readWholeFile(rcN, raw, 2047U, &got)) {
                                                raw[got] = 0;
                                                /* Rewrite output= to /ram/sensors/registry/registry and strip property= lines */
                                                size_t wp = 0;
                                                const char *cur = reinterpret_cast<const char *>(raw);
                                                while (*cur) {
                                                    const char *nl = cur;
                                                    while (*nl && *nl != '\n') nl++;
                                                    size_t ll = size_t(nl - cur);
                                                    while (ll && cur[ll - 1U] == '\r') ll--;
                                                    if (ll >= 12U && memcmp(cur, "file=output=", 12U) == 0) {
                                                        const char *rep = "file=output=/ram/sensors/registry/registry\n";
                                                        const size_t rl = strlen(rep);
                                                        if (wp + rl < 2048U) { memcpy(rewritten + wp, rep, rl); wp += rl; }
                                                    } else if (ll >= 9U && memcmp(cur, "property=", 9U) == 0) {
                                                        /* Omit Android property= lookups */
                                                    } else if (ll > 0U) {
                                                        if (wp + ll + 1U < 2048U) {
                                                            memcpy(rewritten + wp, cur, ll); wp += ll; rewritten[wp++] = '\n';
                                                        }
                                                    }
                                                    cur = (*nl == '\n') ? (nl + 1) : nl;
                                                }
                                                rewritten[wp] = '\0';
                                                vfsAddRoFile("/vendor/etc/sensors/sns_reg_config",
                                                             reinterpret_cast<const uint8_t *>(rewritten), uint32_t(wp));
                                                printf("SMSLPI459 VFS_SREG_REWRITTEN bytes=%zu\n", wp);
                                            }
                                            if (raw) IOFree(raw, 2048U);
                                            if (rewritten) IOFree(rewritten, 2048U);
                                        }
                                        const uint64_t cfgN = fs.findChild(sN, "config");
                                        if (cfgN) vfsAddRoDirContents(fs, cfgN, "/vendor/etc/sensors/config");
                                    }
                                    /* adsp_default_listener is built-in; skip lib/rfsa/* & dsp_a scan */
                                }
                            }
                        }
                    }
                }
            }
            if (buf) IOFree(buf, 4096U * 8U);
        }
    }
    if (in2020_modem_read_range) {
        size_t lsz = 0;
        if (in2020_modem_read_range("image/libadsp_default_listener_skel.so", 0, nullptr, 0, &lsz) == 0 && lsz > 0) {
            printf("SMSLPI459 MODEM_FOUND listener sz=%zu\n", lsz);
        }
    }
    gSlpi.n2FsReady = true;
    printf("SMSLPI459 VFS_READY ro=%u(%uB) dirs=%u soc=%u/%u/%u\n",
           gRoCount, gSlpi.n2RoBytes, gDirCount, gSlpi.socId, gSlpi.socHwp, gSlpi.socSub);
}

static bool vfsFileExistsOrDir(const char *rawPath, bool *outIsDir, uint32_t *outSize) {
    if (outIsDir) *outIsDir = false;
    if (outSize) *outSize = 0U;
    if (vfsHasDir(rawPath)) { if (outIsDir) *outIsDir = true; return true; }
    const int32_t ro = vfsFindRo(rawPath);
    if (ro >= 0) { if (outSize) *outSize = gRoFiles[ro].size; return true; }
    const int32_t rw = vfsFindRw(rawPath);
    if (rw >= 0) { if (outSize) *outSize = gRwFiles[rw].size; return true; }
    return false;
}

static uint32_t vfsOpenFile(const char *rawPath, const char *mode, uint32_t *outFd) {
    char p[128];
    vfsNormPath(rawPath, p, sizeof(p));
    const bool wantWrite = strContainsSub(mode, "w") || strContainsSub(mode, "a") || strContainsSub(mode, "+");
    const bool trunc = strContainsSub(mode, "w");
    const bool append = strContainsSub(mode, "a");
    int32_t slot = -1;
    for (uint32_t i = 0; i < kMaxOpenFiles; ++i) {
        if (!gOpenFds[i].used) { slot = int32_t(i); break; }
    }
    if (slot < 0) return kAeeEFailed;
    if (!wantWrite) {
        const int32_t ro = vfsFindRo(p);
        if (ro >= 0) {
            gOpenFds[slot] = { true, false, false, ro, 0U, false };
            *outFd = uint32_t(slot + 1);
            return kAeeSuccess;
        }
        const int32_t rw = vfsFindRw(p);
        if (rw >= 0) {
            gOpenFds[slot] = { true, true, false, rw, 0U, false };
            *outFd = uint32_t(slot + 1);
            return kAeeSuccess;
        }
        return kAeeENoSuch;
    }
    /* Mutable path strictly under /ram/ */
    const int32_t rw = vfsCreateRw(p);
    if (rw < 0) return kAeeEFailed;
    if (trunc) gRwFiles[rw].size = 0U;
    const uint32_t startPos = append ? gRwFiles[rw].size : 0U;
    gOpenFds[slot] = { true, true, true, rw, startPos, false };
    *outFd = uint32_t(slot + 1);
    return kAeeSuccess;
}

static void vfsCollectDirEntries(OpenDir &od, const char *rawDir) {
    vfsNormPath(rawDir, od.path, sizeof(od.path));
    od.count = 0U; od.cursor = 0U;
    const size_t dl = strlen(od.path);
    auto addName = [&](const char *nm) {
        if (!nm || !nm[0] || od.count >= kMaxDirEnts) return;
        for (uint32_t i = 0; i < od.count; ++i) {
            if (strcmp(od.names[i], nm) == 0) return;
        }
        strlcpy(od.names[od.count++], nm, sizeof(od.names[0]));
    };
    /* Omit "." and ".." so empty directories return bEOF=1 immediately and never self-recurse */
    auto scanPath = [&](const char *fp) {
        if (strncmp(fp, od.path, dl) != 0) return;
        if (dl == 1U && od.path[0] == '/') {
            const char *rest = fp + 1;
            if (!rest[0]) return;
            char nm[64]; size_t k = 0;
            while (rest[k] && rest[k] != '/' && k + 1U < sizeof(nm)) { nm[k] = rest[k]; k++; }
            nm[k] = '\0'; addName(nm);
        } else if (fp[dl] == '/') {
            const char *rest = fp + dl + 1;
            if (!rest[0]) return;
            char nm[64]; size_t k = 0;
            while (rest[k] && rest[k] != '/' && k + 1U < sizeof(nm)) { nm[k] = rest[k]; k++; }
            nm[k] = '\0'; addName(nm);
        }
    };
    for (uint32_t i = 0; i < gDirCount; ++i) if (gVfsDirs[i].used) scanPath(gVfsDirs[i].path);
    for (uint32_t i = 0; i < gRoCount; ++i) if (gRoFiles[i].used) scanPath(gRoFiles[i].path);
    for (uint32_t i = 0; i < gRwCount; ++i) if (gRwFiles[i].used) scanPath(gRwFiles[i].path);
}

static void sbufPackPrev(uint8_t *dst, uint32_t cap, uint32_t *ioPos, const uint8_t *data, uint32_t len) {
    uint32_t pos = *ioPos;
    if (pos + 4U > cap) return;
    wr32(dst + pos, len); pos += 4U;
    if (len) {
        const uint32_t al = (pos + 7U) & ~7U;
        while (pos < al && pos < cap) dst[pos++] = 0U;
        const uint32_t cp = (pos + len <= cap) ? len : (cap - pos);
        if (data) memcpy(dst + pos, data, cp);
        else bzero(dst + pos, cp);
        pos += cp;
    }
    *ioPos = pos;
}

static void safeCopyStr(const uint8_t *src, uint32_t len, char *dst, size_t cap) {
    if (!cap) return;
    const uint32_t n = (src && len < cap - 1U) ? len : (src ? uint32_t(cap - 1U) : 0U);
    if (n) memcpy(dst, src, n);
    dst[n] = '\0';
}

static void slpiLogN2Req(const char *tag, uint32_t ctx, uint32_t h, uint32_t sc, uint32_t inCnt, uint32_t outCnt,
                         const uint32_t *inL, const uint8_t *const *inP, const uint32_t *outL) {
    char ab[128] = {}; size_t ap = 0;
    for (uint32_t i = 0; i < inCnt && ap + 4 < sizeof(ab); ++i) {
        const uint32_t show = inL[i] < 48U ? inL[i] : 48U;
        if (i) ab[ap++] = '|';
        for (uint32_t j = 0; j < show && ap + 2 < sizeof(ab); ++j) {
            const uint8_t c = inP[i] ? inP[i][j] : 0U;
            ab[ap++] = (c >= 32 && c < 127) ? char(c) : '.';
        }
    }
    printf("SMSLPI459 %s ctx=0x%x h=0x%x m=%u sc=0x%08x in=%u(%u,%u,%u) out=%u(%u,%u) \"%s\"\n",
           tag, ctx, h, (sc >> 24) & 0x1fU, sc, inCnt,
           inCnt > 0 ? inL[0] : 0U, inCnt > 1 ? inL[1] : 0U, inCnt > 2 ? inL[2] : 0U,
           outCnt, outCnt > 0 ? outL[0] : 0U, outCnt > 1 ? outL[1] : 0U, ab);
}

static int32_t vfsFindRoBasename(const char *name) {
    if (!name || !name[0]) return -1;
    const size_t nl = strlen(name);
    for (uint32_t i = 0; i < gRoCount; ++i) {
        if (!gRoFiles[i].used) continue;
        const char *fp = gRoFiles[i].path;
        const size_t fl = strlen(fp);
        if (fl >= nl && (fl == nl || fp[fl - nl - 1U] == '/') && memcmp(fp + fl - nl, name, nl) == 0) {
            return int32_t(i);
        }
    }
    return -1;
}

static uint32_t vfsOpenFileEnv(const char *rawPath, const char *mode, uint32_t *outFd) {
    uint32_t r = vfsOpenFile(rawPath, mode, outFd);
    if (r == kAeeSuccess || strContainsSub(rawPath, "/")) return r;
    const bool wantWrite = strContainsSub(mode, "w") || strContainsSub(mode, "a") || strContainsSub(mode, "+");
    if (wantWrite) return r;
    const int32_t ro = vfsFindRoBasename(rawPath);
    if (ro < 0) return kAeeENoSuch;
    for (uint32_t i = 0; i < kMaxOpenFiles; ++i) {
        if (!gOpenFds[i].used) {
            gOpenFds[i] = { true, false, false, ro, 0U, false };
            *outFd = i + 1U;
            return kAeeSuccess;
        }
    }
    return kAeeEFailed;
}

static uint32_t slpiHandleAppsStd(uint32_t ctx, uint32_t sc, uint32_t inCnt, uint32_t outCnt,
                                  const uint32_t *inL, const uint8_t *const *inP,
                                  const uint32_t *outL, uint8_t **outP, bool *outHandled) {
    *outHandled = true;
    const uint32_t m = (sc >> 24) & 0x1fU;
    /* Note: check (inCnt, outCnt) strictly before decoding payloads! */
    if (m == 0U && inCnt == 3U && outCnt == 1U && inL[0] >= 8U && outL[0] >= 4U) {
        /* fopen(name, mode -> fd) */
        char path[128], mode[16];
        safeCopyStr(inP[1], inL[1], path, sizeof(path));
        safeCopyStr(inP[2], inL[2], mode, sizeof(mode));
        uint32_t fd = 0U;
        const uint32_t r = vfsOpenFile(path, mode, &fd);
        if (r == 0U) wr32(outP[0], fd);
        if (gSlpi.n2Logs < 160U || r != 0U) {
            gSlpi.n2Logs++;
            if (IN2020_SLPI_VERBOSE) {
            printf("SMSLPI459 STD_FOPEN r=0x%x fd=%u m=\"%s\" p=\"%s\"\n", r, fd, mode, path);
            }
        }
        return r;
    }
    if ((m == 2U || m == 14U || m == 23U) && inCnt == 1U && outCnt == 0U && inL[0] >= 4U) {
        return kAeeSuccess; /* fflush / clearerr / fsync */
    }
    if (m == 3U && inCnt == 1U && outCnt == 0U && inL[0] >= 4U) {
        /* fclose(fd) */
        const uint32_t fd = le32(inP[0]);
        if (fd >= 1U && fd <= kMaxOpenFiles && gOpenFds[fd - 1U].used) {
            gOpenFds[fd - 1U].used = false;
            return kAeeSuccess;
        }
        return kAeeEBadParm;
    }
    if (m == 4U && inCnt == 1U && outCnt == 2U && inL[0] >= 8U) {
        /* fread(fd, bufLen -> {bytesRead, bEOF}, buf) */
        const uint32_t fd = le32(inP[0]);
        const uint32_t metaIdx = (outL[0] == 8U) ? 0U : 1U;
        const uint32_t bufIdx = 1U - metaIdx;
        if (fd < 1U || fd > kMaxOpenFiles || !gOpenFds[fd - 1U].used || outL[metaIdx] < 8U) return kAeeEBadParm;
        OpenFd &of = gOpenFds[fd - 1U];
        VfsFile &vf = of.isRw ? gRwFiles[of.idx] : gRoFiles[of.idx];
        const uint32_t want = outL[bufIdx];
        uint32_t got = 0U;
        uint32_t eof = 0U;
        if (of.pos >= vf.size) { eof = 1U; }
        else {
            got = vf.size - of.pos;
            if (got > want) got = want;
            else eof = 1U;
            if (got) memcpy(outP[bufIdx], vf.data + of.pos, got);
            of.pos += got;
            if (!of.isRw) gSlpi.n2RoReads += got;
        }
        of.eof = (eof != 0U);
        wr32(outP[metaIdx], got);
        wr32(outP[metaIdx] + 4U, eof);
        if (gSlpi.n2Logs < 160U) {
            gSlpi.n2Logs++;
            if (IN2020_SLPI_VERBOSE) {
            printf("SMSLPI459 STD_FREAD fd=%u p=\"%s\" want=%u got=%u eof=%u\n", fd, vf.path, want, got, eof);
            }
        }
        return kAeeSuccess;
    }
    if (m == 5U && inCnt == 2U && outCnt == 1U && inL[0] >= 8U && outL[0] >= 4U) {
        /* fwrite(fd, buf -> {bytesWritten, bEOF}) */
        const uint32_t fd = le32(inP[0]);
        if (fd < 1U || fd > kMaxOpenFiles || !gOpenFds[fd - 1U].used || !gOpenFds[fd - 1U].isRw) return kAeeEBadParm;
        OpenFd &of = gOpenFds[fd - 1U];
        VfsFile &vf = gRwFiles[of.idx];
        const uint32_t n = inL[1];
        if (of.pos + n > vf.cap) {
            uint32_t need = vf.cap ? vf.cap : 1024U;
            while (need < of.pos + n) need *= 2U;
            if (need <= 65536U) {
                uint8_t *nb = static_cast<uint8_t *>(IOMalloc(need));
                if (nb) {
                    bzero(nb, need);
                    if (vf.size && vf.data) memcpy(nb, vf.data, vf.size);
                    if (vf.data && vf.cap) IOFree(vf.data, vf.cap);
                    vf.data = nb;
                    vf.cap = need;
                } else {
                    printf("SMSLPI459 VFS_RW_GROW_OOM p=%s need=%u\n", vf.path, need);
                    return kAeeEFailed;
                }
            } else {
                printf("SMSLPI459 VFS_RW_GROW_FAIL p=%s need=%u\n", vf.path, need);
                return kAeeEFailed;
            }
        }
        if (n) memcpy(vf.data + of.pos, inP[1], n);
        of.pos += n;
        if (of.pos > vf.size) vf.size = of.pos;
        gSlpi.n2RwWrites++;
        gSlpi.n2RwBytes += n;
        wr32(outP[0], n);
        if (outL[0] >= 8U) wr32(outP[0] + 4U, 0U);
        if (gSlpi.n2Logs < 160U) {
            gSlpi.n2Logs++;
            if (IN2020_SLPI_VERBOSE) {
            printf("SMSLPI459 STD_FWRITE fd=%u p=\"%s\" n=%u sz=%u\n", fd, vf.path, n, vf.size);
            }
        }
        return kAeeSuccess;
    }
    if (m == 8U && inCnt == 1U && outCnt == 1U && inL[0] >= 4U && outL[0] >= 4U) {
        /* ftell(fd -> pos) */
        const uint32_t fd = le32(inP[0]);
        if (fd < 1U || fd > kMaxOpenFiles || !gOpenFds[fd - 1U].used) return kAeeEBadParm;
        wr32(outP[0], gOpenFds[fd - 1U].pos);
        return kAeeSuccess;
    }
    if (m == 9U && inCnt == 1U && outCnt == 0U && inL[0] >= 12U) {
        /* fseek(fd, offset, whence) */
        const uint32_t fd = le32(inP[0]);
        if (fd < 1U || fd > kMaxOpenFiles || !gOpenFds[fd - 1U].used) return kAeeEBadParm;
        OpenFd &of = gOpenFds[fd - 1U];
        VfsFile &vf = of.isRw ? gRwFiles[of.idx] : gRoFiles[of.idx];
        int64_t off = 0; uint32_t wh = 0;
        if (inL[0] >= 16U) { off = int64_t(le64(inP[0] + 4U)); wh = le32(inP[0] + 12U); }
        else { off = int32_t(le32(inP[0] + 4U)); wh = le32(inP[0] + 8U); }
        int64_t np = (wh == 0U) ? off : ((wh == 1U) ? int64_t(of.pos) + off : int64_t(vf.size) + off);
        if (np < 0) np = 0;
        if (uint64_t(np) > vf.size && !of.isRw) np = vf.size;
        of.pos = uint32_t(np);
        of.eof = false;
        return kAeeSuccess;
    }
    if (m == 10U && inCnt == 1U && outCnt == 1U && inL[0] >= 4U && outL[0] >= 8U) {
        /* flen(fd -> u64 len) */
        const uint32_t fd = le32(inP[0]);
        if (fd < 1U || fd > kMaxOpenFiles || !gOpenFds[fd - 1U].used) return kAeeEBadParm;
        OpenFd &of = gOpenFds[fd - 1U];
        VfsFile &vf = of.isRw ? gRwFiles[of.idx] : gRoFiles[of.idx];
        wr32(outP[0], vf.size); wr32(outP[0] + 4U, 0U);
        return kAeeSuccess;
    }
    if (m == 11U && inCnt == 1U && outCnt == 0U && inL[0] >= 4U) {
        const uint32_t fd = le32(inP[0]);
        if (fd >= 1U && fd <= kMaxOpenFiles && gOpenFds[fd - 1U].used) { gOpenFds[fd - 1U].pos = 0U; gOpenFds[fd - 1U].eof = false; return kAeeSuccess; }
        return kAeeEBadParm;
    }
    if (m == 12U && inCnt == 1U && outCnt == 1U && inL[0] >= 4U && outL[0] >= 4U) {
        const uint32_t fd = le32(inP[0]);
        if (fd < 1U || fd > kMaxOpenFiles || !gOpenFds[fd - 1U].used) return kAeeEBadParm;
        wr32(outP[0], gOpenFds[fd - 1U].eof ? 1U : 0U);
        return kAeeSuccess;
    }
    if (m == 13U && inCnt == 1U && outCnt == 1U && inL[0] >= 4U && outL[0] >= 4U) {
        wr32(outP[0], 0U); return kAeeSuccess;
    }
    if (m == 15U && inCnt == 2U && outCnt == 0U) {
        char s[160]; safeCopyStr(inP[1], inL[1], s, sizeof(s));
        printf("SMSLPI459 SLPI_PRINT: %s\n", s);
        return kAeeSuccess;
    }
    if (m == 16U && inCnt == 2U && outCnt == 1U) {
        char k[64]; safeCopyStr(inP[1], inL[1], k, sizeof(k));
        if (IN2020_SLPI_VERBOSE) {
        if (gSlpi.n2Logs < 160U) { gSlpi.n2Logs++; printf("SMSLPI459 STD_GETENV k=\"%s\"\n", k); }
        }
        return kAeeENoSuch;
    }
    if (m == 19U && inCnt == 5U && outCnt == 1U && outL[0] >= 4U) {
        /* fopen_with_env(env, delim, name, mode -> fd) */
        char env[48], path[128], mode[16];
        safeCopyStr(inP[1], inL[1], env, sizeof(env));
        safeCopyStr(inP[3], inL[3], path, sizeof(path));
        safeCopyStr(inP[4], inL[4], mode, sizeof(mode));
        uint32_t fd = 0U;
        const uint32_t r = vfsOpenFileEnv(path, mode, &fd);
        if (r == 0U) wr32(outP[0], fd);
        if (gSlpi.n2Logs < 160U || r != 0U) {
            gSlpi.n2Logs++;
            if (IN2020_SLPI_VERBOSE) {
            printf("SMSLPI459 STD_FOPEN_ENV r=0x%x fd=%u env=\"%s\" m=\"%s\" p=\"%s\"\n", r, fd, env, mode, path);
            }
        }
        return r;
    }
    if (m == 22U && inCnt == 2U && outCnt == 1U && outL[0] >= 1U) {
        char path[128]; safeCopyStr(inP[1], inL[1], path, sizeof(path));
        bool isD = false; uint32_t sz = 0U;
        const bool ex = vfsFileExistsOrDir(path, &isD, &sz);
        outP[0][0] = ex ? 1U : 0U;
        if (IN2020_SLPI_VERBOSE) {
        if (gSlpi.n2Logs < 160U) { gSlpi.n2Logs++; printf("SMSLPI459 STD_EXISTS ex=%d p=\"%s\"\n", ex ? 1 : 0, path); }
        }
        return kAeeSuccess;
    }
    if (m == 24U && inCnt == 2U && outCnt == 0U) {
        char path[128]; safeCopyStr(inP[1], inL[1], path, sizeof(path));
        const int32_t rw = vfsFindRw(path);
        if (rw >= 0) {
            if (gRwFiles[rw].data && gRwFiles[rw].cap) IOFree(gRwFiles[rw].data, gRwFiles[rw].cap);
            gRwFiles[rw].data = nullptr; gRwFiles[rw].cap = 0U; gRwFiles[rw].size = 0U; gRwFiles[rw].used = false;
            return kAeeSuccess;
        }
        return kAeeENoSuch;
    }
    if (m == 26U && inCnt == 2U && outCnt == 1U && outL[0] >= 4U) {
        /* opendir(name -> dir) */
        char path[128]; safeCopyStr(inP[1], inL[1], path, sizeof(path));
        if (!vfsHasDir(path)) {
            if (IN2020_SLPI_VERBOSE) {
            printf("SMSLPI459 STD_OPENDIR MISS p=\"%s\"\n", path);
            }
            return kAeeENoSuch;
        }
        if (!gOpenDirs) return kAeeEFailed;
        for (uint32_t i = 0; i < kMaxOpenDirs; ++i) {
            if (!gOpenDirs[i].used) {
                gOpenDirs[i].used = true;
                vfsCollectDirEntries(gOpenDirs[i], path);
                wr32(outP[0], i + 1U);
                gSlpi.n2DirsOpened++;
                if (IN2020_SLPI_VERBOSE) {
                if (gSlpi.n2Logs < 160U) { gSlpi.n2Logs++; printf("SMSLPI459 STD_OPENDIR d=%u n=%u p=\"%s\"\n", i + 1U, gOpenDirs[i].count, path); }
                }
                return kAeeSuccess;
            }
        }
        return kAeeEFailed;
    }
    if (m == 27U && inCnt == 1U && outCnt == 0U && inL[0] >= 4U) {
        if (!gOpenDirs) return kAeeEBadParm;
        const uint32_t dh = le32(inP[0]);
        if (dh >= 1U && dh <= kMaxOpenDirs && gOpenDirs[dh - 1U].used) { gOpenDirs[dh - 1U].used = false; return kAeeSuccess; }
        return kAeeEBadParm;
    }
    if (m == 28U && inCnt == 1U && outCnt >= 1U && inL[0] >= 4U) {
        if (!gOpenDirs) return kAeeEBadParm;
        /* readdir(dir -> dirent={int32 ino; char name[255];}, int32 bEOF) */
        const uint32_t dh = le32(inP[0]);
        if (dh < 1U || dh > kMaxOpenDirs || !gOpenDirs[dh - 1U].used) return kAeeEBadParm;
        OpenDir &od = gOpenDirs[dh - 1U];
        const bool isEof = (od.cursor >= od.count);
        const char *nm = isEof ? "" : od.names[od.cursor++];
        const uint32_t ino = isEof ? 0U : od.cursor;
        if (gSlpi.n2Logs < 120U) {
            gSlpi.n2Logs++;
            if (IN2020_SLPI_VERBOSE) {
            printf("SMSLPI459 STD_READDIR d=%u oc=%u ol0=%u ol1=%u cur=%u/%u eof=%d nm=\"%s\"\n",
                   dh, outCnt, outL[0], outCnt > 1U ? outL[1] : 0U, od.cursor, od.count, isEof ? 1 : 0, nm);
            }
        }
        if (outCnt == 1U && outL[0] >= 264U) {
            /* Combined out[0]: apps_std_DIRENT (260B) + int32 bEOF (offset 260) */
            wr32(outP[0] + 0U, ino);
            if (!isEof) strlcpy(reinterpret_cast<char *>(outP[0] + 4U), nm, 255U);
            wr32(outP[0] + 260U, isEof ? 1U : 0U);
        } else if (outCnt >= 2U && outL[0] >= 259U && outL[1] >= 4U) {
            /* Separate out[0]=DIRENT, out[1]=bEOF */
            wr32(outP[0] + 0U, ino);
            if (!isEof) strlcpy(reinterpret_cast<char *>(outP[0] + 4U), nm, outL[0] - 4U);
            wr32(outP[1] + 0U, isEof ? 1U : 0U);
        } else if (outCnt >= 2U && outL[0] >= 4U && outL[1] >= 259U) {
            /* Separate out[0]=bEOF, out[1]=DIRENT */
            wr32(outP[0] + 0U, isEof ? 1U : 0U);
            wr32(outP[1] + 0U, ino);
            if (!isEof) strlcpy(reinterpret_cast<char *>(outP[1] + 4U), nm, outL[1] - 4U);
        } else if (outL[0] >= 259U) {
            wr32(outP[0] + 0U, ino);
            if (!isEof) strlcpy(reinterpret_cast<char *>(outP[0] + 4U), nm, outL[0] - 4U);
        }
        return kAeeSuccess;
    }
    if (m == 29U && inCnt == 2U && outCnt == 0U) {
        char path[128]; safeCopyStr(inP[1], inL[1], path, sizeof(path));
        if (IN2020_SLPI_VERBOSE) {
        if (gSlpi.n2Logs < 160U) { gSlpi.n2Logs++; printf("SMSLPI459 STD_MKDIR p=\"%s\"\n", path); }
        }
        if (strncmp(path, "/ram", 4U) == 0) { vfsAddDir(path); return kAeeSuccess; }
        return vfsHasDir(path) ? kAeeSuccess : kAeeEFailed;
    }
    if (m == 30U && inCnt == 2U && outCnt == 0U) {
        return kAeeSuccess;
    }
    if (m == 31U && inCnt == 3U && outCnt == 0U) {
        /* SM8250 apps_std frename(oldname, newname) uses method 31 (sc=0x1f030000)! */
        char oldP[128], newP[128], normOld[128], normNew[128];
        safeCopyStr(inP[1], inL[1], oldP, sizeof(oldP));
        safeCopyStr(inP[2], inL[2], newP, sizeof(newP));
        vfsNormPath(oldP, normOld, sizeof(normOld));
        vfsNormPath(newP, normNew, sizeof(normNew));
        const int32_t rw = vfsFindRw(normOld);
        if (rw >= 0 && strncmp(normNew, "/ram/", 5U) == 0) {
            const int32_t dstEx = vfsFindRw(normNew);
            if (dstEx >= 0 && dstEx != rw) {
                if (gRwFiles[dstEx].data && gRwFiles[dstEx].cap) IOFree(gRwFiles[dstEx].data, gRwFiles[dstEx].cap);
                gRwFiles[dstEx].data = nullptr; gRwFiles[dstEx].cap = 0U; gRwFiles[dstEx].size = 0U;
                gRwFiles[dstEx].used = false;
            }
            strlcpy(gRwFiles[rw].path, normNew, sizeof(gRwFiles[rw].path));
            gSlpi.n2RwRenames++;
            if (gSlpi.n2Logs < 40U || (gSlpi.n2RwRenames % 100U) == 0U ||
                strContainsSub(normNew, "tcs") || strContainsSub(normNew, "stk")) {
                gSlpi.n2Logs++;
                if (IN2020_SLPI_VERBOSE) {
                printf("SMSLPI459 STD_FRENAME #%u \"%s\" -> \"%s\" (%uB)\n",
                       gSlpi.n2RwRenames, normOld, normNew, gRwFiles[rw].size);
                }
            }
            return kAeeSuccess;
        }
        if (IN2020_SLPI_VERBOSE) {
        printf("SMSLPI459 STD_FRENAME MISS \"%s\" -> \"%s\"\n", normOld, normNew);
        }
        return kAeeENoSuch;
    }
    if (m == 31U && inCnt == 2U && outCnt == 1U && outL[0] >= 48U) {
        char path[128]; safeCopyStr(inP[1], inL[1], path, sizeof(path));
        bool isD = false; uint32_t sz = 0U;
        if (!vfsFileExistsOrDir(path, &isD, &sz)) {
            if (IN2020_SLPI_VERBOSE) {
            if (gSlpi.n2Logs < 160U) { gSlpi.n2Logs++; printf("SMSLPI459 STD_STAT MISS ol=%u p=\"%s\"\n", outL[0], path); }
            }
            return kAeeENoSuch;
        }
        /* apps_std_STAT (96B classic AOSP layout: tsz,dev,ino,mode,nlink,rdev,size,...) */
        bzero(outP[0], outL[0]);
        if (outL[0] >= 96U) {
            wr32(outP[0] + 0x18U, isD ? 0040755U : 0100644U);
            wr32(outP[0] + 0x1cU, 1U);
            wr32(outP[0] + 0x28U, sz);
        }
        if (IN2020_SLPI_VERBOSE) {
        if (gSlpi.n2Logs < 160U) { gSlpi.n2Logs++; printf("SMSLPI459 STD_STAT OK d=%d sz=%u ol=%u p=\"%s\"\n", isD ? 1 : 0, sz, outL[0], path); }
        }
        return kAeeSuccess;
    }
    if (m == 33U && inCnt == 3U && outCnt == 0U) {
        char oldP[128], newP[128];
        safeCopyStr(inP[1], inL[1], oldP, sizeof(oldP));
        safeCopyStr(inP[2], inL[2], newP, sizeof(newP));
        const int32_t rw = vfsFindRw(oldP);
        if (rw >= 0 && strncmp(newP, "/ram/", 5U) == 0) {
            vfsNormPath(newP, gRwFiles[rw].path, sizeof(gRwFiles[rw].path));
            return kAeeSuccess;
        }
        return kAeeENoSuch;
    }
    *outHandled = false;
    if (gSlpi.n2UnkLogs < 24U) {
        gSlpi.n2UnkLogs++;
        if (IN2020_SLPI_VERBOSE) {
        slpiLogN2Req("STD_UNK", ctx, kHandleAppsStd, sc, inCnt, outCnt, inL, inP, outL);
        }
    }
    return kAeeEUnsuppApi;
}

static bool slpiSendNext2(uint32_t prevCtx, int32_t prevRes, uint32_t prevLen) {
    uint32_t nIn0[4] = { prevCtx, uint32_t(prevRes), prevLen, kNext2BufCap };
    const void *nInP[2] = { nIn0, prevLen ? gSlpi.n2PrevBuf : nullptr };
    uint32_t nInL[2] = { sizeof(nIn0), prevLen };
    uint32_t nOutL[2] = { 16U, kNext2BufCap };
    const bool ok = slpiFrpcSendAt(kNext2SliceOff, kNext2SliceCap, 31U, kFrpcPdSensors, 101U, 3U,
                                   FRPC_SCALARS(4, 2, 2), 2U, 2U, nInP, nInL, nOutL, gSlpi.n2OutO,
                                   &gSlpi.n2MsgSz, gSlpi.n2Calls > 2U);
    if (ok) gSlpi.n2PendingReply = true;
    return ok;
}

static void slpiStartNext2Server(void) {
    if (!slpiEnsureFrpcDmaAndSmmu()) return;
    if (gSlpi.n2Active) {
        printf("SMSLPI459 N2 already active calls=%u ok=%u err=%u unk=%u\n",
               gSlpi.n2Calls, gSlpi.n2Ok, gSlpi.n2Err, gSlpi.n2Unk);
        return;
    }
    slpiVfsLoadFromUfs();
    if (!gSlpi.n2FsReady) { printf("SMSLPI459 N2 abort: VFS not ready\n"); return; }

    const bool i2a = slpiFrpcInvokeRaw(30U, kFrpcPdSensors, 101U, 3U, FRPC_SCALARS(3, 0, 0), 0ULL, 0ULL, 2000U);
    printf("SMSLPI459 INIT2 pid=101 ok=%d ret=0x%x\n", i2a ? 1 : 0, (unsigned)__atomic_load_n(&gSlpi.frpcLastRet, __ATOMIC_ACQUIRE));

    gSlpi.n2Calls = 0U; gSlpi.n2Ok = 0U; gSlpi.n2Err = 0U; gSlpi.n2Unk = 0U;
    gSlpi.n2Logs = 0U; gSlpi.n2OpenDone = false; gSlpi.n2OpenSent = false;
    gSlpi.n2RegSent = false; gSlpi.n2RegDone = false; gSlpi.n2RegHandle = 0U;
    gSlpi.n2RwCreates = 0U; gSlpi.n2RwWrites = 0U; gSlpi.n2RwRenames = 0U;
    gSlpi.n2RwBytes = 0U; gSlpi.n2RoReads = 0U; gSlpi.n2DirsOpened = 0U; gSlpi.n2UnkLogs = 0U;
    if (!slpiSendNext2(0U, 0, 0U)) { printf("SMSLPI459 N2 initial send failed\n"); return; }

    /* Built-in adsp_default_listener (verified on r432: ret=0x0 h=0x317538d0 dlr=0!) */
    const char *uri = "adsp_default_listener";
    const uint32_t ulen = uint32_t(strlen(uri) + 1U);
    const uint32_t dlLen = 128U;
    uint32_t in0[2] = { ulen, dlLen };
    const void *inP[2] = { in0, uri };
    uint32_t inL[2] = { sizeof(in0), ulen };
    uint32_t outL[2] = { 8U, dlLen };
    gSlpi.n2OpenSent = slpiFrpcSendAt(kOpenSliceOff, kOpenSliceCap, 32U, kFrpcPdSensors, 101U, 0U,
                                      FRPC_SCALARS(0, 2, 2), 2U, 2U, inP, inL, outL,
                                      gSlpi.n2OpenOutO, &gSlpi.n2OpenSz, false);
    gSlpi.n2Active = true;
    printf("SMSLPI459 N2_LOOP_STARTED openSent=%d\n", gSlpi.n2OpenSent ? 1 : 0);
}

static void slpiPollNext2Server(void) {
    if (gSlpi.n2OpenSent && !gSlpi.n2OpenDone && __atomic_load_n(&gSlpi.frpcRsp[32U].done, __ATOMIC_ACQUIRE)) {
        gSlpi.n2OpenDone = true;
        slpiCleanPoc(gSlpi.frpcVa + kOpenSliceOff, gSlpi.n2OpenSz);
        const int32_t oret = __atomic_load_n(&gSlpi.frpcRsp[32U].ret, __ATOMIC_ACQUIRE);
        const uint32_t *r0 = reinterpret_cast<const uint32_t *>(gSlpi.frpcVa + gSlpi.n2OpenOutO[0]);
        const char *dl = reinterpret_cast<const char *>(gSlpi.frpcVa + gSlpi.n2OpenOutO[1]);
        printf("SMSLPI459 RCTL_DEFAULT_LISTENER ret=0x%x h=0x%x dlr=%u dl=\"%.64s\"\n",
               (unsigned)oret, r0[0], r0[1], dl);
        if (oret == 0 && r0[0] != 0U && !gSlpi.n2RegSent) {
            gSlpi.n2RegHandle = r0[0];
            /* Invoke adsp_default_listener_register (method 0, in=0, out=0) */
            gSlpi.n2RegSent = slpiFrpcSendAt(kOpenSliceOff, kOpenSliceCap, 33U, kFrpcPdSensors, 101U,
                                             gSlpi.n2RegHandle, FRPC_SCALARS(0, 0, 0), 0U, 0U,
                                             nullptr, nullptr, nullptr, nullptr, nullptr, false);
        }
    }
    if (gSlpi.n2RegSent && !gSlpi.n2RegDone && __atomic_load_n(&gSlpi.frpcRsp[33U].done, __ATOMIC_ACQUIRE)) {
        gSlpi.n2RegDone = true;
        const int32_t rret = __atomic_load_n(&gSlpi.frpcRsp[33U].ret, __ATOMIC_ACQUIRE);
        printf("SMSLPI459 DEFAULT_LISTENER_REG h=0x%x ret=0x%x\n", gSlpi.n2RegHandle, (unsigned)rret);
    }
    if (!gSlpi.n2PendingReply || !__atomic_load_n(&gSlpi.frpcRsp[31U].done, __ATOMIC_ACQUIRE)) return;
    gSlpi.n2PendingReply = false;
    slpiCleanPoc(gSlpi.frpcVa + kNext2SliceOff, gSlpi.n2MsgSz);
    const int32_t n2Ret = __atomic_load_n(&gSlpi.frpcRsp[31U].ret, __ATOMIC_ACQUIRE);
    const uint32_t *o0 = reinterpret_cast<const uint32_t *>(gSlpi.frpcVa + gSlpi.n2OutO[0]);
    const uint32_t ctx = o0[0];
    const uint32_t h   = o0[1];
    const uint32_t sc  = o0[2];
    const uint32_t req = o0[3];
    if (n2Ret != 0) {
        printf("SMSLPI459 N2_STOP ret=0x%x calls=%u ok=%u err=%u unk=%u\n",
               (unsigned)n2Ret, gSlpi.n2Calls, gSlpi.n2Ok, gSlpi.n2Err, gSlpi.n2Unk);
        gSlpi.n2Active = false;
        return;
    }
    if (req > kNext2BufCap) {
        printf("SMSLPI459 N2_BIG_REQ ctx=0x%x h=0x%x sc=0x%08x req=%u > %u\n", ctx, h, sc, req, kNext2BufCap);
        gSlpi.n2Active = false;
        return;
    }
    gSlpi.n2Calls++;
    uint8_t *bufs = gSlpi.frpcVa + gSlpi.n2OutO[1];
    const uint32_t inCnt = (sc >> 16) & 0xffU;
    const uint32_t outCnt = (sc >> 8) & 0xffU;
    if (inCnt > 16U || outCnt > 16U) {
        printf("SMSLPI459 N2_BAD_SC ctx=0x%x h=0x%x sc=0x%08x\n", ctx, h, sc);
        gSlpi.n2Unk++;
        (void)slpiSendNext2(ctx, int32_t(kAeeEBadParm), 0U);
        return;
    }
    uint32_t inL[16] = {};
    const uint8_t *inP[16] = {};
    uint32_t outL[16] = {};
    uint8_t *outP[16] = {};
    uint32_t pos = 0U;
    for (uint32_t i = 0; i < inCnt; ++i) {
        if (pos + 4U > req) break;
        inL[i] = le32(bufs + pos); pos += 4U;
        if (inL[i]) {
            pos = (pos + 7U) & ~7U;
            if (pos + inL[i] <= req) inP[i] = bufs + pos;
            pos += inL[i];
        }
    }
    for (uint32_t j = 0; j < outCnt; ++j) {
        if (pos + 4U > req) break;
        outL[j] = le32(bufs + pos); pos += 4U;
    }

    /* Reserve output scratch from heap (avoid large kernel stack frame) */
    uint8_t *outScratch = gSlpi.n2OutScratch;
    bzero(outScratch, kNext2BufCap + 1024U);
    uint32_t sOff = 0U;
    for (uint32_t j = 0; j < outCnt; ++j) {
        sOff = (sOff + 7U) & ~7U;
        if (sOff + outL[j] <= kNext2BufCap + 1024U) { outP[j] = outScratch + sOff; sOff += outL[j]; }
        else { outP[j] = outScratch; }
    }

    uint32_t res = kAeeEUnsuppApi;
    bool handled = true;
    if (h == 0U) {
        const uint32_t m = (sc >> 24) & 0x1fU;
        if (m == 0U && inCnt == 2U && outCnt == 2U && outL[0] >= 8U) {
            char uri[128]; safeCopyStr(inP[1], inL[1], uri, sizeof(uri));
            if (strContainsSub(uri, "apps_std")) {
                wr32(outP[0], kHandleAppsStd); wr32(outP[0] + 4U, 0U); res = kAeeSuccess;
            } else if (strContainsSub(uri, "apps_mem")) {
                wr32(outP[0], kHandleAppsMem); wr32(outP[0] + 4U, 0U); res = kAeeSuccess;
            } else {
                wr32(outP[0], 0U); wr32(outP[0] + 4U, kAeeENoSuch); res = kAeeSuccess;
            }
            printf("SMSLPI459 RCTL_OPEN ctx=0x%x uri=\"%s\" -> h=0x%x\n", ctx, uri, le32(outP[0]));
        } else if (m == 1U) {
            res = kAeeSuccess;
            printf("SMSLPI459 RCTL_CLOSE ctx=0x%x\n", ctx);
        } else {
            handled = false;
            slpiLogN2Req("RCTL_UNK", ctx, h, sc, inCnt, outCnt, inL, inP, outL);
        }
    } else if (h == kHandleAppsStd) {
        res = slpiHandleAppsStd(ctx, sc, inCnt, outCnt, inL, inP, outL, outP, &handled);
    } else {
        handled = false;
        slpiLogN2Req("H_UNK", ctx, h, sc, inCnt, outCnt, inL, inP, outL);
    }

    if (res == kAeeSuccess) gSlpi.n2Ok++;
    else if (!handled) gSlpi.n2Unk++;
    else gSlpi.n2Err++;

    if (gSlpi.n2Calls <= 16U || (gSlpi.n2Calls % 500U) == 0U) {
        if (IN2020_SLPI_VERBOSE) {
        printf("SMSLPI459 N2_STEP n=%u h=0x%x m=%u res=0x%x ok=%u err=%u unk=%u ro=%uB rw=%u/rn=%u/%uB\n",
               gSlpi.n2Calls, h, (sc >> 24) & 0x1fU, res, gSlpi.n2Ok, gSlpi.n2Err, gSlpi.n2Unk,
               gSlpi.n2RoReads, gSlpi.n2RwCreates, gSlpi.n2RwRenames, gSlpi.n2RwBytes);
        }
    }

    uint32_t pPos = 0U;
    for (uint32_t j = 0; j < outCnt; ++j) {
        sbufPackPrev(gSlpi.n2PrevBuf, gSlpi.n2PrevCap, &pPos, outP[j], outL[j]);
    }
    if (!slpiSendNext2(ctx, int32_t(res), pPos)) {
        printf("SMSLPI459 N2_RESEND_FAIL n=%u\n", gSlpi.n2Calls);
        gSlpi.n2Active = false;
    }
}

} // namespace

extern "C" void in2020_slpi_cdc_ls(void) {
    if (in2020_modem_read_range) {
        size_t sz = 0;
        if (in2020_modem_read_range("image/slpi.mdt", 0, nullptr, 0, &sz) == 0)
            printf("SMSLPI459 FW image/slpi.mdt size=%zu\n", sz);
    }
}

extern "C" void in2020_slpi_cdc_vendor(void) {
    /* 1. Read global SMEM item 137 (socinfo) */
    uint32_t siSz = 0;
    volatile uint8_t *si = in2020_ipc_smem_global_find(137U, &siSz);
    if (si && siSz >= 64U) {
        const uint32_t fmt = le32(const_cast<const uint8_t *>(si + 0));
        const uint32_t id  = le32(const_cast<const uint8_t *>(si + 4));
        const uint32_t ver = le32(const_cast<const uint8_t *>(si + 8));
        const uint32_t hwp = le32(const_cast<const uint8_t *>(si + 52));
        const uint32_t sub = (siSz >= 68U) ? le32(const_cast<const uint8_t *>(si + 64)) : 0U;
        printf("SMSLPI459 SOCINFO sz=%u fmt=0x%x id=%u ver=0x%x hwp=%u sub=%u\n", siSz, fmt, id, ver, hwp, sub);
    } else {
        printf("SMSLPI459 SOCINFO missing sz=%u\n", siSz);
    }
    if (!native_ufs_part_find || !native_ufs_part_read) return;
    uint32_t superLun = 0; uint64_t superFirst = 0, superBlocks = 0;
    if (!native_ufs_part_find("super", &superLun, &superFirst, &superBlocks) || superBlocks < 16ULL) return;
    uint8_t *buf = static_cast<uint8_t *>(IOMalloc(4096 * 8));
    if (!buf || !native_ufs_part_read(superLun, superFirst, 8, buf)) {
        if (buf) IOFree(buf, 4096 * 8);
        return;
    }
    const uint8_t *hdr = buf + 4096 * 2;
    if (le32(hdr) != 0x414c5030U) hdr = buf + 4096 * 3;
    if (le32(hdr) == 0x414c5030U) {
        const uint32_t hSz = le32(hdr + 8);
        const uint32_t pOff = le32(hdr + 80), pCnt = le32(hdr + 84), pEnt = le32(hdr + 88);
        const uint32_t eOff = le32(hdr + 92), eCnt = le32(hdr + 96), eEnt = le32(hdr + 100);
        const uint8_t *tbl = hdr + hSz;
        if (hSz < 4096 && pEnt >= 52 && eEnt >= 24 && size_t(tbl - buf) + pOff + pCnt * pEnt <= 4096 * 8) {
            for (uint32_t i = 0; i < pCnt && i < 64U; ++i) {
                const uint8_t *pe = tbl + pOff + i * pEnt;
                char pnm[37] = {}; memcpy(pnm, pe, 36);
                const uint32_t fExt = le32(pe + 40), nExt = le32(pe + 44);
                if (!nExt || fExt >= eCnt || size_t(tbl - buf) + eOff + (fExt + 1) * eEnt > 4096 * 8) continue;
                const uint8_t *ee = tbl + eOff + fExt * eEnt;
                const uint64_t lba = superFirst + (le64(ee + 12) / 8ULL);
                if (strcmp(pnm, "odm_a") == 0) {
                    ErofsRo fs;
                    if (fs.mountRo(superLun, lba, le64(ee + 0) / 8ULL)) {
                        const uint64_t etcNid = fs.findChild(fs.rootNid, "etc");
                        const uint64_t sNid = etcNid ? fs.findChild(etcNid, "sensor") : 0ULL;
                        const uint64_t cfgNid = sNid ? fs.findChild(sNid, "config") : 0ULL;
                        if (cfgNid) fs.listDir("ODM", cfgNid, nullptr);
                    }
                } else if (strcmp(pnm, "vendor_a") == 0) {
                    ErofsRo fs;
                    if (fs.mountRo(superLun, lba, le64(ee + 0) / 8ULL)) {
                        const uint64_t etcNid = fs.findChild(fs.rootNid, "etc");
                        const uint64_t sNid = etcNid ? fs.findChild(etcNid, "sensors") : 0ULL;
                        if (sNid) {
                            const uint64_t rc = fs.findChild(sNid, "sns_reg_config");
                            if (rc) fs.dumpFileHead("SREG", rc, 1024U);
                        }
                        const uint64_t initNid = etcNid ? fs.findChild(etcNid, "init") : 0ULL;
                        if (initNid) {
                            fs.listDir("VND_INIT", initNid, "qcom");
                            fs.listDir("VND_INIT", initNid, "sns");
                            fs.listDir("VND_INIT", initNid, "sens");
                            fs.listDir("VND_INIT", initNid, "rpc");
                            fs.listDir("VND_INIT", initNid, "ssc");
                            const uint64_t r1 = fs.findChild(initNid, "vendor.sensors.sscrpcd.rc");
                            if (r1) fs.dumpFileHead("SSCRPCD_RC", r1, 2048U);
                        }
                    }
                }
            }
        }
    }
    IOFree(buf, 4096 * 8);
}

extern "C" void in2020_slpi_cdc_start(void) {
    if (gSlpi.running || gSlpi.starting) {
        printf("SMSLPI459 slpi.start already active stage=%d\n", gSlpi.stage);
        return;
    }
    gSlpi.starting = true;
    printf("SMSLPI459 slpi.start requested\n");
    thread_t t = THREAD_NULL;
    if (kernel_thread_start(slpiWorker, nullptr, &t) == KERN_SUCCESS) {
        thread_deallocate(t);
    } else {
        gSlpi.starting = false;
    }
}

extern "C" void in2020_slpi_auto_start(void) {
    gSlpi.autoBringup = true;
    if (gSlpi.running || gSlpi.starting) return;
    printf("SMSLPI459 AUTO_START queued\n");
    in2020_slpi_cdc_start();
}

extern "C" bool in2020_slpi_get_als_lux(uint32_t *outLuxMilli, uint32_t *outRaw1, uint32_t *outRaw2, uint32_t *outSeq) {
    const uint32_t seq = __atomic_load_n(&gSlpi.alsEvents, __ATOMIC_ACQUIRE);
    if (!seq) return false;
    if (outLuxMilli) *outLuxMilli = gSlpi.alsRawLuxMilli;
    if (outRaw1) *outRaw1 = gSlpi.alsRaw1;
    if (outRaw2) *outRaw2 = gSlpi.alsRaw2;
    if (outSeq) *outSeq = seq;
    return true;
}

extern "C" bool in2020_slpi_get_effective_als_mlux(uint32_t *outLuxMilli, bool *outOverridden, uint32_t *outSeq) {
    const int32_t ov = __atomic_load_n(&gAlsOverrideLux, __ATOMIC_ACQUIRE);
    const uint32_t seq = __atomic_load_n(&gSlpi.alsEvents, __ATOMIC_ACQUIRE);
    if (ov >= 0) {
        if (outLuxMilli) *outLuxMilli = uint32_t(ov) * 1000U;
        if (outOverridden) *outOverridden = true;
        if (outSeq) *outSeq = seq;
        return true;
    }
    if (!seq) return false;
    if (outLuxMilli) *outLuxMilli = gSlpi.alsRawLuxMilli;
    if (outOverridden) *outOverridden = false;
    if (outSeq) *outSeq = seq;
    return true;
}

extern "C" void in2020_als_set_override(int32_t lux) {
    __atomic_store_n(&gAlsOverrideLux, lux, __ATOMIC_RELEASE);
    printf("SMALS459 override=%d\n", lux);
    if (in2020_bl_als_kick) in2020_bl_als_kick();
}

extern "C" void in2020_als_set_auto(uint32_t en) {
    if (in2020_bl_als_set_auto) in2020_bl_als_set_auto(en);
    else printf("SMALS459 bl hook missing\n");
}

extern "C" void in2020_als_reset_anchor(void) {
    if (in2020_bl_als_reset_anchor) in2020_bl_als_reset_anchor();
}

extern "C" void in2020_als_cdc_status(void) {
    const int32_t ov = __atomic_load_n(&gAlsOverrideLux, __ATOMIC_ACQUIRE);
    const uint32_t seq = __atomic_load_n(&gSlpi.alsEvents, __ATOMIC_ACQUIRE);
    printf("SMALS459 ALS_SENSOR seq=%u live_m=%u ov=%d r1=0x%08x r2=0x%08x\n",
           seq, gSlpi.alsRawLuxMilli, ov, gSlpi.alsRaw1, gSlpi.alsRaw2);
    if (in2020_bl_als_status) in2020_bl_als_status();
}

extern "C" void in2020_slpi_cdc_probe(void) {
    __atomic_store_n(&gSlpi.probeReq, 1U, __ATOMIC_RELEASE);
    slpiWake(kEvKick);
    printf("SMSLPI459 slpi.probe queued stage=%d ssc=%u:%u\n", gSlpi.stage, gSlpi.sscNode, gSlpi.sscPort);
}

extern "C" void in2020_slpi_cdc_sweep(void) {
    __atomic_store_n(&gSlpi.sweepReq, 1U, __ATOMIC_RELEASE);
    slpiWake(kEvKick);
    printf("SMSLPI459 slpi.sweep queued stage=%d ssc=%u:%u\n", gSlpi.stage, gSlpi.sscNode, gSlpi.sscPort);
}

extern "C" void in2020_slpi_cdc_frpc(void) {
    __atomic_fetch_or(&gSlpi.frpcReq, 1U | 16U | 4U | 8U, __ATOMIC_RELEASE);
    slpiWake(kEvKick);
    printf("SMSLPI459 slpi.frpc queued stage=%d sreg=%u(0x%x) frpc=%u\n",
           gSlpi.stage, gSlpi.servregUp, gSlpi.servregState, gSlpi.fastrpcUp);
}

extern "C" void in2020_slpi_cdc_frpc_step(uint32_t mask) {
    __atomic_fetch_or(&gSlpi.frpcReq, mask, __ATOMIC_RELEASE);
    slpiWake(kEvKick);
    printf("SMSLPI459 slpi.frpc_step mask=0x%x queued\n", mask);
}

extern "C" void in2020_slpi_cdc_smmu(void) {
    slpiAuditSmmu("CDC");
}

extern "C" void in2020_slpi_cdc_status(void) {
    printf("SMSLPI459 STAT stage=%d err=%d slave=0x%x irq=%u glink=%u/%u/%u frpc=%u/%u sreg=%u qrtr=%u/%u(res=%u,d=%u,u=%u,b=%u,tref=%u) ssc=%u:%u ssc_rx=%u n2=%u/%u/%u/%u ro=%u/%uB rw=%u/rn=%u/%uB als=%u(%umlux) open=%d crash=\"%s\"\n",
           gSlpi.stage, gSlpi.err,
           gSlpi.slaveBits, gSlpi.ipccCount,
           gSlpi.glink.version_agreed ? 1U : 0U, gSlpi.glink.tx_messages, gSlpi.glink.rx_messages,
           gSlpi.fastrpcUp, gSlpi.fastrpcRxCnt,
           gSlpi.servregUp,
           gSlpi.qrtrRxCnt, gSlpi.qrtr.remote_count,
           gSlpi.qrtr.resumes_sent, gSlpi.qrtr.rx_data, gSlpi.qrtr.rx_unrouted, gSlpi.qrtr.rx_bad, gSlpi.qrtr.tx_refused,
           gSlpi.sscNode, gSlpi.sscPort, gSlpi.sscRxCnt,
           gSlpi.n2Calls, gSlpi.n2Ok, gSlpi.n2Err, gSlpi.n2Unk,
           gRoCount, gSlpi.n2RoReads, gSlpi.n2RwCreates, gSlpi.n2RwRenames, gSlpi.n2RwBytes,
           gSlpi.alsEvents, gSlpi.alsRawLuxMilli,
           gSlpi.n2OpenDone ? 1 : 0,
           gSlpi.crash);
}
