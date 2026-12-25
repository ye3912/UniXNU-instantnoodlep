// SPDX-License-Identifier: BSD-2-Clause-Patent
// r236: 16 GiB direct-UFS persistent block device (IN2020BigDataBlock) backed by LUN 0
// [0x03564749, 0x039647cd), keeping IN2020DataRamBlock (1.5 GiB RAMDisk) unchanged as read-only
// OwnerData seed carrier for /ngpu/gpuaddon.bin and audit_efi compatibility.

#include <sys/errno.h>
#include <mach/mach_time.h>
#include <IOKit/IOMessage.h>
#include "PersistOverlay.h"
#include "IN2020PersistMetaR236.h"

extern "C" {
uint32_t in2020_ufs_store_mode(void);
uint32_t in2020_ufs_store_reset_requested(void);
uint32_t in2020_ufs_store_gpt_check(void);
int in2020_ufs_store_open(uint64_t blocks, uint64_t *firstLba);
int in2020_ufs_store_read(uint64_t relative, uint32_t blocks, void *dst);
int in2020_ufs_read_legacy_block(uint32_t lba, void *dst);
int in2020_ufs_store_write(uint64_t relative, uint32_t blocks, const void *src);
int in2020_ufs_store_sync(void);
}

namespace {

static const uint8_t kBigSeedTag[32] = {
    'I','N','2','0','2','0','B','I','G','D','A','T','A','1','6','G',
    'R','2','3','6','U','F','S','P','E','R','S','I','S','T','V','1'
};

struct In2020BigStoreOps {
    bool read(uint64_t block, uint32_t count, void *dst) {
        if (block >= IN2020_BIG_OVERLAY_BLKS || count > IN2020_BIG_OVERLAY_BLKS - block) {
            return false;
        }
        return in2020_ufs_store_read(block, count, dst) != 0;
    }
    bool write(uint64_t block, uint32_t count, const void *src) {
        if (block >= IN2020_BIG_OVERLAY_BLKS || count > IN2020_BIG_OVERLAY_BLKS - block) {
            return false;
        }
        return in2020_ufs_store_write(block, count, src) != 0;
    }
    bool sync() {
        return in2020_ufs_store_sync() != 0;
    }
};

static inline bool in2020_bit_get(const uint8_t *bits, uint64_t i) {
    return ((bits[i >> 3] >> (i & 7)) & 1U) != 0;
}

static inline void in2020_bit_set(uint8_t *bits, uint64_t i) {
    bits[i >> 3] |= uint8_t(1U << (i & 7));
}

static inline uint64_t in2020_persist_boot_ms(void) {
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000000ULL;
}

static void in2020_sha256_block(const uint8_t *buf, size_t len, uint8_t out[32]) {
    SHA256_CTX st;
    SHA256_Init(&st);
    SHA256_Update(&st, buf, len);
    SHA256_Final(out, &st);
}

} // namespace

class IN2020BigDataBlock;

namespace {

static IN2020BigDataBlock *in2020_big_owner;
static bool in2020_persist_active_flag;
static bool in2020_persist_resumed_flag;
static uint64_t in2020_persist_gen_val;
static uint64_t in2020_persist_present_val;
static uint64_t in2020_persist_utc_val;
static uint8_t in2020_persist_bank_sha[32];
static uint8_t in2020_persist_nonce_sha[32];
static bool in2020_persist_bank_sha_set;
static bool in2020_persist_nonce_sha_set;
static uint8_t in2020_persist_expected_container[16];

} // namespace

class IN2020BigDataBlock : public IOBlockStorageDevice {
    OSDeclareDefaultStructors(IN2020BigDataBlock)
    IOLock *gate = nullptr;
    uint8_t *overlayBits = nullptr;
    uint8_t *ioStage = nullptr;
    uint8_t *bounce = nullptr;
    uint64_t bitmapDirty[2] = {0, 0}; /* 128 dirty bits for 128 bitmap blocks */
    persist::Overlay overlay;
    bool online = false;
    bool persistResumed = false;
    bool writeThrough = false;
    bool persistBroken = false;
    bool mediaChangedPending = false;
    uint64_t persistReads = 0;
    uint64_t persistWrites = 0;
    static constexpr uint32_t kStagePages = 16U;

    bool flushDirtyBitmapsLocked() {
        for (uint64_t b = 0; b < IN2020_BIG_BITMAP_BLKS; ++b) {
            if ((bitmapDirty[b >> 6] & (1ULL << (b & 63U))) == 0ULL) continue;
            if (!in2020_ufs_store_write(1ULL + b, 1U, overlayBits + b * persist::kBlock)) {
                persistBroken = true;
                return false;
            }
            bitmapDirty[b >> 6] &= ~(1ULL << (b & 63U));
        }
        return true;
    }

public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnUnsupported; }
    IOReturn doUnmap(IOBlockStorageDeviceExtent *, UInt32, UInt32) override { return kIOReturnSuccess; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    char *getVendorString() override { return const_cast<char *>("UniXNU"); }
    char *getProductString() override { return const_cast<char *>("IN2020 BigData 16G"); }
    char *getRevisionString() override { return const_cast<char *>("2.0"); }
    char *getAdditionalDeviceInfoString() override { return const_cast<char *>("UFS Persistent 16GiB"); }
    IOReturn reportBlockSize(UInt64 *v) override { *v = 4096; return kIOReturnSuccess; }
    IOReturn reportMaxValidBlock(UInt64 *v) override { *v = IN2020_BIG_PAGES - 1ULL; return kIOReturnSuccess; }
    IOReturn reportMediaState(bool *present, bool *changed) override {
        *present = __atomic_load_n(&online, __ATOMIC_ACQUIRE);
        if (changed) {
            *changed = __atomic_exchange_n(&mediaChangedPending, false, __ATOMIC_ACQ_REL);
        }
        return kIOReturnSuccess;
    }
    IOReturn reportEjectability(bool *v) override { *v = false; return kIOReturnSuccess; }
    IOReturn reportRemovability(bool *v) override { *v = false; return kIOReturnSuccess; }
    IOReturn reportWriteProtection(bool *v) override { *v = false; return kIOReturnSuccess; }
    IOReturn getWriteCacheState(bool *v) override { *v = false; return kIOReturnSuccess; }
    IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }
    IOReturn doSynchronizeCache() override {
        IOLockLock(gate);
        const bool ready = online;
        const bool broken = persistBroken;
        bool ok = true;
        if (ready && !broken) {
            ok = flushDirtyBitmapsLocked();
        }
        IOLockUnlock(gate);
        if (!ready) return kIOReturnNotReady;
        if (broken || !ok) return kIOReturnIOError;
        if (!in2020_ufs_store_sync()) return kIOReturnIOError;
        return kIOReturnSuccess;
    }
    IOReturn doSynchronize(UInt64, UInt64, IOOptionBits) override { return doSynchronizeCache(); }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *, UInt64, UInt64,
        IOStorageAttributes *, IOStorageCompletion *) override;

    bool readBlock0Nxsb(uint8_t outUuid[16], uint64_t *outBlocks) {
        uint8_t blk[4096];
        IOLockLock(gate);
        const bool has0 = online && !persistBroken && overlay.has(0);
        const bool ok = has0 && in2020_ufs_store_read(persist::pageBlock(IN2020_BIG_PAGES, 0), 1U, blk);
        IOLockUnlock(gate);
        if (!ok || memcmp(blk + 32, "NXSB", 4) != 0) {
            return false;
        }
        if (outUuid) memcpy(outUuid, blk + 0x48, 16);
        if (outBlocks) {
            uint64_t n = 0;
            memcpy(&n, blk + 40, sizeof(n));
            *outBlocks = n;
        }
        return true;
    }

    void triggerMediaReprobe() {
        /* IOBlockStorageDriver::message(kIOMessageMediaStateHasChanged) takes IOMediaState
         * (0 = kIOMediaStateOffline, 1 = kIOMediaStateOnline) as argument. */
        messageClients(kIOMessageMediaStateHasChanged, reinterpret_cast<void *>(uintptr_t(0)));
        IOSleep(200);
        __atomic_store_n(&mediaChangedPending, true, __ATOMIC_RELEASE);
        messageClients(kIOMessageMediaStateHasChanged, reinterpret_cast<void *>(uintptr_t(1)));
    }

    int flushForCommit() {
        IOLockLock(gate);
        if (!online || persistBroken) {
            IOLockUnlock(gate);
            return EIO;
        }
        const uint64_t t0 = in2020_persist_boot_ms();
        const bool ok = flushDirtyBitmapsLocked();
        if (ok) {
            writeThrough = true;
            __atomic_store_n(&in2020_persist_present_val, overlay.present, __ATOMIC_RELEASE);
        }
        IOLockUnlock(gate);
        if (!ok || !in2020_ufs_store_sync()) {
            return EIO;
        }
        IOLog("SMPERSIST236 FLUSH_DONE pages=%llu elapsed_ms=%llu\n",
              (unsigned long long)in2020_persist_present_val,
              (unsigned long long)(in2020_persist_boot_ms() - t0));
        return 0;
    }
};

OSDefineMetaClassAndStructors(IN2020BigDataBlock, IOBlockStorageDevice)

bool
IN2020BigDataBlock::start(IOService *provider)
{
    if (in2020_ufs_store_mode() != 1U) {
        return false;
    }
    const uint64_t bb = persist::bitmapBlocks(IN2020_BIG_PAGES);
    const size_t bitmapBytes = size_t(bb * persist::kBlock);
    uint64_t firstLba = 0;
    if (!in2020_ufs_store_open(IN2020_BIG_TOTAL_BLKS, &firstLba)) {
        IOLog("SMPERSIST236 OPEN failed=store_open\n");
        return false;
    }

    gate = IOLockAlloc();
    overlayBits = static_cast<uint8_t *>(IOMallocZero(bitmapBytes));
    ioStage = static_cast<uint8_t *>(IOMallocZero(size_t(kStagePages) * 4096U));
    bounce = static_cast<uint8_t *>(IOMallocZero(4096U));
    uint8_t *blk0 = static_cast<uint8_t *>(IOMallocZero(4096U));
    uint8_t *metaBlk = static_cast<uint8_t *>(IOMallocZero(4096U));
    if (!gate || !overlayBits || !ioStage || !bounce || !blk0 || !metaBlk ||
        !IOBlockStorageDevice::start(provider)) {
        if (blk0) IOFree(blk0, 4096U);
        if (metaBlk) IOFree(metaBlk, 4096U);
        IOLog("SMPERSIST236 OPEN failed=nomem\n");
        return false;
    }

    if (!in2020_ufs_store_read(0, 1U, blk0) ||
        !in2020_ufs_store_read(IN2020_BIG_META_BLK, 1U, metaBlk)) {
        IOFree(blk0, 4096U);
        IOFree(metaBlk, 4096U);
        IOLog("SMPERSIST236 OPEN failed=read_header\n");
        return false;
    }

    const int foreign = in2020_persist_block0_is_foreign(blk0);
    if (foreign) {
        IOFree(blk0, 4096U);
        IOFree(metaBlk, 4096U);
        IOLog("SMPERSIST236 OPEN failed=foreign code=%d\n", foreign);
        return false;
    }

    const bool resetReq = in2020_ufs_store_reset_requested() != 0U;
    uint64_t hdrGen = 0;
    const int hdrStatus = persist::checkHeader(blk0, IN2020_BIG_PAGES, kBigSeedTag, &hdrGen);
    struct in2020_persist_meta meta = {};
    const int metaStatus = (hdrStatus == 0 && !resetReq)
        ? in2020_big_meta_decode(metaBlk, hdrGen, kBigSeedTag, &meta)
        : -1;

    In2020BigStoreOps ops;
    if (hdrStatus == 0 && metaStatus == 0 && !resetReq && meta.pages == IN2020_BIG_PAGES) {
        const persist::Open openRes = overlay.open(ops, IN2020_BIG_PAGES, kBigSeedTag, false, overlayBits, false);
        if (openRes != persist::Open::Resumed || !overlay.has(0)) {
            IOFree(blk0, 4096U);
            IOFree(metaBlk, 4096U);
            IOLog("SMPERSIST236 OPEN failed=overlay_resume res=%u has0=%u\n",
                  unsigned(openRes), overlay.has(0) ? 1U : 0U);
            return false;
        }
        uint8_t nxsb[4096];
        if (!in2020_ufs_store_read(persist::pageBlock(IN2020_BIG_PAGES, 0), 1U, nxsb) ||
            memcmp(nxsb + 32, "NXSB", 4) != 0 ||
            memcmp(nxsb + 0x48, meta.container_uuid, 16) != 0) {
            IOFree(blk0, 4096U);
            IOFree(metaBlk, 4096U);
            IOLog("SMPERSIST236 OPEN failed=nxsb_mismatch\n");
            return false;
        }
        persistResumed = true;
        writeThrough = true;
        in2020_persist_gen_val = overlay.generation;
        in2020_persist_present_val = overlay.present;
        in2020_persist_utc_val = meta.host_utc;
        memcpy(in2020_persist_expected_container, meta.container_uuid, 16);
        memcpy(in2020_persist_bank_sha, meta.bank_sha256, 32);
        memcpy(in2020_persist_nonce_sha, meta.nonce_sha256, 32);
        in2020_persist_bank_sha_set = true;
        in2020_persist_nonce_sha_set = true;
    } else {
        /* Fresh 16 GiB provisioning: zero META_BLK first so crashes stay uncommitted. */
        memset(metaBlk, 0, 4096U);
        if (!in2020_ufs_store_write(IN2020_BIG_META_BLK, 1U, metaBlk) ||
            !in2020_ufs_store_sync()) {
            IOFree(blk0, 4096U);
            IOFree(metaBlk, 4096U);
            IOLog("SMPERSIST236 OPEN failed=zero_meta\n");
            return false;
        }
        const persist::Open openRes = overlay.open(ops, IN2020_BIG_PAGES, kBigSeedTag, false, overlayBits, true);
        if (openRes != persist::Open::Fresh) {
            IOFree(blk0, 4096U);
            IOFree(metaBlk, 4096U);
            IOLog("SMPERSIST236 OPEN failed=overlay_fresh res=%u\n", unsigned(openRes));
            return false;
        }
        persistResumed = false;
        writeThrough = false;
        in2020_persist_gen_val = overlay.generation;
        in2020_persist_present_val = 0;

        /* Auto-migrate QSEE-sealed nonce + host_utc from legacy 1.5 GiB store (read-only!)
         * so the 16 GiB upgrade needs ZERO manual CDC nonce handshake. */
        uint8_t *legMeta = static_cast<uint8_t *>(IOMallocZero(4096U));
        uint8_t *legNonce = static_cast<uint8_t *>(IOMallocZero(4096U));
        if (legMeta && legNonce &&
            in2020_ufs_read_legacy_block(IN2020_LEGACY_META_LBA, legMeta) &&
            in2020_ufs_read_legacy_block(IN2020_LEGACY_NONCE_LBA, legNonce)) {
            if (memcmp(legMeta, IN2020_META_MAGIC, 8) == 0 &&
                in2020_meta_get32(legMeta + 8) == IN2020_META_VERSION) {
                const uint32_t crcStored = in2020_meta_get32(legMeta + 152);
                const uint32_t crcCalc = in2020_meta_crc32(legMeta, 152);
                const uint64_t legUtc = in2020_meta_get64(legMeta + 32);
                const uint8_t *legNonceSha = legMeta + 120;
                uint8_t actualNonceSha[32] = {0};
                in2020_sha256_block(legNonce, 4096U, actualNonceSha);
                if (crcStored == crcCalc &&
                    legUtc >= IN2020_META_UTC_MIN && legUtc <= IN2020_META_UTC_MAX &&
                    memcmp(actualNonceSha, legNonceSha, 32) == 0) {
                    if (in2020_ufs_store_write(IN2020_BIG_NONCE_BLK, 1U, legNonce) &&
                        in2020_ufs_store_sync()) {
                        in2020_persist_utc_val = legUtc;
                        memcpy(in2020_persist_nonce_sha, actualNonceSha, 32);
                        in2020_persist_nonce_sha_set = true;
                        IOLog("SMPERSIST236 MIGRATE_NONCE ok=1 utc=%llu dst_blk=%llu\n",
                              (unsigned long long)legUtc, (unsigned long long)IN2020_BIG_NONCE_BLK);
                    }
                }
            }
        }
        if (legMeta) { in2020_protected_clear(legMeta, 4096U); IOFree(legMeta, 4096U); }
        if (legNonce) { in2020_protected_clear(legNonce, 4096U); IOFree(legNonce, 4096U); }
    }

    IOFree(blk0, 4096U);
    IOFree(metaBlk, 4096U);

    const uint32_t gptAfter = in2020_ufs_store_gpt_check();
    if (gptAfter != 0U) {
        persistBroken = true;
        IOLog("SMPERSIST236 OPEN failed=gpt_after code=%u\n", gptAfter);
        return false;
    }

    in2020_big_owner = this;
    __atomic_store_n(&in2020_persist_resumed_flag, persistResumed, __ATOMIC_RELEASE);
    __atomic_store_n(&in2020_persist_active_flag, true, __ATOMIC_RELEASE);
    __atomic_store_n(&online, true, __ATOMIC_RELEASE);
    IOLog("SMPERSIST236 OPEN mode=%s gen=%llu pages=%llu present=%llu hdr=%d meta=%d reset=%u gpt=0/0 first=0x%llx\n",
          persistResumed ? "resumed" : "fresh",
          (unsigned long long)overlay.generation,
          (unsigned long long)IN2020_BIG_PAGES,
          (unsigned long long)overlay.present,
          hdrStatus, metaStatus, resetReq ? 1U : 0U,
          (unsigned long long)firstLba);
    registerService();
    return true;
}

void
IN2020BigDataBlock::stop(IOService *provider)
{
    IOLockLock(gate);
    __atomic_store_n(&online, false, __ATOMIC_RELEASE);
    IOLockUnlock(gate);
    IOBlockStorageDevice::stop(provider);
}

void
IN2020BigDataBlock::free()
{
    const size_t bbBytes = size_t(persist::bitmapBlocks(IN2020_BIG_PAGES) * persist::kBlock);
    if (overlayBits) { IOFree(overlayBits, bbBytes); overlayBits = nullptr; }
    if (ioStage) { in2020_protected_clear(ioStage, size_t(kStagePages) * 4096U); IOFree(ioStage, size_t(kStagePages) * 4096U); ioStage = nullptr; }
    if (bounce) { in2020_protected_clear(bounce, 4096U); IOFree(bounce, 4096U); bounce = nullptr; }
    if (gate) { IOLockFree(gate); gate = nullptr; }
    IOBlockStorageDevice::free();
}

IOReturn
IN2020BigDataBlock::doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block,
    UInt64 count, IOStorageAttributes *attributes, IOStorageCompletion *completion)
{
    if (!buffer || !completion || !completion->action || !count ||
        block >= IN2020_BIG_PAGES || count > IN2020_BIG_PAGES - block ||
        buffer->getLength() < count * 4096ULL) {
        return kIOReturnBadArgument;
    }
    const auto direction = buffer->getDirection();
    if (direction != kIODirectionIn && direction != kIODirectionOut) {
        return kIOReturnBadArgument;
    }
    const uint64_t bytes = count * 4096ULL;
    KebabBlockCrypto crypto;
    const IOReturn check = kebab_block_crypto_prepare(attributes, bytes, true, crypto);
    if (check != kIOReturnSuccess) {
        return check;
    }

    IOLockLock(gate);
    if (!online || persistBroken) {
        IOLockUnlock(gate);
        completion->action(completion->target, completion->parameter, kIOReturnIOError, 0);
        return kIOReturnSuccess;
    }

    IOReturn status = kIOReturnSuccess;
    uint64_t doneBlocks = 0;

    if (direction == kIODirectionIn) {
        while (doneBlocks < count) {
            const uint64_t b = block + doneBlocks;
            const bool present = overlay.has(b);
            uint32_t run = 1U;
            while (doneBlocks + run < count && run < kStagePages &&
                   overlay.has(b + run) == present) {
                ++run;
            }
            if (!present) {
                bzero(ioStage, size_t(run) * 4096U);
            } else {
                if (!in2020_ufs_store_read(persist::pageBlock(IN2020_BIG_PAGES, b), run, ioStage)) {
                    persistBroken = true;
                    status = kIOReturnIOError;
                    break;
                }
                persistReads += run;
            }
            if (crypto.active) {
                for (uint32_t k = 0; k < run; ++k) {
                    const uint64_t unit = crypto.unit + doneBlocks + k;
                    if (kebab_xts128_crypt(crypto.key, unit, ioStage + size_t(k) * 4096U, bounce, 4096U, false) ||
                        buffer->writeBytes((doneBlocks + k) * 4096ULL, bounce, 4096U) != 4096U) {
                        status = kIOReturnIOError;
                        break;
                    }
                }
                in2020_protected_clear(bounce, 4096U);
                if (status != kIOReturnSuccess) break;
            } else {
                const uint64_t runBytes = uint64_t(run) * 4096ULL;
                if (buffer->writeBytes(doneBlocks * 4096ULL, ioStage, runBytes) != runBytes) {
                    status = kIOReturnIOError;
                    break;
                }
            }
            doneBlocks += run;
        }
    } else {
        while (doneBlocks < count) {
            const uint64_t b = block + doneBlocks;
            const uint32_t run = (count - doneBlocks > kStagePages) ? kStagePages : uint32_t(count - doneBlocks);
            if (crypto.active) {
                for (uint32_t k = 0; k < run; ++k) {
                    const uint64_t unit = crypto.unit + doneBlocks + k;
                    if (buffer->readBytes((doneBlocks + k) * 4096ULL, bounce, 4096U) != 4096U ||
                        kebab_xts128_crypt(crypto.key, unit, bounce, ioStage + size_t(k) * 4096U, 4096U, true)) {
                        status = kIOReturnIOError;
                        break;
                    }
                }
                in2020_protected_clear(bounce, 4096U);
                if (status != kIOReturnSuccess) break;
            } else {
                const uint64_t runBytes = uint64_t(run) * 4096ULL;
                if (buffer->readBytes(doneBlocks * 4096ULL, ioStage, runBytes) != runBytes) {
                    status = kIOReturnIOError;
                    break;
                }
            }
            if (!in2020_ufs_store_write(persist::pageBlock(IN2020_BIG_PAGES, b), run, ioStage)) {
                persistBroken = true;
                status = kIOReturnIOError;
                break;
            }
            bool anyNewBit = false;
            for (uint32_t k = 0; k < run; ++k) {
                const uint64_t p = b + k;
                if (!overlay.has(p)) {
                    in2020_bit_set(overlayBits, p);
                    ++overlay.present;
                    const uint64_t bbIdx = p >> 15; /* p / 32768 */
                    bitmapDirty[bbIdx >> 6] |= (1ULL << (bbIdx & 63U));
                    anyNewBit = true;
                }
            }
            if (anyNewBit && writeThrough) {
                if (!flushDirtyBitmapsLocked()) {
                    status = kIOReturnIOError;
                    break;
                }
            }
            persistWrites += run;
            doneBlocks += run;
        }
        if (status == kIOReturnSuccess) {
            __atomic_store_n(&in2020_persist_present_val, overlay.present, __ATOMIC_RELEASE);
        }
    }

    if (crypto.active && status == kIOReturnSuccess && doneBlocks == count) {
        __atomic_fetch_add(&in2020_protected_ios, 1, __ATOMIC_RELAXED);
        in2020_ramdata_count_class_d(attributes, direction == kIODirectionOut);
    }
    IOLockUnlock(gate);
    completion->action(completion->target, completion->parameter, status,
                       status == kIOReturnSuccess ? bytes : 0);
    return kIOReturnSuccess;
}

extern "C" bool in2020_persist_is_active(void) {
    return __atomic_load_n(&in2020_persist_active_flag, __ATOMIC_ACQUIRE);
}

extern "C" bool in2020_persist_is_resumed(void) {
    return __atomic_load_n(&in2020_persist_resumed_flag, __ATOMIC_ACQUIRE);
}

extern "C" uint64_t in2020_persist_generation(void) {
    return __atomic_load_n(&in2020_persist_gen_val, __ATOMIC_ACQUIRE);
}

extern "C" uint64_t in2020_persist_present_pages(void) {
    return __atomic_load_n(&in2020_persist_present_val, __ATOMIC_ACQUIRE);
}

extern "C" uint64_t in2020_persist_host_utc(void) {
    return __atomic_load_n(&in2020_persist_utc_val, __ATOMIC_ACQUIRE);
}

extern "C" bool in2020_persist_get_expected_bank_sha(uint8_t out[32]) {
    if (!out || !in2020_persist_is_resumed() || !in2020_persist_bank_sha_set) return false;
    memcpy(out, in2020_persist_bank_sha, 32);
    return true;
}

extern "C" bool in2020_persist_get_expected_nonce_sha(uint8_t out[32]) {
    if (!out || !in2020_persist_nonce_sha_set) return false;
    memcpy(out, in2020_persist_nonce_sha, 32);
    return true;
}

extern "C" void in2020_persist_record_nonce_sha(const uint8_t sha[32], uint64_t host_utc) {
    if (!sha) return;
    memcpy(in2020_persist_nonce_sha, sha, 32);
    in2020_persist_nonce_sha_set = true;
    in2020_persist_utc_val = host_utc;
}

extern "C" void in2020_persist_record_bank_sha(const uint8_t sha[32]) {
    if (!sha) return;
    memcpy(in2020_persist_bank_sha, sha, 32);
    in2020_persist_bank_sha_set = true;
}

extern "C" bool in2020_bigdata_start_and_bind(void) {
    if (in2020_ufs_store_mode() != 1U) {
        return false;
    }
    if (in2020_big_owner) {
        return true;
    }
    IOService *resources = IOService::getResourceService();
    OSSharedPtr<IN2020BigDataBlock> disk(new IN2020BigDataBlock, OSNoRetain);
    if (!resources || !disk || !disk->init(nullptr) || !disk->attach(resources)) {
        return false;
    }
    if (!disk->start(resources)) {
        disk->detach(resources);
        return false;
    }
    /* Switch in2020_format_store to the 16 GiB UFS disk while IN2020DataRamBlock remains
     * alive as the OwnerData seed carrier (in2020_seed_bsd_name). */
    if (in2020_format_store) {
        in2020_format_store->release();
    }
    in2020_format_store = disk.get();
    in2020_format_store->retain();
    return true;
}

extern "C" bool in2020_bigdata_read_container_uuid(uint8_t outUuid[16], uint64_t *outBlocks) {
    if (!in2020_big_owner) return false;
    return in2020_big_owner->readBlock0Nxsb(outUuid, outBlocks);
}

extern "C" bool in2020_bigdata_wait_container_and_target(dev_t *device, char *name, size_t size) {
    if (!in2020_big_owner) return false;
    auto hasContainer = [&]() -> bool {
        OSSharedPtr<OSDictionary> match(IOService::serviceMatching("AppleAPFSContainer"), OSNoRetain);
        if (!match) return false;
        OSSharedPtr<OSIterator> it(IOService::getMatchingServices(match.get()), OSNoRetain);
        if (!it) return false;
        while (auto *svc = OSDynamicCast(IOService, it->getNextObject())) {
            if (!svc->isInactive() && in2020_ramdata_is_owned(svc)) {
                return true;
            }
        }
        return false;
    };

    bool found = false;
    for (unsigned i = 0; i < 12; ++i) {
        if (hasContainer()) { found = true; break; }
        IOSleep(100);
    }
    if (!found) {
        IOLog("SMPERSIST236 REPROBE triggering IOBlockStorageDriver media-changed for AppleAPFSContainer\n");
        in2020_big_owner->triggerMediaReprobe();
        for (unsigned i = 0; i < 80; ++i) {
            if (hasContainer()) { found = true; break; }
            IOSleep(100);
        }
    }
    if (!found) {
        IOLog("SMPERSIST236 REPROBE failed=no_container\n");
        return false;
    }
    for (unsigned i = 0; i < 50; ++i) {
        if (in2020_ramdata_find_media(true, device, name, size)) {
            IOLog("SMPERSIST236 CONTAINER_READY dev=0x%x name=%s\n", (unsigned)*device, name);
            return true;
        }
        IOSleep(100);
    }
    return false;
}

extern "C" int in2020_persist_commit(const uint8_t container_uuid[16]) {
    if (!in2020_persist_is_active()) {
        return 0;
    }
    if (in2020_persist_is_resumed()) {
        return 0;
    }
    if (!container_uuid || !in2020_big_owner ||
        !in2020_persist_bank_sha_set || !in2020_persist_nonce_sha_set ||
        in2020_persist_utc_val < IN2020_META_UTC_MIN ||
        in2020_persist_utc_val > IN2020_META_UTC_MAX) {
        IOLog("SMPERSIST236 COMMIT failed=prereq bank=%u nonce=%u utc=%llu\n",
              in2020_persist_bank_sha_set ? 1U : 0U,
              in2020_persist_nonce_sha_set ? 1U : 0U,
              (unsigned long long)in2020_persist_utc_val);
        return EAUTH;
    }
    int err = in2020_big_owner->flushForCommit();
    if (err) {
        IOLog("SMPERSIST236 COMMIT failed=flush errno=%d\n", err);
        return err;
    }
    const uint32_t gpt = in2020_ufs_store_gpt_check();
    if (gpt != 0U) {
        IOLog("SMPERSIST236 COMMIT failed=gpt code=%u\n", gpt);
        return EIO;
    }

    uint8_t *metaBlk = static_cast<uint8_t *>(IOMallocZero(4096U));
    if (!metaBlk) return ENOMEM;
    struct in2020_persist_meta meta = {};
    meta.version = IN2020_META_VERSION;
    meta.flags = IN2020_META_FLAG_COMMITTED;
    meta.generation = in2020_persist_generation();
    meta.pages = IN2020_BIG_PAGES;
    meta.host_utc = in2020_persist_utc_val;
    memcpy(meta.container_uuid, container_uuid, 16);
    memcpy(meta.seed_sha256, kBigSeedTag, 32);
    memcpy(meta.bank_sha256, in2020_persist_bank_sha, 32);
    memcpy(meta.nonce_sha256, in2020_persist_nonce_sha, 32);
    in2020_persist_meta_encode(metaBlk, &meta);

    struct in2020_persist_meta check = {};
    if (in2020_big_meta_decode(metaBlk, meta.generation, kBigSeedTag, &check) != 0) {
        IOFree(metaBlk, 4096U);
        IOLog("SMPERSIST236 COMMIT failed=selfcheck\n");
        return EAUTH;
    }
    const bool wrote = in2020_ufs_store_write(IN2020_BIG_META_BLK, 1U, metaBlk) &&
                       in2020_ufs_store_sync();
    IOFree(metaBlk, 4096U);
    if (!wrote) {
        IOLog("SMPERSIST236 COMMIT failed=write_meta\n");
        return EIO;
    }
    IOLog("SMPERSIST236 COMMIT errno=0 gen=%llu pages=%llu present=%llu gpt=0 boot_ms=%llu\n",
          (unsigned long long)meta.generation,
          (unsigned long long)IN2020_BIG_PAGES,
          (unsigned long long)in2020_persist_present_pages(),
          (unsigned long long)in2020_persist_boot_ms());
    return 0;
}
