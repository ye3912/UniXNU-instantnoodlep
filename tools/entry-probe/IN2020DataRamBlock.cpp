// SPDX-License-Identifier: BSD-2-Clause-Patent
// Dense RAM adapter based on the qualified IN2020 AppOS adapter and UniXNU NativeRamBlock.
#include <IOKit/IOBSD.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/crypto/sha2.h>
#include <machine/machine_routines.h>
#include <pexpert/arm64/boot.h>
#include <pexpert/pexpert.h>
#include <sys/param.h>
#include "IN2020DataIdentity.h"
#if defined(IN2020_PROTECTED_DATA)
extern "C" {
#include <sys/buf.h>
#include <sys/cprotect.h>
#include "kebab_file_keys.h"
}
#endif

class IN2020DataRamBlock : public IOBlockStorageDevice {
    OSDeclareDefaultStructors(IN2020DataRamBlock)
    uint8_t *data = nullptr;
    IOLock *gate = nullptr;
    bool online = false;
#if defined(IN2020_PROTECTED_DATA)
    uint8_t *bounce = nullptr;
#endif
public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    void free() override;
    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnUnsupported; }
    IOReturn doUnmap(IOBlockStorageDeviceExtent *, UInt32, UInt32) override { return kIOReturnUnsupported; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    char *getVendorString() override { return const_cast<char *>("UniXNU"); }
    char *getProductString() override { return const_cast<char *>("IN2020 Data"); }
    char *getRevisionString() override { return const_cast<char *>("1.0"); }
    char *getAdditionalDeviceInfoString() override { return const_cast<char *>("Volatile boot RAM"); }
    IOReturn reportBlockSize(UInt64 *v) override { *v = 4096; return kIOReturnSuccess; }
    IOReturn reportMaxValidBlock(UInt64 *v) override { *v = IN2020_DATA_SIZE / 4096 - 1; return kIOReturnSuccess; }
    IOReturn reportMediaState(bool *present, bool *changed) override
    {
        *present = __atomic_load_n(&online, __ATOMIC_ACQUIRE);
        if (changed) {
            *changed = false;
        }
        return kIOReturnSuccess;
    }
    IOReturn reportEjectability(bool *v) override { *v = false; return kIOReturnSuccess; }
    IOReturn reportRemovability(bool *v) override { *v = false; return kIOReturnSuccess; }
    IOReturn reportWriteProtection(bool *v) override { *v = false; return kIOReturnSuccess; }
    IOReturn doSynchronizeCache() override
    {
        IOLockLock(gate);
        bool ready = online;
        IOLockUnlock(gate);
        return ready ? kIOReturnSuccess : kIOReturnNotReady;
    }
    IOReturn doSynchronize(UInt64, UInt64, IOOptionBits) override { return doSynchronizeCache(); }
    IOReturn getWriteCacheState(bool *v) override { *v = false; return kIOReturnSuccess; }
    IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *, UInt64, UInt64,
        IOStorageAttributes *, IOStorageCompletion *) override;
#if defined(IN2020_PROTECTED_DATA)
    void copy_container_uuid(uint8_t bytes[16]) const { memcpy(bytes, data + 0x48, 16); }
#endif
};
OSDefineMetaClassAndStructors(IN2020DataRamBlock, IOBlockStorageDevice)

#if defined(IN2020_PROTECTED_DATA)
#include "IN2020RamDataProtection.h"
#endif

bool
IN2020DataRamBlock::start(IOService *provider)
{
    OSSharedPtr<IORegistryEntry> map(IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane), OSNoRetain);
    auto property = map ? OSDynamicCast(OSData, map->getProperty("RAMDisk")) : nullptr;
    uint64_t range[2];
    if (!property || property->getLength() != sizeof(range) || map->getProperty("PackedRAMDisk")) {
        return false;
    }
    memcpy(range, property->getBytesNoCopy(), sizeof(range));
    const auto args = static_cast<const boot_args *>(PE_state.bootArgs);
    if (!args || range[1] != IN2020_DATA_OFFSET + IN2020_DATA_SIZE ||
        range[0] % 4096 || range[0] < args->physBase || range[0] >= args->topOfKernelData ||
        range[1] > args->topOfKernelData - range[0] ||
        args->topOfKernelData - args->physBase > args->memSize) {
        return false;
    }
    auto input = reinterpret_cast<uint8_t *>(ml_static_ptovirt(range[0] + IN2020_DATA_OFFSET));
    if (!input) {
        return false;
    }
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, input, IN2020_DATA_SIZE);
    SHA256_Final(digest, &ctx);
    if (memcmp(digest, in2020_data_expected_sha256, sizeof(digest)) != 0) {
        return false;
    }
#if defined(IN2020_PROTECTED_DATA)
    if (memcmp(input + 32, "NXSB", 4)) {
        return false;
    }
    bounce = static_cast<uint8_t *>(IOMallocZero(4096));
    if (!bounce) {
        return false;
    }
#endif
    gate = IOLockAlloc();
    if (!gate || !IOBlockStorageDevice::start(provider)) {
        return false;
    }
    data = input;
    __atomic_store_n(&online, true, __ATOMIC_RELEASE);
    IOLog("SMDATA127 SEED bytes=%u uuid=%s\n", IN2020_DATA_SIZE, IN2020_DATA_UUID);
    registerService();
    return true;
}

void
IN2020DataRamBlock::stop(IOService *provider)
{
    IOLockLock(gate);
    __atomic_store_n(&online, false, __ATOMIC_RELEASE);
    IOLockUnlock(gate);
    IOBlockStorageDevice::stop(provider);
}

void
IN2020DataRamBlock::free()
{
#if defined(IN2020_PROTECTED_DATA)
    if (bounce) {
        in2020_protected_clear(bounce, 4096);
        IOFree(bounce, 4096);
    }
#endif
    if (gate) {
        IOLockFree(gate);
    }
    IOBlockStorageDevice::free();
}

IOReturn
IN2020DataRamBlock::doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block,
    UInt64 count, IOStorageAttributes *attributes, IOStorageCompletion *completion)
{
    constexpr uint64_t capacity = IN2020_DATA_SIZE / 4096;
    if (!buffer || !completion || !completion->action || !count || block >= capacity ||
        count > capacity - block || buffer->getLength() < count * 4096) {
        return kIOReturnBadArgument;
    }
    const auto direction = buffer->getDirection();
    if (direction != kIODirectionIn && direction != kIODirectionOut) {
        return kIOReturnBadArgument;
    }
    const uint64_t bytes = count * 4096;
#if defined(IN2020_PROTECTED_DATA)
    KebabBlockCrypto crypto;
    const IOReturn check = kebab_block_crypto_prepare(attributes, bytes, true, crypto);
    if (check != kIOReturnSuccess) {
        return check;
    }
#else
    (void)attributes;
#endif
    IOLockLock(gate);
    if (!online) {
        IOLockUnlock(gate);
        return kIOReturnNotReady;
    }
    uint8_t *address = data + block * 4096;
#if defined(IN2020_PROTECTED_DATA)
    if (crypto.active) {
        uint64_t completed = 0;
        IOReturn status = in2020_ramdata_cpx_transfer(buffer, address, bytes, crypto, bounce, completed);
#if defined(IN2020_FACTORY_DATA_CLASSES)
        if (status == kIOReturnSuccess && completed == bytes) {
            in2020_ramdata_count_class_d(attributes, direction == kIODirectionOut);
        }
#endif
        IOLockUnlock(gate);
        completion->action(completion->target, completion->parameter, status, completed);
        return kIOReturnSuccess;
    }
#endif
    const uint64_t copied = direction == kIODirectionIn ?
        buffer->writeBytes(0, address, bytes) : buffer->readBytes(0, address, bytes);
    IOLockUnlock(gate);
    completion->action(completion->target, completion->parameter,
        copied == bytes ? kIOReturnSuccess : kIOReturnIOError, copied);
    return kIOReturnSuccess;
}

extern "C" bool
in2020_ramdata_select(dev_t *device, char *name, size_t name_size)
{
    OSSharedPtr<OSDictionary> match(IOService::serviceMatching("AppleAPFSVolume"), OSNoRetain);
    OSSharedPtr<OSDictionary> properties(OSDictionary::withCapacity(1), OSNoRetain);
    OSSharedPtr<OSString> uuid(OSString::withCString(IN2020_DATA_UUID), OSNoRetain);
    if (!match || !properties || !uuid || !properties->setObject("UUID", uuid.get()) ||
        !match->setObject("IOPropertyMatch", properties.get())) {
        return false;
    }
    IOService *resources = IOService::getResourceService();
    OSSharedPtr<IN2020DataRamBlock> disk(new IN2020DataRamBlock, OSNoRetain);
    if (!resources || !disk || !disk->init(nullptr) || !disk->attach(resources)) {
        return false;
    }
    if (!disk->start(resources)) {
        disk->detach(resources);
        return false;
    }
    OSSharedPtr<IOService> volume(IOService::waitForMatchingService(match.get(), 30000000000ULL), OSNoRetain);
    if (!volume || volume->getProperty("Writable") != kOSBooleanTrue) {
        return false;
    }
    const auto id = OSDynamicCast(OSString, volume->getProperty("UUID"));
    const auto bsd = OSDynamicCast(OSString, volume->getProperty(kIOBSDNameKey));
    const auto major = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMajorKey));
    const auto minor = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMinorKey));
    if (!id || strcasecmp(id->getCStringNoCopy(), IN2020_DATA_UUID) || !bsd || !major || !minor) {
        return false;
    }
    IOService *provider = volume->getProvider();
    while (provider && provider != disk.get()) {
        provider = provider->getProvider();
    }
    if (!provider || strlcpy(name, bsd->getCStringNoCopy(), name_size) >= name_size) {
        return false;
    }
#if defined(IN2020_PROTECTED_DATA)
    disk->copy_container_uuid(in2020_format_nx_uuid);
    in2020_format_store = disk.get();
    in2020_format_store->retain();
#endif
    *device = makedev(major->unsigned32BitValue(), minor->unsigned32BitValue());
    return true;
}
