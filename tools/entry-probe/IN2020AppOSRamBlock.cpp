// SPDX-License-Identifier: BSD-2-Clause-Patent
// Read-only dense-media path based on UniXNU NativeRamBlock.
#include <IOKit/IOBSD.h>
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/crypto/sha2.h>
#include <machine/machine_routines.h>
#include <pexpert/arm64/boot.h>
#include <pexpert/pexpert.h>
#include <sys/param.h>
#include "IN2020AppOSIdentity.h"

extern "C" {
volatile uint32_t in2020_appos_ram_state;
volatile uint64_t in2020_appos_ram_reads;
volatile uint64_t in2020_appos_write_denied;
}

class IN2020AppOSRamBlock : public IOBlockStorageDevice {
    OSDeclareDefaultStructors(IN2020AppOSRamBlock)
    const uint8_t *data = nullptr;
    bool online = false;
public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override
    {
        __atomic_store_n(&online, false, __ATOMIC_RELEASE);
        IOBlockStorageDevice::stop(provider);
    }
    IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
    IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
    IOReturn doUnmap(IOBlockStorageDeviceExtent *, UInt32, UInt32) override { return kIOReturnNotWritable; }
    UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
    char *getVendorString() override { return const_cast<char *>("UniXNU"); }
    char *getProductString() override { return const_cast<char *>("IN2020 AppOS"); }
    char *getRevisionString() override { return const_cast<char *>("1.0"); }
    char *getAdditionalDeviceInfoString() override { return const_cast<char *>("Read-only boot RAM"); }
    IOReturn reportBlockSize(UInt64 *value) override { *value = 4096; return kIOReturnSuccess; }
    IOReturn reportMaxValidBlock(UInt64 *value) override
    {
        *value = IN2020_APPOS_SIZE / 4096 - 1;
        return kIOReturnSuccess;
    }
    IOReturn reportMediaState(bool *present, bool *changed) override
    {
        *present = __atomic_load_n(&online, __ATOMIC_ACQUIRE);
        if (changed != nullptr) {
            *changed = false;
        }
        return kIOReturnSuccess;
    }
    IOReturn reportEjectability(bool *value) override { *value = false; return kIOReturnSuccess; }
    IOReturn reportRemovability(bool *value) override { *value = false; return kIOReturnSuccess; }
    IOReturn reportWriteProtection(bool *value) override { *value = true; return kIOReturnSuccess; }
    IOReturn doSynchronizeCache() override { return kIOReturnSuccess; }
    IOReturn doSynchronize(UInt64, UInt64, IOOptionBits) override { return kIOReturnSuccess; }
    IOReturn getWriteCacheState(bool *value) override { *value = false; return kIOReturnSuccess; }
    IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *, UInt64, UInt64,
        IOStorageAttributes *, IOStorageCompletion *) override;
};
OSDefineMetaClassAndStructors(IN2020AppOSRamBlock, IOBlockStorageDevice)

bool
IN2020AppOSRamBlock::start(IOService *provider)
{
    uint32_t enabled = 0;
    if (!PE_parse_boot_argn("in2020-appos-probe", &enabled, sizeof(enabled)) || enabled != 1) {
        return false;
    }
    in2020_appos_ram_state = 1;
    OSSharedPtr<IORegistryEntry> map(IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane), OSNoRetain);
    auto range = map ? OSDynamicCast(OSData, map->getProperty("RAMDisk")) : nullptr;
    uint64_t bounds[2];
    if (!range || range->getLength() != sizeof(bounds) || map->getProperty("PackedRAMDisk")) {
        return false;
    }
    memcpy(bounds, range->getBytesNoCopy(), sizeof(bounds));
    const auto args = static_cast<const boot_args *>(PE_state.bootArgs);
    if (!args || bounds[1] != IN2020_APPOS_SIZE || bounds[0] % 4096 != 0 ||
        bounds[0] < args->physBase || bounds[0] >= args->topOfKernelData ||
        bounds[1] > args->topOfKernelData - bounds[0] ||
        args->topOfKernelData - args->physBase > args->memSize) {
        return false;
    }
    const uint64_t tree = reinterpret_cast<uintptr_t>(args->deviceTreeP);
    if (tree < args->virtBase || tree - args->virtBase >= bounds[0] - args->physBase ||
        args->deviceTreeLength > bounds[0] - args->physBase - (tree - args->virtBase) ||
        bounds[0] - args->physBase - (tree - args->virtBase) - args->deviceTreeLength >= 4096) {
        return false;
    }
    in2020_appos_ram_state = 2;
    auto input = reinterpret_cast<const uint8_t *>(ml_static_ptovirt(bounds[0]));
    if (!input) {
        return false;
    }
    uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256_CTX context;
    SHA256_Init(&context);
    SHA256_Update(&context, input, IN2020_APPOS_SIZE);
    SHA256_Final(digest, &context);
    if (memcmp(digest, in2020_expected_appos_sha256, sizeof(digest)) != 0 ||
        !IOBlockStorageDevice::start(provider)) {
        return false;
    }
    data = input;
    __atomic_store_n(&online, true, __ATOMIC_RELEASE);
    in2020_appos_ram_state = 3;
    IOLog("SMAPPOS111 verified RAM disk, bytes=%u readonly=1\n", IN2020_APPOS_SIZE);
    registerService();
    return true;
}

IOReturn
IN2020AppOSRamBlock::doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block,
    UInt64 count, IOStorageAttributes *, IOStorageCompletion *completion)
{
    if (!buffer || !completion || !completion->action) {
        return kIOReturnBadArgument;
    }
    if (buffer->getDirection() == kIODirectionOut) {
        __atomic_fetch_add(&in2020_appos_write_denied, 1, __ATOMIC_RELAXED);
        return kIOReturnNotWritable;
    }
    constexpr uint64_t capacity = IN2020_APPOS_SIZE / 4096;
    if (buffer->getDirection() != kIODirectionIn || !count || block >= capacity ||
        count > capacity - block || buffer->getLength() < count * 4096) {
        return kIOReturnBadArgument;
    }
    if (!__atomic_load_n(&online, __ATOMIC_ACQUIRE)) {
        return kIOReturnNotReady;
    }
    const uint64_t bytes = count * 4096;
    const uint64_t copied = buffer->writeBytes(0, data + block * 4096, bytes);
    __atomic_fetch_add(&in2020_appos_ram_reads, 1, __ATOMIC_RELAXED);
    completion->action(completion->target, completion->parameter,
        copied == bytes ? kIOReturnSuccess : kIOReturnIOError, copied);
    return kIOReturnSuccess;
}

extern "C" bool
in2020_appos_select(dev_t *device, char *name, size_t size)
{
    OSSharedPtr<OSDictionary> matching(IOService::serviceMatching("AppleAPFSVolume"), OSNoRetain);
    if (!matching) {
        return false;
    }
    OSSharedPtr<IOService> volume(IOService::waitForMatchingService(matching.get(), 10000000000ULL), OSNoRetain);
    if (!volume) {
        return false;
    }
    auto uuid = OSDynamicCast(OSString, volume->getProperty("UUID"));
    auto bsd = OSDynamicCast(OSString, volume->getProperty(kIOBSDNameKey));
    auto majorNumber = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMajorKey));
    auto minorNumber = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMinorKey));
    if (!uuid || strcasecmp(uuid->getCStringNoCopy(), IN2020_APPOS_UUID) != 0 ||
        volume->getProperty("Writable") != kOSBooleanFalse ||
        !bsd || !majorNumber || !minorNumber) {
        return false;
    }
    for (IOService *parent = volume->getProvider(); parent; parent = parent->getProvider()) {
        if (OSDynamicCast(IN2020AppOSRamBlock, parent)) {
            if (strlcpy(name, bsd->getCStringNoCopy(), size) >= size) {
                return false;
            }
            *device = makedev(majorNumber->unsigned32BitValue(), minorNumber->unsigned32BitValue());
            return true;
        }
    }
    return false;
}
