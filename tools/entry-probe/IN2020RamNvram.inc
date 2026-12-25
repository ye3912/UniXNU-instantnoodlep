/* SPDX-License-Identifier: MIT */
#include <IOKit/nvram/IONVRAMController.h>

class IN2020RamNvram : public IONVRAMController {
    OSDeclareDefaultStructors(IN2020RamNvram);

    uint8_t bank[8192];
    unsigned reads = 0;
    unsigned writes = 0;

public:
    static constexpr unsigned capacity = 8192;

    void seed(const uint8_t *image)
    {
        memcpy(bank, image, capacity);
    }

    unsigned readCount() const { return reads; }
    unsigned writeCount() const { return writes; }

    IOReturn select(uint32_t index) override
    {
        return index == 0 ? kIOReturnSuccess : kIOReturnBadArgument;
    }

    IOReturn eraseBank() override
    {
        // This memory bank is replaced by a single complete write.
        return kIOReturnUnsupported;
    }

    IOReturn read(IOByteCount offset, UInt8 *buffer, IOByteCount length) override
    {
        if (!buffer || offset > capacity || length > capacity - offset) {
            return kIOReturnBadArgument;
        }
        memcpy(buffer, bank + offset, length);
        ++reads;
        return kIOReturnSuccess;
    }

    IOReturn write(IOByteCount offset, UInt8 *buffer, IOByteCount length) override
    {
        if (!buffer || offset != 0 || length != capacity) {
            return kIOReturnBadArgument;
        }
        memcpy(bank, buffer, capacity);
        ++writes;
        return kIOReturnSuccess;
    }
};

OSDefineMetaClassAndStructors(IN2020RamNvram, IONVRAMController);

static bool
in2020_valid_nvram_bank(const uint8_t *bytes, size_t length, uint32_t *generation)
{
    if (!bytes || length != IN2020RamNvram::capacity ||
        validateNVRAMVersion(bytes, length, generation) != kNVRAMVersion1) {
        return false;
    }
    uint32_t checksum;
    memcpy(&checksum, bytes + offsetof(apple_nvram_header, adler), sizeof(checksum));
    return checksum == adler32_with_version(bytes, length, kNVRAMVersion1);
}

static bool
in2020_nvram_property_is(IORegistryEntry *entry, const char *name, uint32_t expected)
{
    OSSharedPtr<OSObject> value = entry->copyProperty(name);
    const OSData *data = OSDynamicCast(OSData, value.get());
    uint32_t word;
    if (!data || data->getLength() != sizeof(word)) {
        return false;
    }
    memcpy(&word, data->getBytesNoCopy(), sizeof(word));
    return word == expected;
}

extern "C" void
in2020_start_ram_nvram(void)
{
    OSSharedPtr<IORegistryEntry> chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    OSSharedPtr<IORegistryEntry> options = IORegistryEntry::fromPath("/options", gIODTPlane);
    IOPlatformExpert *platform = IOService::getPlatform();
    IOService *resources = IOService::getResourceService();
    if (!chosen || !options || !platform || !resources ||
        !OSDynamicCast(IOPlatformExpertDevice, platform->getProvider())) {
        IOLog("SMNVRAM144 STOP stage=platform\n");
        return;
    }
    if (OSDynamicCast(IODTNVRAM, options.get()) || resources->getProperty("IONVRAM")) {
        IOLog("SMNVRAM144 STOP stage=existing_service\n");
        return;
    }
    OSSharedPtr<OSObject> property = chosen->copyProperty("nvram-proxy-data");
    const OSData *data = OSDynamicCast(OSData, property.get());
    const uint8_t *bytes = data ? (const uint8_t *)data->getBytesNoCopy() : nullptr;
    uint32_t generation = 0;
    if (!in2020_nvram_property_is(chosen.get(), "nvram-bank-count", 1) ||
        !in2020_nvram_property_is(chosen.get(), "nvram-bank-size", IN2020RamNvram::capacity) ||
        !in2020_valid_nvram_bank(bytes, data ? data->getLength() : 0, &generation)) {
        IOLog("SMNVRAM144 STOP stage=proxy\n");
        return;
    }
    IOLog("SMNVRAM144 PROXY banks=1 bytes=8192 chrp=1 generation=%u\n", generation);

    OSSharedPtr<IN2020RamNvram> controller(new IN2020RamNvram, OSNoRetain);
    if (!controller || !controller->init()) {
        IOLog("SMNVRAM144 STOP stage=controller_init\n");
        return;
    }
    controller->seed(bytes);

    platform->publishNVRAM();
    options = IORegistryEntry::fromPath("/options", gIODTPlane);
    IODTNVRAM *native = OSDynamicCast(IODTNVRAM, options.get());
    if (!native || !controller->attach(native)) {
        IOLog("SMNVRAM144 STOP stage=native_attach\n");
        return;
    }

    native->registerNVRAMController(controller.get());
    if (controller->readCount() == 0) {
        controller->detach(native);
        IOLog("SMNVRAM144 STOP stage=native_read\n");
        return;
    }
    // The native format stores a borrowed pointer for the life of the bank.
    controller->retain();
    IOLog("SMNVRAM144 CONTROLLER native_reads=%u ram_only=1\n", controller->readCount());
    native->sync();
    IOLog("SMNVRAM144 SYNC native_writes=%u\n", controller->writeCount());
    platform->IOPlatformExpert::registerNVRAMController(controller.get());
    if (!resources->getProperty("IONVRAM")) {
        IOLog("SMNVRAM144 STOP stage=resource\n");
        return;
    }
    IOLog("SMNVRAM144 DONE native=1 resource=1 ram_only=1\n");
}
