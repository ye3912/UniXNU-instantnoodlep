/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Read-only bring-up consumer of the existing IN2020 window reader. */
#include <IOKit/IOBSD.h>
#include <IOKit/storage/IOBlockStorageDriver.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/crypto/sha2.h>
#include "RootContainer.h"
#include "RootWindowIo.h"
#include "IN2020UserdataIdentity.h"

volatile uint32_t in2020_userdata_publish_stage;
static Probe65Context *in2020_userdata_context;

class IN2020UserdataBlock : public Sm8250UfsBlock {
    OSDeclareDefaultStructors(IN2020UserdataBlock)
    Probe65Context *owner = nullptr;
    SmUfsRoot::Layout layout;
    SmUfsRoot::Window window;
public:
    bool configureWindow(Probe65Context *context, const SmUfsRoot::Layout &l,
                         const SmUfsRoot::Window &w) {
        if (!context || !l.valid || !w.size || w.size % 512 || w.flags != 1 ||
            w.blockBytes != 512 || !Sm8250UfsBlock::configure(context)) return false;
        owner = context; layout = l; window = w;
        return setProperty(kIOMaximumBlockCountReadKey, 128ULL, 64) &&
               setProperty(kIOMaximumByteCountReadKey, 65536ULL, 64);
    }
    IOReturn reportBlockSize(UInt64 *value) override {
        if (!value) return kIOReturnBadArgument; *value = 512; return kIOReturnSuccess;
    }
    IOReturn reportMaxValidBlock(UInt64 *value) override {
        if (!value || !owner || !window.size) return kIOReturnBadArgument;
        *value = window.size / 512 - 1; return kIOReturnSuccess;
    }
    char *getProductString() override { return const_cast<char *>("IN2020 20H392 readonly window"); }
    char *getAdditionalDeviceInfoString() override { return window.name; }
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *descriptor, UInt64 block, UInt64 count,
        IOStorageAttributes *attributes, IOStorageCompletion *completion) override {
        if (!owner) return kIOReturnNotReady;
        Probe65Buffer buffer{descriptor}; Probe65Completion callback{completion};
        SmUfsBlockRead::Request request{block, count};
        if (attributes) request.attributes = {attributes->options, attributes->reserved0024,
                                             attributes->reserved0032, attributes->reserved0064};
        return probe65Return(SmUfsRootWindowIo::execute(*owner, buffer, layout, window, request, callback));
    }
};
OSDefineMetaClassAndStructors(IN2020UserdataBlock, Sm8250UfsBlock)

class IN2020UserdataDriver : public IOBlockStorageDriver {
    OSDeclareDefaultStructors(IN2020UserdataDriver)
};
OSDefineMetaClassAndStructors(IN2020UserdataDriver, IOBlockStorageDriver)

static bool in2020_userdata_digest(const uint8_t *data, uint64_t bytes, uint8_t out[32]) {
    SHA256_CTX hash; SHA256_Init(&hash); SHA256_Update(&hash, data, size_t(bytes));
    SHA256_Final(out, &hash); return true;
}

static bool in2020_userdata_publish(IOService *controller, Probe65Context &context,
                                    uint64_t first, uint64_t last)
{
    in2020_userdata_publish_stage = 1;
    if (first != IN2020_USER_FIRST || last != IN2020_USER_LAST) return false;
    uint8_t *manifest = context.allocate(4096);
    if (!manifest) return false;
    context.lock();
    context.accept(1); context.begin();
    const auto status = context.read(uint32_t(first), manifest);
    if (status != SmUfsBlockRead::Error::Success) context.close();
    context.unlock(); context.completed(); context.retired();
    if (status != SmUfsBlockRead::Error::Success) { context.free(manifest, 4096); return false; }
    uint8_t digest[32];
    in2020_userdata_digest(manifest, 4096, digest);
    const auto layout = SmUfsRoot::parse(manifest, (last - first + 1) * 4096,
                                       first, last, in2020_userdata_digest);
    context.free(manifest, 4096);
    if (status != SmUfsBlockRead::Error::Success || !layout.valid ||
        layout.imageBytes != IN2020_USER_IMAGE_BYTES || layout.count != 2 ||
        memcmp(digest, in2020_userdata_manifest_sha256, 32)) return false;
    in2020_userdata_publish_stage = 2;
    /* Pin the host-qualified complete-window identities, not only names. */
    for (unsigned index = 0; index < 2; ++index) {
        const auto *window = SmUfsRoot::find(layout, in2020_userdata_windows[index].name);
        const auto &expected = in2020_userdata_windows[index];
        if (!window || window->offset != expected.offset || window->size != expected.size ||
            memcmp(window->digest, expected.digest, 32)) return false;
    }
    static IN2020UserdataBlock *devices[2];
    static IOBlockStorageDriver *drivers[2];
    in2020_userdata_context = &context;
    /* SystemOS first, OS last, following the established IN2020 root recipe. */
    const char *names[] = {"SystemOS", "OS"};
    for (unsigned index = 0; index < 2; ++index) {
        const auto *window = SmUfsRoot::find(layout, names[index]);
        devices[index] = new IN2020UserdataBlock;
        drivers[index] = new IN2020UserdataDriver;
        if (!devices[index] || !drivers[index] || !devices[index]->init(nullptr) ||
            !drivers[index]->init(nullptr) || !devices[index]->configureWindow(&context, layout, *window) ||
            !devices[index]->attach(controller) || !drivers[index]->attach(devices[index]) ||
            !drivers[index]->start(devices[index])) return false;
        in2020_userdata_publish_stage = 3 + index;
        kprintf("SMROOT112 window=%s offset=%llu bytes=%llu readonly=1\n", window->name,
                (unsigned long long)window->offset, (unsigned long long)window->size);
    }
    in2020_userdata_publish_stage = 5;
    return true;
}

extern "C" bool
in2020_userdata_select(const char *expected_uuid, dev_t *device, char *name, size_t size)
{
    OSSharedPtr<OSDictionary> matching(IOService::serviceMatching("AppleAPFSVolume"), OSNoRetain);
    OSSharedPtr<OSDictionary> properties(OSDictionary::withCapacity(1), OSNoRetain);
    OSSharedPtr<OSString> uuid(OSString::withCString(expected_uuid), OSNoRetain);
    if (!matching || !properties || !uuid || !properties->setObject("UUID", uuid.get()) ||
        !matching->setObject("IOPropertyMatch", properties.get())) return false;
    OSSharedPtr<IOService> volume(IOService::waitForMatchingService(matching.get(), 30000000000ULL), OSNoRetain);
    if (!volume || volume->getProperty("Writable") != kOSBooleanFalse) return false;
    auto id = OSDynamicCast(OSString, volume->getProperty("UUID"));
    auto bsd = OSDynamicCast(OSString, volume->getProperty(kIOBSDNameKey));
    auto major = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMajorKey));
    auto minor = OSDynamicCast(OSNumber, volume->getProperty(kIOBSDMinorKey));
    if (!id || strcasecmp(id->getCStringNoCopy(), expected_uuid) || !bsd || !major || !minor) return false;
    for (IOService *parent = volume->getProvider(); parent; parent = parent->getProvider()) {
        if (OSDynamicCast(IN2020UserdataBlock, parent)) {
            if (strlcpy(name, bsd->getCStringNoCopy(), size) >= size) return false;
            *device = makedev(major->unsigned32BitValue(), minor->unsigned32BitValue());
            return true;
        }
    }
    return false;
}
