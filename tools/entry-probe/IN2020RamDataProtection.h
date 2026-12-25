// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <libkern/c++/OSIterator.h>
#include "kebab_block_crypto_impl.h"
extern "C" void in2020_protected_clear(void *, size_t);

static_assert(offsetof(IOStorageAttributes, adjustedOffset) == 16, "20H392 adjusted offset");
static_assert(offsetof(IOStorageAttributes, bufattr) == 24, "20H392 buffer attributes");
static uint64_t in2020_protected_ios;
static IN2020DataRamBlock *in2020_format_store;
static uint8_t in2020_format_nx_uuid[16];

#if defined(IN2020_FACTORY_DATA_CLASSES)
static const char in2020_factory_volume_name[] = "61706673-7575-6964-0040-766F6C756D01";
static const uint8_t in2020_factory_volume_uuid[16] = {
    0x61, 0x70, 0x66, 0x73, 0x75, 0x75, 0x69, 0x64,
    0x00, 0x40, 0x76, 0x6f, 0x6c, 0x75, 0x6d, 0x01,
};
static uint64_t in2020_class_d_ios[2];

extern "C" uint64_t
in2020_ramdata_class_d_ios(bool write)
{
    return __atomic_load_n(&in2020_class_d_ios[write], __ATOMIC_RELAXED);
}

/* Only called after the native handle was authenticated and the I/O completed. */
static void
in2020_ramdata_count_class_d(const IOStorageAttributes *attributes, bool write)
{
    const cpx_t cpx = attributes && attributes->bufattr ? bufattr_cpx(attributes->bufattr) : nullptr;
    if (!cpx || !cpx_is_sep_wrapped_key(cpx) || cpx_key_len(cpx) != 64) {
        return;
    }
    const auto *handle = static_cast<const uint8_t *>(cpx_key(cpx));
    uint32_t protection_class = 0;
    memcpy(&protection_class, handle + 4, sizeof(protection_class));
    if (!memcmp(handle, "HT01", 4) && protection_class == 4 &&
        !memcmp(handle + 8, in2020_factory_volume_uuid, sizeof(in2020_factory_volume_uuid))) {
        __atomic_fetch_add(&in2020_class_d_ios[write], 1, __ATOMIC_RELAXED);
    }
}
#endif

extern "C" uint64_t
in2020_ramdata_protected_ios(void)
{
    return __atomic_load_n(&in2020_protected_ios, __ATOMIC_RELAXED);
}

static IOReturn
in2020_ramdata_cpx_transfer(IOMemoryDescriptor *buffer, uint8_t *address, uint64_t bytes,
    const KebabBlockCrypto &crypto, uint8_t *scratch, uint64_t &done)
{
    const bool write = buffer->getDirection() == kIODirectionOut;
    for (; done < bytes; done += 4096) {
        const uint64_t unit = crypto.unit + (done >> 12);
        if (write) {
            if (buffer->readBytes(done, scratch, 4096) != 4096 ||
                kebab_xts128_crypt(crypto.key, unit, scratch, scratch, 4096, true)) {
                in2020_protected_clear(scratch, 4096);
                return kIOReturnIOError;
            }
            memcpy(address + done, scratch, 4096);
        } else {
            if (kebab_xts128_crypt(crypto.key, unit, address + done, scratch, 4096, false) ||
                buffer->writeBytes(done, scratch, 4096) != 4096) {
                in2020_protected_clear(scratch, 4096);
                return kIOReturnIOError;
            }
        }
    }
    in2020_protected_clear(scratch, 4096);
    __atomic_fetch_add(&in2020_protected_ios, 1, __ATOMIC_RELAXED);
    return kIOReturnSuccess;
}

static bool
in2020_ramdata_is_owned(IOService *media)
{
    OSSharedPtr<IORegistryEntry> entry(media, OSRetain);
    for (unsigned depth = 0; entry && depth < 16; ++depth) {
        if (entry.get() == in2020_format_store) {
            return true;
        }
        entry.reset(entry->copyParentEntry(gIOServicePlane), OSNoRetain);
    }
    return false;
}

static bool
in2020_ramdata_disk_identity(IOService *media, dev_t *device, char *name, size_t size)
{
    auto label = OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey));
    auto major_id = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
    auto minor_id = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
    if (!label || !major_id || !minor_id || major_id->unsigned64BitValue() > 255 ||
        minor_id->unsigned64BitValue() > 0xffffff || !label->getLength() || label->getLength() >= size ||
        media->isInactive() || media->getProperty("Writable") != kOSBooleanTrue) {
        return false;
    }
    const char *text = label->getCStringNoCopy();
    for (size_t i = 0; i < label->getLength(); ++i) {
        if (!((text[i] >= 'a' && text[i] <= 'z') || (text[i] >= '0' && text[i] <= '9'))) {
            return false;
        }
    }
    strlcpy(name, text, size);
    *device = makedev(major_id->unsigned32BitValue(), minor_id->unsigned32BitValue());
    return true;
}

static bool
in2020_ramdata_find_media(bool whole, dev_t *device, char *name, size_t size,
    const char *required_uuid = nullptr)
{
    OSSharedPtr<OSDictionary> match(IOService::serviceMatching(whole ? "IOMedia" : "AppleAPFSVolume"), OSNoRetain);
    if (!match || !in2020_format_store) {
        return false;
    }
    OSSharedPtr<OSIterator> it(IOService::getMatchingServices(match.get()), OSNoRetain);
    if (!it) {
        return false;
    }
    unsigned matching = 0;
    bool identified = false;
    bool uuid_matches = false;
    while (auto *media = OSDynamicCast(IOService, it->getNextObject())) {
        if (!in2020_ramdata_is_owned(media)) {
            continue;
        }
        if (whole) {
            auto length = OSDynamicCast(OSNumber, media->getProperty("Size"));
            auto *provider = media->getProvider();
            if (media->getProperty("Whole") != kOSBooleanTrue ||
                !provider || provider->getProvider() != in2020_format_store ||
                !length || length->unsigned64BitValue() != IN2020_DATA_SIZE) {
                continue;
            }
        } else {
            auto uuid = OSDynamicCast(OSString, media->getProperty("UUID"));
            if (!uuid || !strcasecmp(uuid->getCStringNoCopy(), IN2020_DATA_UUID)) {
                continue;
            }
            uuid_matches = !required_uuid || !strcasecmp(uuid->getCStringNoCopy(), required_uuid);
        }
        if (++matching != 1) {
            return false;
        }
        identified = in2020_ramdata_disk_identity(media, device, name, size);
    }
    return it->isValid() && matching == 1 && identified && (!required_uuid || uuid_matches);
}

extern "C" bool in2020_ramdata_select(dev_t *, char *, size_t);

extern "C" bool
in2020_ramdata_format_target(dev_t *device, char *name, size_t size, uint8_t container[16])
{
    dev_t seed;
    char seed_name[32];
    if (!in2020_ramdata_select(&seed, seed_name, sizeof(seed_name)) ||
        in2020_ramdata_find_media(false, device, name, size) ||
        !in2020_ramdata_find_media(true, device, name, size) || *device == seed) {
        return false;
    }
    memcpy(container, in2020_format_nx_uuid, 16);
    return true;
}

extern "C" bool
in2020_ramdata_new_volume(dev_t *device, char *name, size_t size)
{
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        if (in2020_ramdata_find_media(false, device, name, size)) {
            return true;
        }
        IOSleep(100);
    }
    return false;
}

#if defined(IN2020_FACTORY_DATA_CLASSES)
extern "C" bool
in2020_ramdata_factory_identity(dev_t mounted, uint8_t uuid[16])
{
    char name[32];
    dev_t device = NODEV;
    if (!in2020_ramdata_find_media(false, &device, name, sizeof(name), in2020_factory_volume_name) ||
        device != mounted) {
        return false;
    }
    memcpy(uuid, in2020_factory_volume_uuid, sizeof(in2020_factory_volume_uuid));
    return true;
}
#endif
