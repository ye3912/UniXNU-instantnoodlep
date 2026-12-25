// SPDX-License-Identifier: MIT
// Retry an existing IOBSD resource's match after IOPlatformExpert attaches it.
#include <libkern/c++/OSKext.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSString.h>

extern "C" uint32_t in2020_apfs_load_complete;
extern "C" void in2020_apfs_observe_vfs(void);

static bool
in2020_apfs_resources_matched(void *, void *, IOService *, IONotifier *)
{
    in2020_apfs_observe_vfs();
    return true;
}

extern "C" OSReturn
in2020_apfs_load_personality(void)
{
    constexpr const char *identifier = "com.apple.filesystems.apfs";
    OSSharedPtr<OSArray> names(OSArray::withCapacity(1), OSNoRetain);
    OSSharedPtr<OSString> name(OSString::withCString(identifier), OSNoRetain);
    if (!names || !name || !names->setObject(name.get())) {
        return kOSKextReturnNoMemory;
    }
    uint32_t appos = 0;
    if (PE_parse_boot_argn("in2020-appos-probe", &appos, sizeof(appos)) && appos == 1) {
        const OSReturn compression = OSKext::loadKextWithIdentifier(
            "com.apple.AppleFSCompression.AppleFSCompressionTypeZlib", false, false,
            kOSKextExcludeNone, kOSKextExcludeAll, nullptr);
        if (compression != kOSReturnSuccess) {
            return compression;
        }
        // Whole RAM disks require the donor container and BSD client chain.
        const char *required[] = {"AppleAPFSContainerSchemeWholeDisk", "AppleAPFSContainer",
                                  "AppleAPFSMediaBSDClient", "AppleAPFSVolumeBSDClient"};
        for (const char *personality : required) {
            OSSharedPtr<OSString> item(OSString::withCString(personality), OSNoRetain);
            if (!item || !names->setObject(item.get())) {
                return kOSKextReturnNoMemory;
            }
        }
    }
    return OSKext::loadKextWithIdentifier(identifier, false, false,
        kOSKextExcludeNone, kOSKextExcludeNone, names.get());
}

extern "C" void
in2020_apfs_match_resources(void)
{
    if (__atomic_load_n(&in2020_apfs_load_complete, __ATOMIC_ACQUIRE) == 0) {
        return;
    }
    IOService *resources = IOService::getResourceService();
    if (resources == nullptr || resources->getProperty("IOBSD") == nullptr ||
        !resources->inPlane(gIOServicePlane)) {
        return;
    }

    static uint32_t matched;
    if (__atomic_exchange_n(&matched, 1, __ATOMIC_ACQ_REL) != 0) {
        return;
    }
    // A queued IOResources job can outlive registerService(), even when
    // requested synchronously. Observe after the IOBSD match delivers.
    OSSharedPtr<OSDictionary> matching(IOService::serviceMatching("IOResources"), OSNoRetain);
    if (!matching || !matching->setObject(gIOResourceMatchedKey, gIOBSDKey) ||
        !IOService::addMatchingNotification(gIOMatchedNotification, matching.get(),
            in2020_apfs_resources_matched, nullptr, nullptr)) {
        IOLog("SMAPFS106 could not observe the IOBSD match\n");
    }
    resources->registerService();
}
