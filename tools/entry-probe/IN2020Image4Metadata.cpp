/* SPDX-License-Identifier: MIT */
#include <IOKit/IOLib.h>
#include <IOKit/IONVRAM.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOService.h>

static unsigned
propertyWord(IORegistryEntry *entry, const char *name)
{
    OSObject *property = entry->copyProperty(name);
    const OSData *data = OSDynamicCast(OSData, property);
    unsigned result = 0;
    if (data && data->getLength() == sizeof(result)) {
        memcpy(&result, data->getBytesNoCopy(), sizeof(result));
    }
    OSSafeReleaseNULL(property);
    return result;
}

extern "C" void
in2020_image4_metadata(void)
{
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    IORegistryEntry *options = IORegistryEntry::fromPath("/options", gIODTPlane);
    IOService *resources = IOService::getResourceService();
    OSObject *resource = resources ? resources->copyProperty("IONVRAM") : nullptr;
    OSObject *proxy = chosen ? chosen->copyProperty("nvram-proxy-data") : nullptr;
    const OSData *data = OSDynamicCast(OSData, proxy);
    const unsigned banks = chosen ? propertyWord(chosen, "nvram-bank-count") : 0;
    const unsigned bankBytes = chosen ? propertyWord(chosen, "nvram-bank-size") : 0;
    IOLog("SMIMG4_143 NVRAM options=%d native=%d resource=%d banks=%u bank_bytes=%u proxy_bytes=%u\n",
        options != nullptr, OSDynamicCast(IODTNVRAM, options) != nullptr, resource != nullptr,
        banks, bankBytes, data ? data->getLength() : 0);
    OSSafeReleaseNULL(proxy);
    OSSafeReleaseNULL(resource);
    OSSafeReleaseNULL(options);
    OSSafeReleaseNULL(chosen);
}
