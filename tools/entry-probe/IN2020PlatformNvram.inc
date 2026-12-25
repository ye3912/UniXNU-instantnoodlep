/* SPDX-License-Identifier: MIT */
extern "C" IODTNVRAM *
in2020_platform_nvram(IOPlatformExpert *platform)
{
    IOService *provider = platform ? platform->getProvider() : nullptr;
    if (!provider || !gIOOptionsEntry || gIOOptionsEntry->getProvider() != provider) {
        return nullptr;
    }
    // Created by IOPlatformExpertDevice::configureDefaults and held for boot.
    return gIOOptionsEntry;
}
