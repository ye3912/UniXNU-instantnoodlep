/* SPDX-License-Identifier: MIT */
#include <IOKit/IOService.h>
#include <libkern/c++/OSKext.h>
#include <mach/kmod.h>
#include <sys/errno.h>

extern "C" void in2020_software_aes_init(void) __asm__("__GLOBAL__sub_I_NativeAES.cpp");
extern "C" kmod_info_t g_kernel_kmod_info;

static const OSMetaClass *
in2020_aes_class(const char *name)
{
    const OSSymbol *key = OSSymbol::withCString(name);
    const OSMetaClass *meta = key ? OSMetaClass::getMetaClassWithName(key) : nullptr;
    OSSafeReleaseNULL(key);
    return meta;
}

extern "C" int
in2020_software_aes_prepare(void)
{
    const auto load = OSKext::loadKextWithIdentifier("com.apple.iokit.IOCryptoAcceleratorFamily",
        false, false, kOSKextExcludeNone, kOSKextExcludeAll, nullptr);
    if (load != kOSReturnSuccess) {
        IOLog("SMAES138 LOAD status=0x%x\n", load);
        return ENXIO;
    }

    const OSMetaClass *aes = in2020_aes_class("IOAESAccelerator");
    const OSMetaClass *crypto = in2020_aes_class("IOCryptoAccelerator");
    if (!aes || aes != &IOAESAccelerator::gMetaClass || aes->getClassSize() != sizeof(IOAESAccelerator) ||
        !crypto || crypto != aes->getSuperClass() || crypto->getClassSize() != sizeof(IOCryptoAccelerator) ||
        crypto->getSuperClass() != IOService::metaClass || in2020_aes_class("NativeAES")) {
        return ENOEXEC;
    }

    IOService *provider = IOService::getResourceService();
    if (!provider) {
        return ENXIO;
    }
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        return ENOMEM;
    }
    in2020_software_aes_init();
    if (OSMetaClass::postModLoad(handle)) {
        return ENOEXEC;
    }

    NativeAES *service = new NativeAES;
    if (!service) {
        return ENOMEM;
    }
    if (!service->init() || !service->attach(provider)) {
        service->release();
        return ENXIO;
    }
    if (!service->start(provider)) {
        service->detach(provider);
        service->release();
        return EIO;
    }
    // The provider and service plane hold their own references after attachment.
    service->release();
    IOLog("SMAES138 CBC KAT=%u interface=%u unsupported=%u registered=%u\n",
        native_aes_kat_status, native_aes_interface_status, native_aes_unsupported_key, native_aes_registered);
    return 0;
}
