// SPDX-License-Identifier: BSD-2-Clause-Patent
// Adapted from GF's 20H392 development PMGR nub compatibility path.
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSMetaClass.h>

extern "C" volatile uint32_t in2020_pmgr_probe_result;
volatile uint32_t in2020_pmgr_probe_result = 0;
static IOService *in2020_pmgr_probe_nub;

static void
in2020PublishPmgrProbe(IOService *platform)
{
    uint32_t enabled = 0;
    if (!PE_parse_boot_argn("in2020-pmgr-probe", &enabled, sizeof(enabled)) ||
        enabled != 1 || in2020_pmgr_probe_result != 0) {
        return;
    }

    in2020_pmgr_probe_result = 1;
    const OSReturn load = OSKextLoadKextWithIdentifier("com.apple.driver.ApplePMGR");
    if (load != kOSReturnSuccess) {
        IOLog("SMPMGR102 donor load failed %#x\n", load);
        return;
    }

    OSObject *object = OSMetaClass::allocClassWithName("ApplePMGRNub");
    IOService *nub = OSDynamicCast(IOService, object);
    if (nub == nullptr) {
        OSSafeReleaseNULL(object);
        IOLog("SMPMGR102 donor class unavailable\n");
        return;
    }

    // This field is part of the pinned 20H392 donor ABI. Never write it.
    static_assert(sizeof(IOService) <= 0x88, "Unexpected IOService base size");
    const auto donorProvider = reinterpret_cast<void *const *>(reinterpret_cast<uintptr_t>(nub) + 0x88);
    if (nub->getMetaClass()->getClassSize() != 0x740 || !nub->init() || *donorProvider != nullptr) {
        nub->release();
        IOLog("SMPMGR102 donor ABI or init mismatch\n");
        return;
    }

    if (!nub->attach(platform)) {
        nub->release();
        IOLog("SMPMGR102 attach failed\n");
        return;
    }
    if (*donorProvider != nullptr) {
        nub->detach(platform);
        nub->release();
        IOLog("SMPMGR102 attach changed donor provider\n");
        return;
    }

    nub->setProperty("in2020,persistent-aon-latch", false);
    in2020_pmgr_probe_nub = nub;
    nub->registerService(kIOServiceSynchronous);
    in2020_pmgr_probe_result = 2;
    IOLog("SMPMGR102 ApplePMGRNub published; persistent AON unavailable\n");
}
