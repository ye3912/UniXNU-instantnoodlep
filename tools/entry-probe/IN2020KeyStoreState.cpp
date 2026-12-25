// SPDX-License-Identifier: BSD-2-Clause-Patent
// Board policy for the read-only AppleKeyStore state service and fresh RAM Data.
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSDictionary.h>
#include <pexpert/pexpert.h>
#include <sys/proc.h>

extern "C" IOService *native_keyevents_allocate(void);

namespace {
bool data_ready;
}

extern "C" bool native_aks_state_enabled(void)
{
    return __atomic_load_n(&data_ready, __ATOMIC_ACQUIRE);
}

extern "C" uint32_t native_aks_lock_state(void)
{
    // This service is enabled only for the newly mounted seed without a passcode.
    return 3;
}

extern "C" void native_keyevents_open_refused(void) {}
extern "C" void native_aks_opened(void) {}

extern "C" void native_aks_call(uint32_t selector, int32_t result)
{
    static unsigned keybag_samples, other_samples;
    char caller[17] = {};
    proc_selfname(caller, sizeof(caller));
    const bool keybagd = !strcmp(caller, "keybagd");
    auto *counter = keybagd ? &keybag_samples : &other_samples;
    if (__atomic_fetch_add(counter, 1, __ATOMIC_RELAXED) < (keybagd ? 32U : 16U)) {
        printf("SMKEY128 CALL pid=%d name=%s selector=%u status=0x%x\n",
            proc_selfpid(), caller, selector, static_cast<unsigned>(result));
    }
}

extern "C" bool in2020_keystore_start(void)
{
    unsigned enabled = 0;
    char persistence[32];
    if (!PE_parse_boot_argn("offline-key-events", &enabled, sizeof(enabled)) || enabled != 1 ||
        PE_parse_boot_argn("data-persist", persistence, sizeof(persistence))) {
        return false;
    }
    // The caller has authenticated the blank seed and verified its mount.
    // Publish the policy before exposing the service to matching clients.
    auto *provider = IOService::getResourceService();
    OSSharedPtr<IOService> service(native_keyevents_allocate(), OSNoRetain);
    if (!provider || !service || !service->init(nullptr) || !service->attach(provider)) {
        return false;
    }
    __atomic_store_n(&data_ready, true, __ATOMIC_RELEASE);
    if (!service->start(provider)) {
        __atomic_store_n(&data_ready, false, __ATOMIC_RELEASE);
        service->detach(provider);
        return false;
    }
    printf("SMKEY128 PUBLISHED volatile=1 state_only=1\n");
    return true;
}
