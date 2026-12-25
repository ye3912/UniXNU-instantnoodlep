// SPDX-License-Identifier: BSD-2-Clause-Patent
// Order 7a (r211-sm8250-thermal-cpufreq):
//   Native iOS 16 (20H392) IOHIDEventService thermal sensor publishing live
//   SM8250 TSENS v2.4 channels as HID Sensor Page 0x20 / Usage 0x31
//   (Environmental Temperature) returning real IOHIDEvent::temperatureEvent
//   objects (type 15, 16.16 fixed-point degC, senderID = registryEntryID).
//
// Compiled with deferred __GLOBAL__sub_I_IN2020TempHidSensor.cpp (stripped
// __DATA,__mod_init_func via llvm-objcopy) and bound to exact slid 20H392
// IOHIDFamily vtable/factory addresses.

#include "OriginalHidEventServiceABI.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOWorkLoop.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>
#include <mach/mach_time.h>
#include <stdint.h>

extern kmod_info_t g_kernel_kmod_info;

extern "C" {
void in2020_temp_hid_static_init(void) __asm__("__GLOBAL__sub_I_IN2020TempHidSensor.cpp");
kern_return_t OSKextLoadKextWithIdentifier(const char *);
void in2020_tsens_ensure_probed(void);
bool in2020_tsens_read_channel(unsigned group, unsigned ch, int32_t *out_mc, uint64_t *out_ts);
bool in2020_tsens_get_soc_mc(int32_t *out_mc, uint64_t *out_ts);

// Exact 20H392 IOHIDEvent::temperatureEvent(uint64_t ts, IOFixed temp16_16, IOOptionBits opts)
// and IOHIDEvent::setSenderID(uint64_t senderID), verified and slid at build time.
OSObject *in2020_hid_temperature_event(uint64_t timeStamp, int32_t tempFixed16_16, uint32_t options);
void in2020_hid_event_set_sender_id(OSObject *event, uint64_t senderID);
}

namespace {

static volatile uint32_t gTempHidStarted = 0;
static volatile uint32_t gTempHidClassReady = 0;
static volatile uint32_t gTempHidEndpoints = 0;
static volatile uint64_t gTempHidQueries = 0;
static volatile uint64_t gTempHidAnswers = 0;
static volatile uint64_t gTempHidRefused = 0;
static IOService *gTempSensorObj[2] = {};

static OSObject *
makeTemperatureEvent(unsigned group, unsigned ch, uint64_t senderID)
{
    int32_t mc = 0;
    uint64_t ts = 0;
    if (!in2020_tsens_read_channel(group, ch, &mc, &ts)) {
        if (!in2020_tsens_get_soc_mc(&mc, &ts)) {
            return nullptr;
        }
    }
    if (ts == 0ULL) {
        ts = mach_absolute_time();
    }
    const int32_t fixed16_16 = static_cast<int32_t>((static_cast<int64_t>(mc) << 16) / 1000LL);
    OSObject *event = in2020_hid_temperature_event(ts, fixed16_16, 0U);
    if (event) {
        in2020_hid_event_set_sender_id(event, senderID);
    }
    return event;
}

} // namespace

class Sm8250TempSensor : public IOHIDEventService {
    OSDeclareDefaultStructors(Sm8250TempSensor)

    unsigned group = 0;
    unsigned channel = 0;
    uint32_t online = 0;
    uint32_t publishRequested = 0;
    IOOptionBits publishOptions = 0;
    bool entered = false;
    IOService *startProvider = nullptr;
    IOWorkLoop *loop = nullptr;
    OSString *product = nullptr;
    OSString *transport = nullptr;
    OSString *maker = nullptr;

public:
    bool init(OSDictionary *properties = nullptr) override {
        return IOHIDEventService::init(properties) && originalInitResourcesPresent();
    }

    bool configure(unsigned g, unsigned c) {
        if (g >= 2U || c >= 16U || loop || product || transport || maker) return false;
        group = g;
        channel = c;
        char name[64];
        snprintf(name, sizeof(name), "SM8250 TSENS%u channel%u", g, c);
        product = OSString::withCString(name);
        transport = OSString::withCString("MMIO");
        maker = OSString::withCString("Qualcomm");
        loop = IOWorkLoop::workLoop();
        return product && transport && maker && loop &&
               setProperty("Built-In", kOSBooleanTrue) &&
               setProperty("TSENSGroup", g, 32) &&
               setProperty("TSENSChannel", c, 32) &&
               setProperty("TemperatureMaximumAgeMilliseconds", 3000U, 32);
    }

    IOWorkLoop *getWorkLoop() const override { return loop; }
    OSString *getTransport() override { return transport; }
    OSString *getManufacturer() override { return maker; }
    OSString *getProduct() override { return product; }
    UInt32 getLocationID() override { return (group ? 0x0c265000U : 0x0c263000U) + 0xa0U + 4U * channel; }
    UInt32 getPrimaryUsagePage() override { return 0x20U; }
    UInt32 getPrimaryUsage() override { return 0x31U; }
    UInt32 getReportInterval() override { return 1000000U; }
    OSArray *getReportElements() override { return nullptr; }

    void registerService(IOOptionBits options = 0) override {
        if (__atomic_load_n(&online, __ATOMIC_ACQUIRE)) {
            IOService::registerService(options);
            return;
        }
        publishOptions = options;
        __atomic_store_n(&publishRequested, 1U, __ATOMIC_RELEASE);
    }

    bool start(IOService *provider) override {
        if (entered || !provider || !loop || !product || !transport || !maker) return false;
        entered = true;
        startProvider = provider;
        if (!IOHIDEventService::start(provider)) {
            stop(provider);
            return false;
        }
        __atomic_store_n(&online, 1U, __ATOMIC_RELEASE);
        if (__atomic_load_n(&publishRequested, __ATOMIC_ACQUIRE)) {
            IOService::registerService(
                (publishOptions & ~IOOptionBits(kIOServiceAsynchronous)) | kIOServiceSynchronous);
        }
        return true;
    }

    void stop(IOService *provider) override {
        __atomic_store_n(&online, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&publishRequested, 0U, __ATOMIC_RELEASE);
        if (entered) {
            entered = false;
            IOHIDEventService::stop(provider);
            startProvider = nullptr;
        }
    }

    OSObject *copyEvent(UInt32 type, OSObject *matching, IOOptionBits options) override {
        __atomic_fetch_add(&gTempHidQueries, 1ULL, __ATOMIC_RELAXED);
        if (!__atomic_load_n(&online, __ATOMIC_ACQUIRE)) {
            __atomic_fetch_add(&gTempHidRefused, 1ULL, __ATOMIC_RELAXED);
            return nullptr;
        }
        if (type != 15U || matching != nullptr || options != 0U) {
            __atomic_fetch_add(&gTempHidRefused, 1ULL, __ATOMIC_RELAXED);
            return nullptr;
        }
        OSObject *event = makeTemperatureEvent(group, channel, getRegistryEntryID());
        if (event) {
            __atomic_fetch_add(&gTempHidAnswers, 1ULL, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&gTempHidRefused, 1ULL, __ATOMIC_RELAXED);
        }
        return event;
    }

    void free() override {
        if (entered) stop(startProvider);
        if (loop) { loop->release(); loop = nullptr; }
        if (product) { product->release(); product = nullptr; }
        if (transport) { transport->release(); transport = nullptr; }
        if (maker) { maker->release(); maker = nullptr; }
        if (originalExpansionPresent()) {
            IOHIDEventService::free();
        } else {
            IOService::free();
        }
    }
};

OSDefineMetaClassAndStructors(Sm8250TempSensor, IOHIDEventService)

namespace {

static int
registerTempSensorClass(void)
{
    if (__atomic_load_n(&gTempHidClassReady, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    if (OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily") != KERN_SUCCESS) {
        return -1;
    }
    const OSSymbol *name = OSSymbol::withCString("IOHIDEventService");
    if (!name) return -2;
    const OSMetaClass *base = OSMetaClass::getMetaClassWithName(name);
    name->release();
    if (!base || base != &IOHIDEventService::gMetaClass || base->getClassSize() != 200U) {
        return -3;
    }
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return -4;
    in2020_temp_hid_static_init();
    if (OSMetaClass::postModLoad(handle) != KERN_SUCCESS) {
        return -5;
    }
    __atomic_store_n(&gTempHidClassReady, 1U, __ATOMIC_RELEASE);
    return 0;
}

} // namespace

extern "C" void
in2020_temp_hid_start(void)
{
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gTempHidStarted, &expected, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }

    in2020_tsens_ensure_probed();
    int32_t socMc = 0;
    if (!in2020_tsens_get_soc_mc(&socMc, nullptr)) {
        IOLog("SMTHERM211 HID skip reason=no_tsens\n");
        return;
    }

    const int clsErr = registerTempSensorClass();
    if (clsErr != 0) {
        IOLog("SMTHERM211 HID fail stage=class err=%d\n", clsErr);
        return;
    }

    IOService *provider = IOService::getResourceService();
    if (!provider) {
        IOLog("SMTHERM211 HID fail stage=provider\n");
        return;
    }

    static const unsigned kPairs[2][2] = { { 0U, 0U }, { 1U, 0U } };
    uint32_t created = 0;
    uint32_t probeOk = 0;
    for (unsigned i = 0; i < 2U; ++i) {
        int32_t mc = 0;
        uint64_t ts = 0;
        if (!in2020_tsens_read_channel(kPairs[i][0], kPairs[i][1], &mc, &ts)) {
            continue;
        }
        Sm8250TempSensor *svc = new Sm8250TempSensor;
        if (!svc) continue;
        if (!svc->init() || !svc->configure(kPairs[i][0], kPairs[i][1])) {
            svc->release();
            continue;
        }
        if (!svc->attach(provider)) {
            svc->release();
            continue;
        }
        if (!svc->start(provider)) {
            svc->detach(provider);
            svc->release();
            continue;
        }
        gTempSensorObj[i] = svc;
        created++;

        /* Kernel-only probe of IOHIDEvent::temperatureEvent + setSenderID (does not bump client counters). */
        OSObject *testEv = makeTemperatureEvent(kPairs[i][0], kPairs[i][1], svc->getRegistryEntryID());
        if (testEv) {
            testEv->release();
            probeOk |= (1U << i);
        }
    }

    uint32_t matched = 0;
    if (created > 0U) {
        if (OSDictionary *match = IOService::serviceMatching("Sm8250TempSensor")) {
            if (OSIterator *it = IOService::getMatchingServices(match)) {
                while (OSObject *obj = it->getNextObject()) {
                    for (unsigned i = 0; i < 2U; ++i) {
                        if (obj == gTempSensorObj[i]) matched |= (1U << i);
                    }
                }
                it->release();
            }
            match->release();
        }
    }

    __atomic_store_n(&gTempHidEndpoints, created, __ATOMIC_RELEASE);
    IOLog("SMTHERM211 HID ready ep=%u matched=0x%x probe=0x%x cls_err=%d\n",
          created, matched, probeOk, clsErr);
}

extern "C" void
in2020_temp_hid_stats(uint32_t *ep, uint64_t *queries, uint64_t *answers, uint64_t *refused)
{
    if (ep) *ep = __atomic_load_n(&gTempHidEndpoints, __ATOMIC_ACQUIRE);
    if (queries) *queries = __atomic_load_n(&gTempHidQueries, __ATOMIC_RELAXED);
    if (answers) *answers = __atomic_load_n(&gTempHidAnswers, __ATOMIC_RELAXED);
    if (refused) *refused = __atomic_load_n(&gTempHidRefused, __ATOMIC_RELAXED);
}
