// SPDX-License-Identifier: BSD-2-Clause-Patent
// r450 (IN2020 / SM8250): Native 20H392 IOHIDEventService Ambient Light Sensor
// publishing live TCS3701 lux readings (PrimaryUsagePage=0xff00, PrimaryUsage=4)
// via verified 20H392 IOHIDEvent::ambientLightSensorEvent (type 12),
// IOHIDEvent::setSenderID, and IOHIDEventService::dispatchEvent (slot 198).
// r449: Fix setProperties() (persist properties + return kIOReturnSuccess + log).
// r450: Expand OSArray logging (up to 4 items) to inspect ALSLPannelValues.
//
// Reuses the exact verified 20H392 OriginalHidEventServiceABI.h (218 slots, 200 B)
// pattern proven live by IN2020TempHidSensor.cpp (SMTHERM211 HID ready ep=2).
// Compiled with stripped __DATA,__mod_init_func for deferred registration.

#include "OriginalHidEventServiceABI.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOWorkLoop.h>
#include <kern/clock.h>
#include <kern/thread_call.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSCollectionIterator.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>
#include <mach/mach_time.h>
#include <stdint.h>

extern kmod_info_t g_kernel_kmod_info;

extern "C" {
void in2020_als_es_static_init(void) __asm__("__GLOBAL__sub_I_IN2020AlsEventService.cpp");
kern_return_t OSKextLoadKextWithIdentifier(const char *);
bool in2020_slpi_get_effective_als_mlux(uint32_t *outLuxMilli, bool *outOverridden, uint32_t *outSeq) __attribute__((weak_import));

// Verified & slid 20H392 IOHIDFamily bindings (same slide as IOHIDEventService vtable):
// - IOHIDEvent::ambientLightSensorEvent(ts, level, ch0, ch1, ch2, ch3, options) @ 0xfffffff005748d8c
// - IOHIDEvent::setSenderID(senderID) @ 0xfffffff00574ec4c
// - IOHIDEventService::dispatchEvent(event, options) [slot 198] @ 0xfffffff00573bdcc
OSObject *in2020_hid_als_event(uint64_t timeStamp, uint32_t level, uint32_t ch0, uint32_t ch1,
                               uint32_t ch2, uint32_t ch3, uint32_t options);
void in2020_hid_event_set_sender_id(OSObject *event, uint64_t senderID);
void in2020_hid_eventservice_dispatch_event(IOHIDEventService *svc, OSObject *event, uint32_t options);
}

namespace {

static volatile uint32_t gAlsEsStarted = 0;
static volatile uint32_t gAlsEsClassReady = 0;
static volatile int32_t  gAlsEsClsErr = -999;
static volatile uint32_t gAlsEsOnline = 0;
static volatile uint32_t gAlsEsProbeOk = 0;
static volatile uint32_t gAlsEsMatched = 0;
static volatile uint32_t gAlsEsDispatched = 0;
static volatile uint32_t gAlsEsLastLux = 0;
static volatile uint32_t gAlsEsLastOv = 0;
static volatile uint64_t gAlsEsCopyQ = 0;
static volatile uint64_t gAlsEsCopyA = 0;
static volatile uint64_t gAlsEsCopyR = 0;
static volatile uint32_t gAlsEsSetProp = 0;
static volatile uint32_t gAlsEsIntervalMs = 500U;
static volatile uint64_t gAlsEsRegId = 0;
static IOService *gAlsEsObj = nullptr;

static OSObject *makeAlsEvent(uint64_t senderID, uint32_t *outLux, bool *outOv) {
    uint32_t mlux = 0U, seq = 0U;
    bool ov = false;
    if (!in2020_slpi_get_effective_als_mlux ||
        !in2020_slpi_get_effective_als_mlux(&mlux, &ov, &seq)) {
        return nullptr;
    }
    const uint32_t lux = (mlux + 500U) / 1000U;
    // Neutral equal channels (ch0..ch3 = lux) avoid skewing CoreBrightness color-ratio checks.
    OSObject *ev = in2020_hid_als_event(mach_absolute_time(), lux, lux, lux, lux, lux, 0U);
    if (ev) {
        in2020_hid_event_set_sender_id(ev, senderID);
        if (outLux) *outLux = lux;
        if (outOv) *outOv = ov;
    }
    return ev;
}

} // namespace

class Sm8250AlsEventService : public IOHIDEventService {
    OSDeclareDefaultStructors(Sm8250AlsEventService)

    uint32_t online = 0;
    uint32_t publishRequested = 0;
    IOOptionBits publishOptions = 0;
    bool entered = false;
    IOService *startProvider = nullptr;
    IOWorkLoop *loop = nullptr;
    thread_call_t tickCall = nullptr;
    OSString *product = nullptr;
    OSString *transport = nullptr;
    OSString *maker = nullptr;

    void scheduleTick(uint32_t ms) {
        if (!tickCall || !__atomic_load_n(&online, __ATOMIC_ACQUIRE)) return;
        uint64_t dl = 0;
        clock_interval_to_deadline(ms, NSEC_PER_MSEC, &dl);
        thread_call_enter_delayed(tickCall, dl);
    }

    void doTick() {
        if (!__atomic_load_n(&online, __ATOMIC_ACQUIRE)) return;
        uint32_t lux = 0U;
        bool ov = false;
        OSObject *ev = makeAlsEvent(getRegistryEntryID(), &lux, &ov);
        if (ev) {
            in2020_hid_eventservice_dispatch_event(this, ev, 0U);
            ev->release();
            const uint32_t n = __atomic_add_fetch(&gAlsEsDispatched, 1U, __ATOMIC_RELAXED);
            __atomic_store_n(&gAlsEsLastLux, lux, __ATOMIC_RELAXED);
            __atomic_store_n(&gAlsEsLastOv, ov ? 1U : 0U, __ATOMIC_RELAXED);
            if (n == 1U || (n % 120U) == 0U) {
                printf("SMALSHID459 DISP n=%u lux=%u ov=%u copy=%llu/%llu/%llu setprop=%u int_ms=%u\n",
                       n, lux, ov ? 1U : 0U,
                       (unsigned long long)__atomic_load_n(&gAlsEsCopyQ, __ATOMIC_RELAXED),
                       (unsigned long long)__atomic_load_n(&gAlsEsCopyA, __ATOMIC_RELAXED),
                       (unsigned long long)__atomic_load_n(&gAlsEsCopyR, __ATOMIC_RELAXED),
                       __atomic_load_n(&gAlsEsSetProp, __ATOMIC_RELAXED),
                       __atomic_load_n(&gAlsEsIntervalMs, __ATOMIC_RELAXED));
            }
        }
        scheduleTick(__atomic_load_n(&gAlsEsIntervalMs, __ATOMIC_RELAXED));
    }

    static void tickEntry(thread_call_param_t owner, thread_call_param_t) {
        static_cast<Sm8250AlsEventService *>(owner)->doTick();
    }

public:
    bool init(OSDictionary *properties = nullptr) override {
        return IOHIDEventService::init(properties) && originalInitResourcesPresent();
    }

    bool configure() {
        if (loop || product || transport || maker) return false;
        product = OSString::withCString("TCS3701 ALS");
        transport = OSString::withCString("SPU");
        maker = OSString::withCString("ams AG");
        loop = IOWorkLoop::workLoop();
        tickCall = thread_call_allocate_with_options(tickEntry, this,
            THREAD_CALL_PRIORITY_LOW, THREAD_CALL_OPTIONS_ONCE);
        if (!product || !transport || !maker || !loop || !tickCall) return false;

        OSArray *pairs = OSArray::withCapacity(1);
        OSDictionary *pair = OSDictionary::withCapacity(2);
        OSNumber *pg = OSNumber::withNumber(0xff00ULL, 32);
        OSNumber *us = OSNumber::withNumber(4ULL, 32);
        bool pairOk = false;
        if (pairs && pair && pg && us) {
            pairOk = pair->setObject("DeviceUsagePage", pg) &&
                     pair->setObject("DeviceUsage", us) &&
                     pairs->setObject(pair) &&
                     setProperty("DeviceUsagePairs", pairs);
        }
        OSSafeReleaseNULL(pg);
        OSSafeReleaseNULL(us);
        OSSafeReleaseNULL(pair);
        OSSafeReleaseNULL(pairs);

        return pairOk &&
               setProperty("Built-In", kOSBooleanTrue) &&
               setProperty("DisplayIntegrated", kOSBooleanTrue) &&
               setProperty("ALSChannelCount", 4U, 32) &&
               setProperty("PrimaryUsagePage", 0xff00U, 32) &&
               setProperty("PrimaryUsage", 4U, 32) &&
               setProperty("SensorPropertyReportingState", 1U, 32) &&
               setProperty("SensorPropertyPowerState", 1U, 32) &&
               setProperty("VendorID", 0x05acU, 32) &&
               setProperty("ProductID", 0x3701U, 32) &&
               setProperty("ReportInterval", 200000U, 32);
    }

    IOWorkLoop *getWorkLoop() const override { return loop; }
    OSString *getTransport() override { return transport; }
    OSString *getManufacturer() override { return maker; }
    OSString *getProduct() override { return product; }
    UInt32 getLocationID() override { return 0x414c5330U; }
    UInt32 getPrimaryUsagePage() override { return 0xff00U; }
    UInt32 getPrimaryUsage() override { return 4U; }
    UInt32 getReportInterval() override { return __atomic_load_n(&gAlsEsIntervalMs, __ATOMIC_RELAXED) * 1000U; }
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
        __atomic_store_n(&gAlsEsOnline, 1U, __ATOMIC_RELEASE);
        __atomic_store_n(&gAlsEsRegId, getRegistryEntryID(), __ATOMIC_RELEASE);
        if (__atomic_load_n(&publishRequested, __ATOMIC_ACQUIRE)) {
            IOService::registerService(
                (publishOptions & ~IOOptionBits(kIOServiceAsynchronous)) | kIOServiceSynchronous);
        }
        if (__atomic_load_n(&gAlsEsProbeOk, __ATOMIC_ACQUIRE)) {
            scheduleTick(500U);
        }
        return true;
    }

    void stop(IOService *provider) override {
        __atomic_store_n(&online, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&gAlsEsOnline, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&publishRequested, 0U, __ATOMIC_RELEASE);
        if (tickCall) thread_call_cancel(tickCall);
        if (entered) {
            entered = false;
            IOHIDEventService::stop(provider);
            startProvider = nullptr;
        }
    }

    IOReturn setProperties(OSObject *props) override {
        const uint32_t n = __atomic_add_fetch(&gAlsEsSetProp, 1U, __ATOMIC_RELAXED);
        OSDictionary *dict = OSDynamicCast(OSDictionary, props);
        if (!dict) {
            if (n <= 48U) printf("SMALSHID459 SETPROP n=%u non-dict\n", n);
            return kIOReturnBadArgument;
        }
        char summary[256] = {};
        size_t sp = 0;
        bool important = false;
        if (OSCollectionIterator *it = OSCollectionIterator::withCollection(dict)) {
            while (const OSSymbol *sym = OSDynamicCast(OSSymbol, it->getNextObject())) {
                const char *cs = sym->getCStringNoCopy();
                OSObject *val = dict->getObject(sym);
                if (!cs || !val) continue;
                setProperty(sym, val);
                if ((cs[0] == 'A' && cs[1] == 'L' && cs[2] == 'S') ||
                    (cs[0] == 'I' && cs[1] == 'O' && cs[2] == 'H')) {
                    important = true;
                }
                if (strcmp(cs, "ReportInterval") == 0) {
                    if (OSNumber *rn = OSDynamicCast(OSNumber, val)) {
                        const uint64_t us = rn->unsigned64BitValue();
                        uint32_t ms = (us > 0ULL) ? uint32_t((us + 500ULL) / 1000ULL) : 500U;
                        if (ms < 200U) ms = 200U;
                        if (ms > 1000U) ms = 1000U;
                        __atomic_store_n(&gAlsEsIntervalMs, ms, __ATOMIC_RELAXED);
                    }
                }
                if (n <= 48U || important) {
                    char vbuf[96] = {};
                    if (OSNumber *num = OSDynamicCast(OSNumber, val)) {
                        snprintf(vbuf, sizeof(vbuf), "u%u:%llu", num->numberOfBits(), (unsigned long long)num->unsigned64BitValue());
                    } else if (OSBoolean *b = OSDynamicCast(OSBoolean, val)) {
                        snprintf(vbuf, sizeof(vbuf), "bool:%u", b->isTrue() ? 1U : 0U);
                    } else if (OSString *s = OSDynamicCast(OSString, val)) {
                        snprintf(vbuf, sizeof(vbuf), "str:%.48s", s->getCStringNoCopy() ? s->getCStringNoCopy() : "");
                    } else if (OSData *d = OSDynamicCast(OSData, val)) {
                        const unsigned dlen = d->getLength();
                        const uint8_t *bp = static_cast<const uint8_t *>(d->getBytesNoCopy());
                        int wp = snprintf(vbuf, sizeof(vbuf), "data[%u]:", dlen);
                        if (bp && wp > 0) {
                            const unsigned show = dlen < 16U ? dlen : 16U;
                            for (unsigned bi = 0; bi < show && size_t(wp) + 3 < sizeof(vbuf); ++bi) {
                                wp += snprintf(vbuf + wp, sizeof(vbuf) - size_t(wp), "%02x", bp[bi]);
                            }
                        }
                    } else if (OSArray *a = OSDynamicCast(OSArray, val)) {
                        int wp = snprintf(vbuf, sizeof(vbuf), "arr[%u]", a->getCount());
                        const unsigned show = a->getCount() < 4U ? a->getCount() : 4U;
                        if (wp > 0 && show > 0 && size_t(wp) + 2 < sizeof(vbuf)) {
                            wp += snprintf(vbuf + wp, sizeof(vbuf) - size_t(wp), "(");
                            for (unsigned ai = 0; ai < show && size_t(wp) + 12 < sizeof(vbuf); ++ai) {
                                if (OSNumber *an = OSDynamicCast(OSNumber, a->getObject(ai))) {
                                    wp += snprintf(vbuf + wp, sizeof(vbuf) - size_t(wp), "%s%llu", ai ? "," : "", (unsigned long long)an->unsigned64BitValue());
                                } else {
                                    wp += snprintf(vbuf + wp, sizeof(vbuf) - size_t(wp), "%s?", ai ? "," : "");
                                }
                            }
                            if (size_t(wp) + 2 < sizeof(vbuf)) snprintf(vbuf + wp, sizeof(vbuf) - size_t(wp), ")");
                        }
                    } else if (OSDictionary *dd = OSDynamicCast(OSDictionary, val)) {
                        snprintf(vbuf, sizeof(vbuf), "dict[%u]", dd->getCount());
                    } else {
                        snprintf(vbuf, sizeof(vbuf), "obj");
                    }
                    int wn = snprintf(summary + sp, sizeof(summary) - sp, "%s%s=%s", sp ? "," : "", cs, vbuf);
                    if (wn > 0 && sp + size_t(wn) < sizeof(summary)) sp += size_t(wn);
                    else break;
                }
            }
            it->release();
        }
        if (n <= 48U || important) {
            printf("SMALSHID459 SETPROP n=%u [%s]\n", n, summary);
        }
        return kIOReturnSuccess;
    }

    OSObject *copyEvent(UInt32 type, OSObject *matching, IOOptionBits options) override {
        const uint64_t q = __atomic_add_fetch(&gAlsEsCopyQ, 1ULL, __ATOMIC_RELAXED);
        if (!__atomic_load_n(&online, __ATOMIC_ACQUIRE)) {
            __atomic_add_fetch(&gAlsEsCopyR, 1ULL, __ATOMIC_RELAXED);
            return nullptr;
        }
        if (type != 12U) {
            __atomic_add_fetch(&gAlsEsCopyR, 1ULL, __ATOMIC_RELAXED);
            if (q <= 24U) printf("SMALSHID459 COPY_REFUSED q=%llu type=%u opt=0x%x\n", (unsigned long long)q, type, options);
            return nullptr;
        }
        uint32_t lux = 0U; bool ov = false;
        OSObject *ev = makeAlsEvent(getRegistryEntryID(), &lux, &ov);
        if (ev) {
            __atomic_add_fetch(&gAlsEsCopyA, 1ULL, __ATOMIC_RELAXED);
            if (q <= 24U) printf("SMALSHID459 COPY_OK q=%llu type=%u lux=%u ov=%u match=%d\n",
                                 (unsigned long long)q, type, lux, ov ? 1U : 0U, matching ? 1 : 0);
        } else {
            __atomic_add_fetch(&gAlsEsCopyR, 1ULL, __ATOMIC_RELAXED);
        }
        return ev;
    }

    void free() override {
        if (entered) stop(startProvider);
        if (tickCall) { thread_call_free(tickCall); tickCall = nullptr; }
        if (loop) { loop->release(); loop = nullptr; }
        if (product) { product->release(); product = nullptr; }
        if (transport) { transport->release(); transport = nullptr; }
        if (maker) { maker->release(); maker = nullptr; }
        if (originalExpansionPresent()) IOHIDEventService::free();
        else IOService::free();
    }
};

OSDefineMetaClassAndStructors(Sm8250AlsEventService, IOHIDEventService)

namespace {

static int registerAlsEventServiceClass(void) {
    if (__atomic_load_n(&gAlsEsClassReady, __ATOMIC_ACQUIRE)) return 0;
    if (OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily") != KERN_SUCCESS) return -1;
    const OSSymbol *name = OSSymbol::withCString("IOHIDEventService");
    if (!name) return -2;
    const OSMetaClass *base = OSMetaClass::getMetaClassWithName(name);
    name->release();
    if (!base || base != &IOHIDEventService::gMetaClass || base->getClassSize() != 200U) return -3;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) return -4;
    in2020_als_es_static_init();
    if (OSMetaClass::postModLoad(handle) != KERN_SUCCESS) return -5;
    __atomic_store_n(&gAlsEsClassReady, 1U, __ATOMIC_RELEASE);
    return 0;
}

} // namespace

extern "C" void in2020_als_es_start(void) {
    uint32_t expected = 0U;
    if (!__atomic_compare_exchange_n(&gAlsEsStarted, &expected, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }
    const int clsErr = registerAlsEventServiceClass();
    __atomic_store_n(&gAlsEsClsErr, clsErr, __ATOMIC_RELEASE);
    if (clsErr != 0) {
        printf("SMALSHID459 fail stage=class err=%d\n", clsErr);
        return;
    }
    IOService *provider = IOService::getResourceService();
    if (!provider) {
        printf("SMALSHID459 fail stage=provider\n");
        return;
    }
    // Probe ambientLightSensorEvent factory before publishing/scheduling dispatchEvent.
    uint32_t plux = 0U; bool pov = false;
    OSObject *testEv = makeAlsEvent(0x414c5330ULL, &plux, &pov);
    const uint32_t probeOk = testEv ? 1U : 0U;
    if (testEv) testEv->release();
    __atomic_store_n(&gAlsEsProbeOk, probeOk, __ATOMIC_RELEASE);
    if (!probeOk) {
        printf("SMALSHID459 fail stage=event-probe\n");
        return;
    }

    Sm8250AlsEventService *svc = new Sm8250AlsEventService;
    if (!svc || !svc->init() || !svc->configure()) {
        if (svc) svc->release();
        printf("SMALSHID459 fail stage=init\n");
        return;
    }
    if (!svc->attach(provider)) {
        svc->release();
        printf("SMALSHID459 fail stage=attach\n");
        return;
    }
    if (!svc->start(provider)) {
        svc->detach(provider);
        svc->release();
        printf("SMALSHID459 fail stage=start\n");
        return;
    }
    gAlsEsObj = svc;

    uint32_t matched = 0U;
    if (OSDictionary *match = IOService::serviceMatching("Sm8250AlsEventService")) {
        if (OSIterator *it = IOService::getMatchingServices(match)) {
            while (OSObject *obj = it->getNextObject()) {
                if (obj == gAlsEsObj) matched = 1U;
            }
            it->release();
        }
        match->release();
    }
    __atomic_store_n(&gAlsEsMatched, matched, __ATOMIC_RELEASE);
    printf("SMALSHID459 ready cls_err=%d probe=%u matched=%u reg=0x%llx init_lux=%u page=0xff00 usage=4 int_ms=%u\n",
           clsErr, probeOk, matched, (unsigned long long)svc->getRegistryEntryID(), plux,
           __atomic_load_n(&gAlsEsIntervalMs, __ATOMIC_RELAXED));
}

extern "C" void in2020_als_es_status(void) {
    printf("SMALSHID459 STAT started=%u cls_err=%d online=%u probe=%u matched=%u reg=0x%llx disp=%u last_lux=%u ov=%u copy=%llu/%llu/%llu setprop=%u int_ms=%u\n",
           __atomic_load_n(&gAlsEsStarted, __ATOMIC_RELAXED),
           __atomic_load_n(&gAlsEsClsErr, __ATOMIC_RELAXED),
           __atomic_load_n(&gAlsEsOnline, __ATOMIC_RELAXED),
           __atomic_load_n(&gAlsEsProbeOk, __ATOMIC_RELAXED),
           __atomic_load_n(&gAlsEsMatched, __ATOMIC_RELAXED),
           (unsigned long long)__atomic_load_n(&gAlsEsRegId, __ATOMIC_RELAXED),
           __atomic_load_n(&gAlsEsDispatched, __ATOMIC_RELAXED),
           __atomic_load_n(&gAlsEsLastLux, __ATOMIC_RELAXED),
           __atomic_load_n(&gAlsEsLastOv, __ATOMIC_RELAXED),
           (unsigned long long)__atomic_load_n(&gAlsEsCopyQ, __ATOMIC_RELAXED),
           (unsigned long long)__atomic_load_n(&gAlsEsCopyA, __ATOMIC_RELAXED),
           (unsigned long long)__atomic_load_n(&gAlsEsCopyR, __ATOMIC_RELAXED),
           __atomic_load_n(&gAlsEsSetProp, __ATOMIC_RELAXED),
           __atomic_load_n(&gAlsEsIntervalMs, __ATOMIC_RELAXED));
}
