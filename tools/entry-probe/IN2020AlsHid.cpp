// SPDX-License-Identifier: BSD-2-Clause-Patent
// r442: OnePlus 8 Pro (IN2020 / SM8250) TCS3701 Ambient Light Sensor HID bridge.
// Subclasses verified 20H392 IOHIDDevice (reusing r193 hid-bindings.o, zero new donor bindings)
// with standard USB-IF HID Sensor Page 0x20 / Usage 0x41 (Ambient Light, 0x04D1 Illuminance).
// Compiled with deferred __GLOBAL__sub_I_IN2020AlsHid.cpp (stripped __DATA,__mod_init_func).

#include "OriginalHidDeviceABI.h"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSKext.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>
#include <stdint.h>

extern kmod_info_t g_kernel_kmod_info;

extern "C" {
void in2020_als_hid_static_init(void) __asm__("__GLOBAL__sub_I_IN2020AlsHid.cpp");
kern_return_t OSKextLoadKextWithIdentifier(const char *);
bool in2020_slpi_get_als_lux(uint32_t *outLuxMilli, uint32_t *outRaw1, uint32_t *outRaw2, uint32_t *outSeq);
}

namespace {

// Standard USB-IF HID Sensor Usage Table (v1.1):
// Usage Page 0x20 (Sensor), Usage 0x41 (Light: Ambient Light), Report ID 1,
// Data Field 0x04D1 (Illuminance, uint32 lux 0..131071).
static const uint8_t kAlsReportDescriptor[] = {
    0x05, 0x20,                         // Usage Page (Sensor)
    0x09, 0x41,                         // Usage (Light: Ambient Light)
    0xA1, 0x01,                         // Collection (Application)
    0x85, 0x01,                         //   Report ID (1)
    0x0A, 0xD1, 0x04,                   //   Usage (Data Field: Illuminance)
    0x15, 0x00,                         //   Logical Minimum (0)
    0x27, 0xFF, 0xFF, 0x01, 0x00,       //   Logical Maximum (131071)
    0x75, 0x20,                         //   Report Size (32)
    0x95, 0x01,                         //   Report Count (1)
    0x55, 0x00,                         //   Unit Exponent (0)
    0x65, 0x00,                         //   Unit (None; Illuminance defaults to lux)
    0x81, 0x02,                         //   Input (Data, Var, Abs)
    0xC0,                               // End Collection
};

static volatile uint32_t gAlsHidStarted = 0;
static volatile uint32_t gAlsHidReady = 0;
static volatile uint32_t gAlsHidReports = 0;
static volatile uint32_t gAlsHidOk = 0;
static volatile int32_t  gAlsHidLastRc = -1;
static volatile int32_t  gAlsOverrideLux = -1; // -1 = live TCS3701
static volatile uint32_t gAlsLastSentLux = 0xffffffffU;
static volatile uint32_t gAlsChildLogged = 0;
static char gAlsDriverClass[48] = "none";

static IORegistryEntry *findChildDriver(IORegistryEntry *parent, unsigned depth) {
    if (!depth || !parent) return nullptr;
    OSIterator *it = parent->getChildIterator(gIOServicePlane);
    if (!it) return nullptr;
    IORegistryEntry *found = nullptr;
    while (OSObject *obj = it->getNextObject()) {
        IORegistryEntry *e = OSDynamicCast(IORegistryEntry, obj);
        if (!e) continue;
        if (e->metaCast("IOHIDEventDriver")) { found = e; break; }
        if ((found = findChildDriver(e, depth - 1U))) break;
    }
    it->release();
    return found;
}

static void logChildTree(IORegistryEntry *parent, unsigned depth) {
    if (!parent || depth > 3U) return;
    OSIterator *it = parent->getChildIterator(gIOServicePlane);
    if (!it) return;
    while (OSObject *obj = it->getNextObject()) {
        IORegistryEntry *e = OSDynamicCast(IORegistryEntry, obj);
        if (!e) continue;
        OSNumber *up = OSDynamicCast(OSNumber, e->getProperty("PrimaryUsagePage"));
        OSNumber *uu = OSDynamicCast(OSNumber, e->getProperty("PrimaryUsage"));
        printf("SMALS442 HID_CHILD d=%u name=%s cls=%s page=0x%x usage=0x%x\n",
               depth, e->getName(), e->getMetaClass()->getClassName(),
               up ? up->unsigned32BitValue() : 0U, uu ? uu->unsigned32BitValue() : 0U);
        logChildTree(e, depth + 1U);
    }
    it->release();
}

} // namespace

class Sm8250AlsHid : public IOHIDDevice {
    OSDeclareDefaultStructors(Sm8250AlsHid)

    IOWorkLoop *loop = nullptr;
    IOTimerEventSource *timer = nullptr;
    uint32_t ticks = 0;
    uint32_t lastBeat = 0;

    static void tick(OSObject *owner, IOTimerEventSource *src) {
        Sm8250AlsHid *self = OSDynamicCast(Sm8250AlsHid, owner);
        if (!self) return;
        self->onTick();
        src->setTimeoutMS(500);
    }

    void onTick() {
        ticks++;
        if (!gAlsChildLogged) {
            IORegistryEntry *drv = findChildDriver(this, 4U);
            if (drv) {
                gAlsChildLogged = 1U;
                strlcpy(gAlsDriverClass, drv->getMetaClass()->getClassName(), sizeof(gAlsDriverClass));
                drv->setProperty("Built-In", kOSBooleanTrue);
                drv->setProperty("ReportInterval", 200000ULL, 32);
                printf("SMALS442 HID matched driver=%s\n", gAlsDriverClass);
                logChildTree(this, 1U);
            } else if (ticks == 6U || ticks == 20U) {
                printf("SMALS442 HID no IOHIDEventDriver after %u ticks; tree:\n", ticks);
                logChildTree(this, 1U);
            }
        }
        uint32_t luxMilli = 0, raw1 = 0, raw2 = 0, seq = 0;
        const bool haveLive = in2020_slpi_get_als_lux(&luxMilli, &raw1, &raw2, &seq);
        const int32_t ov = __atomic_load_n(&gAlsOverrideLux, __ATOMIC_ACQUIRE);
        if (ov < 0 && !haveLive) return;
        const uint32_t lux = (ov >= 0) ? uint32_t(ov) : (luxMilli / 1000U);
        const uint32_t prev = __atomic_load_n(&gAlsLastSentLux, __ATOMIC_RELAXED);
        const bool delta = (prev == 0xffffffffU) ||
                           (lux > prev ? (lux - prev >= 2U) : (prev - lux >= 2U)) ||
                           (ov >= 0 && lux != prev);
        const bool beat = (ticks - lastBeat >= 10U);
        if (!delta && !beat) return;
        lastBeat = ticks;
        __atomic_store_n(&gAlsLastSentLux, lux, __ATOMIC_RELAXED);

        uint8_t report[5] = {
            1U,
            uint8_t(lux & 0xffU),
            uint8_t((lux >> 8) & 0xffU),
            uint8_t((lux >> 16) & 0xffU),
            uint8_t((lux >> 24) & 0xffU),
        };
        IOBufferMemoryDescriptor *buf = IOBufferMemoryDescriptor::withBytes(report, sizeof(report), kIODirectionNone);
        const IOReturn rc = buf ? handleReport(buf, 0U, 0U) : kIOReturnNoMemory;
        OSSafeReleaseNULL(buf);
        const uint32_t n = __atomic_add_fetch(&gAlsHidReports, 1U, __ATOMIC_RELAXED);
        __atomic_store_n(&gAlsHidLastRc, int32_t(rc), __ATOMIC_RELEASE);
        if (rc == kIOReturnSuccess) __atomic_add_fetch(&gAlsHidOk, 1U, __ATOMIC_RELAXED);
        if (n <= 12U || ov >= 0 || (n % 20U) == 0U) {
            printf("SMALS442 HID_REPORT n=%u lux=%u(ov=%d,live_m=%u) rc=0x%x drv=%s\n",
                   n, lux, ov, luxMilli, unsigned(rc), gAlsDriverClass);
        }
    }

public:
    IOWorkLoop *getWorkLoop() const override { return loop; }
    OSString *newTransportString() const override { return OSString::withCString("I2C"); }
    OSString *newProductString() const override { return OSString::withCString("SM8250 TCS3701 Ambient Light"); }
    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override {
        if (!out) return kIOReturnBadArgument;
        *out = IOBufferMemoryDescriptor::withBytes(kAlsReportDescriptor, sizeof(kAlsReportDescriptor), kIODirectionNone);
        return *out ? kIOReturnSuccess : kIOReturnNoMemory;
    }

    bool start(IOService *provider) override {
        loop = IOWorkLoop::workLoop();
        timer = loop ? IOTimerEventSource::timerEventSource(this, &Sm8250AlsHid::tick) : nullptr;
        if (!loop || !timer || loop->addEventSource(timer) != kIOReturnSuccess) return false;
        setProperty("Built-In", kOSBooleanTrue);
        setProperty("PrimaryUsagePage", 0x20ULL, 32);
        setProperty("PrimaryUsage", 0x41ULL, 32);
        setProperty("ReportInterval", 200000ULL, 32);
        if (!IOHIDDevice::start(provider)) return false;
        registerService();
        timer->setTimeoutMS(1000);
        return true;
    }

    void stop(IOService *provider) override {
        if (timer) {
            timer->cancelTimeout();
            if (loop) loop->removeEventSource(timer);
        }
        IOHIDDevice::stop(provider);
    }

    void free() override {
        OSSafeReleaseNULL(timer);
        OSSafeReleaseNULL(loop);
        IOHIDDevice::free();
    }
};

OSDefineMetaClassAndStructors(Sm8250AlsHid, IOHIDDevice)

extern "C" void in2020_als_hid_start(void) {
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gAlsHidStarted, &expected, 1U, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }
    if (OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily") != KERN_SUCCESS) {
        printf("SMALS442 HID fail stage=family\n");
        return;
    }
    const OSSymbol *name = OSSymbol::withCString("IOHIDDevice");
    const OSMetaClass *base = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
    OSSafeReleaseNULL(name);
    if (!base || base->getClassSize() != 208U) {
        printf("SMALS442 HID fail stage=base_size\n");
        return;
    }
    OSDictionary *match = IOService::serviceMatching("IOHIDResource");
    IOService *resource = match ? IOService::waitForMatchingService(match, 5000000000ULL) : nullptr;
    OSSafeReleaseNULL(match);
    if (!resource) {
        printf("SMALS442 HID fail stage=no_resource\n");
        return;
    }
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    bool ok = false;
    if (handle) {
        in2020_als_hid_static_init();
        if (OSMetaClass::postModLoad(handle) == KERN_SUCCESS) {
            Sm8250AlsHid *dev = new Sm8250AlsHid;
            const bool initOk = dev && dev->init();
            const bool attOk = initOk && dev->attach(resource);
            if (attOk && dev->start(resource)) {
                ok = true;
            } else {
                if (attOk) dev->detach(resource);
                OSSafeReleaseNULL(dev);
            }
        }
    }
    resource->release();
    __atomic_store_n(&gAlsHidReady, ok ? 1U : 0U, __ATOMIC_RELEASE);
    printf("SMALS442 HID device started=%d\n", ok ? 1 : 0);
}

extern "C" void in2020_als_hid_set_override(int32_t lux) {
    __atomic_store_n(&gAlsOverrideLux, lux, __ATOMIC_RELEASE);
    __atomic_store_n(&gAlsLastSentLux, 0xffffffffU, __ATOMIC_RELAXED);
    printf("SMALS442 HID override=%d\n", lux);
}

extern "C" void in2020_als_hid_status(void) {
    uint32_t lm = 0, r1 = 0, r2 = 0, seq = 0;
    const bool live = in2020_slpi_get_als_lux(&lm, &r1, &r2, &seq);
    printf("SMALS442 HID_STAT started=%u ready=%u drv=%s reports=%u ok=%u last_rc=0x%x ov=%d live=%d(%umlux,r1=0x%x,r2=0x%x,seq=%u)\n",
           gAlsHidStarted, gAlsHidReady, gAlsDriverClass, gAlsHidReports, gAlsHidOk,
           unsigned(gAlsHidLastRc), gAlsOverrideLux, live ? 1 : 0, lm, r1, r2, seq);
}
