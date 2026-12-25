/* SPDX-License-Identifier: MIT */
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOPlatformExpert.h>

// The IN2020 firmware splash allocation is retained across the GOP handoff.
static bool
in2020_valid_gop(const PE_Video &video)
{
    constexpr uint64_t splashBase = 0x9c000000;
    constexpr uint64_t splashEnd = splashBase + 0x2300000;
    const uint64_t base = video.v_baseAddr;
    const uint64_t stride = video.v_rowBytes;
    const uint64_t width = video.v_width;
    const uint64_t height = video.v_height;
    if (base < splashBase || base >= splashEnd || base % 4096 ||
        video.v_depth != 32 || !width || !height || !stride || stride % 4 ||
        width > stride / 4 || height > (splashEnd - base) / stride) {
        return false;
    }
    const uint64_t bytes = stride * height;
    const uint64_t mapped = (bytes + 4095) & ~uint64_t(4095);
    return mapped <= splashEnd - base && (!video.v_length || bytes <= video.v_length);
}

extern "C" void
in2020_start_gop_enumeration(void)
{
    IOPlatformExpert *platform = IOService::getPlatform();
    OSSharedPtr<IORegistryEntry> display(
        IORegistryEntry::fromPath("/arm-io/kebab-display", gIODTPlane), OSNoRetain);
    OSSharedPtr<OSObject> property(display ? display->copyProperty("device_type") : nullptr, OSNoRetain);
    const OSData *data = OSDynamicCast(OSData, property.get());
    static constexpr char expected[] = "display-subsystem";
    if (!platform || !data || data->getLength() != sizeof(expected) ||
        memcmp(data->getBytesNoCopy(), expected, sizeof(expected))) {
        IOLog("SMDISPLAY146 STOP stage=provider\n");
        return;
    }
    PE_Video video = {};
    PE_current_console(&video);
    if (!in2020_valid_gop(video)) {
        IOLog("SMDISPLAY146 STOP stage=gop base=%#lx width=%lu height=%lu stride=%lu depth=%lu\n",
            video.v_baseAddr, video.v_width, video.v_height, video.v_rowBytes, video.v_depth);
        return;
    }
    const int error = kebab_display_start(platform);
    if (error) {
        IOLog("SMDISPLAY146 STOP stage=framebuffer error=%d\n", error);
        return;
    }
    IOLog("SMDISPLAY146 DONE base=%#lx width=%lu height=%lu stride=%lu\n",
        video.v_baseAddr, video.v_width, video.v_height, video.v_rowBytes);
}
