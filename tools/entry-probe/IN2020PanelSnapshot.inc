/* SPDX-License-Identifier: MIT */
/* GF's retained GOP surface and read-only map, with bounded RGB565 sampling. */
extern "C" int
in2020_panel_snapshot(uint16_t *output, size_t bytes)
{
    constexpr unsigned width = 216, height = 475, step = 5;
    constexpr size_t row = 4320, extent = row * 2376;
    if (!output || bytes != width * height * sizeof(*output)) return kIOReturnBadArgument;

    KebabSurface *surface = kebab_surface_copy_boot_framebuffer();
    if (!surface) return kIOReturnNotReady;
    IOMemoryMap *map = nullptr;
    int result = kIOReturnUnsupported;
    if (surface->memory && surface->width == 1080 && surface->height == 2376 &&
        surface->bytesPerRow == row && surface->pixelFormat == KEBAB_FB_FORMAT_BGRA &&
        surface->planeCount <= 1 && surface->bytesPerElement == 4 &&
        surface->elementWidth == 1 && surface->elementHeight == 1 &&
        surface->offset <= surface->allocSize && extent <= surface->allocSize - surface->offset) {
        map = surface->memory->createMappingInTask(kernel_task, 0,
            kIOMapAnywhere | kIOMapReadOnly | surface->mapCache);
        if (map && map->getVirtualAddress() && surface->offset <= map->getLength() &&
            extent <= map->getLength() - surface->offset) {
            const volatile uint8_t *pixels = reinterpret_cast<const volatile uint8_t *>(
                map->getVirtualAddress() + surface->offset);
            const auto sample = [pixels](unsigned x, unsigned y) {
                const volatile uint8_t *p = pixels + (y * step + 2) * row + (x * step + 2) * 4;
                return static_cast<uint16_t>(((p[2] >> 3) << 11) | ((p[1] >> 2) << 5) | (p[0] >> 3));
            };
            result = kIOReturnBusy;
            for (unsigned attempt = 0; attempt < 3 && result; ++attempt) {
                OSMemoryBarrier();
                for (unsigned y = 0; y < height; ++y) {
                    for (unsigned x = 0; x < width; ++x) output[y * width + x] = sample(x, y);
                }
                OSMemoryBarrier();
                unsigned difference = 0;
                for (unsigned y = 0; y < height; ++y) {
                    for (unsigned x = 0; x < width; ++x) difference |= output[y * width + x] ^ sample(x, y);
                }
                if (!difference) result = kIOReturnSuccess;
            }
        }
    }
    OSSafeReleaseNULL(map);
    surface->release();
    return result;
}
