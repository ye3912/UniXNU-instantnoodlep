/* SPDX-License-Identifier: MIT */
#include <libkern/crc.h>
#include <kern/clock.h>

extern void *IOMalloc(size_t);
extern void IOFree(void *, size_t);
extern int in2020_panel_snapshot(uint16_t *, size_t);
extern int in2020_nonce_cdc_send(uint32_t, const uint8_t *, size_t);

/* UniXNU debug_screen.py GSC1 header and screenshot flag. */
struct panel_screen_chunk {
    uint8_t magic[8];
    uint32_t frame, flags;
    uint16_t width, height;
    uint32_t total, offset, size, crc, frame_crc, header_crc;
    uint8_t data[512];
};
_Static_assert(offsetof(struct panel_screen_chunk, header_crc) == 40, "GSC1 CRC offset");
_Static_assert(offsetof(struct panel_screen_chunk, data) == 44, "GSC1 data offset");

static void __attribute__((noinline))
in2020_screen_snapshot(uint32_t generation)
{
    static uint32_t next_frame;
    struct panel_screen_chunk chunk = {
        .magic = {0, 'G', 'S', 'C', '1', '\r', '\n', 0x1a},
        .frame = ++next_frame, .flags = 1, .width = 216, .height = 475, .total = 216 * 475 * 2,
    };
    if (!chunk.frame) chunk.frame = ++next_frame;
    uint16_t *pixels = IOMalloc(chunk.total);
    if (!pixels) {
        printf("IN2020 SCREEN result=%d\n", ENOMEM);
        return;
    }
    int result = in2020_panel_snapshot(pixels, chunk.total);
    if (!result) {
        uint64_t deadline;
        clock_interval_to_deadline(10, NSEC_PER_SEC, &deadline);
        chunk.frame_crc = crc32(0, pixels, chunk.total);
        while (chunk.offset < chunk.total && !panic_active()) {
            if (mach_absolute_time() >= deadline) break;
            chunk.size = MIN(sizeof(chunk.data), chunk.total - chunk.offset);
            memcpy(chunk.data, (const uint8_t *)pixels + chunk.offset, chunk.size);
            chunk.crc = crc32(0, chunk.data, chunk.size);
            chunk.header_crc = crc32(0, (const uint8_t *)&chunk + 8, 32);
            if (in2020_nonce_cdc_send(generation, (const uint8_t *)&chunk, 44 + chunk.size)) {
                chunk.offset += chunk.size;
            } else {
                IOSleep(1);
            }
        }
        if (chunk.offset != chunk.total) result = ETIMEDOUT;
    }
    IOFree(pixels, chunk.total);
    printf("IN2020 SCREEN result=%d bytes=%u frame=%u\n", result, chunk.offset, chunk.frame);
}
