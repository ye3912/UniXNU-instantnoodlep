/* SPDX-License-Identifier: MIT */
#include <os/atomic_private.h>

extern unsigned long cs_native4k_ready_blobs, cs_native4k_page_checks;
void in2020_boot_cache_svc(uint64_t);
void in2020_boot_cache_report(void);

static struct in2020_boot_text_range {
    uint64_t start, size;
} in2020_boot_text[64];
static unsigned int in2020_boot_text_count;
static unsigned int in2020_boot_ranges_claimed;
static uint64_t in2020_boot_cache_pc;

static void
in2020_boot_cache_ranges(const struct shared_file_np *files, unsigned int files_count,
    const struct shared_file_mapping_slide_np *mappings)
{
    if (os_atomic_load(&cs_native4k_ready_blobs, relaxed) < 43 ||
        !os_atomic_cmpxchg(&in2020_boot_ranges_claimed, 0, 1, relaxed)) {
        return;
    }
    unsigned int count = 0;
    unsigned int index = 0;
    bool truncated = false;
    for (unsigned int f = 0; f < files_count; ++f) {
        for (unsigned int m = 0; m < files[f].sf_mappings_count; ++m, ++index) {
            const struct shared_file_mapping_slide_np *row = &mappings[index];
            if (files[f].sf_fd < 0 || !(row->sms_init_prot & VM_PROT_EXECUTE) ||
                (row->sms_init_prot & VM_PROT_ZF) || !row->sms_size) {
                continue;
            }
            if (count == sizeof(in2020_boot_text) / sizeof(in2020_boot_text[0])) {
                truncated = true;
                continue;
            }
            in2020_boot_text[count++] = (struct in2020_boot_text_range){row->sms_address, row->sms_size};
        }
    }
    os_atomic_store(&in2020_boot_text_count, count, release);
    printf("SMBOOT126 CACHE_RANGES count=%u truncated=%d\n", count, truncated);
}

static const struct in2020_boot_text_range *
in2020_boot_cache_range(uint64_t pc)
{
    const unsigned int count = os_atomic_load(&in2020_boot_text_count, acquire);
    for (unsigned int i = 0; i < count; ++i) {
        const struct in2020_boot_text_range *range = &in2020_boot_text[i];
        if (pc >= range->start && pc - range->start < range->size) {
            return range;
        }
    }
    return NULL;
}

void
in2020_boot_cache_svc(uint64_t pc)
{
    if (!os_atomic_load(&in2020_boot_cache_pc, relaxed) && in2020_boot_cache_range(pc)) {
        (void)os_atomic_cmpxchg(&in2020_boot_cache_pc, 0, pc, release);
    }
}

void
in2020_boot_cache_report(void)
{
    static bool reported;
    if (reported) {
        return;
    }
    const uint64_t pc = os_atomic_load(&in2020_boot_cache_pc, acquire);
    const struct in2020_boot_text_range *range = pc ? in2020_boot_cache_range(pc) : NULL;
    if (range) {
        reported = true;
        printf("SMBOOT126 CACHE_EXEC pc=0x%llx range=0x%llx size=0x%llx page_checks=%lu\n",
            pc, range->start, range->size, os_atomic_load(&cs_native4k_page_checks, relaxed));
    }
}
