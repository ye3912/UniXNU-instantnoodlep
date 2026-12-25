/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Order 6a/6b (r217): Strictly READ-ONLY multi-LUN UFS GPT partition lookup & block reader
 * for loading the phone's own factory firmware (QCA6390 Wi-Fi & ADSP Audio) from modem_a/modem_b
 * without modifying a single byte outside the disjoint iOS 16 store [0x039647cd, 0x039c47dd). */

namespace {

struct In2020UfsPartEntry {
    char name[36];
    uint32_t lun;
    uint64_t first;
    uint64_t blocks;
};

static In2020UfsPartEntry in2020_ufs_parts[192];
static uint32_t in2020_ufs_part_count;
static bool in2020_ufs_parts_scanned;
static IOLock *in2020_ufs_scan_lock;

static bool
in2020_ufs_read_lun_block(Probe65Context &ctx, uint8_t lun, uint32_t lba, uint8_t out[4096])
{
    ctx.lock();
    if (!ctx.ready()) {
        ctx.unlock();
        return false;
    }
    ctx.accept(1);
    const auto savedTimeout = ctx.port.timeoutUs;
    ctx.port.timeoutUs = 2000000;
    const auto res = ctx.transport.submit(ctx.port, SmUfsProbe59::Command::ReadBlock, lba, nullptr, false, lun);
    ctx.port.timeoutUs = savedTimeout;
    if (res.issued) {
        ++ctx.submits;
    }
    if (ctx.transport.poisoned) {
        ctx.close();
    }
    const bool ok = res.valid;
    if (ok) {
        memcpy(out,
               reinterpret_cast<const void *>(reinterpret_cast<uintptr_t>(ctx.port.bytes) + SmUfsProbe59::kData),
               4096);
    }
    ctx.unlock();
    ctx.completed();
    ctx.retired();
    return ok;
}

static bool
in2020_ufs_lun_capacity(Probe65Context &ctx, uint8_t lun, uint64_t *outBlocks)
{
    ctx.lock();
    if (!ctx.ready()) {
        ctx.unlock();
        return false;
    }
    ctx.accept(1);
    const auto savedTimeout = ctx.port.timeoutUs;
    ctx.port.timeoutUs = 2000000;
    const auto res = ctx.transport.submit(ctx.port, SmUfsProbe59::Command::Capacity, 0, nullptr, false, lun);
    ctx.port.timeoutUs = savedTimeout;
    if (res.issued) {
        ++ctx.submits;
    }
    if (ctx.transport.poisoned) {
        ctx.close();
    }
    const bool ok = res.valid;
    uint64_t blocks = 0;
    if (ok) {
        const uint32_t lastLba = (uint32_t(res.data[0]) << 24) | (uint32_t(res.data[1]) << 16) |
                                 (uint32_t(res.data[2]) << 8) | res.data[3];
        blocks = uint64_t(lastLba) + 1ULL;
    }
    ctx.unlock();
    ctx.completed();
    ctx.retired();
    if (ok && outBlocks) {
        *outBlocks = blocks;
    }
    return ok;
}

static uint32_t
in2020_le32(const uint8_t *p)
{
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static uint64_t
in2020_le64(const uint8_t *p)
{
    return uint64_t(in2020_le32(p)) | (uint64_t(in2020_le32(p + 4)) << 32);
}

static char
in2020_ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? char(c + 32) : c;
}

static bool
in2020_streq_ci(const char *a, const char *b)
{
    while (*a && *b) {
        if (in2020_ascii_lower(*a++) != in2020_ascii_lower(*b++)) return false;
    }
    return *a == '\0' && *b == '\0';
}

static void
in2020_ufs_scan_all_luns(Probe65Context &ctx)
{
    if (__atomic_load_n(&in2020_ufs_parts_scanned, __ATOMIC_ACQUIRE)) return;
    if (!in2020_ufs_scan_lock) {
        IOLock *l = IOLockAlloc();
        IOLock *expected = nullptr;
        if (!__atomic_compare_exchange_n(&in2020_ufs_scan_lock, &expected, l, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            if (l) IOLockFree(l);
        }
    }
    if (in2020_ufs_scan_lock) IOLockLock(in2020_ufs_scan_lock);
    if (__atomic_load_n(&in2020_ufs_parts_scanned, __ATOMIC_ACQUIRE)) {
        if (in2020_ufs_scan_lock) IOLockUnlock(in2020_ufs_scan_lock);
        return;
    }

    uint8_t *blk = static_cast<uint8_t *>(IOMalloc(4096));
    if (!blk) {
        if (in2020_ufs_scan_lock) IOLockUnlock(in2020_ufs_scan_lock);
        return;
    }

    /* Scan LUN 4 first (SM8250 modem_a, modem_b, bluetooth_a, dsp_a, boot_a), then LUNs 0, 1, 2, 3, 5. */
    static const uint8_t kLuns[] = {4, 0, 1, 2, 3, 5};
    uint32_t total = 0;

    for (unsigned li = 0; li < sizeof(kLuns); ++li) {
        const uint8_t lun = kLuns[li];
        uint64_t capBlocks = 0;
        if (!in2020_ufs_lun_capacity(ctx, lun, &capBlocks) || capBlocks < 4) {
            continue;
        }
        if (!in2020_ufs_read_lun_block(ctx, lun, 1, blk)) {
            continue;
        }
        if (memcmp(blk, "EFI PART", 8) != 0) {
            continue;
        }
        const uint64_t entriesLba = in2020_le64(blk + 72);
        const uint32_t numEntries = in2020_le32(blk + 80);
        const uint32_t entrySize = in2020_le32(blk + 84);
        if (entrySize < 128 || entrySize > 512 || (4096 % entrySize) != 0 || entriesLba >= capBlocks) {
            continue;
        }
        const uint32_t perBlk = 4096 / entrySize;
        const uint32_t capped = numEntries > 128 ? 128 : numEntries;
        const uint32_t blkCount = (capped + perBlk - 1) / perBlk;

        for (uint32_t bi = 0; bi < blkCount && total < 192; ++bi) {
            const uint64_t lba = entriesLba + bi;
            if (lba >= capBlocks || lba > 0xffffffffULL) break;
            if (!in2020_ufs_read_lun_block(ctx, lun, uint32_t(lba), blk)) break;
            for (uint32_t ei = 0; ei < perBlk && total < 192; ++ei) {
                const uint8_t *e = blk + ei * entrySize;
                bool zeroType = true;
                for (unsigned k = 0; k < 16; ++k) {
                    if (e[k] != 0) { zeroType = false; break; }
                }
                if (zeroType) continue;
                const uint64_t first = in2020_le64(e + 32);
                const uint64_t last = in2020_le64(e + 40);
                if (last < first || last >= capBlocks) continue;

                In2020UfsPartEntry &dst = in2020_ufs_parts[total];
                unsigned pos = 0;
                for (unsigned k = 0; k < 35; ++k) {
                    const uint16_t ch = uint16_t(e[56 + 2 * k]) | (uint16_t(e[57 + 2 * k]) << 8);
                    if (ch == 0) break;
                    dst.name[pos++] = (ch < 0x80) ? char(ch) : '?';
                }
                dst.name[pos] = '\0';
                if (pos == 0) continue;
                dst.lun = lun;
                dst.first = first;
                dst.blocks = (last - first) + 1ULL;
                ++total;
            }
        }
    }

    IOFree(blk, 4096);
    in2020_ufs_part_count = total;
    __atomic_store_n(&in2020_ufs_parts_scanned, true, __ATOMIC_RELEASE);
    kprintf("SMUFS217 GPT scanned luns=6 parts=%u\n", total);
    if (in2020_ufs_scan_lock) IOLockUnlock(in2020_ufs_scan_lock);
}

} // namespace

extern "C" int
native_ufs_part_find(const char *name, uint32_t *lun, uint64_t *first, uint64_t *blocks)
{
    if (!name || !*name) return 0;
    Probe65Context *ctx = __atomic_load_n(&in2020_userdata_context, __ATOMIC_ACQUIRE);
    if (!ctx || !ctx->ready()) return 0;
    in2020_ufs_scan_all_luns(*ctx);
    for (uint32_t i = 0; i < in2020_ufs_part_count; ++i) {
        if (in2020_streq_ci(in2020_ufs_parts[i].name, name)) {
            if (lun) *lun = in2020_ufs_parts[i].lun;
            if (first) *first = in2020_ufs_parts[i].first;
            if (blocks) *blocks = in2020_ufs_parts[i].blocks;
            return 1;
        }
    }
    return 0;
}

extern "C" int
native_ufs_part_read(uint32_t lun, uint64_t lba, uint32_t blocks, void *dst)
{
    if (!dst || blocks == 0 || lun > 7 || lba > 0xffffffffULL) return 0;
    Probe65Context *ctx = __atomic_load_n(&in2020_userdata_context, __ATOMIC_ACQUIRE);
    if (!ctx || !ctx->ready()) return 0;
    uint8_t *out = static_cast<uint8_t *>(dst);
    for (uint32_t i = 0; i < blocks; ++i) {
        if (lba + i > 0xffffffffULL) return 0;
        if (!in2020_ufs_read_lun_block(*ctx, uint8_t(lun), uint32_t(lba + i), out + size_t(i) * 4096U)) {
            return 0;
        }
    }
    return 1;
}

extern "C" void
in2020_ufs_list_parts(void)
{
    Probe65Context *ctx = __atomic_load_n(&in2020_userdata_context, __ATOMIC_ACQUIRE);
    if (!ctx || !ctx->ready()) {
        printf("SMUFS217 PARTS ready=0\n");
        return;
    }
    in2020_ufs_scan_all_luns(*ctx);
    printf("SMUFS217 PARTS total=%u\n", in2020_ufs_part_count);
    for (uint32_t i = 0; i < in2020_ufs_part_count; ++i) {
        const auto &p = in2020_ufs_parts[i];
        if (in2020_streq_ci(p.name, "modem_a") || in2020_streq_ci(p.name, "modem_b") ||
            in2020_streq_ci(p.name, "bluetooth_a") || in2020_streq_ci(p.name, "dsp_a") ||
            in2020_streq_ci(p.name, "boot_a") || in2020_streq_ci(p.name, "boot_b") ||
            in2020_streq_ci(p.name, "super") || in2020_streq_ci(p.name, "userdata")) {
            printf("SMUFS217 PART name=%s lun=%u first=0x%llx blocks=%llu (%llu MiB)\n",
                   p.name, p.lun, (unsigned long long)p.first,
                   (unsigned long long)p.blocks, (unsigned long long)((p.blocks * 4096ULL) >> 20));
        }
    }
}
