/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Order 2 (ufs.md): Disjoint 1.5 GiB iOS 16 UFS persistent store backend.
 * Appended to IN2020UserdataWindows.h during r203+ builds (never modifies r112). */
#include "IN2020PersistMeta.h"

namespace {

static uint32_t in2020_store_gpt_hdr_crc;
static uint32_t in2020_store_gpt_tbl_crc;
static bool in2020_store_gpt_pinned;
static bool in2020_store_open_flag;

static bool
in2020_ufs_raw_read_block(Probe65Context &ctx, uint32_t lba, uint8_t out[4096])
{
    ctx.lock();
    if (!ctx.ready() || !ctx.budget.allow(mach_absolute_time())) {
        ctx.unlock();
        return false;
    }
    ctx.accept(1);
    const auto savedTimeout = ctx.port.timeoutUs;
    ctx.port.timeoutUs = 2000000;
    const auto res = ctx.transport.submit(ctx.port, SmUfsProbe59::Command::ReadBlock, lba, nullptr, false);
    ctx.port.timeoutUs = savedTimeout;
    if (res.issued) {
        ++ctx.submits;
        ctx.budget.submitted();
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
    if (!ok) {
        kprintf("SMUFS203 STORE_ERR op=read lba=0x%x status=%u ocs=%u sense=0x%x\n",
                lba, unsigned(res.status), res.ocs, res.sense);
    }
    return ok;
}

static bool
in2020_ufs_store_command(Probe65Context &ctx, SmUfsProbe59::Command cmd,
                         uint32_t lba, const uint8_t *src)
{
    ctx.lock();
    if (!ctx.ready() || !ctx.budget.allow(mach_absolute_time())) {
        ctx.unlock();
        return false;
    }
    ctx.accept(1);
    const auto savedTimeout = ctx.port.timeoutUs;
    ctx.port.timeoutUs = (cmd == SmUfsProbe59::Command::SyncStore) ? 10000000 : 2000000;
    const auto res = ctx.transport.submit(ctx.port, cmd, lba, src, false);
    ctx.port.timeoutUs = savedTimeout;
    if (res.issued) {
        ++ctx.submits;
        ctx.budget.submitted();
    }
    if (ctx.transport.poisoned) {
        ctx.close();
    }
    ctx.unlock();
    ctx.completed();
    ctx.retired();
    if (!res.valid) {
        kprintf("SMUFS203 STORE_ERR op=%u lba=0x%x status=%u ocs=%u sense=0x%x\n",
                unsigned(cmd), lba, unsigned(res.status), res.ocs, res.sense);
    }
    return res.valid;
}

static bool
in2020_ufs_store_range_ok(uint64_t relative, uint32_t blocks)
{
    return __atomic_load_n(&in2020_store_open_flag, __ATOMIC_ACQUIRE) &&
           blocks != 0 &&
           relative < IN2020_PERSIST_TOTAL_BLKS &&
           uint64_t(blocks) <= IN2020_PERSIST_TOTAL_BLKS - relative;
}

} // namespace

extern "C" uint32_t
in2020_ufs_store_mode(void)
{
    uint32_t mode = 0;
    return PE_parse_boot_argn("in2020-data-persist", &mode, sizeof(mode)) && mode == 1 ? 1U : 0U;
}

extern "C" uint32_t
in2020_ufs_store_reset_requested(void)
{
    uint32_t reset = 0;
    return PE_parse_boot_argn("in2020-data-reset", &reset, sizeof(reset)) && reset == 1 ? 1U : 0U;
}

extern "C" uint32_t
in2020_ufs_store_gpt_check(void)
{
    Probe65Context *ctx = __atomic_load_n(&in2020_userdata_context, __ATOMIC_ACQUIRE);
    if (!ctx || ctx->capacity() != IN2020_UFS_LUN0_BLOCKS) {
        return 1U;
    }
    struct Survey {
        Probe65Context &ctx;
        SmUfsGpt::Report report{};
        uint8_t data[4096];
        explicit Survey(Probe65Context &c) : ctx(c) {}
        bool read(uint64_t lba) {
            if (lba > 0xffffffffULL) return false;
            return in2020_ufs_raw_read_block(ctx, uint32_t(lba), data);
        }
        const uint8_t *block() const { return data; }
    };
    Survey *survey = new Survey(*ctx);
    if (!survey) {
        return 2U;
    }
    SmUfsGpt::inspect(*survey, ctx->capacity(), survey->report);
    const auto &gpt = survey->report;
    bool ok = gpt.status == SmUfsGpt::Status::Success &&
              gpt.userFirst == IN2020_UFS_USER_FIRST &&
              gpt.userLast == IN2020_UFS_USER_LAST &&
              gpt.headerComputed == gpt.headerStored &&
              gpt.tableComputed == gpt.tableStored;
    if (ok) {
        if (!in2020_store_gpt_pinned) {
            in2020_store_gpt_hdr_crc = gpt.headerComputed;
            in2020_store_gpt_tbl_crc = gpt.tableComputed;
            in2020_store_gpt_pinned = true;
        } else if (gpt.headerComputed != in2020_store_gpt_hdr_crc ||
                   gpt.tableComputed != in2020_store_gpt_tbl_crc) {
            ok = false;
        }
    }
    delete survey;
    return ok ? 0U : 3U;
}

extern "C" int
in2020_ufs_store_open(uint64_t blocks, uint64_t *firstLba)
{
    if (in2020_ufs_store_mode() != 1U || blocks != IN2020_PERSIST_TOTAL_BLKS) {
        return 0;
    }
    if (in2020_ufs_store_gpt_check() != 0U) {
        kprintf("SMUFS203 STORE_OPEN failed=gpt\n");
        return 0;
    }
    if (__atomic_exchange_n(&in2020_store_open_flag, true, __ATOMIC_ACQ_REL)) {
        return 0;
    }
    if (firstLba) {
        *firstLba = IN2020_UFS_STORE_FIRST;
    }
    kprintf("SMUFS203 STORE_OPEN first=0x%x end=0x%x blocks=0x%llx gpt_hdr=0x%08x gpt_tbl=0x%08x\n",
            IN2020_UFS_STORE_FIRST, IN2020_UFS_STORE_END,
            (unsigned long long)blocks, in2020_store_gpt_hdr_crc, in2020_store_gpt_tbl_crc);
    return 1;
}

extern "C" int
in2020_ufs_store_read(uint64_t relative, uint32_t blocks, void *dst)
{
    if (!dst || !in2020_ufs_store_range_ok(relative, blocks)) {
        return 0;
    }
    Probe65Context *ctx = __atomic_load_n(&in2020_userdata_context, __ATOMIC_ACQUIRE);
    if (!ctx) {
        return 0;
    }
    uint8_t *out = static_cast<uint8_t *>(dst);
    for (uint32_t i = 0; i < blocks; ++i) {
        if (!in2020_ufs_raw_read_block(*ctx, uint32_t(IN2020_UFS_STORE_FIRST + relative + i),
                                       out + size_t(i) * 4096U)) {
            return 0;
        }
    }
    return 1;
}

extern "C" int
in2020_ufs_store_write(uint64_t relative, uint32_t blocks, const void *src)
{
    if (!src || !in2020_ufs_store_range_ok(relative, blocks)) {
        return 0;
    }
    Probe65Context *ctx = __atomic_load_n(&in2020_userdata_context, __ATOMIC_ACQUIRE);
    if (!ctx) {
        return 0;
    }
    const uint8_t *in = static_cast<const uint8_t *>(src);
    for (uint32_t i = 0; i < blocks; ++i) {
        if (!in2020_ufs_store_command(*ctx, SmUfsProbe59::Command::WriteStore,
                                      uint32_t(IN2020_UFS_STORE_FIRST + relative + i),
                                      in + size_t(i) * 4096U)) {
            return 0;
        }
    }
    return 1;
}

extern "C" int
in2020_ufs_store_sync(void)
{
    if (!in2020_ufs_store_range_ok(0, 1)) {
        return 0;
    }
    Probe65Context *ctx = __atomic_load_n(&in2020_userdata_context, __ATOMIC_ACQUIRE);
    if (!ctx) {
        return 0;
    }
    return in2020_ufs_store_command(*ctx, SmUfsProbe59::Command::SyncStore, 0, nullptr) ? 1 : 0;
}
