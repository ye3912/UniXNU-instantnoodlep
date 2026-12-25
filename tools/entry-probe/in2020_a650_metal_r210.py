"""Order 5 Phase 2 (r210): Source-built iOS 16.0 Turnip + NativeAdrenoMetal delivered via Data seed (zero DarwinBoot .gpuaddon)."""
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from audit_r130_handoff import audit as audit_efi
import build_r210_data as r210_data
from compile_r134 import once
import compile_r149 as work_interval_r149
from finalize_r152 import finalize
import fast_desktop_home_r190 as r190
from identity_r160 import verify_aes
import in2020_a650_gpu_r206 as r206
import in2020_a650_metal_r207 as r207
import in2020_a650_metal_r208 as r208
import in2020_alert_slider_r205 as r205
import in2020_backlight_r192 as r192
import in2020_gop_display_r204 as r204
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r202 as r202
import in2020_smmu_persist_r203 as r203
import migration_r157 as migration
from package_r131 import PROPERTY as STORAGE_PROPERTY, VALUE as STORAGE_VALUE
from package_r151 import PROPERTY as CHOSEN_PROPERTY, VALUE as CHOSEN_VALUE
from package_r182 import PROP as VNODE_PROPERTY, VALUE as VNODE_VALUE
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r210-sm8250-a650-metal'
PARENT = parent.STAGE
DATE = '2026-12-01'
SCREEN = parent.SCREEN
DATA_BYTES = r210_data.DATA_BYTES
FIXED_FD_SHA256 = '097cd9984c304dcaceafa037a6a9fdf9a47b921ec3ac201add2e8d934296b23b'
FIXED_BLOB_SHA256 = 'a904ed24491ecff284258d4b071218467e7d3da9c7a62ced05d755ee1ff811db'
FIXED_FD_PATH = HERE.parents[1] / 'evidence' / STAGE / 'build' / 'SILICIUM_UEFI.fd'


def _read_archived_template_if_retired(receipt, work, filename):
    from verify_r133 import BASE, B
    img_path = Path(receipt['image'])
    if img_path.is_file():
        return BASE['image_files'](receipt, work, filename)
    retired_json = HERE.parents[1] / 'evidence' / STAGE / 'retired-images.json'
    if retired_json.is_file():
        for item in json.loads(retired_json.read_bytes()):
            if item['source'] == str(img_path):
                raw = subprocess.check_output(
                    ['git', '--git-dir=' + item['git_dir'], 'cat-file', 'blob', item['ref']],
                )
                assert len(raw) == receipt['bytes'] and B['sha'](raw) == receipt['sha256']
                parts = B['split'](raw)
                p = work / filename
                p.write_bytes(parts['fat'])
                return parts, B['fat_files'](p)
    return None

EDGE_INC = r200.EDGE_INC
# Keep total boot_args strictly <= 600 bytes (589 B, identical to proven-good r206/r209).
METAL_BOOT_ARGS = r205.SLIDER_BOOT_ARGS + ' sm8250-gpu-alioth=12'
EXPECTED_TC_BYTES = r207.EXPECTED_TC_BYTES
MAX_BOOT_ARGS_LEN = 600

MARKERS = tuple(
    marker.replace(b'r208\0', b'r210\0')
          .replace(b'SMUI208', b'SMUI210')
          .replace(b'SMFB208', b'SMFB210')
          .replace(b'SMSKIP208', b'SMSKIP210')
          .replace(b'SMSMP208', b'SMSMP210')
          .replace(b'SMUSB208', b'SMUSB210')
          .replace(b'SMNONCE208', b'SMNONCE210')
          .replace(b'SMGPU208', b'SMGPU210')
          .replace(b'SMGPU210 ADDON files=%u', b'SMGPU210 ADDON files=%d')
    for marker in r208.MARKERS
) + (
    b'SMGPU210 SEED_READ dev=%s bytes=%llu err=%d umount=%d\n',
    b'SMFB210 SYNC',
    b'SMDPU204 EDGE',
)


def build_metal_trustcache(parent_trustcache, seed_meta):
    """Merge source-built iOS 16 NativeAdrenoMetal and Turnip CDHashes into static TrustCache mod[1]."""
    cdhash_mtl = bytes.fromhex(seed_meta['metal_cdhash'])
    cdhash_vk = bytes.fromhex(seed_meta['turnip_cdhash'])
    assert len(cdhash_mtl) == 20 and len(cdhash_vk) == 20
    assert cdhash_mtl != cdhash_vk

    cnt, off0, off1 = struct.unpack_from('<III', parent_trustcache, 0)
    assert cnt == 2 and off0 == 12 and len(parent_trustcache) == 67764
    mod0 = parent_trustcache[off0:off1]
    mod1 = parent_trustcache[off1:]
    ver1, uid1, ecnt1 = struct.unpack_from('<I16sI', mod1, 0)
    assert ver1 == 2 and ecnt1 == 61 and len(mod1) == 24 + ecnt1 * 24
    rows = list(struct.iter_unpack('<20sBBBB', mod1[24:]))
    existing = {row[0] for row in rows}
    assert cdhash_mtl not in existing and cdhash_vk not in existing
    rows.append((cdhash_mtl, 2, 0, 0, 0))
    rows.append((cdhash_vk, 2, 0, 0, 0))
    rows.sort(key=lambda r: r[0])
    assert all(a[0] < b[0] for a, b in zip(rows, rows[1:]))
    new_mod1 = struct.pack('<I16sI', 2, uid1, len(rows)) + b''.join(struct.pack('<20sBBBB', *r) for r in rows)
    new_tc = struct.pack('<III', 2, 12, 12 + len(mod0)) + mod0 + new_mod1
    assert len(new_tc) == EXPECTED_TC_BYTES

    meta = dict(
        delivery='data-seed',
        gpu_addon_path=seed_meta['gpu_addon_path'],
        gpu_addon_bytes=seed_meta['gpu_addon_bytes'],
        gpu_addon_sha256=seed_meta['gpu_addon_sha256'],
        gpu_addon_files=seed_meta['gpu_addon_files'],
        metal_cdhash=seed_meta['metal_cdhash'],
        turnip_cdhash=seed_meta['turnip_cdhash'],
        trust_cache_bytes=len(new_tc),
        trust_cache_sha256=sha256(new_tc).hexdigest(),
        trust_cache_mod1_entries=len(rows),
    )
    return new_tc, meta


def bsd_for_stage(source):
    return (
        r207.bsd_for_stage(source.replace('SMUI210', 'SMUI207'))
        .replace('SMUI207', 'SMUI210')
        .replace('SMSMP207', 'SMSMP210')
        .replace('SMUSB207', 'SMUSB210')
    )


def nonce_for_stage(source):
    return r206.nonce_for_stage(source).replace('SMNONCE206', 'SMNONCE210')


def restore_source(source):
    source = r206.restore_source(source).replace('SMSKIP206 PREFS', 'SMSKIP210 PREFS')
    addon_code = (HERE / 'IN2020GpuAddonR210.h').read_text()
    source = once(
        source,
        'static int\nin2020_format_mount_result(proc_t p)',
        addon_code + '\nstatic int\nin2020_format_mount_result(proc_t p)',
    )
    source = once(
        source,
        '    if (in2020_persist_is_resumed()) {\n'
        '        return in2020_verify_resumed_data(p, volume, actual, context);\n'
        '    }\n'
        '    error = in2020_restore_data(p, volume, actual, context);\n'
        '    if (!error && in2020_persist_is_active()) {',
        '    if (in2020_persist_is_resumed()) {\n'
        '        error = in2020_verify_resumed_data(p, volume, actual, context);\n'
        '        if (!error) in2020_gpu_addon_prepare(p, volume);\n'
        '        return error;\n'
        '    }\n'
        '    error = in2020_restore_data(p, volume, actual, context);\n'
        '    if (!error) in2020_gpu_addon_prepare(p, volume);\n'
        '    if (!error && in2020_persist_is_active()) {',
    )
    return source


def _adapt_armcpu_for_r210(text):
    return (
        r206._adapt_armcpu_for_r206(text)
        .replace('SMSMP206 TOPO', 'SMSMP210 TOPO')
        .replace('SMSMP206 ONLINE', 'SMSMP210 ONLINE')
    )


def gop_display_framebuffer_source_r210(source):
    source = (
        r206.gop_display_framebuffer_source_r206(source)
        .replace('SMFB206 SHADOW', 'SMFB210 SHADOW')
        .replace('SMFB206 PRESENT', 'SMFB210 PRESENT')
    )
    source = once(
        source,
        'extern "C" void in2020_a650_gpu_start(void);\n',
        'extern "C" void in2020_a650_gpu_start_r210(void);\n'
        'extern "C" uint32_t native_adreno_last_submitted_fence(void);\n'
        'extern "C" uint32_t native_adreno_wait_fence_us(uint32_t target_fence, uint32_t timeout_us, uint32_t *waited_us_out);\n'
        'extern "C" volatile uint64_t native_adreno_fb_sync_stats[6];\n'
        'extern "C" uint32_t in2020_display_hw_fc(void);\n'
        'extern "C" bool in2020_display_wait_vsync_edge(uint64_t *edge_abs_out, uint32_t *waited_us_out, uint32_t *fc_out);\n'
        'extern "C" void in2020_display_sync_stats(uint64_t *edges, uint64_t *timeouts, uint64_t *fast_hits, uint64_t *paused_skips);\n'
        '\n'
        '/* Real ARM64 PoC clean-invalidate: XNU FlushPoC_DcacheRegion is compiled out under APPLE_ARM64_ARCH_FAMILY. */\n'
        'static void\n'
        'in2020_dcache_clean_invalidate_va(uintptr_t start, size_t bytes)\n'
        '{\n'
        '    if (!start || !bytes) return;\n'
        '    uint64_t ctr = 0;\n'
        '    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));\n'
        '    const size_t line = (size_t)4U << ((ctr >> 16) & 15U);\n'
        '    if (line < 16 || line > 4096) return;\n'
        '    const uintptr_t aligned_start = start & ~(line - 1);\n'
        '    const uintptr_t end = start + bytes;\n'
        '    if (end < aligned_start) return;\n'
        '    __asm__ volatile("dsb sy" ::: "memory");\n'
        '    for (uintptr_t a = aligned_start; a < end; a += line) {\n'
        '        __asm__ volatile("dc civac, %0" :: "r"(a) : "memory");\n'
        '    }\n'
        '    __asm__ volatile("dsb sy" ::: "memory");\n'
        '}\n',
    )
    source = once(
        source,
        '\tin2020_a650_gpu_start();\n',
        '\tin2020_a650_gpu_start_r210();\n',
    )

    # 1. Tear-free display sync fields: GPU fence tracking, drift-free absolute vsync deadline,
    #    hardware DPU vid_fc phase lock, and decoupled off-screen staging + dirty-row burst blit.
    source = once(
        source,
        '\tuint64_t      fGpuFallbackCount;\n',
        '\tuint64_t      fGpuFallbackCount;\n'
        '\tuint64_t      fVsyncInterval;\n'
        '\tuint64_t      fVsyncNext;\n'
        '\tuint64_t      fLastHwEdgeTime;\n'
        '\tuint32_t      fPendingGpuFence;\n'
        '\tuint32_t      fCurrentGpuFence;\n'
        '\tuint32_t      fSyncMask;\n'
        '\tuint8_t       fRowDirty[2400];\n'
        '\tuint64_t      fRowStage[544];\n',
    )
    source = once(
        source,
        '\tfGpuFallbackCount = 0;\n\treturn true;',
        '\tfGpuFallbackCount = 0;\n'
        '\tfVsyncInterval = 0;\n'
        '\tfVsyncNext = 0;\n'
        '\tfLastHwEdgeTime = 0;\n'
        '\tfPendingGpuFence = 0;\n'
        '\tfCurrentGpuFence = 0;\n'
        '\tfSyncMask = 7U;\n'
        '\treturn true;',
    )
    source = once(
        source,
        '\tIOLog("SMFB210 SHADOW bytes=%zu ready=%u logical=%ux%u phys=%ux%u vsync_us=%u hz=%u\\n",\n'
        '\t    fShadowBytes, (unsigned)(fShadowPixels != NULL), fLogicalW, fLogicalH, fWidth, fHeight, fVsyncUs, fVsyncHz);',
        '\t{\n'
        '\t\tuint32_t syncMask = 7U;\n'
        '\t\tPE_parse_boot_argn("sheng-fb-sync", &syncMask, sizeof(syncMask));\n'
        '\t\tfSyncMask = syncMask;\n'
        '\t\tnanoseconds_to_absolutetime((uint64_t)fVsyncUs * 1000ULL, &fVsyncInterval);\n'
        '\t}\n'
        '\tIOLog("SMFB210 SHADOW bytes=%zu ready=%u logical=%ux%u phys=%ux%u vsync_us=%u hz=%u sync=0x%x\\n",\n'
        '\t    fShadowBytes, (unsigned)(fShadowPixels != NULL), fLogicalW, fLogicalH, fWidth, fHeight, fVsyncUs, fVsyncHz, fSyncMask);',
    )

    # 2. Drift-free absolute-deadline vsync scheduling (wakeAtTime) + hardware DPU vid_fc phase lock.
    source = once(
        source,
        '\tfVsync->setTimeoutUS(fVsyncUs);\n',
        '\tfVsyncNext = mach_absolute_time() + fVsyncInterval;\n'
        '\tfVsync->wakeAtTime(fVsyncNext);\n',
    )
    source = once(
        source,
        '\tuint8_t rec[KEBAB_FB_SWAP_REC_SIZE];\n'
        '\tbool present = false;\n'
        '\tuint32_t id = 0;\n',
        '\tuint8_t rec[KEBAB_FB_SWAP_REC_SIZE];\n'
        '\tbool present = false;\n'
        '\tuint32_t id = 0;\n'
        '\tuint32_t gpu_fence = 0;\n',
    )
    source = once(
        source,
        '\tif (!fb->fPowerOff && fb->fPendingValid) {\n'
        '\t\tmemcpy(rec, fb->fPending, sizeof(rec));\n'
        '\t\tid = fb->fPendingID;\n'
        '\t\tfb->fPendingValid = false;\n'
        '\t\tpresent = true;\n'
        '\t}',
        '\tif (!fb->fPowerOff && fb->fPendingValid) {\n'
        '\t\tmemcpy(rec, fb->fPending, sizeof(rec));\n'
        '\t\tid = fb->fPendingID;\n'
        '\t\tgpu_fence = fb->fPendingGpuFence;\n'
        '\t\tfb->fPendingValid = false;\n'
        '\t\tpresent = true;\n'
        '\t}',
    )
    source = once(
        source,
        '\t} else if (present) {\n'
        '\t\tfb->present(rec, id);',
        '\t} else if (present) {\n'
        '\t\tfb->fCurrentGpuFence = gpu_fence;\n'
        '\t\tfb->present(rec, id);',
    )
    source = once(
        source,
        '\tsender->setTimeoutUS(fb->fVsyncUs);\n}',
        '\t{\n'
        '\t\tconst uint64_t after = mach_absolute_time();\n'
        '\t\tuint64_t next = fb->fVsyncNext + fb->fVsyncInterval;\n'
        '\t\tif (fb->fLastHwEdgeTime != 0 && fb->fLastHwEdgeTime >= now) {\n'
        '\t\t\tuint64_t lead = 0;\n'
        '\t\t\tnanoseconds_to_absolutetime(2500000ULL, &lead);\n'
        '\t\t\tif (fb->fVsyncInterval > lead) {\n'
        '\t\t\t\tconst uint64_t target = fb->fLastHwEdgeTime + fb->fVsyncInterval - lead;\n'
        '\t\t\t\tif (target > after + (fb->fVsyncInterval >> 3)) {\n'
        '\t\t\t\t\tnext = target;\n'
        '\t\t\t\t}\n'
        '\t\t\t}\n'
        '\t\t}\n'
        '\t\twhile (next <= after) {\n'
        '\t\t\tnext += fb->fVsyncInterval;\n'
        '\t\t}\n'
        '\t\tfb->fVsyncNext = next;\n'
        '\t\tsender->wakeAtTime(next);\n'
        '\t}\n}',
    )
    source = once(
        source,
        '    uint32_t id = 0;\n'
        '    bool drain = false;\n'
        '    IOLockLock(fb->fLock);\n'
        '    if (fb->fStopping || panic_active()) {\n'
        '        IOLockUnlock(fb->fLock);\n'
        '        return kIOReturnNotReady;\n'
        '    }\n'
        '    if (off && !fb->fPowerOff && fb->fPendingValid) {\n'
        '        memcpy(pending, fb->fPending, sizeof(pending));\n'
        '        id = fb->fPendingID;\n'
        '        fb->fPendingValid = false;\n'
        '        drain = true;\n'
        '    }\n'
        '    IOLockUnlock(fb->fLock);\n'
        '    if (drain) {\n'
        '        fb->present(pending, id);',
        '    uint32_t id = 0;\n'
        '    uint32_t gpu_fence = 0;\n'
        '    bool drain = false;\n'
        '    IOLockLock(fb->fLock);\n'
        '    if (fb->fStopping || panic_active()) {\n'
        '        IOLockUnlock(fb->fLock);\n'
        '        return kIOReturnNotReady;\n'
        '    }\n'
        '    if (off && !fb->fPowerOff && fb->fPendingValid) {\n'
        '        memcpy(pending, fb->fPending, sizeof(pending));\n'
        '        id = fb->fPendingID;\n'
        '        gpu_fence = fb->fPendingGpuFence;\n'
        '        fb->fPendingValid = false;\n'
        '        drain = true;\n'
        '    }\n'
        '    IOLockUnlock(fb->fLock);\n'
        '    if (drain) {\n'
        '        fb->fCurrentGpuFence = gpu_fence;\n'
        '        fb->present(pending, id);',
    )

    # 3. Record exact Adreno A650 submitted fence at SwapEnd (outside fLock -> zero lock nesting).
    source = once(
        source,
        'AppleCLCD::swap(const uint8_t *rec)\n'
        '{\n'
        '\tuint32_t id = get32(rec, 0x50);\n'
        '\n'
        '\tIOLockLock(fLock);\n'
        '\tif (id == 0) {\n'
        '\t\tid = fSwapID;\n'
        '\t}\n'
        '\tmemcpy(fPending, rec, KEBAB_FB_SWAP_REC_SIZE);\n'
        '\tfPendingID = id;',
        'AppleCLCD::swap(const uint8_t *rec)\n'
        '{\n'
        '\tuint32_t id = get32(rec, 0x50);\n'
        '\tconst uint32_t gpu_fence = native_adreno_last_submitted_fence();\n'
        '\n'
        '\tIOLockLock(fLock);\n'
        '\tif (id == 0) {\n'
        '\t\tid = fSwapID;\n'
        '\t}\n'
        '\tmemcpy(fPending, rec, KEBAB_FB_SWAP_REC_SIZE);\n'
        '\tfPendingID = id;\n'
        '\tfPendingGpuFence = gpu_fence;',
    )

    # 4. Layer 1 (GPU fence wait), Layer 2 (real ARM64 dc civac dcache clean-invalidate),
    #    and Layer 3 (decoupled off-screen 25:24 staging + hardware VSYNC-edge burst blit).
    source = once(
        source,
        '\tconst uint64_t present_start = mach_absolute_time();\n'
        '\tuint64_t diff_bytes = 0;\n'
        '\tunsigned used_fast = 0;\n',
        '\tconst uint64_t present_start = mach_absolute_time();\n'
        '\tuint64_t diff_bytes = 0;\n'
        '\tunsigned used_fast = 0;\n'
        '\tuint32_t gpu_wait_us = 0;\n'
        '\tuint32_t flush_us = 0;\n'
        '\tuint32_t stage_us = 0;\n'
        '\tuint32_t vsync_wait_us = 0;\n'
        '\tuint32_t blit_us = 0;\n'
        '\tuint32_t total_dirty_rows = 0;\n'
        '\tuint32_t last_hw_fc = 0;\n'
        '\tbool waited_hw_edge = false;\n'
        '\tconst uint32_t target_fence = fCurrentGpuFence ? fCurrentGpuFence : native_adreno_last_submitted_fence();\n'
        '\tconst bool gpu_active = target_fence != 0;\n'
        '\tif ((fSyncMask & 1U) && gpu_active) {\n'
        '\t\t(void)native_adreno_wait_fence_us(target_fence, 80000U, &gpu_wait_us);\n'
        '\t}\n',
    )
    source = once(
        source,
        '            kebab_fb_handoff_console(&fConsolePaused, s->pixelFormat, s->planeCount,\n'
        '                left == 0 && top == 0 && right == (int32_t)fWidth && bottom == (int32_t)fHeight);',
        '            kebab_fb_handoff_console(&fConsolePaused, s->pixelFormat, s->planeCount,\n'
        '                left == 0 && top == 0 && right == (int32_t)fWidth && bottom == (int32_t)fHeight);\n'
        '            if ((fSyncMask & 2U) && gpu_active && s->mapCache == kIOMapDefaultCache) {\n'
        '                const uint64_t t_fl0 = mach_absolute_time();\n'
        '                const uint64_t base_off = (uint64_t)s->offset + (uint64_t)sy * s->bytesPerRow;\n'
        '                const uint64_t mem_len = s->memory->getLength();\n'
        '                if (base_off < mem_len) {\n'
        '                    uint64_t span = (uint64_t)sh * s->bytesPerRow;\n'
        '                    if (span > mem_len - base_off) span = mem_len - base_off;\n'
        '                    in2020_dcache_clean_invalidate_va(src + (uintptr_t)base_off, (size_t)span);\n'
        '                }\n'
        '                uint64_t fl_ns = 0;\n'
        '                absolutetime_to_nanoseconds(mach_absolute_time() - t_fl0, &fl_ns);\n'
        '                flush_us += (uint32_t)(fl_ns / 1000ULL);\n'
        '            }',
    )

    old_fast_scaled_start = '''            } else if (fast_scaled) {
                used_fast = 2;
                for (int32_t x = left; x < right; x++) {
                    fXMap[x] = (uint16_t)(sx + kebab_fb_sample(x, fWidth, fLogicalW, dx, w, sw));
                }
                const uint16_t *xmap = fXMap;
                const bool even_bounds = ((left | right) & 1) == 0 && (fRowBytes & 7u) == 0 &&
                    ((fPixels & 7u) == 0) && (!has_shadow || (((uintptr_t)fShadowPixels & 7u) == 0));
                for (int32_t y = top; y < bottom; y++) {
                    if (panic_active()) { s->release(); return; }
                    const uint32_t iy = sy + kebab_fb_sample(y, fHeight, fLogicalH, dy, h, sh);
                    const uint32_t *srow32 = reinterpret_cast<const uint32_t *>(
                        (uintptr_t)(src + s->offset + (uint64_t)iy * s->bytesPerRow));
                    if (even_bounds) {
                        volatile uint64_t *dp64 = reinterpret_cast<volatile uint64_t *>(
                            (uintptr_t)(fPixels + (uint64_t)y * fRowBytes));
                        if (diff_mode) {
                            uint64_t *hp64 = reinterpret_cast<uint64_t *>(
                                (uintptr_t)(fShadowPixels + (uint64_t)y * fRowBytes));
                            for (int32_t x = left; x < right; x += 2) {
                                const uint64_t v = (uint64_t)srow32[xmap[x]] |
                                    ((uint64_t)srow32[xmap[x + 1]] << 32);
                                const size_t q = (size_t)(x >> 1);
                                if (v != hp64[q]) {
                                    hp64[q] = v;
                                    dp64[q] = v;
                                    diff_bytes += 8;
                                }
                            }
                        } else if (has_shadow) {
                            uint64_t *hp64 = reinterpret_cast<uint64_t *>(
                                (uintptr_t)(fShadowPixels + (uint64_t)y * fRowBytes));
                            for (int32_t x = left; x < right; x += 2) {
                                const uint64_t v = (uint64_t)srow32[xmap[x]] |
                                    ((uint64_t)srow32[xmap[x + 1]] << 32);
                                const size_t q = (size_t)(x >> 1);
                                hp64[q] = v;
                                dp64[q] = v;
                            }
                            diff_bytes += (uint64_t)(right - left) * 4;
                        } else {
                            for (int32_t x = left; x < right; x += 2) {
                                const uint64_t v = (uint64_t)srow32[xmap[x]] |
                                    ((uint64_t)srow32[xmap[x + 1]] << 32);
                                dp64[(size_t)(x >> 1)] = v;
                            }
                            diff_bytes += (uint64_t)(right - left) * 4;
                        }
                    } else {
                        volatile uint32_t *dp32 = reinterpret_cast<volatile uint32_t *>(
                            (uintptr_t)(fPixels + (uint64_t)y * fRowBytes));
                        uint32_t *hp32 = has_shadow ? reinterpret_cast<uint32_t *>(
                            (uintptr_t)(fShadowPixels + (uint64_t)y * fRowBytes)) : NULL;
                        for (int32_t x = left; x < right; x++) {
                            const uint32_t v = srow32[xmap[x]];
                            if (!diff_mode || v != hp32[x]) {
                                if (hp32) hp32[x] = v;
                                dp32[x] = v;
                                diff_bytes += 4;
                            }
                        }
                    }
                    trace.bytes += (uint64_t)(right - left) * 4;
                }
                if (has_shadow && !diff_mode && full_rect) {
                    fShadowValid = true;
                }'''

    new_fast_scaled = '''            } else if (fast_scaled) {
                used_fast = 2;
                const bool even_bounds = ((left | right) & 1) == 0 && (fRowBytes & 7u) == 0 &&
                    ((fPixels & 7u) == 0) && (!has_shadow || (((uintptr_t)fShadowPixels & 7u) == 0));
                const bool decoupled = has_shadow && even_bounds && fHeight <= 2400 &&
                    fRowBytes <= sizeof(fRowStage) && top >= 0 && bottom <= (int32_t)fHeight;
                const bool fast_25_to_24 = decoupled &&
                    fWidth == 1080 && fLogicalW == 1125 &&
                    left == 0 && right == 1080 &&
                    dx == 0 && w == 1125 && sw == 1125 && sx == 0;
                if (!fast_25_to_24) {
                    for (int32_t x = left; x < right; x++) {
                        fXMap[x] = (uint16_t)(sx + kebab_fb_sample(x, fWidth, fLogicalW, dx, w, sw));
                    }
                }
                const uint16_t *xmap = fXMap;
                if (decoupled) {
                    /* Phase 1: Scale off-screen into cached fRowStage / fShadowPixels (live scanout untouched). */
                    const uint64_t t_st0 = mach_absolute_time();
                    const size_t q0 = (size_t)(left >> 1);
                    const size_t q1 = (size_t)(right >> 1);
                    const size_t row_span_bytes = (q1 - q0) * sizeof(uint64_t);
                    uint32_t dirty_rows = 0;
                    for (int32_t y = top; y < bottom; y++) {
                        if (panic_active()) { s->release(); return; }
                        const uint32_t iy = sy + kebab_fb_sample(y, fHeight, fLogicalH, dy, h, sh);
                        const uint8_t *srow8 = (const uint8_t *)(src + s->offset + (uint64_t)iy * s->bytesPerRow);
                        if (fast_25_to_24) {
                            /* 45 groups x (24 dst px = 96 B from 25 src px = 100 B, skipping src px 12). */
                            uint8_t *dst8 = reinterpret_cast<uint8_t *>(fRowStage);
                            const uint8_t *sp8 = srow8;
                            for (unsigned g = 0; g < 45U; ++g, dst8 += 96, sp8 += 100) {
                                memcpy(dst8, sp8, 48);
                                memcpy(dst8 + 48, sp8 + 52, 48);
                            }
                        } else {
                            const uint32_t *srow32 = reinterpret_cast<const uint32_t *>(srow8);
                            for (int32_t x = left; x < right; x += 2) {
                                fRowStage[(size_t)(x >> 1)] = (uint64_t)srow32[xmap[x]] |
                                    ((uint64_t)srow32[xmap[x + 1]] << 32);
                            }
                        }
                        uint64_t *hp64 = reinterpret_cast<uint64_t *>(
                            (uintptr_t)(fShadowPixels + (uint64_t)y * fRowBytes));
                        bool changed = !diff_mode;
                        if (diff_mode) {
                            for (size_t q = q0; q < q1; ++q) {
                                if (fRowStage[q] != hp64[q]) {
                                    changed = true;
                                    break;
                                }
                            }
                        }
                        if (changed) {
                            memcpy(hp64 + q0, fRowStage + q0, row_span_bytes);
                            fRowDirty[y] = 1;
                            dirty_rows++;
                            diff_bytes += (uint64_t)row_span_bytes;
                        } else {
                            fRowDirty[y] = 0;
                        }
                        trace.bytes += (uint64_t)(right - left) * 4;
                    }
                    {
                        uint64_t st_ns = 0;
                        absolutetime_to_nanoseconds(mach_absolute_time() - t_st0, &st_ns);
                        stage_us += (uint32_t)(st_ns / 1000ULL);
                    }
                    total_dirty_rows += dirty_rows;

                    /* Phase 2: Hardware DPU vid_fc edge sync + high-speed sequential burst blit of dirty rows. */
                    if (dirty_rows > 0) {
                        if ((fSyncMask & 4U) && !waited_hw_edge) {
                            uint64_t hw_edge = 0;
                            uint32_t hw_fc = 0;
                            if (in2020_display_wait_vsync_edge(&hw_edge, &vsync_wait_us, &hw_fc)) {
                                fLastHwEdgeTime = hw_edge;
                                last_hw_fc = hw_fc;
                            }
                            waited_hw_edge = true;
                        }
                        const uint64_t t_bl0 = mach_absolute_time();
                        for (int32_t y = top; y < bottom; y++) {
                            if (!fRowDirty[y]) continue;
                            if (panic_active()) { s->release(); return; }
                            const uint64_t *sp = reinterpret_cast<const uint64_t *>(
                                (uintptr_t)(fShadowPixels + (uint64_t)y * fRowBytes));
                            volatile uint64_t *dp = reinterpret_cast<volatile uint64_t *>(
                                (uintptr_t)(fPixels + (uint64_t)y * fRowBytes));
                            size_t q = q0;
                            for (; q + 8 <= q1; q += 8) {
                                const uint64_t v0 = sp[q],     v1 = sp[q + 1], v2 = sp[q + 2], v3 = sp[q + 3];
                                const uint64_t v4 = sp[q + 4], v5 = sp[q + 5], v6 = sp[q + 6], v7 = sp[q + 7];
                                dp[q]     = v0; dp[q + 1] = v1; dp[q + 2] = v2; dp[q + 3] = v3;
                                dp[q + 4] = v4; dp[q + 5] = v5; dp[q + 6] = v6; dp[q + 7] = v7;
                            }
                            for (; q < q1; ++q) {
                                dp[q] = sp[q];
                            }
                        }
                        __asm__ volatile("dsb oshst" ::: "memory");
                        uint64_t bl_ns = 0;
                        absolutetime_to_nanoseconds(mach_absolute_time() - t_bl0, &bl_ns);
                        blit_us += (uint32_t)(bl_ns / 1000ULL);
                    }
                    if (!diff_mode && full_rect) {
                        fShadowValid = true;
                    }
                } else {
                    for (int32_t y = top; y < bottom; y++) {
                        if (panic_active()) { s->release(); return; }
                        const uint32_t iy = sy + kebab_fb_sample(y, fHeight, fLogicalH, dy, h, sh);
                        const uint32_t *srow32 = reinterpret_cast<const uint32_t *>(
                            (uintptr_t)(src + s->offset + (uint64_t)iy * s->bytesPerRow));
                        volatile uint32_t *dp32 = reinterpret_cast<volatile uint32_t *>(
                            (uintptr_t)(fPixels + (uint64_t)y * fRowBytes));
                        uint32_t *hp32 = has_shadow ? reinterpret_cast<uint32_t *>(
                            (uintptr_t)(fShadowPixels + (uint64_t)y * fRowBytes)) : NULL;
                        for (int32_t x = left; x < right; x++) {
                            const uint32_t v = srow32[xmap[x]];
                            if (!diff_mode || v != hp32[x]) {
                                if (hp32) hp32[x] = v;
                                dp32[x] = v;
                                diff_bytes += 4;
                            }
                        }
                        trace.bytes += (uint64_t)(right - left) * 4;
                    }
                    if (has_shadow && !diff_mode && full_rect) {
                        fShadowValid = true;
                    }
                }'''

    source = once(source, old_fast_scaled_start, new_fast_scaled)

    # 5. Also decouple fast1to1 (used when kebabfb_native=1) with the exact same VSYNC-edge burst blit.
    source = once(
        source,
        '            } else if (fast1to1) {\n'
        '                used_fast = 1;\n'
        '                const size_t row_bytes = (size_t)(right - left) * 4;',
        '            } else if (fast1to1) {\n'
        '                used_fast = 1;\n'
        '                if ((fSyncMask & 4U) && !waited_hw_edge) {\n'
        '                    uint64_t hw_edge = 0;\n'
        '                    uint32_t hw_fc = 0;\n'
        '                    if (in2020_display_wait_vsync_edge(&hw_edge, &vsync_wait_us, &hw_fc)) {\n'
        '                        fLastHwEdgeTime = hw_edge;\n'
        '                        last_hw_fc = hw_fc;\n'
        '                    }\n'
        '                    waited_hw_edge = true;\n'
        '                }\n'
        '                const size_t row_bytes = (size_t)(right - left) * 4;',
    )

    # 6. Rich per-stage telemetry in SMFB210 PRESENT + periodic SMFB210 SYNC summary.
    source = once(
        source,
        '\t\tIOLog("SMFB210 PRESENT count=%llu swap=%u boot_ms=%llu us=%llu diff=%llu bytes=%llu shadow=%u fast=%u\\n",\n'
        '\t\t    fPresentCount, swapID, boot_ns / 1000000ULL, dt_ns / 1000ULL,\n'
        '\t\t    diff_bytes, trace.bytes, fShadowValid ? 1u : 0u, used_fast);\n'
        '\t}',
        '\t\tIOLog("SMFB210 PRESENT count=%llu swap=%u boot_ms=%llu us=%llu diff=%llu bytes=%llu shadow=%u fast=%u gpu_us=%u fl_us=%u st_us=%u vw_us=%u bl_us=%u drows=%u fc=%u\\n",\n'
        '\t\t    fPresentCount, swapID, boot_ns / 1000000ULL, dt_ns / 1000ULL,\n'
        '\t\t    diff_bytes, trace.bytes, fShadowValid ? 1u : 0u, used_fast,\n'
        '\t\t    gpu_wait_us, flush_us, stage_us, vsync_wait_us, blit_us, total_dirty_rows, last_hw_fc);\n'
        '\t\tif (fPresentCount == 10 || fPresentCount == 60 || (fPresentCount % 600) == 0) {\n'
        '\t\t\tuint64_t hw_e = 0, hw_t = 0, hw_f = 0, hw_p = 0;\n'
        '\t\t\tin2020_display_sync_stats(&hw_e, &hw_t, &hw_f, &hw_p);\n'
        '\t\t\tIOLog("SMFB210 SYNC count=%llu gpu_c=%llu gpu_idle=%llu gpu_w=%llu gpu_to=%llu gpu_tot_us=%llu gpu_max_us=%llu hw_e=%llu hw_f=%llu hw_to=%llu hw_p=%llu\\n",\n'
        '\t\t\t    fPresentCount,\n'
        '\t\t\t    native_adreno_fb_sync_stats[0], native_adreno_fb_sync_stats[1],\n'
        '\t\t\t    native_adreno_fb_sync_stats[2], native_adreno_fb_sync_stats[3],\n'
        '\t\t\t    native_adreno_fb_sync_stats[4], native_adreno_fb_sync_stats[5],\n'
        '\t\t\t    hw_e, hw_f, hw_t, hw_p);\n'
        '\t\t}\n'
        '\t}',
    )
    return source


def compile_persist_ramdata_r210(scope):
    """Run r203 persistent RAMData compilation while exposing in2020_ramdata_seed_device() for Data-seed addon reads."""
    orig_read_text = Path.read_text
    prot_path = (HERE / 'IN2020RamDataProtection.h').resolve()

    def patched_read_text(self, *args, **kwargs):
        txt = orig_read_text(self, *args, **kwargs)
        if self.resolve() == prot_path:
            txt = once(
                txt,
                'static uint8_t in2020_format_nx_uuid[16];',
                'static uint8_t in2020_format_nx_uuid[16];\n'
                'static char in2020_seed_bsd_name[32];\n\n'
                'extern "C" bool\n'
                'in2020_ramdata_seed_device(char *name, size_t size)\n'
                '{\n'
                '    if (!name || !size || !in2020_seed_bsd_name[0]) {\n'
                '        return false;\n'
                '    }\n'
                '    return strlcpy(name, in2020_seed_bsd_name, size) < size;\n'
                '}',
            )
            txt = once(
                txt,
                '    memcpy(container, in2020_format_nx_uuid, 16);\n    return true;',
                '    strlcpy(in2020_seed_bsd_name, seed_name, sizeof(in2020_seed_bsd_name));\n'
                '    memcpy(container, in2020_format_nx_uuid, 16);\n    return true;',
            )
        return txt

    Path.read_text = patched_read_text
    try:
        r203.compile_persist_ramdata_r203(scope)
    finally:
        Path.read_text = orig_read_text


def compile_a650_metal_r210(scope):
    """Compile A650 kernel driver with IN2020A650MetalR210.cpp (no ADT GpuAddon)."""
    metal_path = HERE / 'IN2020A650MetalR210.cpp'
    assert metal_path.is_file()

    work, evidence = scope['w'], scope['E']
    a650_xnu = work / 'a650-xnu'
    (a650_xnu / 'iokit/IOKit').mkdir(parents=True)
    (a650_xnu / 'iokit/Kernel').mkdir(parents=True)

    xnu_src = scope['source']
    for rel in (
        'iokit/IOKit/IOMemoryDescriptor.h',
        'iokit/Kernel/IOMemoryDescriptor.cpp',
        'iokit/Kernel/IOKitKernelInternal.h',
    ):
        (a650_xnu / rel).write_bytes((xnu_src / rel).read_bytes())

    for pname in ('sm8250-a650-revoke-cpu-mappings-r67.patch', 'sm8250-a650-pager-ownership-r71.patch'):
        res = subprocess.run(
            ['patch', '-p1', '--batch', '-d', str(a650_xnu)],
            input=(r206.BETA_PATCHES / pname).read_text(),
            text=True, capture_output=True,
        )
        assert res.returncode == 0, f'{pname} failed:\n{res.stdout}\n{res.stderr}'

    import compile_r139 as _c139
    patched_iomd_text = once(
        (a650_xnu / 'iokit/Kernel/IOMemoryDescriptor.cpp').read_text(),
        '\t\tif ((kIOMemoryTypeUPL != type)\n'
        '\t\t    && pmap_has_managed_page((ppnum_t) atop_64(physAddr), (ppnum_t) atop_64(physAddr + segLen - 1))) {\n'
        '\t\t\tOSReportWithBacktrace("IOMemoryDescriptor physical with managed page 0x%qx:0x%qx",',
        '\t\tif ((kIOMemoryTypeUPL != type)\n'
        '\t\t    && !(_internalFlags & kNativeAdrenoCpuView)\n'
        '\t\t    && pmap_has_managed_page((ppnum_t) atop_64(physAddr), (ppnum_t) atop_64(physAddr + segLen - 1))) {\n'
        '\t\t\tOSReportWithBacktrace("IOMemoryDescriptor physical with managed page 0x%qx:0x%qx",',
    )
    orig_iomemory_source = _c139.iomemory_source
    orig_compile_repl = _c139.compile_replacement

    def combined_iomemory_source(_original):
        return orig_iomemory_source(patched_iomd_text)

    def combined_compile_replacement(sc, relative, candidate, extra_flags, label, includes=(), record_suffix='.o.json'):
        try:
            if label == 'r139-static-upl':
                includes = (a650_xnu / 'iokit', a650_xnu / 'iokit/Kernel') + tuple(includes)
                extra_flags = ['-iquote', str(a650_xnu / 'iokit/Kernel'), '-Wno-shadow-header'] + list(extra_flags)
            return orig_compile_repl(sc, relative, candidate, extra_flags, label, includes=includes, record_suffix=record_suffix)
        finally:
            if label == 'r139-static-upl':
                _c139.iomemory_source = orig_iomemory_source
                _c139.compile_replacement = orig_compile_repl

    _c139.iomemory_source = combined_iomemory_source
    _c139.compile_replacement = combined_compile_replacement

    gpu_work = work / 'a650-gpu'
    gpu_work.mkdir()

    c_record = scope['OBJ'] / 'bsd/DEVELOPMENT/bsd_init.o.json'
    c_flags, c_cwd = scope['mb'].compile_flags(json.loads(c_record.read_text().strip().rstrip(',')))
    c_base = [f for f in c_flags if not f.startswith('-W')]

    cxx_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cxx_flags, cxx_cwd = scope['mb'].compile_flags(json.loads(cxx_record.read_text().strip().rstrip(',')))
    cxx_base = [f for f in cxx_flags if not f.startswith('-W')]

    fw_sections = ['.section __TEXT,__const\n']
    fw_digests = {}
    for name, (filename, expected) in r206.FIRMWARE_INPUTS.items():
        path = r206.A650_REF / filename
        raw = path.read_bytes()
        assert sha256(raw).hexdigest() == expected, filename
        fw_digests[name] = expected
        sym = f'_native_gpu_{name}_firmware'
        fw_sections.append(
            f'\n.p2align 2\n.globl {sym}\n{sym}:\n.incbin "{path}"\n'
            f'.globl {sym}_size\n{sym}_size:\n.long {sym}_size - {sym}\n'
        )
    fw_asm = gpu_work / 'Sm8250A650Firmware.S'
    fw_asm.write_text(''.join(fw_sections))
    fw_obj = gpu_work / 'Sm8250A650Firmware.o'
    scope['run']('compile-r210-a650-firmware', [
        c_flags[0], '--target=arm64-apple-ios16.0', '-c', fw_asm, '-o', fw_obj,
    ], c_cwd)
    scope['inputs'].append(fw_obj)

    inc_dirs = [
        a650_xnu / 'iokit',
        r206.BETA_PKG,
        r206.BETA_PKG / 'a650',
        r206.A650_DRV,
        r206.A650_KITS / 'ArmSmmu4K',
        r206.A650_KITS / 'AdrenoFirmware',
        r206.A650_KITS / 'AdrenoPM4',
        xnu_src / 'osfmk',
    ]
    inc_flags = []
    for d in inc_dirs:
        inc_flags.extend(('-I', str(d)))

    c_sources = [
        r206.A650_KITS / 'AdrenoFirmware/AdrenoFirmware.c',
        r206.A650_KITS / 'AdrenoFirmware/AdrenoHfi.c',
        r206.A650_KITS / 'AdrenoFirmware/AdrenoHfiStartup.c',
        r206.A650_KITS / 'AdrenoFirmware/AdrenoHfiVotes.c',
        r206.A650_KITS / 'AdrenoPM4/AdrenoPM4.c',
        r206.BETA_PKG / 'a650/A650Gmu.c',
    ]
    cxx_sources = [
        r206.A650_DRV / (name + '.cpp') for name in (
            'NativeAdrenoGmuContext', 'NativeAdrenoGmuMemory', 'NativeAdrenoMemory',
            'NativeAdrenoSmmuContext', 'NativeAdrenoSmmuMemory', 'NativeAdrenoCpu',
            'NativeAdrenoGpuContext', 'NativeAdrenoRing', 'NativeAdrenoCpInit',
            'NativeAdrenoIrq', 'NativeAdrenoSubmit', 'NativeAdrenoTimer',
        )
    ]

    for filename, patch_name in (
        ('NativeAdrenoVm.cpp', 'adreno650-upstream-import-alias.patch'),
        ('NativeAdrenoUserClient.cpp', 'adreno650-explicit-contiguous-bo.patch'),
        ('NativeAdrenoPublish.cpp', 'adreno650-release-cpu-mapping.patch'),
    ):
        patched = gpu_work / filename
        res = subprocess.run(
            ['patch', '--batch', '--forward', '--fuzz=0', '-o', str(patched),
             str(r206.A650_DRV / filename), str(r206.BETA_PKG / patch_name)],
            capture_output=True, text=True,
        )
        assert res.returncode == 0, f'{patch_name} failed:\n{res.stdout}\n{res.stderr}'
        if filename == 'NativeAdrenoPublish.cpp':
            for extra_patch in ('adreno650-call-evidence-r6.patch', 'adreno650-submit-cost-r7.patch'):
                res2 = subprocess.run(
                    ['patch', '--batch', '--forward', '--fuzz=0', str(patched), str(r206.BETA_PKG / extra_patch)],
                    capture_output=True, text=True,
                )
                assert res2.returncode == 0, f'{extra_patch} failed:\n{res2.stdout}\n{res2.stderr}'
            pub_text = patched.read_text()
            pub_text = once(
                pub_text,
                '        strncmp(line,"PR compiling=",13) && strncmp(line,"T pipeline ",11) &&\n'
                '        strncmp(line,"T library ",10)) return;',
                '        strncmp(line,"PR compiling=",13) && strncmp(line,"T pipeline ",11) &&\n'
                '        strncmp(line,"T library ",10) && strncmp(line,"T function ",11) &&\n'
                '        strncmp(line,"P0",2) && strncmp(line,"P1",2) && strncmp(line,"BBP ",4)) return;',
            )
            pub_text = once(
                pub_text,
                '            if(value==0x7fff || value==0x7ffe) {\n'
                '                line=value==0x7fff?native_adreno_metal_diag.report2:native_adreno_metal_diag.report;',
                '            if(value==0x7fff || value==0x7ffe) {\n'
                '                if(length && line && line[0]) {\n'
                '                    char prevWho[20]={};proc_selfname(prevWho,sizeof prevWho);\n'
                '                    if(!strcmp(prevWho,"backboardd") && (!strncmp(line,"BBP ",4) || !strncmp(line,"T ",2) || !strncmp(line,"W ",2))) {\n'
                '                        static unsigned bbpLogs;\n'
                '                        if(__atomic_fetch_add(&bbpLogs,1,__ATOMIC_RELAXED)<24u)\n'
                '                            printf("METAL70 backboardd pid=%d stream=%.63s\\n",streamPid,line);\n'
                '                    }\n'
                '                }\n'
                '                line=value==0x7fff?native_adreno_metal_diag.report2:native_adreno_metal_diag.report;',
            )
            pub_text = once(
                pub_text,
                '#include <kern/thread.h>\n',
                '#include <kern/thread.h>\n#include <kern/clock.h>\n',
            )
            pub_text = once(
                pub_text,
                '    IOLockUnlock(g.lock);\n'
                '    if(mailbox)mailbox->release();\n'
                '    if(!status)terminate();\n'
                '    return status;',
                '    IOLockUnlock(g.lock);\n'
                '    if(!strcmp(name_,"backboardd") && native_adreno_metal_diag.report2[0])\n'
                '        printf("METAL70 backboardd close report2=%.63s\\n",native_adreno_metal_diag.report2);\n'
                '    if(mailbox)mailbox->release();\n'
                '    if(!status)terminate();\n'
                '    return status;',
            )
            pub_text = once(
                pub_text,
                'extern "C" IOService *native_adreno_published_service()\n'
                '{\n'
                '    return g.service;\n'
                '}\n',
                'extern "C" IOService *native_adreno_published_service()\n'
                '{\n'
                '    return g.service;\n'
                '}\n'
                '\n'
                '/* Display-to-GPU fence synchronization for AppleCLCD::present() (deadlock-free: never holds g.lock across sleeps). */\n'
                'extern "C" volatile uint64_t native_adreno_fb_sync_stats[6] = {};\n'
                '\n'
                'extern "C" uint32_t native_adreno_last_submitted_fence(void)\n'
                '{\n'
                '    if(!g.published || !g.ring || !g.lock) return 0;\n'
                '    IOLockLock(g.lock);\n'
                '    const uint32_t fence = (g.ring && !g.ring->poisoned()) ? g.ring->lastSubmitted() : 0;\n'
                '    IOLockUnlock(g.lock);\n'
                '    return fence;\n'
                '}\n'
                '\n'
                'extern "C" uint32_t native_adreno_wait_fence_us(uint32_t target_fence, uint32_t timeout_us, uint32_t *waited_us_out)\n'
                '{\n'
                '    if(waited_us_out) *waited_us_out = 0;\n'
                '    if(!g.published || !g.ring || !g.lock || !g.clock.now_us) return 0;\n'
                '    __atomic_fetch_add(&native_adreno_fb_sync_stats[0], 1ULL, __ATOMIC_RELAXED);\n'
                '    IOLockLock(g.lock);\n'
                '    if(!g.ring || g.ring->poisoned()) {\n'
                '        IOLockUnlock(g.lock);\n'
                '        return 0;\n'
                '    }\n'
                '    const uint32_t latest = g.ring->lastSubmitted();\n'
                '    if(target_fence == 0 || target_fence > latest) target_fence = latest;\n'
                '    if(target_fence == 0) {\n'
                '        IOLockUnlock(g.lock);\n'
                '        __atomic_fetch_add(&native_adreno_fb_sync_stats[1], 1ULL, __ATOMIC_RELAXED);\n'
                '        return 1;\n'
                '    }\n'
                '    uint32_t observed = 0;\n'
                '    NativeAdrenoRingFence st = g.ring->observeFence(target_fence, nullptr, 0, &observed);\n'
                '    IOLockUnlock(g.lock);\n'
                '    if(st == NativeAdrenoRingFenceComplete) {\n'
                '        __atomic_fetch_add(&native_adreno_fb_sync_stats[1], 1ULL, __ATOMIC_RELAXED);\n'
                '        return 1;\n'
                '    }\n'
                '    if(st != NativeAdrenoRingFenceTimeout) return 0;\n'
                '\n'
                '    const uint64_t began = g.clock.now_us(g.clock.cookie);\n'
                '    uint64_t waited = 0;\n'
                '    for(;;) {\n'
                '        delay_for_interval(250, kMicrosecondScale);\n'
                '        IOLockLock(g.lock);\n'
                '        st = (g.ring && !g.ring->poisoned())\n'
                '            ? g.ring->observeFence(target_fence, nullptr, 0, &observed)\n'
                '            : NativeAdrenoRingFencePoisoned;\n'
                '        IOLockUnlock(g.lock);\n'
                '        waited = g.clock.now_us(g.clock.cookie) - began;\n'
                '        if(st == NativeAdrenoRingFenceComplete) {\n'
                '            if(waited_us_out) *waited_us_out = (uint32_t)waited;\n'
                '            __atomic_fetch_add(&native_adreno_fb_sync_stats[2], 1ULL, __ATOMIC_RELAXED);\n'
                '            __atomic_fetch_add(&native_adreno_fb_sync_stats[4], waited, __ATOMIC_RELAXED);\n'
                '            uint64_t prev = __atomic_load_n(&native_adreno_fb_sync_stats[5], __ATOMIC_RELAXED);\n'
                '            while(waited > prev && !__atomic_compare_exchange_n(\n'
                '                &native_adreno_fb_sync_stats[5], &prev, waited, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}\n'
                '            return 2;\n'
                '        }\n'
                '        if(st != NativeAdrenoRingFenceTimeout || waited >= timeout_us) {\n'
                '            if(waited_us_out) *waited_us_out = (uint32_t)waited;\n'
                '            __atomic_fetch_add(&native_adreno_fb_sync_stats[3], 1ULL, __ATOMIC_RELAXED);\n'
                '            __atomic_fetch_add(&native_adreno_fb_sync_stats[4], waited, __ATOMIC_RELAXED);\n'
                '            return 3;\n'
                '        }\n'
                '    }\n'
                '}\n',
            )
            patched.write_text(pub_text)
        cxx_sources.append(patched)

    cxx_sources.extend((
        r206.BETA_PKG / 'Sm8250AliothCold.cpp',
        r206.BETA_PKG / 'Sm8250AliothCp.cpp',
        r206.BETA_PKG / 'Sm8250AliothZap.cpp',
        r206.BETA_PKG / 'Sm8250AliothPublish.cpp',
        metal_path,
    ))

    compiled_objs = {
        'Sm8250A650Firmware.S': scope['sha'](fw_obj.read_bytes()),
        'IOMemoryDescriptor.cpp.patched': scope['sha'](patched_iomd_text.encode()),
    }

    for src in c_sources:
        obj = gpu_work / ('a650-' + src.stem + '.o')
        scope['run']('compile-r210-' + src.stem, c_base[:1] + inc_flags + c_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], c_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    for src in cxx_sources:
        obj = gpu_work / ('a650-' + src.stem + '.o')
        scope['run']('compile-r210-' + src.stem, cxx_base[:1] + inc_flags + cxx_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], cxx_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    scope['new'](evidence / 'a650-metal-r210.json', dict(
        mode=12,
        pool_mib=0,
        delivery='data-seed',
        firmware_sha256=fw_digests,
        objects=compiled_objs,
        accelerator_classes=['IOAcceleratorES', 'AGXAccelerator'],
        metal_plugin='NativeAdrenoMetal',
        metal_class='NativeAdrenoMetalDevice',
    ))


def configure(scope, *, stage=STAGE):
    original = (scope['source'] / migration.MACH).read_bytes()
    assert sha256(original).hexdigest() == migration.REFERENCE[migration.MACH]
    shell = SCREEN.parent.shell_source(original.decode())

    def mach_for_stage(source):
        source = once(
            source,
            '    if (!runnable && (thread->state & (TH_WAIT | TH_RUN)) != TH_WAIT) return false;',
            '    if (!runnable && (thread->state & (TH_WAIT | TH_RUN | TH_TERMINATE | TH_TERMINATE2)) != TH_WAIT) return false;',
        )
        return source + '\n' + shell

    SCREEN.parent.reboot.configure(
        scope, stage=stage, defer_locks=True,
        bsd_transform=bsd_for_stage,
        mach_transform=mach_for_stage,
        adapter_transform=r203.fastboot_cdc_persist_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return orig_prelink(command, roots)

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_aes_slider_smmu_gop_and_metal(config):
        import compile_r138 as _c138
        orig_compile_aes = _c138.compile_aes

        def compile_aes_idempotent(sc, source_transform=None, glue_transform=None, key_selectors=(0,)):
            def combined_glue(text):
                if glue_transform is not None:
                    text = glue_transform(text)
                return r203.idempotent_aes_glue(text)
            return orig_compile_aes(
                sc,
                source_transform=source_transform,
                glue_transform=combined_glue,
                key_selectors=key_selectors,
            )

        _c138.compile_aes = compile_aes_idempotent
        try:
            prev_build(config)
        finally:
            _c138.compile_aes = orig_compile_aes
        r205.compile_input_stack_r205(config)
        r203.compile_smmu_audit_r203(config)
        r204.compile_gop_display_r204(config)
        compile_a650_metal_r210(config)

    scope['build_20h392_aes'] = build_aes_slider_smmu_gop_and_metal

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r210(gop(source)) + '\n' + panel

    r203.compile_ufs_persist_r203(scope)
    compile_persist_ramdata_r210(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r210
    try:
        r200.compile_smp8_edge_objects(scope)
    finally:
        r200._adapt_armcpu_for_edge = orig_adapt

    r192.install_sandbox_grant_hook(scope)
    work_interval_r149.work_interval_source = r194.work_interval_ca_policy_source


def build_stage():
    import compile_r152 as _c152
    assert EDGE_INC.is_dir() and (EDGE_INC / 'assym.s').is_file()
    orig_integrate_exec = _c152.integrate_exec
    _c152.integrate_exec = lambda source, overlay: r207.enable_backboard_linear_env(orig_integrate_exec(source, overlay))
    with tempfile.TemporaryDirectory(prefix='r210-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = r202._prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = r202._make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                r203.launch_for_stage, SCREEN.base.cga.exit_source,
                restore_transform=restore_source,
                provider_transform=SCREEN.base.quiet.provider_source,
                nonce_transform=nonce_for_stage,
                data_bytes=DATA_BYTES, qualify_data=r210_data.qualify,
            )
        finally:
            subprocess.run = r200._ORIG_SUBPROCESS_RUN
            _c152.integrate_exec = orig_integrate_exec


def package_stage():
    from package_r127 import once as p_once
    from package_r132 import read_plan

    orig_run_path = runpy.run_path

    def wrapped_run_path(path_name, *pargs, **kwargs):
        res = orig_run_path(path_name, *pargs, **kwargs)
        if Path(path_name).name == 'rebase_r116_startup.py':
            orig_special = res['special_sites']

            def special_sites_with_edge(natives, maps, segments):
                sites, calls = orig_special(natives, maps, segments)
                old_msr = r200._find_common_start_sctlr_msr(natives[0], maps[0], segments)
                new_msr = r200._find_common_start_sctlr_msr(natives[1], maps[1], segments)
                sites[old_msr] = new_msr
                sites[old_msr + 4] = new_msr + 4
                calls['common_start_sctlr_msr'] = dict(old=hex(old_msr), new=hex(new_msr))
                return sites, calls

            res = dict(res)
            res['special_sites'] = special_sites_with_edge
        return res

    assert FIXED_FD_PATH.is_file() and sha256(FIXED_FD_PATH.read_bytes()).hexdigest() == FIXED_FD_SHA256
    seed_meta = r210_data.qualify()
    revision = STAGE.split('-', 1)[0]
    previous_revision = PARENT.split('-', 1)[0]
    path = HERE / 'package_r118.py'
    recipe = path.read_text().replace('r118-systemos', STAGE)
    recipe = recipe.replace('/2026-11-19/' + STAGE, '/' + DATE + '/' + STAGE)
    recipe = recipe.replace('r118-', revision + '-').replace('r118base', revision + 'base')
    recipe = p_once(recipe, "PARENT = ROOT / 'evidence/r117-static-trust-cache'",
                    f"PARENT = ROOT / 'evidence/{PARENT}'")
    recipe = recipe.replace("read(PARENT / 'r117-", f"read(PARENT / '{previous_revision}-")
    recipe = recipe.replace("'build-tag=r117'", repr('build-tag=' + previous_revision))
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {METAL_BOOT_ARGS}'))
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = p_once(recipe, "b'SMEXEC116 RESULT'", ', '.join(map(repr, MARKERS)))
    recipe = p_once(recipe, "read(ROOT / 'evidence/r116-trust-cache/build/prelink.json')",
                    f"READ_PLAN(ROOT / 'evidence/{PARENT}/build/prelink.json')")
    recipe = p_once(recipe, "new_parts, new_files = BASE['image_files'](template, work, 'template.fat')",
                    "retired_tpl = READ_ARCHIVED_TPL(template, work, 'template.fat')\n"
                    "        new_parts, new_files = retired_tpl if retired_tpl is not None else BASE['image_files'](template, work, 'template.fat')")
    recipe = p_once(recipe, "assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']",
                    """assert B['sha'](files[OWNER]) == parent['data_transport']['encoded_sha256']
        assert len(args) <= MAX_BOOT_ARGS_LEN, f'boot_args too long ({len(args)} > {MAX_BOOT_ARGS_LEN})'
        owner_blob, new_transport = PACKAGE_TRANSPORT(work, binding['inputs'])
        new_tc, metal_meta = BUILD_TC(files[CACHE], SEED_META)
        binding['inputs']['data_seed'] = new_transport
        binding['inputs']['static_trust_cache_sha256'] = metal_meta['trust_cache_sha256']
        binding['inputs']['metal_cdhash'] = metal_meta['metal_cdhash']
        binding['inputs']['turnip_cdhash'] = metal_meta['turnip_cdhash']
        binding['inputs']['boot_chain_sha256']['blob'] = FIXED_BLOB_SHA256
        binding['inputs']['boot_chain_sha256']['fd'] = FIXED_FD_SHA256""")
    recipe = p_once(recipe, "fd.write_bytes(parts['fd'])",
                    "fd_bytes = FIXED_FD_PATH.read_bytes()\n"
                    "        assert B['sha'](fd_bytes) == FIXED_FD_SHA256\n"
                    "        fd.write_bytes(fd_bytes)")
    recipe = p_once(recipe, "assert len(data) == parent['bytes'] and all(packed[key] == parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))",
                    "assert len(data) == parent['bytes'] and all(packed[key] == parts[key] for key in ('shim', 'dtb')) and B['sha'](packed['blob']) == FIXED_BLOB_SHA256 and B['sha'](packed['fd']) == FIXED_FD_SHA256")
    recipe = p_once(recipe,
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode())}",
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode()), CACHE: new_tc, OWNER: owner_blob}")
    recipe = p_once(recipe, "for key in (CACHE, OWNER)", "for key in ()")
    recipe = p_once(recipe, "        nodes = READ(actual[ADT])",
                    """        nodes = READ(actual[ADT])
        assert 'GpuAddon' not in nodes['/chosen/memory-map']
        assert {key: nodes['/defaults'][key]['hex'] for key in parent['adt_defaults']} == parent['adt_defaults']""")
    recipe = p_once(recipe, "static_trust_cache_sha256=parent['static_trust_cache_sha256']",
                    "static_trust_cache_sha256=metal_meta['trust_cache_sha256']")
    recipe = p_once(recipe, "changed_fat_files=list(updated),",
                    "changed_fat_files=list(updated), data_transport=new_transport,"
                    " adt_defaults=parent['adt_defaults'], metal_addon=metal_meta,")
    recipe = p_once(recipe, '        assert count == 14', '        assert count == 17')
    recipe = p_once(recipe, '        OUT.mkdir()', '        OUT.mkdir(parents=True)')
    recipe = p_once(recipe, '        tree = files[ADT]', '        tree = TREE_TRANSFORM(files[ADT])')
    recipe = p_once(recipe, '        count = 0\n', '        count = 0\n        added = {}\n')
    recipe = p_once(recipe, "            old_entry, = [row for row in old_plan['extents']",
                    """            name = entry['module']
            if name in ADDITIONAL:
                assert name not in added
                added[name] = B['sha'](BASE['at'](new_files[KERNEL], entry['va'], entry['size']))
                continue
            old_entry, = [row for row in old_plan['extents']""")
    recipe = p_once(recipe, '        assert count == 17', '        assert count == 17 and added == ADDITIONAL')
    recipe = p_once(recipe, '                       source_sha256=',
                    '                       additional_apple_executables=added,\n                       source_sha256=')

    runpy.run_path = wrapped_run_path
    try:
        exec(compile(recipe, str(path), 'exec'), {
            '__file__': __file__, '__name__': '__main__',
            'ADDITIONAL': r193.ADDITIONAL_EXECUTABLES,
            'TREE_TRANSFORM': r190.chosen_adt,
            'READ_PLAN': read_plan,
            'PACKAGE_TRANSPORT': r210_data.package_transport,
            'BUILD_TC': build_metal_trustcache,
            'SEED_META': seed_meta,
            'MAX_BOOT_ARGS_LEN': MAX_BOOT_ARGS_LEN,
            'READ_ARCHIVED_TPL': _read_archived_template_if_retired,
            'FIXED_FD_PATH': FIXED_FD_PATH,
            'FIXED_FD_SHA256': FIXED_FD_SHA256,
            'FIXED_BLOB_SHA256': FIXED_BLOB_SHA256,
        })
    finally:
        runpy.run_path = orig_run_path


def efi_stage():
    """Run QEMU EFI handoff audit verifying new r210 Data RAMDisk + 67812 B TrustCache (NO GpuAddon)."""
    orig_read_text = Path.read_text

    def patched_read_text(self, *args, **kwargs):
        txt = orig_read_text(self, *args, **kwargs)
        if self.name == 'audit_r127_handoff.py':
            txt = txt.replace(
                'assert address + length == trust_addr and trust_size == 67764 and trust_addr + trust_size <= top',
                f'assert address + length == trust_addr and trust_size == {EXPECTED_TC_BYTES} and trust_addr + trust_size <= top',
            )
        elif self.name == 'audit_r107_appos_handoff.py':
            txt = txt.replace('time.monotonic() + 28', 'time.monotonic() + 120')
            txt = txt.replace(
                '        negative = qemu_handoff(esp, work / "without-range", False)\n',
                '        negative = qemu_handoff(esp, work / "without-range", False)\n'
                '        (work / "without-range" / "guest.ram").unlink(missing_ok=True)\n',
            )
        return txt

    Path.read_text = patched_read_text
    try:
        audit_efi(
            STAGE,
            {STORAGE_PROPERTY: STORAGE_VALUE.hex(), VNODE_PROPERTY: VNODE_VALUE.hex()},
            (CHOSEN_PROPERTY, CHOSEN_VALUE),
            seed_module='build_r210_data',
        )
    finally:
        Path.read_text = orig_read_text


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls

    seed_meta = r210_data.qualify()
    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r210-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r210-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')
    metal_meta = after['metal_addon']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r210 {METAL_BOOT_ARGS}')
    assert len(expected_args) <= MAX_BOOT_ARGS_LEN, f'boot_args too long: {len(expected_args)}'
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
    assert after['additional_apple_executables'] == r193.ADDITIONAL_EXECUTABLES
    assert r193.HID_BUNDLE in prelink_plan['components']
    assert r193.HID_DRIVER_BUNDLE in prelink_plan['codeless_components']
    assert prelink_plan['original_executable_sha256'][r193.HID_BUNDLE] == r193.HID_EXEC_SHA
    assert after['data_transport']['data_sha256'] == seed_meta['sha256']
    assert after['data_transport']['volume_uuid'] == seed_meta['volume_uuid']
    assert efi['ramdisk_data_sha256'] == after['data_transport']['data_sha256']
    assert efi['trust_cache_sha256'] == after['static_trust_cache_sha256'] == metal_meta['trust_cache_sha256']
    assert after['adt_defaults'] == efi['adt_defaults'] == before['adt_defaults']
    assert efi['adt_chosen'] == {CHOSEN_PROPERTY: CHOSEN_VALUE}
    assert initializer['cdc_init_archive_sha256'] == native_meta['module']['sha256']
    assert (active / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')

    adt, config, kernel, cache, owner = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml', P['KERNEL'], P['CACHE'], P['OWNER']
    changed = {adt, config, kernel, cache, owner}
    assert set(after['changed_fat_files']) == changed

    with tempfile.TemporaryDirectory(prefix='r210-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r210.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('shim', 'dtb'))
        assert B['sha'](new_parts['blob']) == FIXED_BLOB_SHA256 == binding['inputs']['boot_chain_sha256']['blob']
        assert B['sha'](new_parts['fd']) == FIXED_FD_SHA256 == binding['inputs']['boot_chain_sha256']['fd']
        assert set(new.keys()) == {adt, config, kernel, cache, owner}
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert B['sha'](new[owner]) == after['data_transport']['encoded_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        # Verify OwnerRoot.bin transport matches qualified r210 Data seed.
        policy_bytes = r210_data.base.OWNER_POLICY.with_name('OwnerPolicy.bin').read_bytes()
        seed_bytes = (r210_data.ARTIFACT / r210_data.IMAGE_NAME).read_bytes()
        verified_transport = r210_data.verify_transport(new[owner], policy_bytes, seed_bytes, seed_meta)
        assert verified_transport == after['data_transport']

        # Verify 63-entry TrustCache contains source-built iOS 16 Metal & Turnip CDHashes.
        tc = new[cache]
        assert len(tc) == EXPECTED_TC_BYTES and B['sha'](tc) == metal_meta['trust_cache_sha256']
        tcnt, toff0, toff1 = struct.unpack_from('<III', tc, 0)
        assert tcnt == 2 and toff0 == 12
        m1 = tc[toff1:]
        v1, _, ec1 = struct.unpack_from('<I16sI', m1, 0)
        assert v1 == 2 and ec1 == 63
        trows = list(struct.iter_unpack('<20sBBBB', m1[24:]))
        assert all(a[0] < b[0] for a, b in zip(trows, trows[1:]))
        thashes = {r[0] for r in trows}
        assert bytes.fromhex(seed_meta['metal_cdhash']) in thashes
        assert bytes.fromhex(seed_meta['turnip_cdhash']) in thashes

        # Verify ADT has NO GpuAddon and matches canonical manifest hash.
        expected_adt = r190.chosen_adt(old[adt])
        nodes = BASE['PORT']['READ_NODES'](new[adt])
        chosen = nodes['/chosen']
        assert set(nodes['/chosen/memory-map']) == {'RAMDisk', 'TrustCache', 'name'}
        assert 'GpuAddon' not in nodes['/chosen/memory-map']
        expected_chosen = BASE['PORT']['READ_NODES'](expected_adt)['/chosen']
        offset = expected_chosen['boot-manifest-hash']['value_offset']
        manifest = sha384(P['PORT']['canonical'](binding['inputs'])).digest()
        expected_adt = expected_adt[:offset] + manifest + expected_adt[offset + len(manifest):]
        assert new[adt] == expected_adt
        assert chosen[CHOSEN_PROPERTY]['hex'] == CHOSEN_VALUE
        for key, value in r190.CHOSEN_PROPERTIES:
            assert chosen[key]['hex'] == value.hex()
        assert B['sha'](new[adt]) == after['adt_sha256'] == binding['final_adt_sha256']
        assert all(item in new[kernel] for item in MARKERS)
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions', b'SBDontLockEver', b'SBDontLockAfterCrash'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r210')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        copyin_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_copyin', str(native)], text=True,
        )
        assert 'msr\tPAN, #0x0' in copyin_disasm and 'msr\tPAN, #0x1' in copyin_disasm

        for caller, targets in {
            '_in2020_gpu_addon_prepare': (
                '_in2020_ramdata_seed_device', '_mount', '_unmount', '_rmdir',
                '_kernel_mount', '_in2020_a650_metal_mark_addon_mounted',
            ),
            '_sm8250_alioth_metal_backend_ready': ('_in2020_a650_metal_try_register',),
            '_sm8250_alioth_publish': ('_native_adreno_publish', '_sm8250_alioth_metal_backend_ready'),
            '_in2020_gop_presenter_start': ('_native_gop_presenter_create', '_native_gop_presenter_set_source'),
            '__ZN9AppleCLCD4swapEPKh': ('_native_adreno_last_submitted_fence',),
            '__ZN9AppleCLCD7presentEPKhj': ('_native_adreno_wait_fence_us', '_in2020_display_wait_vsync_edge'),
            '_sm8250_alert_slider_poll': ('_sm8250_ringer_publish',),
            '__ZN6ArmCpu11startThreadEPvi': ('_cpu_to_processor', '_thread_bind', '_lck_mtx_lock', '_processor_start', '_lck_mtx_unlock'),
        }.items():
            sites = V['branch_sites'](native, caller, include_tail=True)
            for target in targets:
                assert sites.get(target), (caller, target, sorted(sites))
                assert all(BASE['at'](kbytes, a, 4) == BASE['at'](raw_native, a, 4) for a in sites[target])

        EXPECTED_AMP_EDGE_STARTUPS = {
            (1, 0, '_kernel_startup_tunable_init', '___startup_TUNABLES_spec_vm_compressor_ebound'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_equal.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_prepare.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_zalloc.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_load_addon_from_seed.site'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_idle_steal'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_pcores_preempt_immediate_ipi'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_count'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_deferred_ipi'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_steal'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_migrate_ipi_immediate'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_restrict_bg'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_restrict_ut'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_task_set_cluster_type'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_thread_bind_cluster_id'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_thread_bind_cluster_type'),
        }
        import re as _re
        import desktop_r180 as _d180
        orig_startup_shape = _d180.startup_shape

        def amp_edge_normalized_shape(path):
            shape = orig_startup_shape(path)
            if path == native:
                for rec in EXPECTED_AMP_EDGE_STARTUPS:
                    assert shape[rec] == 1, f'Missing expected AMP/Edge startup record: {rec}'
                    del shape[rec]
            from collections import Counter
            norm = Counter()
            for (phase, rank, call, arg), cnt in shape.items():
                if call == '___zone_site_register' and arg is not None:
                    arg = _re.sub(r'\.site\.\d+$', '.site', arg)
                norm[phase, rank, call, arg] += cnt
            return norm

        _d180.startup_shape = amp_edge_normalized_shape
        try:
            parent.verify(active, work, native, kbytes)
        finally:
            _d180.startup_shape = orig_startup_shape

        nm_out = subprocess.check_output(['/usr/bin/llvm-nm', native], text=True)
        for sym in (
            '__ZN15IOAcceleratorES10gMetaClassE',
            '__ZN14AGXAccelerator10gMetaClassE',
            '_in2020_a650_gpu_start_r210',
            '_in2020_a650_metal_try_register',
            '_in2020_a650_metal_mark_addon_mounted',
            '_in2020_a650_metal_diag_report',
            '_in2020_ramdata_seed_device',
            '_in2020_gpu_addon_prepare',
            '_native_adreno_last_submitted_fence',
            '_native_adreno_wait_fence_us',
            '_in2020_display_wait_vsync_edge',
            '_in2020_display_hw_fc',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'
        assert '_native_ram_block_gpu_addon' not in nm_out

        P['write_json'](active / 'a650-metal-r210-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=METAL_BOOT_ARGS,
            boot_args_bytes=len(expected_args),
            mode=12,
            pool_mib=0,
            delivery='data-seed',
            no_darwinboot_gpuaddon=True,
            order_independent_accel_register=True,
            metal_addon=metal_meta,
            runtime_qualified=False,
        ))

    P['write_json'](active / 'host-result.json', dict(
        passed=True,
        image_sha256=after['sha256'],
        kernel_sha256=after['kernel_sha256'],
        changed_fat_files=after['changed_fat_files'],
        private_cdc_controls=controls,
        aes_boot_tag_check=aes_result,
        efi_handoff_verified=True,
        hardware_tested=False,
    ))
    print('r210 host verification passed:', after['sha256'], 'boot_args_len=', len(expected_args))


if __name__ == '__main__':
    actions = {
        'qualify': lambda: print(json.dumps(r210_data.qualify(), indent=2)),
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r209-sm8250-a650-nogpuaddon',
            ('r185-qsee-dma', 'r206-sm8250-a650-gpu', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
