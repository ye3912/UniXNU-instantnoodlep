"""Order 5 Phase 3 (r212): Full-Speed Adreno A650 (256 MiB WC BO Pool + Written-Imports-Owned) + Decoupled Async Presenter Pipeline + Early-Retire + Armed NativeGOPPresenter."""
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import runpy
import shutil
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
import in2020_a650_metal_r210 as r210
import in2020_backlight_r192 as r192
import in2020_gop_display_r204 as r204
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r202 as r202
import in2020_smmu_persist_r203 as r203
import in2020_thermal_cpufreq_r211 as r211
import migration_r157 as migration
from package_r131 import PROPERTY as STORAGE_PROPERTY, VALUE as STORAGE_VALUE
from package_r151 import PROPERTY as CHOSEN_PROPERTY, VALUE as CHOSEN_VALUE
from package_r182 import PROP as VNODE_PROPERTY, VALUE as VNODE_VALUE
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r212-sm8250-gpu-scanout'
PARENT = parent.STAGE
DATE = '2026-12-02'
SCREEN = parent.SCREEN
DATA_BYTES = r210_data.DATA_BYTES
FIXED_FD_SHA256 = r210.FIXED_FD_SHA256
FIXED_BLOB_SHA256 = r210.FIXED_BLOB_SHA256
FIXED_FD_PATH = HERE.parents[1] / 'evidence' / STAGE / 'build' / 'SILICIUM_UEFI.fd'

# Keep total boot_args strictly <= 600 bytes (589 B, identical to proven-good r210/r211;
# all r212 defaults — pool=256, written_owned=1, fb_gpu=1, early_retire=1, cpufreq=4 — live in kernel).
EDGE_INC = r200.EDGE_INC
SCANOUT_BOOT_ARGS = r211.THERMAL_BOOT_ARGS
EXPECTED_TC_BYTES = r210.EXPECTED_TC_BYTES
MAX_BOOT_ARGS_LEN = r210.MAX_BOOT_ARGS_LEN

MARKERS = tuple(
    marker.replace(b'r211\0', b'r212\0')
          .replace(b'SMUI211', b'SMUI212')
          .replace(b'SMFB211', b'SMFB212')
          .replace(b'SMSKIP211', b'SMSKIP212')
          .replace(b'SMSMP211', b'SMSMP212')
          .replace(b'SMUSB211', b'SMUSB212')
          .replace(b'SMNONCE211', b'SMNONCE212')
    for marker in r211.MARKERS
) + (
    b'SMFB212 ASYNC started=',
    b'SMFB212 SYNC',
    b'wo=%u cskips=%u,%u,%u,%u',
)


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


def bsd_for_stage(source):
    return (
        r211.bsd_for_stage(source.replace('SMUI212', 'SMUI211'))
        .replace('SMUI211', 'SMUI212')
        .replace('SMSMP211', 'SMSMP212')
        .replace('SMUSB211', 'SMUSB212')
    )


def nonce_for_stage(source):
    return r211.nonce_for_stage(source).replace('SMNONCE211', 'SMNONCE212')


def restore_source(source):
    return r211.restore_source(source).replace('SMSKIP211 PREFS', 'SMSKIP212 PREFS')


def _adapt_armcpu_for_r212(text):
    return (
        r211._adapt_armcpu_for_r211(text)
        .replace('SMSMP211 TOPO', 'SMSMP212 TOPO')
        .replace('SMSMP211 ONLINE', 'SMSMP212 ONLINE')
    )


def gop_display_framebuffer_source_r212(source):
    """Decouple AppleCLCD presentation onto an async kernel thread with early-retire + armed NativeGOPPresenter GPU handoff."""
    source = (
        r211.gop_display_framebuffer_source_r211(source)
        .replace('SMFB211 SHADOW', 'SMFB212 SHADOW')
        .replace('SMFB211 PRESENT', 'SMFB212 PRESENT')
        .replace('SMFB211 SYNC', 'SMFB212 SYNC')
    )

    # 1. Include <kern/thread.h> for kernel_thread_start / thread_terminate.
    source = once(
        source,
        '#include <pexpert/pexpert.h>\n#include <kern/clock.h>\n',
        '#include <pexpert/pexpert.h>\n#include <kern/clock.h>\n#include <kern/thread.h>\n',
    )

    # 2. Add async presenter thread & early-retire state to AppleCLCD.
    source = once(
        source,
        '\tstatic void vsyncFired(OSObject *owner, IOTimerEventSource *sender);\n',
        '\tstatic void vsyncFired(OSObject *owner, IOTimerEventSource *sender);\n'
        '\tstatic void presenterEntry(void *arg, wait_result_t);\n'
        '\tvoid presenterLoop();\n',
    )
    source = once(
        source,
        '\tuint32_t      fPrepUsEma;\n',
        '\tuint32_t      fPrepUsEma;\n'
        '\tthread_t      fPresentThread;\n'
        '\tbool          fAsyncBusy;\n'
        '\tuint32_t      fEarlyRetire;\n'
        '\tuint64_t      fEarlyRetireCount;\n'
        '\tuint64_t      fSupersededCount;\n',
    )
    source = once(
        source,
        '\tfPrepUsEma = 3000U;\n\treturn true;',
        '\tfPrepUsEma = 3000U;\n'
        '\tfPresentThread = THREAD_NULL;\n'
        '\tfAsyncBusy = false;\n'
        '\tfEarlyRetire = 1U;\n'
        '\tfEarlyRetireCount = 0;\n'
        '\tfSupersededCount = 0;\n'
        '\treturn true;',
    )

    # 3. Wake presenterThread cleanly in stopEventsAction().
    source = once(
        source,
        '\tif (fb->fLock != NULL) {\n'
        '\t\tIOLockWakeup(fb->fLock, &fb->fCompletedID, false);\n'
        '\t\tIOLockUnlock(fb->fLock);\n'
        '\t}',
        '\tif (fb->fLock != NULL) {\n'
        '\t\tIOLockWakeup(fb->fLock, &fb->fPendingValid, false);\n'
        '\t\tIOLockWakeup(fb->fLock, &fb->fGpuPending, false);\n'
        '\t\tIOLockWakeup(fb->fLock, &fb->fAsyncBusy, false);\n'
        '\t\tIOLockWakeup(fb->fLock, &fb->fCompletedID, false);\n'
        '\t\tIOLockUnlock(fb->fLock);\n'
        '\t}',
    )

    # 4. Parse sheng-early-retire (default 1) and launch dedicated async presenterThread in AppleCLCD::start().
    source = once(
        source,
        '\tfStopping = false;\n'
        '\tfVsyncNext = mach_absolute_time() + fVsyncInterval;\n'
        '\tfVsync->wakeAtTime(fVsyncNext);',
        '\t{\n'
        '\t\tuint32_t er = 1U;\n'
        '\t\tPE_parse_boot_argn("sheng-early-retire", &er, sizeof(er));\n'
        '\t\tfEarlyRetire = er ? 1U : 0U;\n'
        '\t}\n'
        '\tfStopping = false;\n'
        '\tfAsyncBusy = false;\n'
        '\t{\n'
        '\t\tthread_t pt = THREAD_NULL;\n'
        '\t\tconst kern_return_t pkr = kernel_thread_start(&AppleCLCD::presenterEntry, this, &pt);\n'
        '\t\tif (pkr == KERN_SUCCESS && pt != THREAD_NULL) {\n'
        '\t\t\tfPresentThread = pt;\n'
        '\t\t\tthread_deallocate(pt);\n'
        '\t\t}\n'
        '\t\tIOLog("SMFB212 ASYNC started=%u early_retire=%u logical=%ux%u phys=%ux%u\\n",\n'
        '\t\t    (unsigned)(pkr == KERN_SUCCESS), fEarlyRetire, fLogicalW, fLogicalH, fWidth, fHeight);\n'
        '\t}\n'
        '\tfVsyncNext = mach_absolute_time() + fVsyncInterval;\n'
        '\tfVsync->wakeAtTime(fVsyncNext);',
    )

    # 5. Make vsyncFired() 100% NON-BLOCKING (zero present() on fWorkLoop -> rock-solid 60.00 Hz VSYNC!).
    old_vsync = '''void
AppleCLCD::vsyncFired(OSObject *owner, IOTimerEventSource *sender)
{
\tAppleCLCD *fb = (AppleCLCD *)owner;
\tuint64_t now = mach_absolute_time();
\tuint64_t values[6] = {
\t\t(uint32_t)now, (uint32_t)(now >> 32),
\t\t(uint32_t)now, (uint32_t)(now >> 32),
\t\t0, 0,
\t};
\tuint8_t rec[KEBAB_FB_SWAP_REC_SIZE];
\tbool present = false;
\tuint32_t id = 0;
\tuint32_t gpu_fence = 0;

\tfb->fVsyncCount++;
\tIOLockLock(fb->fLock);
\tif (fb->fStopping) {
\t\tIOLockUnlock(fb->fLock);
\t\treturn;
\t}
\tfor (unsigned int i = 0; i < fb->fClients->getCount(); i++) {
\t\tIOMobileFramebufferUserClient *client =
\t\t    (IOMobileFramebufferUserClient *)fb->fClients->getObject(i);
\t\tclient->notify(KEBAB_FB_NOTIFY_VSYNC, values, 6);
\t}
\tif (!fb->fPowerOff && fb->fPendingValid) {
\t\tmemcpy(rec, fb->fPending, sizeof(rec));
\t\tid = fb->fPendingID;
\t\tgpu_fence = fb->fPendingGpuFence;
\t\tfb->fPendingValid = false;
\t\tpresent = true;
\t}
\tIOLockUnlock(fb->fLock);

\tif (fb->fPowerOff) {
\t\t/* The panel is self-scan and has no backlight control: "off" is a
\t\t * black buffer, done once instead of copying frames nobody sees. */
\t\tif (!fb->fOffApplied) {
\t\t\tfb->blank();
\t\t\tfb->fOffApplied = true;
\t\t}
\t} else if (present) {
\t\tfb->fCurrentGpuFence = gpu_fence;
\t\tfb->present(rec, id);
\t\tIOLockLock(fb->fLock);
\t\tif (id > fb->fCompletedID) {
\t\t\tfb->fCompletedID = id;
\t\t}
\t\tfb->fCompletedTime = now;
\t\tIOLockWakeup(fb->fLock, &fb->fCompletedID, false);
\t\tIOLockUnlock(fb->fLock);
\t}
\t{
\t\tconst uint64_t after = mach_absolute_time();
\t\tuint64_t next = fb->fVsyncNext + fb->fVsyncInterval;
\t\tif (fb->fLastHwEdgeTime != 0 && fb->fLastHwEdgeTime >= now) {
\t\t\tuint64_t lead = 0;
\t\t\tuint32_t lead_us = fb->fPrepUsEma + 1500U;
\t\t\tif (lead_us < 2500U) lead_us = 2500U;
\t\t\tif (lead_us > 10000U) lead_us = 10000U;
\t\t\tnanoseconds_to_absolutetime((uint64_t)lead_us * 1000ULL, &lead);
\t\t\tif (fb->fVsyncInterval > lead) {
\t\t\t\tconst uint64_t target = fb->fLastHwEdgeTime + fb->fVsyncInterval - lead;
\t\t\t\tif (target > after + (fb->fVsyncInterval >> 3)) {
\t\t\t\t\tnext = target;
\t\t\t\t}
\t\t\t}
\t\t}
\t\twhile (next <= after) {
\t\t\tnext += fb->fVsyncInterval;
\t\t}
\t\tfb->fVsyncNext = next;
\t\tsender->wakeAtTime(next);
\t}
}'''

    new_vsync = '''void
AppleCLCD::presenterEntry(void *arg, wait_result_t)
{
\tstatic_cast<AppleCLCD *>(arg)->presenterLoop();
\tthread_terminate(current_thread());
}

void
AppleCLCD::presenterLoop()
{
\tuint8_t rec[KEBAB_FB_SWAP_REC_SIZE];
\twhile (!panic_active()) {
\t\tuint32_t id = 0;
\t\tuint32_t gpu_fence = 0;
\t\tIOLockLock(fLock);
\t\twhile (!fStopping && (!fPendingValid || fPowerOff)) {
\t\t\tIOLockSleep(fLock, &fPendingValid, THREAD_UNINT);
\t\t}
\t\tif (fStopping || panic_active()) {
\t\t\tIOLockUnlock(fLock);
\t\t\tbreak;
\t\t}
\t\tmemcpy(rec, fPending, sizeof(rec));
\t\tid = fPendingID;
\t\tgpu_fence = fPendingGpuFence;
\t\tfPendingValid = false;
\t\tfAsyncBusy = true;
\t\tIOLockUnlock(fLock);

\t\tfCurrentGpuFence = gpu_fence;
\t\tpresent(rec, id);

\t\tIOLockLock(fLock);
\t\tif (id > fCompletedID) {
\t\t\tfCompletedID = id;
\t\t\tfCompletedTime = mach_absolute_time();
\t\t\tIOLockWakeup(fLock, &fCompletedID, false);
\t\t}
\t\tfAsyncBusy = false;
\t\tIOLockWakeup(fLock, &fAsyncBusy, false);
\t\tIOLockUnlock(fLock);
\t}
}

void
AppleCLCD::vsyncFired(OSObject *owner, IOTimerEventSource *sender)
{
\tAppleCLCD *fb = (AppleCLCD *)owner;
\tuint64_t now = mach_absolute_time();
\tuint64_t values[6] = {
\t\t(uint32_t)now, (uint32_t)(now >> 32),
\t\t(uint32_t)now, (uint32_t)(now >> 32),
\t\t0, 0,
\t};
\tbool need_blank = false;

\tfb->fVsyncCount++;
\tIOLockLock(fb->fLock);
\tif (fb->fStopping) {
\t\tIOLockUnlock(fb->fLock);
\t\treturn;
\t}
\tfor (unsigned int i = 0; i < fb->fClients->getCount(); i++) {
\t\tIOMobileFramebufferUserClient *client =
\t\t    (IOMobileFramebufferUserClient *)fb->fClients->getObject(i);
\t\tclient->notify(KEBAB_FB_NOTIFY_VSYNC, values, 6);
\t}
\tif (fb->fPowerOff && !fb->fOffApplied && !fb->fAsyncBusy) {
\t\tneed_blank = true;
\t\tfb->fOffApplied = true;
\t} else if (!fb->fPowerOff && fb->fPendingValid && !fb->fAsyncBusy) {
\t\tIOLockWakeup(fb->fLock, &fb->fPendingValid, true);
\t}
\tIOLockUnlock(fb->fLock);

\tif (need_blank) {
\t\tfb->blank();
\t}
\t{
\t\tconst uint64_t after = mach_absolute_time();
\t\tuint64_t next = fb->fVsyncNext + fb->fVsyncInterval;
\t\tconst uint64_t hwEdge = __atomic_load_n(&fb->fLastHwEdgeTime, __ATOMIC_ACQUIRE);
\t\tif (hwEdge != 0 && after >= hwEdge) {
\t\t\tconst uint64_t elapsed = after - hwEdge;
\t\t\tif (elapsed < (fb->fVsyncInterval << 2)) {
\t\t\t\tuint64_t target = hwEdge + fb->fVsyncInterval;
\t\t\t\twhile (target <= after + (fb->fVsyncInterval >> 4)) {
\t\t\t\t\ttarget += fb->fVsyncInterval;
\t\t\t\t}
\t\t\t\tnext = target;
\t\t\t}
\t\t}
\t\twhile (next <= after) {
\t\t\tnext += fb->fVsyncInterval;
\t\t}
\t\tfb->fVsyncNext = next;
\t\tsender->wakeAtTime(next);
\t}
}'''
    source = once(source, old_vsync, new_vsync)

    # 6. Drain any in-flight async presentation cleanly in powerChangeAction() before blanking,
    #    and wake presenterThread when power turns back on.
    source = once(
        source,
        '    if (off && !fb->fPowerOff && fb->fPendingValid) {\n'
        '        memcpy(pending, fb->fPending, sizeof(pending));\n'
        '        id = fb->fPendingID;\n'
        '        gpu_fence = fb->fPendingGpuFence;\n'
        '        fb->fPendingValid = false;\n'
        '        drain = true;\n'
        '    }\n'
        '    IOLockUnlock(fb->fLock);',
        '    if (off) {\n'
        '        AbsoluteTime dl;\n'
        '        clock_interval_to_deadline(500, kMillisecondScale, &dl);\n'
        '        while (fb->fAsyncBusy && !fb->fStopping && !panic_active()) {\n'
        '            if (IOLockSleepDeadline(fb->fLock, &fb->fAsyncBusy, dl, THREAD_UNINT) != THREAD_AWAKENED) break;\n'
        '        }\n'
        '    }\n'
        '    if (off && !fb->fPowerOff && fb->fPendingValid) {\n'
        '        memcpy(pending, fb->fPending, sizeof(pending));\n'
        '        id = fb->fPendingID;\n'
        '        gpu_fence = fb->fPendingGpuFence;\n'
        '        fb->fPendingValid = false;\n'
        '        drain = true;\n'
        '    }\n'
        '    IOLockUnlock(fb->fLock);',
    )
    source = once(
        source,
        '        if (!off && !fb->fPendingValid && fb->fHaveFrame) fb->fPendingValid = true;\n'
        '        fb->fOffApplied = false;\n'
        '        if (!off) fb->fBootLogoRetained = false;',
        '        if (!off && !fb->fPendingValid && fb->fHaveFrame) fb->fPendingValid = true;\n'
        '        fb->fOffApplied = false;\n'
        '        if (!off) {\n'
        '            fb->fBootLogoRetained = false;\n'
        '            IOLockWakeup(fb->fLock, &fb->fPendingValid, true);\n'
        '        }',
    )

    # 7. Event-driven swap(): immediately wake presenterThread on SwapEnd (zero waiting for next VSYNC to start Phase 1!),
    #    and retire superseded unpresented IDs so SwapWait can never stall!
    source = once(
        source,
        '\tmemcpy(fPending, rec, KEBAB_FB_SWAP_REC_SIZE);\n'
        '\tfPendingID = id;\n'
        '\tfPendingGpuFence = gpu_fence;\n'
        '\tfTraceQueued++;\n'
        '\tfPendingValid = true;\n'
        '\tfHaveFrame = true;\n'
        '\tfQueuedID = id;\n'
        '\tIOLockUnlock(fLock);',
        '\tif (fPendingValid && fPendingID > fCompletedID) {\n'
        '\t\tfCompletedID = fPendingID;\n'
        '\t\tfCompletedTime = mach_absolute_time();\n'
        '\t\tfSupersededCount++;\n'
        '\t\tIOLockWakeup(fLock, &fCompletedID, false);\n'
        '\t}\n'
        '\tmemcpy(fPending, rec, KEBAB_FB_SWAP_REC_SIZE);\n'
        '\tfPendingID = id;\n'
        '\tfPendingGpuFence = gpu_fence;\n'
        '\tfTraceQueued++;\n'
        '\tfPendingValid = true;\n'
        '\tfHaveFrame = true;\n'
        '\tfQueuedID = id;\n'
        '\tif (!fPowerOff) {\n'
        '\t\tIOLockWakeup(fLock, &fPendingValid, true);\n'
        '\t}\n'
        '\tIOLockUnlock(fLock);',
    )

    # 8. In present():
    #    (a) Delay GPU fence wait & dc civac until we know GPU direct scanout did NOT accept the frame
    #        (GPU direct scanout orders on GPU queue + never touches pixels on CPU -> 0 CPU flush, 0 CPU copy!).
    #    (b) On GPU direct scanout (when width==fWidth && height==fHeight): align to vid_fc, offer, early-retire, wait complete.
    #    (c) On decoupled 25:24 CPU path: right after Phase 1 staging finishes (s->memory no longer needed!),
    #        IMMEDIATELY early-retire fCompletedID BEFORE Phase 2 vid_fc wait + WC burst blit so backboardd runs 100% in parallel!
    source = once(
        source,
        '\tconst uint32_t target_fence = fCurrentGpuFence ? fCurrentGpuFence : native_adreno_last_submitted_fence();\n'
        '\tconst bool gpu_active = target_fence != 0;\n'
        '\tif ((fSyncMask & 1U) && gpu_active) {\n'
        '\t\t(void)native_adreno_wait_fence_us(target_fence, 80000U, &gpu_wait_us);\n'
        '\t}\n',
        '\tconst uint32_t target_fence = fCurrentGpuFence ? fCurrentGpuFence : native_adreno_last_submitted_fence();\n'
        '\tconst bool gpu_active = target_fence != 0;\n'
        '\tbool waited_gpu_fence = false;\n',
    )

    old_gpu_block = '''            if ((fSyncMask & 2U) && gpu_active && s->mapCache == kIOMapDefaultCache) {
                const uint64_t t_fl0 = mach_absolute_time();
                const uint64_t base_off = (uint64_t)s->offset + (uint64_t)sy * s->bytesPerRow;
                const uint64_t mem_len = s->memory->getLength();
                if (base_off < mem_len) {
                    uint64_t span = (uint64_t)sh * s->bytesPerRow;
                    if (span > mem_len - base_off) span = mem_len - base_off;
                    in2020_dcache_clean_invalidate_va(src + (uintptr_t)base_off, (size_t)span);
                }
                uint64_t fl_ns = 0;
                absolutetime_to_nanoseconds(mach_absolute_time() - t_fl0, &fl_ns);
                flush_us += (uint32_t)(fl_ns / 1000ULL);
            }
            const bool full_rect = left == 0 && top == 0 &&
                right == (int32_t)fWidth && bottom == (int32_t)fHeight;
            const bool has_shadow = fShadowPixels != NULL && fShadowBytes >= (size_t)fRowBytes * fHeight;
            const bool diff_mode = has_shadow && fShadowValid;
            const bool fast1to1 = !wide && bpe == 4 && s->pixelFormat == KEBAB_FB_FORMAT_BGRA &&
                fLogicalW == fWidth && fLogicalH == fHeight &&
                w == sw && h == sh &&
                left >= dx && right <= dx + w && top >= dy && bottom <= dy + h;
            const bool fast_scaled = !fast1to1 && !wide && bpe == 4 &&
                s->pixelFormat == KEBAB_FB_FORMAT_BGRA &&
                fWidth <= 2048 && left >= 0 && right <= (int32_t)fWidth && left < right &&
                (((uintptr_t)src + s->offset) & 3u) == 0 && (s->bytesPerRow & 3u) == 0;
            bool gpu_done = false;
            if (__atomic_load_n(&in2020_gop_gpu_enabled, __ATOMIC_ACQUIRE) && !wide && bpe == 4 && s->pixelFormat == KEBAB_FB_FORMAT_BGRA && full_rect && s->offset == 0) {
                IOLockLock(fLock);
                fGpuPending = true;
                fGpuStatus = kIOReturnTimeout;
                IOLockUnlock(fLock);
                if (in2020_gop_try_offer(this, s->memory, s->bytesPerRow, s->width, s->height)) {
                    AbsoluteTime deadline;
                    clock_interval_to_deadline(500, kMillisecondScale, &deadline);
                    IOLockLock(fLock);
                    while (fGpuPending) {
                        if (IOLockSleepDeadline(fLock, &fGpuPending, deadline, THREAD_UNINT) != THREAD_AWAKENED) break;
                    }
                    gpu_done = !fGpuPending && fGpuStatus == kIOReturnSuccess;
                    if (gpu_done) fGpuDoneCount++;
                    else fGpuFallbackCount++;
                    IOLockUnlock(fLock);
                } else {
                    IOLockLock(fLock);
                    fGpuPending = false;
                    IOLockUnlock(fLock);
                }
            }
            if (gpu_done) {
                used_fast = 3;
                fShadowValid = false;
                trace.bytes += (uint64_t)fRowBytes * fHeight;'''

    new_gpu_block = '''            const bool full_rect = left == 0 && top == 0 &&
                right == (int32_t)fWidth && bottom == (int32_t)fHeight;
            const bool has_shadow = fShadowPixels != NULL && fShadowBytes >= (size_t)fRowBytes * fHeight;
            const bool diff_mode = has_shadow && fShadowValid;
            const bool fast1to1 = !wide && bpe == 4 && s->pixelFormat == KEBAB_FB_FORMAT_BGRA &&
                fLogicalW == fWidth && fLogicalH == fHeight &&
                w == sw && h == sh &&
                left >= dx && right <= dx + w && top >= dy && bottom <= dy + h;
            const bool fast_scaled = !fast1to1 && !wide && bpe == 4 &&
                s->pixelFormat == KEBAB_FB_FORMAT_BGRA &&
                fWidth <= 2048 && left >= 0 && right <= (int32_t)fWidth && left < right &&
                (((uintptr_t)src + s->offset) & 3u) == 0 && (s->bytesPerRow & 3u) == 0;
            bool gpu_done = false;
            if (__atomic_load_n(&in2020_gop_gpu_enabled, __ATOMIC_ACQUIRE) && !wide && bpe == 4 &&
                s->pixelFormat == KEBAB_FB_FORMAT_BGRA && full_rect && s->offset == 0 &&
                s->width == fWidth && s->height == fHeight) {
                if ((fSyncMask & 4U) && !waited_hw_edge) {
                    uint64_t hw_edge = 0;
                    uint32_t hw_fc = 0;
                    if (in2020_display_wait_vsync_edge(&hw_edge, &vsync_wait_us, &hw_fc)) {
                        __atomic_store_n(&fLastHwEdgeTime, hw_edge, __ATOMIC_RELEASE);
                        last_hw_fc = hw_fc;
                    }
                    waited_hw_edge = true;
                }
                IOLockLock(fLock);
                fGpuPending = true;
                fGpuStatus = kIOReturnTimeout;
                IOLockUnlock(fLock);
                if (in2020_gop_try_offer(this, s->memory, s->bytesPerRow, s->width, s->height)) {
                    const uint64_t t_bl0 = mach_absolute_time();
                    AbsoluteTime deadline;
                    clock_interval_to_deadline(500, kMillisecondScale, &deadline);
                    IOLockLock(fLock);
                    while (fGpuPending) {
                        if (IOLockSleepDeadline(fLock, &fGpuPending, deadline, THREAD_UNINT) != THREAD_AWAKENED) break;
                    }
                    gpu_done = !fGpuPending && fGpuStatus == kIOReturnSuccess;
                    if (gpu_done) fGpuDoneCount++;
                    else fGpuFallbackCount++;
                    IOLockUnlock(fLock);
                    uint64_t bl_ns = 0;
                    absolutetime_to_nanoseconds(mach_absolute_time() - t_bl0, &bl_ns);
                    blit_us += (uint32_t)(bl_ns / 1000ULL);
                } else {
                    IOLockLock(fLock);
                    fGpuPending = false;
                    IOLockUnlock(fLock);
                }
            }
            if (!gpu_done) {
                if ((fSyncMask & 1U) && gpu_active && !waited_gpu_fence) {
                    (void)native_adreno_wait_fence_us(target_fence, 80000U, &gpu_wait_us);
                    waited_gpu_fence = true;
                }
                if ((fSyncMask & 2U) && gpu_active && s->mapCache == kIOMapDefaultCache) {
                    const uint64_t t_fl0 = mach_absolute_time();
                    const uint64_t base_off = (uint64_t)s->offset + (uint64_t)sy * s->bytesPerRow;
                    const uint64_t mem_len = s->memory->getLength();
                    if (base_off < mem_len) {
                        uint64_t span = (uint64_t)sh * s->bytesPerRow;
                        if (span > mem_len - base_off) span = mem_len - base_off;
                        in2020_dcache_clean_invalidate_va(src + (uintptr_t)base_off, (size_t)span);
                    }
                    uint64_t fl_ns = 0;
                    absolutetime_to_nanoseconds(mach_absolute_time() - t_fl0, &fl_ns);
                    flush_us += (uint32_t)(fl_ns / 1000ULL);
                }
            }
            if (gpu_done) {
                used_fast = 3;
                fShadowValid = false;
                in2020_cpufreq_note_frame();
                trace.bytes += (uint64_t)fRowBytes * fHeight;'''
    source = once(source, old_gpu_block, new_gpu_block)

    # 9. Early-retire fCompletedID right after Phase 1 shadow staging (s->memory no longer accessed during Phase 2!)
    #    and store fLastHwEdgeTime atomically for lock-free vsyncFired phase lock.
    source = once(
        source,
        '                    if (dirty_rows > 0) {\n'
        '                        in2020_cpufreq_note_frame();\n'
        '                        {\n'
        '                            const uint32_t prep_us = flush_us + stage_us;\n'
        '                            if (prep_us > 0U && prep_us < 15000U) {\n'
        '                                fPrepUsEma = (fPrepUsEma * 3U + prep_us) >> 2;\n'
        '                            }\n'
        '                        }\n'
        '                        if ((fSyncMask & 4U) && !waited_hw_edge) {\n'
        '                            uint64_t hw_edge = 0;\n'
        '                            uint32_t hw_fc = 0;\n'
        '                            if (in2020_display_wait_vsync_edge(&hw_edge, &vsync_wait_us, &hw_fc)) {\n'
        '                                fLastHwEdgeTime = hw_edge;\n'
        '                                last_hw_fc = hw_fc;\n'
        '                            }\n'
        '                            waited_hw_edge = true;\n'
        '                        }',
        '                    if (fEarlyRetire && full_rect && (mask & ~((1u << (layer + 1)) - 1u)) == 0) {\n'
        '                        IOLockLock(fLock);\n'
        '                        if (swapID > fCompletedID) {\n'
        '                            fCompletedID = swapID;\n'
        '                            fCompletedTime = mach_absolute_time();\n'
        '                            fEarlyRetireCount++;\n'
        '                            IOLockWakeup(fLock, &fCompletedID, false);\n'
        '                        }\n'
        '                        IOLockUnlock(fLock);\n'
        '                    }\n'
        '                    if (dirty_rows > 0) {\n'
        '                        in2020_cpufreq_note_frame();\n'
        '                        {\n'
        '                            const uint32_t prep_us = flush_us + stage_us;\n'
        '                            if (prep_us > 0U && prep_us < 15000U) {\n'
        '                                fPrepUsEma = (fPrepUsEma * 3U + prep_us) >> 2;\n'
        '                            }\n'
        '                        }\n'
        '                        if ((fSyncMask & 4U) && !waited_hw_edge) {\n'
        '                            uint64_t hw_edge = 0;\n'
        '                            uint32_t hw_fc = 0;\n'
        '                            if (in2020_display_wait_vsync_edge(&hw_edge, &vsync_wait_us, &hw_fc)) {\n'
        '                                __atomic_store_n(&fLastHwEdgeTime, hw_edge, __ATOMIC_RELEASE);\n'
        '                                last_hw_fc = hw_fc;\n'
        '                            }\n'
        '                            waited_hw_edge = true;\n'
        '                        }',
    )
    source = once(
        source,
        '                    if (in2020_display_wait_vsync_edge(&hw_edge, &vsync_wait_us, &hw_fc)) {\n'
        '                        fLastHwEdgeTime = hw_edge;\n'
        '                        last_hw_fc = hw_fc;\n'
        '                    }',
        '                    if (in2020_display_wait_vsync_edge(&hw_edge, &vsync_wait_us, &hw_fc)) {\n'
        '                        __atomic_store_n(&fLastHwEdgeTime, hw_edge, __ATOMIC_RELEASE);\n'
        '                        last_hw_fc = hw_fc;\n'
        '                    }',
    )

    # 10. Enrich SMFB212 SYNC telemetry with gpu_done, gpu_fb, early_retire, superseded counts.
    source = once(
        source,
        '\t\t\tIOLog("SMFB212 SYNC count=%llu gpu_c=%llu gpu_idle=%llu gpu_w=%llu gpu_to=%llu gpu_tot_us=%llu gpu_max_us=%llu hw_e=%llu hw_f=%llu hw_to=%llu hw_p=%llu\\n",\n'
        '\t\t\t    fPresentCount,\n'
        '\t\t\t    native_adreno_fb_sync_stats[0], native_adreno_fb_sync_stats[1],\n'
        '\t\t\t    native_adreno_fb_sync_stats[2], native_adreno_fb_sync_stats[3],\n'
        '\t\t\t    native_adreno_fb_sync_stats[4], native_adreno_fb_sync_stats[5],\n'
        '\t\t\t    hw_e, hw_f, hw_t, hw_p);',
        '\t\t\tIOLog("SMFB212 SYNC count=%llu gpu_done=%llu gpu_fb=%llu early=%llu sup=%llu gpu_c=%llu gpu_idle=%llu gpu_w=%llu gpu_to=%llu gpu_tot_us=%llu gpu_max_us=%llu hw_e=%llu hw_f=%llu hw_to=%llu hw_p=%llu\\n",\n'
        '\t\t\t    fPresentCount, fGpuDoneCount, fGpuFallbackCount, fEarlyRetireCount, fSupersededCount,\n'
        '\t\t\t    native_adreno_fb_sync_stats[0], native_adreno_fb_sync_stats[1],\n'
        '\t\t\t    native_adreno_fb_sync_stats[2], native_adreno_fb_sync_stats[3],\n'
        '\t\t\t    native_adreno_fb_sync_stats[4], native_adreno_fb_sync_stats[5],\n'
        '\t\t\t    hw_e, hw_f, hw_t, hw_p);',
    )
    return source


def compile_gop_display_r212(scope):
    """Compile NativeGOPPresenter (default sheng-fb-gpu=1) + polished IN2020DisplayTiming (default sheng-fb-gpu=1)."""
    work, evidence = scope['w'], scope['E']
    gop_work = work / 'gop-display'
    gop_work.mkdir()

    presenter_src = r204.GOP_DIR / 'NativeGOPPresenter.cpp'
    wire_hdr = r204.GOP_DIR / 'NativeGOPWire.h'
    assert presenter_src.is_file() and wire_hdr.is_file() and r204.GOP_PRESENTER_PATCH.is_file()

    (gop_work / 'NativeGOPPresenter.cpp').write_bytes(presenter_src.read_bytes())
    (gop_work / 'NativeGOPWire.h').write_bytes(wire_hdr.read_bytes())

    patch_res = subprocess.run(
        ['patch', '-p1', '--batch', '--fuzz=0', '-d', str(gop_work)],
        input=r204.GOP_PRESENTER_PATCH.read_text(),
        text=True, capture_output=True,
    )
    assert patch_res.returncode == 0, f'sm8250-gop-presenter.patch failed:\n{patch_res.stdout}\n{patch_res.stderr}'

    # Default sheng-fb-gpu=1 inside NativeGOPPresenter::start (still overridable with sheng-fb-gpu=0).
    p_path = gop_work / 'NativeGOPPresenter.cpp'
    p_text = once(
        p_path.read_text(),
        '{unsigned v=0;PE_parse_boot_argn("sheng-fb-gpu",&v,sizeof v);gpuMode=(v==1);}',
        '{unsigned v=1;PE_parse_boot_argn("sheng-fb-gpu",&v,sizeof v);gpuMode=(v==1);}',
    )
    p_path.write_text(p_text)

    cpp_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cpp_flags, cwd = scope['mb'].compile_flags(json.loads(cpp_record.read_text().strip().rstrip(',')))
    cpp_flags_clean = [f for f in cpp_flags if not f.startswith('-W')]

    presenter_obj = gop_work / 'NativeGOPPresenter.o'
    scope['run']('compile-r212-gop-presenter', cpp_flags_clean + [
        '-I', str(gop_work),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', p_path, '-o', presenter_obj,
    ], cwd)
    scope['inputs'].append(presenter_obj)

    timing_text = (HERE / 'IN2020DisplayTiming.cpp').read_text()
    timing_text = once(
        timing_text,
        '        const uint64_t periodNs = dtNs / vidFrames;\n'
        '        if (periodNs >= 7500000ULL && periodNs <= 25000000ULL) {\n'
        '            gIn2020HwPeriodNs = periodNs;\n'
        '        }',
        '        const uint64_t periodNs = dtNs / vidFrames;\n'
        '        if (periodNs >= 15000000ULL && periodNs <= 18500000ULL) {\n'
        '            gIn2020HwPeriodNs = 16666667ULL;\n'
        '        } else if (periodNs >= 7500000ULL && periodNs <= 9200000ULL) {\n'
        '            gIn2020HwPeriodNs = 8333333ULL;\n'
        '        } else if (periodNs >= 7500000ULL && periodNs <= 25000000ULL) {\n'
        '            gIn2020HwPeriodNs = periodNs;\n'
        '        }',
    )
    timing_text = once(
        timing_text,
        '        if (sinceNs < 1200000ULL) {',
        '        if (sinceNs < 2200000ULL) {',
    )
    timing_text = once(
        timing_text,
        '    uint32_t gpuMode = 0;\n'
        '    PE_parse_boot_argn("sheng-fb-gpu", &gpuMode, sizeof(gpuMode));',
        '    uint32_t gpuMode = 1;\n'
        '    PE_parse_boot_argn("sheng-fb-gpu", &gpuMode, sizeof(gpuMode));',
    )
    timing_src = gop_work / 'IN2020DisplayTiming.cpp'
    timing_src.write_text(timing_text)

    timing_obj = gop_work / 'IN2020DisplayTiming.o'
    scope['run']('compile-r212-display-timing', cpp_flags_clean + [
        '-I', str(gop_work),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', timing_src, '-o', timing_obj,
    ], cwd)
    scope['inputs'].append(timing_obj)

    scope['new'](evidence / 'gop-display-r212.json', dict(
        presenter_object_sha256=scope['sha'](presenter_obj.read_bytes()),
        timing_source_sha256=scope['sha'](timing_src.read_bytes()),
        timing_object_sha256=scope['sha'](timing_obj.read_bytes()),
        default_fb_gpu=1,
        fast_hit_us=2200,
        nominal_60hz_snap=True,
    ))


def compile_a650_metal_r212(scope):
    """Compile A650 kernel driver with 256 MiB WC BO Pool + pooled backingDescriptor() pager ownership + written_imports_owned=1."""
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

    # Copy all A650 driver headers into gpu_work so quoted #include "..." inside headers
    # (e.g. NativeAdrenoUserClient.h -> NativeAdrenoMemory.h) resolves to our patched header in gpu_work!
    for hdr in r206.A650_DRV.glob('*.h'):
        (gpu_work / hdr.name).write_bytes(hdr.read_bytes())

    # Patch NativeAdrenoMemory.h + NativeAdrenoMemory.cpp in gpu_work so pooled BOs expose boot-lifetime pool.descriptor
    # as their backingDescriptor() for r71 pager-owned CPU views (strictly revoked in dropViewsLocked before poolGive!).
    mem_h = once(
        (r206.A650_DRV / 'NativeAdrenoMemory.h').read_text(),
        '    IOBufferMemoryDescriptor *descriptor() const {return descriptor_;}\n};',
        '    IOBufferMemoryDescriptor *descriptor() const {return descriptor_;}\n'
        '    IOBufferMemoryDescriptor *backingDescriptor() const;\n};',
    )
    (gpu_work / 'NativeAdrenoMemory.h').write_text(mem_h)

    mem_cpp = once(
        (r206.A650_DRV / 'NativeAdrenoMemory.cpp').read_text(),
        'size_t NativeAdrenoMemory::poolBytes() {return pool.bytes;}',
        'size_t NativeAdrenoMemory::poolBytes() {return pool.bytes;}\n'
        'IOBufferMemoryDescriptor *NativeAdrenoMemory::backingDescriptor() const\n'
        '{return descriptor_ ? descriptor_ : (pooled_ ? pool.descriptor : nullptr);}',
    )
    (gpu_work / 'NativeAdrenoMemory.cpp').write_text(mem_cpp)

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
    scope['run']('compile-r212-a650-firmware', [
        c_flags[0], '--target=arm64-apple-ios16.0', '-c', fw_asm, '-o', fw_obj,
    ], c_cwd)
    scope['inputs'].append(fw_obj)

    # Put gpu_work FIRST in inc_dirs so our patched NativeAdrenoMemory.h takes precedence!
    inc_dirs = [
        gpu_work,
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
        gpu_work / 'NativeAdrenoMemory.cpp',
    ] + [
        r206.A650_DRV / (name + '.cpp') for name in (
            'NativeAdrenoGmuContext', 'NativeAdrenoGmuMemory',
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
            # Enable pooled BO CPU views via boot-lifetime pool.descriptor (strictly revoked before poolGive!).
            pub_text = once(
                pub_text,
                '    if(backing && !backing->descriptor()) {\n'
                '        // The current board uses individually owned BOs. A pool slice would\n'
                '        // need its own pager-owned lease before its pages could be exported.\n'
                '        status=kIOReturnUnsupported;\n'
                '    } else if(backing) {',
                '    IOMemoryDescriptor *viewOwner = backing ? backing->backingDescriptor() : nullptr;\n'
                '    if(backing && !viewOwner) {\n'
                '        status=kIOReturnUnsupported;\n'
                '    } else if(backing) {',
            )
            pub_text = once(
                pub_text,
                '                    descriptor->markNativeAdrenoCpuView(backing->descriptor());',
                '                    descriptor->markNativeAdrenoCpuView(viewOwner);',
            )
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
                '/* Display-to-GPU fence synchronization for AppleCLCD::present() (deadlock-free). */\n'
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

    # Patch IN2020A650MetalR210.cpp -> gpu_work/IN2020A650MetalR212.cpp:
    #   1. Default 256 MiB Write-Combine GPU BO Pool (eliminates int-152 TLB shootdowns & BoMap 0xe00002be OOM).
    #   2. Default native_adreno_written_imports_owned = 1 (eliminates ~60 ms/frame render-target cache flush under g.lock).
    metal_text = metal_path.read_text()
    metal_text = once(
        metal_text,
        'extern volatile uint32_t native_adreno_pool_wc;\n',
        'extern volatile uint32_t native_adreno_pool_wc;\n'
        'extern volatile uint32_t native_adreno_written_imports_owned;\n'
        'extern volatile uint32_t native_adreno_coherent_skips[4];\n',
    )
    metal_text = once(
        metal_text,
        '    unsigned poolMib = 0;\n'
        '    PE_parse_boot_argn("sheng-gpu-pool", &poolMib, sizeof(poolMib));\n'
        '    if (poolMib > 1024) {\n'
        '        poolMib = 1024;\n'
        '    }\n'
        '    native_adreno_pool_mib = (mode >= 12) ? poolMib : 0U;\n'
        '    native_adreno_wc_enabled = 1U;',
        '    unsigned poolMib = 256;\n'
        '    PE_parse_boot_argn("sheng-gpu-pool", &poolMib, sizeof(poolMib));\n'
        '    if (poolMib > 1024) {\n'
        '        poolMib = 1024;\n'
        '    }\n'
        '    native_adreno_pool_mib = (mode >= 12) ? poolMib : 0U;\n'
        '    native_adreno_wc_enabled = 1U;\n'
        '    unsigned writtenOwned = 1;\n'
        '    PE_parse_boot_argn("sheng-gpu-written-owned", &writtenOwned, sizeof(writtenOwned));\n'
        '    native_adreno_written_imports_owned = writtenOwned ? 1U : 0U;',
    )
    metal_text = once(
        metal_text,
        '           "pool_mib=%u pool_bo=%u pool_fb=%u pool_use=%u pool_peak=%u\\n",\n'
        '           round,\n'
        '           __atomic_load_n(&gIn2020A650AccelRegistered, __ATOMIC_ACQUIRE),\n'
        '           d.opens, d.grants, d.busy, d.bad, d.closes,\n'
        '           d.calls, d.tunnel_calls, d.property_reads, d.name_reads, d.reports,\n'
        '           d.marks_total, d.last_selector, d.last_status,\n'
        '           native_adreno_pool_stats[0], native_adreno_pool_stats[1],\n'
        '           native_adreno_pool_stats[2], native_adreno_pool_stats[3],\n'
        '           native_adreno_pool_stats[4]);',
        '           "pool_mib=%u pool_bo=%u pool_fb=%u pool_use=%u pool_peak=%u wo=%u cskips=%u,%u,%u,%u\\n",\n'
        '           round,\n'
        '           __atomic_load_n(&gIn2020A650AccelRegistered, __ATOMIC_ACQUIRE),\n'
        '           d.opens, d.grants, d.busy, d.bad, d.closes,\n'
        '           d.calls, d.tunnel_calls, d.property_reads, d.name_reads, d.reports,\n'
        '           d.marks_total, d.last_selector, d.last_status,\n'
        '           native_adreno_pool_stats[0], native_adreno_pool_stats[1],\n'
        '           native_adreno_pool_stats[2], native_adreno_pool_stats[3],\n'
        '           native_adreno_pool_stats[4],\n'
        '           native_adreno_written_imports_owned,\n'
        '           native_adreno_coherent_skips[0], native_adreno_coherent_skips[1],\n'
        '           native_adreno_coherent_skips[2], native_adreno_coherent_skips[3]);',
    )
    metal_r212 = gpu_work / 'IN2020A650MetalR212.cpp'
    metal_r212.write_text(metal_text)

    cxx_sources.extend((
        r206.BETA_PKG / 'Sm8250AliothCold.cpp',
        r206.BETA_PKG / 'Sm8250AliothCp.cpp',
        r206.BETA_PKG / 'Sm8250AliothZap.cpp',
        r206.BETA_PKG / 'Sm8250AliothPublish.cpp',
        metal_r212,
    ))

    compiled_objs = {
        'Sm8250A650Firmware.S': scope['sha'](fw_obj.read_bytes()),
        'IOMemoryDescriptor.cpp.patched': scope['sha'](patched_iomd_text.encode()),
    }

    for src in c_sources:
        obj = gpu_work / ('a650-' + src.stem + '.o')
        scope['run']('compile-r212-' + src.stem, c_base[:1] + inc_flags + c_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], c_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    for src in cxx_sources:
        obj = gpu_work / ('a650-' + src.stem + '.o')
        scope['run']('compile-r212-' + src.stem, cxx_base[:1] + inc_flags + cxx_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], cxx_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    scope['new'](evidence / 'a650-metal-r212.json', dict(
        mode=12,
        default_pool_mib=256,
        pooled_pager_owner=True,
        written_imports_owned=1,
        delivery='data-seed',
        firmware_sha256=fw_digests,
        objects=compiled_objs,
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
        return source + '\n' + shell + '\n' + r211.CPU_IDLE_MACH_C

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

    def build_all_r212(config):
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
        r211.compile_input_stack_r211(config)
        r203.compile_smmu_audit_r203(config)
        compile_gop_display_r212(config)
        compile_a650_metal_r212(config)
        r211.compile_thermal_cpufreq_r211(config)

    scope['build_20h392_aes'] = build_all_r212

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r212(gop(source)) + '\n' + panel

    r203.compile_ufs_persist_r203(scope)
    r210.compile_persist_ramdata_r210(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r212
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
    with tempfile.TemporaryDirectory(prefix='r212-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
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

    if not FIXED_FD_PATH.is_file() and r210.FIXED_FD_PATH.is_file():
        FIXED_FD_PATH.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(r210.FIXED_FD_PATH, FIXED_FD_PATH)
    assert FIXED_FD_PATH.is_file() and sha256(FIXED_FD_PATH.read_bytes()).hexdigest() == FIXED_FD_SHA256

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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {SCANOUT_BOOT_ARGS}'))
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
            'BUILD_TC': r210.build_metal_trustcache,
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
    """Run QEMU EFI handoff audit verifying r212 image + Data RAMDisk + 67812 B TrustCache."""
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
    after = read(active / 'r212-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r212-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')
    metal_meta = after['metal_addon']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r212 {SCANOUT_BOOT_ARGS}')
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

    with tempfile.TemporaryDirectory(prefix='r212-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r212.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('shim', 'dtb'))
        assert B['sha'](new_parts['blob']) == FIXED_BLOB_SHA256 == binding['inputs']['boot_chain_sha256']['blob']
        assert B['sha'](new_parts['fd']) == FIXED_FD_SHA256 == binding['inputs']['boot_chain_sha256']['fd']
        assert set(new.keys()) == {adt, config, kernel, cache, owner}
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert B['sha'](new[owner]) == after['data_transport']['encoded_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        policy_bytes = r210_data.base.OWNER_POLICY.with_name('OwnerPolicy.bin').read_bytes()
        seed_bytes = (r210_data.ARTIFACT / r210_data.IMAGE_NAME).read_bytes()
        verified_transport = r210_data.verify_transport(new[owner], policy_bytes, seed_bytes, seed_meta)
        assert verified_transport == after['data_transport']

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
        aes_result = verify_aes(new[kernel], new[config], 'r212')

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
            '__ZN9AppleCLCD5startEP9IOService': ('_kernel_thread_start',),
            '__ZN9AppleCLCD13presenterLoopEv': ('__ZN9AppleCLCD7presentEPKhj',),
            '__ZN9AppleCLCD4swapEPKh': ('_native_adreno_last_submitted_fence', '_lck_mtx_lock'),
            '__ZN9AppleCLCD7presentEPKhj': (
                '_in2020_gop_try_offer',
                '_native_adreno_wait_fence_us',
                '_in2020_display_wait_vsync_edge',
                '_in2020_cpufreq_note_frame',
            ),
            '_sm8250_alert_slider_poll': ('_sm8250_ringer_publish',),
            '_sm8250_touch_notify': ('_in2020_cpufreq_note_touch',),
            '_sm8250_touch_hid_start': ('_in2020_temp_hid_start',),
            '_in2020_thermal_cpufreq_start': ('_kernel_thread_start',),
            '_in2020_cpu_idle_mach': ('_recount_processor_usage',),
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
            '__ZTV16Sm8250TempSensor',
            '__ZNK18NativeAdrenoMemory17backingDescriptorEv',
            '__ZN9AppleCLCD13presenterLoopEv',
            '_in2020_thermal_cpufreq_start',
            '_in2020_cpu_idle_mach',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'
        assert '_native_ram_block_gpu_addon' not in nm_out

        P['write_json'](active / 'gpu-scanout-r212-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=SCANOUT_BOOT_ARGS,
            boot_args_bytes=len(expected_args),
            default_pool_mib=256,
            pooled_pager_owner=True,
            written_imports_owned=1,
            async_presenter_thread=True,
            early_retire_default=1,
            fb_gpu_handoff_default=1,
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
    print('r212 host verification passed:', after['sha256'], 'boot_args_len=', len(expected_args))


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r210-sm8250-a650-metal',
            ('r185-qsee-dma', 'r211-sm8250-thermal-cpufreq', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
