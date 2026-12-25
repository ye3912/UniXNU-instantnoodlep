"""Order 3 (display.md): GopFramebuffer NativeGOPPresenter GPU handoff + SM8250 DPU/DSI timing probe + 60Hz vsync + serialized 8-core SMP bring-up."""
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from build_r183_data import DATA_BYTES, qualify
from compile_r134 import once
import compile_r149 as work_interval_r149
import fast_desktop_home_r190 as r190
from finalize_r152 import finalize
from identity_r160 import verify_aes
import in2020_backlight_r192 as r192
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r202 as r202
import in2020_smmu_persist_r203 as r203
import migration_r157 as migration
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r204-sm8250-gop-display'
PARENT = parent.STAGE
DATE = '2026-11-30'
SCREEN = parent.SCREEN
DATA = parent.data

GOP_DIR = Path('/home/ye3912/unixnu-work/UniXNU-ios16/drivers/GopFramebuffer')
GOP_PRESENTER_PATCH = Path('/home/ye3912/unixnu-work/UniXNU-instantnoodlep-beta/package/sm8250-gop-presenter.patch')

EDGE_INC = r200.EDGE_INC
DISPLAY_BOOT_ARGS = r203.PERSIST_BOOT_ARGS + ' sheng-vsync=60'

MARKERS = tuple(
    marker.replace(b'r203\0', b'r204\0')
          .replace(b'SMUI203', b'SMUI204')
          .replace(b'SMFB203', b'SMFB204')
          .replace(b'SMSKIP203', b'SMSKIP204')
          .replace(b'SMSMP203', b'SMSMP204')
          .replace(b'SMUSB203', b'SMUSB204')
          .replace(b'SMNONCE203', b'SMNONCE204')
    for marker in r203.MARKERS
) + (
    b'SMDPU204 REV',
    b'SMDPU204 TIMING',
    b'SMGOP204 PRESENTER',
    b'NativeGOPPresenter\0',
    b'NativeGOPFramebuffer\0',
    b'SMSMP204 ONLINE',
)


def bsd_for_stage(source):
    return (
        r203.bsd_for_stage(source.replace('SMUI204', 'SMUI203'))
        .replace('SMUI203', 'SMUI204')
        .replace('SMSMP203', 'SMSMP204')
        .replace('SMUSB203', 'SMUSB204')
    )


def nonce_for_stage(source):
    return r203.nonce_for_stage(source).replace('SMNONCE203', 'SMNONCE204')


def restore_source(source):
    return r203.restore_source(source).replace('SMSKIP203 PREFS', 'SMSKIP204 PREFS')


def _adapt_armcpu_for_r204(text):
    """Preserve r203 8-core Edge + master_cpu USB worker AND serialize secondary CPU PSCI bring-up on master_cpu."""
    text = r203._adapt_armcpu_for_r203(text).replace('SMSMP203 TOPO', 'SMSMP204 TOPO')
    text = once(
        text,
        '#include <IOKit/IOCPU.h>',
        '#include <IOKit/IOCPU.h>\n#include <IOKit/IOLocks.h>',
    )
    text = once(
        text,
        'extern "C" void in2020_usb_start_log_worker (void);',
        'extern "C" void in2020_usb_start_log_worker (void);\n'
        'extern "C" processor_t cpu_to_processor (int);\n'
        'extern "C" processor_t thread_bind (processor_t);\n'
        'extern "C" wait_result_t thread_block (thread_continue_t);\n'
        'extern "C" int master_cpu;\n'
        'static IOLock *gSmpStartLock = nullptr;',
    )
    text = once(
        text,
        '  gSmpWanted = smp != 0;',
        '  gSmpWanted = smp != 0;\n'
        '  if (gSmpWanted && gSmpStartLock == nullptr) { gSmpStartLock = IOLockAlloc (); }',
    )
    text = once(
        text,
        'void ArmCpu::startThread (void *argument, wait_result_t)\n'
        '{\n'
        '  ArmCpu *self = static_cast<ArmCpu *> (argument);\n'
        '  armcpu_smp_step[self->logicalId] = 3;\n'
        '  // Blocks until the new core reaches the scheduler; a core that never arrives only stalls this helper thread.\n'
        '  processor_start (self->machProcessor);\n'
        '  thread_terminate (current_thread ());\n'
        '}',
        'void ArmCpu::startThread (void *argument, wait_result_t)\n'
        '{\n'
        '  ArmCpu *self = static_cast<ArmCpu *> (argument);\n'
        '  processor_t master = cpu_to_processor (master_cpu);\n'
        '  if (master != nullptr) {\n'
        '    thread_bind (master);\n'
        '    thread_block (nullptr);\n'
        '  }\n'
        '  if (gSmpStartLock != nullptr) { IOLockLock (gSmpStartLock); }\n'
        '  armcpu_smp_step[self->logicalId] = 3;\n'
        '  // Serialized PSCI CPU_ON from master_cpu eliminates 7-way concurrent reset_vector races.\n'
        '  processor_start (self->machProcessor);\n'
        '  IOLog ("SMSMP204 ONLINE cpu=%u step=%u psci=%d\\n",\n'
        '         self->logicalId, armcpu_smp_step[self->logicalId], armcpu_smp_psci_rc[self->logicalId]);\n'
        '  if (gSmpStartLock != nullptr) { IOLockUnlock (gSmpStartLock); }\n'
        '  if (master != nullptr) {\n'
        '    thread_bind (nullptr);\n'
        '    thread_block (nullptr);\n'
        '  }\n'
        '  thread_terminate (current_thread ());\n'
        '}',
    )
    return text


def gop_display_framebuffer_source(source):
    """Upgrade AppleCLCD (KebabFramebuffer.cpp) with 60Hz sheng-vsync, NativeGOPPresenter GPU handoff, and DPU timing probe."""
    source = (
        r203.input_framebuffer_source(source)
        .replace('SMFB203 SHADOW', 'SMFB204 SHADOW')
        .replace('SMFB203 PRESENT', 'SMFB204 PRESENT')
    )
    # 1. Restore 60 Hz default vsync (16667 us) and allow runtime override via sheng-vsync=<30..120>.
    source = once(
        source,
        '#define KEBAB_FB_VSYNC_US               33333',
        '#define KEBAB_FB_VSYNC_US               16667',
    )
    source = once(
        source,
        'extern "C" void sm8250_touch_probe_start(void);\n',
        'extern "C" void sm8250_touch_probe_start(void);\n'
        'extern "C" void in2020_display_timing_probe(void);\n'
        'extern "C" bool in2020_gop_presenter_start(IOService *, uint64_t, uint64_t);\n'
        'extern "C" bool in2020_gop_try_offer(void *, IOMemoryDescriptor *, uint64_t, uint32_t, uint32_t);\n'
        'extern "C" volatile uint32_t in2020_gop_gpu_enabled;\n',
    )
    # 2. Add dynamic fVsyncUs + GPU handoff completion synchronization state to AppleCLCD.
    source = once(
        source,
        '\tuint64_t      fPresentCount;\n'
        '\tuint16_t      fXMap[2048];\n',
        '\tuint64_t      fPresentCount;\n'
        '\tuint16_t      fXMap[2048];\n'
        '\tuint32_t      fVsyncUs;\n'
        '\tuint32_t      fVsyncHz;\n'
        '\tbool          fGpuPending;\n'
        '\tint           fGpuStatus;\n'
        '\tuint64_t      fGpuDoneCount;\n'
        '\tuint64_t      fGpuFallbackCount;\n',
    )
    source = once(
        source,
        '\tbool addClient(IOMobileFramebufferUserClient *client);',
        '\tbool addClient(IOMobileFramebufferUserClient *client);\n'
        '\tvoid completeGpuSwap(int status);',
    )
    source = once(
        source,
        '\tfPresentCount = 0;\n\treturn true;',
        '\tfPresentCount = 0;\n'
        '\tfVsyncUs = KEBAB_FB_VSYNC_US;\n'
        '\tfVsyncHz = 60;\n'
        '\tfGpuPending = false;\n'
        '\tfGpuStatus = 0;\n'
        '\tfGpuDoneCount = 0;\n'
        '\tfGpuFallbackCount = 0;\n'
        '\treturn true;',
    )
    source = once(
        source,
        '\tfPresentCount = 0;\n'
        '\tIOLog("SMFB204 SHADOW bytes=%zu ready=%u logical=%ux%u phys=%ux%u vsync_us=%u\\n",\n'
        '\t    fShadowBytes, (unsigned)(fShadowPixels != NULL), fLogicalW, fLogicalH, fWidth, fHeight, (unsigned)KEBAB_FB_VSYNC_US);',
        '\tfPresentCount = 0;\n'
        '\t{\n'
        '\t\tuint32_t reqHz = 60;\n'
        '\t\tPE_parse_boot_argn("sheng-vsync", &reqHz, sizeof(reqHz));\n'
        '\t\tif (reqHz < 30 || reqHz > 120) reqHz = 60;\n'
        '\t\tfVsyncHz = reqHz;\n'
        '\t\tfVsyncUs = 1000000U / reqHz;\n'
        '\t}\n'
        '\tIOLog("SMFB204 SHADOW bytes=%zu ready=%u logical=%ux%u phys=%ux%u vsync_us=%u hz=%u\\n",\n'
        '\t    fShadowBytes, (unsigned)(fShadowPixels != NULL), fLogicalW, fLogicalH, fWidth, fHeight, fVsyncUs, fVsyncHz);',
    )
    # Use fVsyncUs in both timer arm points (start & vsyncFired).
    assert source.count('fVsync->setTimeoutUS(KEBAB_FB_VSYNC_US);') >= 1
    source = source.replace('fVsync->setTimeoutUS(KEBAB_FB_VSYNC_US);', 'fVsync->setTimeoutUS(fVsyncUs);')
    source = source.replace('sender->setTimeoutUS(KEBAB_FB_VSYNC_US);', 'sender->setTimeoutUS(fb->fVsyncUs);')

    # 3. Start NativeGOPPresenter & run SM8250 DPU/DSI timing probe when AppleCLCD starts.
    source = once(
        source,
        '\tstartIn2020Backlight();\n'
        '\tsm8250_touch_probe_start();\n'
        '\treturn 0;',
        '\tin2020_gop_presenter_start(provider, fb->fPhys, (uint64_t)fb->fRowBytes * fb->fHeight);\n'
        '\tin2020_display_timing_probe();\n'
        '\tstartIn2020Backlight();\n'
        '\tsm8250_touch_probe_start();\n'
        '\treturn 0;',
    )

    # 4. Wire GPU handoff offer in AppleCLCD::present() (activates when sheng-fb-gpu=1 + GPU client connected; zero overhead when off).
    source = once(
        source,
        '            if (fast1to1) {\n'
        '                used_fast = 1;',
        '            bool gpu_done = false;\n'
        '            if (__atomic_load_n(&in2020_gop_gpu_enabled, __ATOMIC_ACQUIRE) && !wide && bpe == 4 && s->pixelFormat == KEBAB_FB_FORMAT_BGRA && full_rect && s->offset == 0) {\n'
        '                IOLockLock(fLock);\n'
        '                fGpuPending = true;\n'
        '                fGpuStatus = kIOReturnTimeout;\n'
        '                IOLockUnlock(fLock);\n'
        '                if (in2020_gop_try_offer(this, s->memory, s->bytesPerRow, s->width, s->height)) {\n'
        '                    AbsoluteTime deadline;\n'
        '                    clock_interval_to_deadline(500, kMillisecondScale, &deadline);\n'
        '                    IOLockLock(fLock);\n'
        '                    while (fGpuPending) {\n'
        '                        if (IOLockSleepDeadline(fLock, &fGpuPending, deadline, THREAD_UNINT) != THREAD_AWAKENED) break;\n'
        '                    }\n'
        '                    gpu_done = !fGpuPending && fGpuStatus == kIOReturnSuccess;\n'
        '                    if (gpu_done) fGpuDoneCount++;\n'
        '                    else fGpuFallbackCount++;\n'
        '                    IOLockUnlock(fLock);\n'
        '                } else {\n'
        '                    IOLockLock(fLock);\n'
        '                    fGpuPending = false;\n'
        '                    IOLockUnlock(fLock);\n'
        '                }\n'
        '            }\n'
        '            if (gpu_done) {\n'
        '                used_fast = 3;\n'
        '                fShadowValid = false;\n'
        '                trace.bytes += (uint64_t)fRowBytes * fHeight;\n'
        '            } else if (fast1to1) {\n'
        '                used_fast = 1;',
    )

    # 5. Implement AppleCLCD::completeGpuSwap and extern "C" native_legacy_gpu_complete required by NativeGOPPresenter.cpp.
    gpu_complete_impl = '''
void
AppleCLCD::completeGpuSwap(int status)
{
    if (!fLock) return;
    IOLockLock(fLock);
    fGpuStatus = status;
    fGpuPending = false;
    IOLockWakeup(fLock, &fGpuPending, false);
    IOLockUnlock(fLock);
}

extern "C" void
native_legacy_gpu_complete(void *display, int status)
{
    if (display) {
        static_cast<AppleCLCD *>(display)->completeGpuSwap(status);
    }
}
'''
    source = source + '\n' + gpu_complete_impl
    return source


def compile_gop_display_r204(scope):
    """Compile official NativeGOPPresenter.cpp (+ sm8250-gop-presenter.patch) and IN2020DisplayTiming.cpp."""
    work, evidence = scope['w'], scope['E']
    gop_work = work / 'gop-display'
    gop_work.mkdir()

    presenter_src = GOP_DIR / 'NativeGOPPresenter.cpp'
    wire_hdr = GOP_DIR / 'NativeGOPWire.h'
    assert presenter_src.is_file() and wire_hdr.is_file() and GOP_PRESENTER_PATCH.is_file()

    (gop_work / 'NativeGOPPresenter.cpp').write_bytes(presenter_src.read_bytes())
    (gop_work / 'NativeGOPWire.h').write_bytes(wire_hdr.read_bytes())

    patch_res = subprocess.run(
        ['patch', '-p1', '--batch', '--fuzz=0', '-d', str(gop_work)],
        input=GOP_PRESENTER_PATCH.read_text(),
        text=True,
        capture_output=True,
    )
    assert patch_res.returncode == 0, f'sm8250-gop-presenter.patch failed:\n{patch_res.stdout}\n{patch_res.stderr}'

    cpp_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cpp_flags, cwd = scope['mb'].compile_flags(json.loads(cpp_record.read_text().strip().rstrip(',')))
    cpp_flags_clean = [f for f in cpp_flags if not f.startswith('-W')]

    presenter_obj = gop_work / 'NativeGOPPresenter.o'
    scope['run']('compile-r204-gop-presenter', cpp_flags_clean + [
        '-I', str(gop_work),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', gop_work / 'NativeGOPPresenter.cpp', '-o', presenter_obj,
    ], cwd)
    scope['inputs'].append(presenter_obj)

    timing_src = HERE / 'IN2020DisplayTiming.cpp'
    timing_obj = gop_work / 'IN2020DisplayTiming.o'
    scope['run']('compile-r204-display-timing', cpp_flags_clean + [
        '-I', str(gop_work),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', timing_src, '-o', timing_obj,
    ], cwd)
    scope['inputs'].append(timing_obj)

    scope['new'](evidence / 'gop-display-r204.json', dict(
        presenter_upstream_sha256=scope['sha'](presenter_src.read_bytes()),
        presenter_patch_sha256=scope['sha'](GOP_PRESENTER_PATCH.read_bytes()),
        presenter_patched_sha256=scope['sha']((gop_work / 'NativeGOPPresenter.cpp').read_bytes()),
        presenter_object_sha256=scope['sha'](presenter_obj.read_bytes()),
        wire_header_sha256=scope['sha'](wire_hdr.read_bytes()),
        timing_source_sha256=scope['sha'](timing_src.read_bytes()),
        timing_object_sha256=scope['sha'](timing_obj.read_bytes()),
        default_vsync_hz=60,
        mdp_base='0x0ae01000',
        dsi0_base='0x0ae94000',
        dispcc_base='0x0af02000',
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

    def build_aes_keys_smmu_and_gop(config):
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
        r194.compile_input_stack_r194(config)
        r203.compile_smmu_audit_r203(config)
        compile_gop_display_r204(config)

    scope['build_20h392_aes'] = build_aes_keys_smmu_and_gop

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source(gop(source)) + '\n' + panel

    r203.compile_ufs_persist_r203(scope)
    r203.compile_persist_ramdata_r203(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r204
    try:
        r200.compile_smp8_edge_objects(scope)
    finally:
        r200._adapt_armcpu_for_edge = orig_adapt

    r192.install_sandbox_grant_hook(scope)
    work_interval_r149.work_interval_source = r194.work_interval_ca_policy_source


def build_stage():
    assert EDGE_INC.is_dir() and (EDGE_INC / 'assym.s').is_file()
    with tempfile.TemporaryDirectory(prefix='r204-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = r202._prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = r202._make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                r203.launch_for_stage, SCREEN.base.cga.exit_source,
                restore_transform=restore_source,
                provider_transform=SCREEN.base.quiet.provider_source,
                nonce_transform=nonce_for_stage,
                data_bytes=DATA_BYTES, qualify_data=qualify,
            )
        finally:
            subprocess.run = r200._ORIG_SUBPROCESS_RUN


def package_stage():
    import runpy as _runpy
    from package_r127 import once as p_once
    from package_r132 import read_plan

    orig_run_path = _runpy.run_path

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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {DISPLAY_BOOT_ARGS}'))
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = p_once(recipe, "b'SMEXEC116 RESULT'", ', '.join(map(repr, MARKERS)))
    recipe = p_once(recipe, "read(ROOT / 'evidence/r116-trust-cache/build/prelink.json')",
                    f"READ_PLAN(ROOT / 'evidence/{PARENT}/build/prelink.json')")
    recipe = p_once(recipe, "assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']",
                    "assert B['sha'](files[OWNER]) == parent['data_transport']['encoded_sha256']")
    recipe = p_once(recipe, "        nodes = READ(actual[ADT])",
                    """        nodes = READ(actual[ADT])
        assert {key: nodes['/defaults'][key]['hex'] for key in parent['adt_defaults']} == parent['adt_defaults']""")
    recipe = p_once(recipe, "changed_fat_files=list(updated),",
                    "changed_fat_files=list(updated), data_transport=parent['data_transport'],"
                    " adt_defaults=parent['adt_defaults'],")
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
    _runpy.run_path = wrapped_run_path
    try:
        exec(compile(recipe, str(path), 'exec'), {
            '__file__': __file__, '__name__': '__main__',
            'ADDITIONAL': r193.ADDITIONAL_EXECUTABLES,
            'TREE_TRANSFORM': r190.chosen_adt,
            'READ_PLAN': read_plan,
        })
    finally:
        _runpy.run_path = orig_run_path


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls
    from package_r151 import PROPERTY as CHOSEN_PROP, VALUE as CHOSEN_VAL

    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r204-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r204-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r204 {DISPLAY_BOOT_ARGS}')
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
    assert after['additional_apple_executables'] == r193.ADDITIONAL_EXECUTABLES
    assert r193.HID_BUNDLE in prelink_plan['components']
    assert r193.HID_DRIVER_BUNDLE in prelink_plan['codeless_components']
    assert prelink_plan['original_executable_sha256'][r193.HID_BUNDLE] == r193.HID_EXEC_SHA
    assert after['data_transport'] == before['data_transport']
    assert efi['ramdisk_data_sha256'] == after['data_transport']['data_sha256']
    assert efi['trust_cache_sha256'] == before['static_trust_cache_sha256']
    assert after['adt_defaults'] == efi['adt_defaults'] == before['adt_defaults']
    assert efi['adt_chosen'] == {CHOSEN_PROP: CHOSEN_VAL}
    assert initializer['cdc_init_archive_sha256'] == native_meta['module']['sha256']
    assert (active / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')

    adt, config, kernel = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml', P['KERNEL']
    changed = {adt, config, kernel}
    assert set(after['changed_fat_files']) == changed

    with tempfile.TemporaryDirectory(prefix='r204-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r204.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert new.keys() == old.keys()
        assert all(new[key] == old[key] for key in old.keys() - changed)
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        expected_adt = r190.chosen_adt(old[adt])
        chosen = BASE['PORT']['READ_NODES'](new[adt])['/chosen']
        expected_chosen = BASE['PORT']['READ_NODES'](expected_adt)['/chosen']
        offset = expected_chosen['boot-manifest-hash']['value_offset']
        manifest = sha384(P['PORT']['canonical'](binding['inputs'])).digest()
        expected_adt = expected_adt[:offset] + manifest + expected_adt[offset + len(manifest):]
        assert new[adt] == expected_adt
        assert chosen[CHOSEN_PROP]['hex'] == CHOSEN_VAL
        for key, value in r190.CHOSEN_PROPERTIES:
            assert chosen[key]['hex'] == value.hex()
        assert B['sha'](new[adt]) == after['adt_sha256'] == binding['final_adt_sha256']
        assert all(item in new[kernel] for item in MARKERS)
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions', b'SBDontLockEver', b'SBDontLockAfterCrash'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r204')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        copyin_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_copyin', str(native)],
            text=True,
        )
        assert 'msr\tPAN, #0x0' in copyin_disasm and 'msr\tPAN, #0x1' in copyin_disasm

        for caller, targets in {
            '_in2020_gop_presenter_start': ('_native_gop_presenter_create', '_native_gop_presenter_set_source'),
            '_in2020_gop_try_offer': ('_native_gop_gpu_offer',),
            '_native_legacy_gpu_complete': ('_lck_mtx_lock', '_IOLockWakeup', '_lck_mtx_unlock'),
            '__ZN6ArmCpu11startThreadEPvi': ('_cpu_to_processor', '_thread_bind', '_lck_mtx_lock', '_processor_start', '_lck_mtx_unlock'),
            '_in2020_smmu_audit_boot': ('_ArmSmmu4KBuild', '_ArmSmmu4KAuditDeclaredContext', '_ArmSmmu4KBindMmio'),
            '_in2020_persist_commit': ('_in2020_ufs_store_gpt_check', '_in2020_ufs_store_write', '_in2020_ufs_store_sync'),
        }.items():
            sites = V['branch_sites'](native, caller, include_tail=True)
            for target in targets:
                assert sites.get(target), (caller, target, sorted(sites))
                assert all(BASE['at'](kbytes, a, 4) == BASE['at'](raw_native, a, 4) for a in sites[target])

        EXPECTED_AMP_EDGE_STARTUPS = {
            (1, 0, '_kernel_startup_tunable_init', '___startup_TUNABLES_spec_vm_compressor_ebound'),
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
            '_native_gop_presenter_create',
            '_native_gop_gpu_offer',
            '_native_gop_presenter_set_source',
            '_native_legacy_gpu_complete',
            '_in2020_display_timing_probe',
            '_in2020_gop_presenter_start',
            '_in2020_gop_try_offer',
            '_ArmSmmu4KBuild',
            '_in2020_persist_commit',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'gop-display-r204-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=DISPLAY_BOOT_ARGS,
            default_vsync_hz=60,
            gop_presenter_linked=True,
            dpu_timing_probe_linked=True,
            smp8_serialized_bringup=True,
            native_arm_pan_in_copyin=True,
            ufs_persistence_enabled=True,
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
    print('r204 host verification passed:', after['sha256'])


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': partial(DATA.efi, STAGE),
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r202-sm8250-smp8-edge-4k',
            ('r185-qsee-dma', 'r203-sm8250-smmu-persist', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
