"""Order 5 Phase 2 (r208): Adreno A650 userspace Metal with boot_args<=600 (589 B) & order-independent AGXAccelerator registration."""
from functools import partial
from hashlib import sha1, sha256, sha384
import json
from pathlib import Path
import plistlib
import runpy
import struct
import subprocess
import sys
import tempfile

from build_r183_data import DATA_BYTES, qualify
from compile_r134 import once
import compile_r149 as work_interval_r149
from finalize_r152 import finalize
import fast_desktop_home_r190 as r190
from identity_r160 import verify_aes
import in2020_a650_gpu_r206 as r206
import in2020_a650_metal_r207 as r207
import in2020_alert_slider_r205 as r205
import in2020_backlight_r192 as r192
import in2020_gop_display_r204 as r204
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r202 as r202
import in2020_smmu_persist_r203 as r203
import migration_r157 as migration
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r208-sm8250-a650-metal'
PARENT = parent.STAGE
DATE = '2026-11-30'
SCREEN = parent.SCREEN
DATA = parent.data

EDGE_INC = r200.EDGE_INC
# Keep total boot_args strictly <= 600 bytes (589 B, identical to proven-good r206; iOS 16 BOOT_LINE_LENGTH=608 -> 607 char cap).
METAL_BOOT_ARGS = r205.SLIDER_BOOT_ARGS + ' sm8250-gpu-alioth=12'
ADDON_FAT_PATH = r207.ADDON_FAT_PATH
EXPECTED_TC_BYTES = r207.EXPECTED_TC_BYTES
MAX_BOOT_ARGS_LEN = 600

MARKERS = tuple(
    marker.replace(b'r207\0', b'r208\0')
          .replace(b'SMUI207', b'SMUI208')
          .replace(b'SMFB207', b'SMFB208')
          .replace(b'SMSKIP207', b'SMSKIP208')
          .replace(b'SMSMP207', b'SMSMP208')
          .replace(b'SMUSB207', b'SMUSB208')
          .replace(b'SMNONCE207', b'SMNONCE208')
          .replace(b'SMGPU207 BEGIN mode=%u req_pool_mib=%u\n', b'SMGPU208 BEGIN mode=%u req_pool_mib=%u\n')
          .replace(b'SMGPU207 DONE mode=%u ready=%u pool_mib=%u pool_status=0x%x pool_wc=0x%x\n',
                   b'SMGPU208 DONE mode=%u ready=%u reg=%u pool_mib=%u pool_status=0x%x pool_wc=0x%x\n')
          .replace(b'SMGPU207 BACKEND ready=1\n', b'SMGPU208 BACKEND ready=1\n')
          .replace(b'SMGPU207 ACCEL registered=1 class=AGXAccelerator plugin=NativeAdrenoMetal\n',
                   b'SMGPU208 ACCEL registered=1 class=AGXAccelerator plugin=NativeAdrenoMetal\n')
          .replace(b'SMGPU207 ADDON files=%u written=%d same=%d failed=%d err=%d sdr=%d mount=%d verify=%d accel=0x%x\n',
                   b'SMGPU208 ADDON files=%u written=%d same=%d failed=%d err=%d sdr=%d mount=%d verify=%d accel=0x%x\n')
          .replace(b'SMGPU207 DIAG round=%u', b'SMGPU208 DIAG round=%u')
    for marker in r207.MARKERS
) + (
    b'SMGPU208 ACCEL deferred backend=%u addon=%u\n',
)


def bsd_for_stage(source):
    return (
        r207.bsd_for_stage(source.replace('SMUI208', 'SMUI207'))
        .replace('SMUI207', 'SMUI208')
        .replace('SMSMP207', 'SMSMP208')
        .replace('SMUSB207', 'SMUSB208')
    )


def nonce_for_stage(source):
    return r206.nonce_for_stage(source).replace('SMNONCE206', 'SMNONCE208')


def restore_source(source):
    source = r206.restore_source(source).replace('SMSKIP206 PREFS', 'SMSKIP208 PREFS')
    addon_code = (HERE / 'IN2020GpuAddonR208.h').read_text()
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


def _adapt_armcpu_for_r208(text):
    return (
        r206._adapt_armcpu_for_r206(text)
        .replace('SMSMP206 TOPO', 'SMSMP208 TOPO')
        .replace('SMSMP206 ONLINE', 'SMSMP208 ONLINE')
    )


def gop_display_framebuffer_source_r208(source):
    source = (
        r206.gop_display_framebuffer_source_r206(source)
        .replace('SMFB206 SHADOW', 'SMFB208 SHADOW')
        .replace('SMFB206 PRESENT', 'SMFB208 PRESENT')
    )
    source = once(
        source,
        'extern "C" void in2020_a650_gpu_start(void);\n',
        'extern "C" void in2020_a650_gpu_start_r208(void);\n',
    )
    source = once(
        source,
        '\tin2020_a650_gpu_start();\n',
        '\tin2020_a650_gpu_start_r208();\n',
    )
    return source


def compile_a650_metal_r208(scope):
    """Compile A650 kernel driver with IN2020A650MetalR208.cpp."""
    metal_path = HERE / 'IN2020A650MetalR208.cpp'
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
    patched_iomd_text = (a650_xnu / 'iokit/Kernel/IOMemoryDescriptor.cpp').read_text()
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
    scope['run']('compile-r208-a650-firmware', [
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
        scope['run']('compile-r208-' + src.stem, c_base[:1] + inc_flags + c_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], c_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    for src in cxx_sources:
        obj = gpu_work / ('a650-' + src.stem + '.o')
        scope['run']('compile-r208-' + src.stem, cxx_base[:1] + inc_flags + cxx_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], cxx_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    scope['new'](evidence / 'a650-metal-r208.json', dict(
        mode=12,
        pool_mib=128,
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
        compile_a650_metal_r208(config)

    scope['build_20h392_aes'] = build_aes_slider_smmu_gop_and_metal

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r208(gop(source)) + '\n' + panel

    r203.compile_ufs_persist_r203(scope)
    r203.compile_persist_ramdata_r203(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r208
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
    with tempfile.TemporaryDirectory(prefix='r208-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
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
    recipe = p_once(recipe, "assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']",
                    """assert B['sha'](files[OWNER]) == parent['data_transport']['encoded_sha256']
        assert len(args) <= MAX_BOOT_ARGS_LEN, f'boot_args too long ({len(args)} > {MAX_BOOT_ARGS_LEN})'
        addon_blob, new_tc, metal_meta = BUILD_METAL(files[CACHE])
        binding['inputs']['static_trust_cache_sha256'] = metal_meta['trust_cache_sha256']
        binding['inputs']['gpu_addon_sha256'] = metal_meta['gpu_addon_sha256']
        binding['inputs']['metal_cdhash'] = metal_meta['metal_cdhash']
        binding['inputs']['turnip_cdhash'] = metal_meta['turnip_cdhash']""")
    recipe = p_once(recipe,
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode())}",
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode()), CACHE: new_tc, ADDON: addon_blob}")
    recipe = p_once(recipe, "for key in (CACHE, OWNER)", "for key in (OWNER,)")
    recipe = p_once(recipe, "('RAMDisk', 'TrustCache')", "('RAMDisk', 'TrustCache', 'GpuAddon')")
    recipe = p_once(recipe, "        nodes = READ(actual[ADT])",
                    """        nodes = READ(actual[ADT])
        assert {key: nodes['/defaults'][key]['hex'] for key in parent['adt_defaults']} == parent['adt_defaults']""")
    recipe = p_once(recipe, "static_trust_cache_sha256=parent['static_trust_cache_sha256']",
                    "static_trust_cache_sha256=metal_meta['trust_cache_sha256']")
    recipe = p_once(recipe, "changed_fat_files=list(updated),",
                    "changed_fat_files=list(updated), data_transport=parent['data_transport'],"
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
            'TREE_TRANSFORM': r207.metal_adt,
            'READ_PLAN': read_plan,
            'BUILD_METAL': r207.build_metal_addon_and_trustcache,
            'ADDON': ADDON_FAT_PATH,
            'MAX_BOOT_ARGS_LEN': MAX_BOOT_ARGS_LEN,
        })
    finally:
        runpy.run_path = orig_run_path


def efi_stage():
    """Run QEMU EFI handoff audit verifying RAMDisk, updated 67812 B TrustCache, AND NGPUADD2 GpuAddon."""
    orig_read_text = Path.read_text

    def patched_read_text(self, *args, **kwargs):
        txt = orig_read_text(self, *args, **kwargs)
        if self.name == 'audit_r127_handoff.py':
            txt = txt.replace(
                'assert address + length == trust_addr and trust_size == 67764 and trust_addr + trust_size <= top',
                f'assert address + length == trust_addr and trust_size == {EXPECTED_TC_BYTES} and trust_addr + trust_size <= top\n'
                '    addon_addr, addon_size = struct.unpack("<QQ", bytes.fromhex(nodes["/chosen/memory-map"]["GpuAddon"]["hex"]))\n'
                '    assert addon_addr == ((trust_addr + trust_size + 16383) & ~16383) and addon_size > 24 and addon_addr + addon_size <= top',
            )
            txt = txt.replace(
                '        trust = files[KERNEL + ".trustcache"]',
                '        trust = files[KERNEL + ".trustcache"]\n'
                '        addon = files[KERNEL + ".gpuaddon"]',
            )
            txt = txt.replace(
                "        '        (payload / \"kernel.macho.trustcache\").write_bytes(trust)')",
                "        '        (payload / \"kernel.macho.trustcache\").write_bytes(trust)\\n'\n"
                "        '        (payload / \"kernel.macho.gpuaddon\").write_bytes(addon)')",
            )
            txt = txt.replace(
                '    return dict(ramdisk_data_sha256=digest.hexdigest(), trust_cache_sha256=hashlib.sha256(\n'
                '        read(trust_addr, trust_size)).hexdigest())',
                '    return dict(ramdisk_data_sha256=digest.hexdigest(),\n'
                '        trust_cache_sha256=hashlib.sha256(read(trust_addr, trust_size)).hexdigest(),\n'
                '        gpu_addon_pa=hex(addon_addr), gpu_addon_bytes=addon_size,\n'
                '        gpu_addon_sha256=hashlib.sha256(read(addon_addr, addon_size)).hexdigest())',
            )
            txt = txt.replace(
                "                         '        assert positive[\"trust_cache_sha256\"] == hashlib.sha256(trust).hexdigest()')",
                "                         '        assert positive[\"trust_cache_sha256\"] == hashlib.sha256(trust).hexdigest()\\n'\n"
                "                         '        assert positive[\"gpu_addon_sha256\"] == hashlib.sha256(addon).hexdigest()')",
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
        DATA.efi(STAGE)
    finally:
        Path.read_text = orig_read_text


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls
    from package_r151 import PROPERTY as CHOSEN_PROP, VALUE as CHOSEN_VAL

    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r208-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r208-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')
    metal_meta = after['metal_addon']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r208 {METAL_BOOT_ARGS}')
    assert len(expected_args) <= MAX_BOOT_ARGS_LEN, f'boot_args too long: {len(expected_args)}'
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
    assert efi['trust_cache_sha256'] == after['static_trust_cache_sha256'] == metal_meta['trust_cache_sha256']
    assert efi['gpu_addon_sha256'] == metal_meta['gpu_addon_sha256']
    assert after['adt_defaults'] == efi['adt_defaults'] == before['adt_defaults']
    assert efi['adt_chosen'] == {CHOSEN_PROP: CHOSEN_VAL}
    assert initializer['cdc_init_archive_sha256'] == native_meta['module']['sha256']
    assert (active / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')

    adt, config, kernel, cache = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml', P['KERNEL'], P['CACHE']
    changed = {adt, config, kernel, cache, ADDON_FAT_PATH}
    assert set(after['changed_fat_files']) == changed

    with tempfile.TemporaryDirectory(prefix='r208-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r208.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert new.keys() == (old.keys() | {ADDON_FAT_PATH})
        assert all(new[key] == old[key] for key in old.keys() - changed)
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        assert B['sha'](new[ADDON_FAT_PATH]) == metal_meta['gpu_addon_sha256']
        entries = {nm: (md, rw) for nm, md, rw in r207.unpack_ngpuadd2(new[ADDON_FAT_PATH])}
        info_b = entries['addons/NativeAdrenoMetal.bundle/Info.plist'][1]
        cr_b = entries['addons/NativeAdrenoMetal.bundle/_CodeSignature/CodeResources'][1]
        vk_b = entries['addons/NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib'][1]
        mtl_b = entries['addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal'][1]
        assert b'<string>16.0</string>' in info_b
        cr = plistlib.loads(cr_b)
        assert cr['files']['Info.plist'] == sha1(info_b).digest()
        assert cr['files']['libvulkan_freedreno.dylib'] == sha1(vk_b).digest()
        assert cr['files2']['libvulkan_freedreno.dylib']['hash2'] == sha256(vk_b).digest()
        cdhash_vk = r207.verify_macho_codesig(vk_b, expected_minos=0x00100000)
        cdhash_mtl = r207.verify_macho_codesig(mtl_b, expected_minos=0x00100000, info_plist=info_b, code_resources=cr_b)
        assert cdhash_vk.hex() == metal_meta['turnip_cdhash']
        assert cdhash_mtl.hex() == metal_meta['metal_cdhash']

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
        assert cdhash_mtl in thashes and cdhash_vk in thashes

        expected_adt = r207.metal_adt(old[adt])
        nodes = BASE['PORT']['READ_NODES'](new[adt])
        chosen = nodes['/chosen']
        assert nodes['/chosen/memory-map']['GpuAddon']['hex'] == bytes(16).hex()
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
        aes_result = verify_aes(new[kernel], new[config], 'r208')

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
            '_in2020_gpu_addon_prepare': ('_native_ram_block_gpu_addon', '_kernel_mount', '_in2020_a650_metal_mark_addon_mounted'),
            '_sm8250_alioth_metal_backend_ready': ('_in2020_a650_metal_try_register',),
            '_sm8250_alioth_publish': ('_native_adreno_publish', '_sm8250_alioth_metal_backend_ready'),
            '_in2020_gop_presenter_start': ('_native_gop_presenter_create', '_native_gop_presenter_set_source'),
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
            '_in2020_a650_gpu_start_r208',
            '_in2020_a650_metal_try_register',
            '_in2020_a650_metal_mark_addon_mounted',
            '_in2020_a650_metal_diag_report',
            '_native_ram_block_gpu_addon',
            '_in2020_gpu_addon_prepare',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'a650-metal-r208-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=METAL_BOOT_ARGS,
            boot_args_bytes=len(expected_args),
            mode=12,
            pool_mib=128,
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
    print('r208 host verification passed:', after['sha256'], 'boot_args_len=', len(expected_args))


if __name__ == '__main__':
    import fast_desktop_home_r190 as r190
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r207-sm8250-a650-metal',
            ('r185-qsee-dma', 'r206-sm8250-a650-gpu', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
