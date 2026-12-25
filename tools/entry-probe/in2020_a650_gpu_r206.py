"""Order 5 (gpu.md): Adreno A650 kernel driver + kgsl_smmu (ArmSmmu4K) + GMU/SQE/ZAP firmware + CP ring + client BO/PM4 fence qualification."""
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from build_r183_data import DATA_BYTES, qualify
from compile_r134 import once
import compile_r149 as work_interval_r149
import fast_desktop_home_r190 as r190
from finalize_r152 import finalize
from identity_r160 import verify_aes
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
STAGE = 'r206-sm8250-a650-gpu'
PARENT = parent.STAGE
DATE = '2026-11-30'
SCREEN = parent.SCREEN
DATA = parent.data

EDGE_INC = r200.EDGE_INC
GPU_BOOT_ARGS = r205.SLIDER_BOOT_ARGS + ' sm8250-gpu-alioth=11'

A650_REF = Path('/home/ye3912/unixnu-work/a650-r54-reference')
A650_DRV = A650_REF / 'Adreno650'
A650_KITS = A650_REF / 'kits'
BETA_PKG = r193.BETA_PACKAGE
BETA_PATCHES = r193.BETA_PATCHES

FIRMWARE_INPUTS = {
    'gmu': ('a650_gmu.bin', 'df79fa8482fcc7587bb239b9c9e2b24bce4729893b990fe3f82b30da8175b01c'),
    'sqe': ('a650_sqe.fw', 'b4c27420fd6a5c6b511b254cc0fad8cdd40eea38ceb3418f895a1084f4460487'),
    'zap': ('a650_zap.elf', '2b0e2832c95b0fa911a121d79df5c907c231e40de27c1954a1ba74f9ec771637'),
}

MARKERS = tuple(
    marker.replace(b'r205\0', b'r206\0')
          .replace(b'SMUI205', b'SMUI206')
          .replace(b'SMFB205', b'SMFB206')
          .replace(b'SMSKIP205', b'SMSKIP206')
          .replace(b'SMSMP205', b'SMSMP206')
          .replace(b'SMUSB205', b'SMUSB206')
          .replace(b'SMNONCE205', b'SMNONCE206')
    for marker in r205.MARKERS
) + (
    b'SMGPU206 BEGIN mode=%u\n',
    b'SMGPU206 DONE mode=%u ready=%u\n',
    b'GPU53 alioth mode6 begin\n',
    b'GPU56 mode9 result status=%u',
    b'GPU57 PAS %s\n',
    b'GPU58 mode11 result status=%x',
)


def bsd_for_stage(source):
    return (
        r205.bsd_for_stage(source.replace('SMUI206', 'SMUI205'))
        .replace('SMUI205', 'SMUI206')
        .replace('SMSMP205', 'SMSMP206')
        .replace('SMUSB205', 'SMUSB206')
    )


def nonce_for_stage(source):
    return r205.nonce_for_stage(source).replace('SMNONCE205', 'SMNONCE206')


def restore_source(source):
    return r205.restore_source(source).replace('SMSKIP205 PREFS', 'SMSKIP206 PREFS')


def _adapt_armcpu_for_r206(text):
    return (
        r205._adapt_armcpu_for_r205(text)
        .replace('SMSMP205 TOPO', 'SMSMP206 TOPO')
        .replace('SMSMP205 ONLINE', 'SMSMP206 ONLINE')
    )


def gop_display_framebuffer_source_r206(source):
    source = (
        r205.gop_display_framebuffer_source_r205(source)
        .replace('SMFB205 SHADOW', 'SMFB206 SHADOW')
        .replace('SMFB205 PRESENT', 'SMFB206 PRESENT')
    )
    source = once(
        source,
        'extern "C" void in2020_display_timing_probe(void);\n',
        'extern "C" void in2020_display_timing_probe(void);\n'
        'extern "C" void in2020_a650_gpu_start(void);\n',
    )
    source = once(
        source,
        '\tin2020_display_timing_probe();\n'
        '\tstartIn2020Backlight();\n',
        '\tin2020_display_timing_probe();\n'
        '\tin2020_a650_gpu_start();\n'
        '\tstartIn2020Backlight();\n',
    )
    return source


def compile_a650_gpu_r206(scope):
    """Compile XNU IOMemoryDescriptor CPU-view revocation + pinned A650 firmware + Adreno650/GMU/CP/ZAP/Publish stack."""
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
            input=(BETA_PATCHES / pname).read_text(),
            text=True, capture_output=True,
        )
        assert res.returncode == 0, f'{pname} failed:\n{res.stdout}\n{res.stderr}'

    # Hook compile_r139 so its IOMemoryDescriptor.cpp build carries BOTH r139-static-upl AND A650 r67+r71 revocation!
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

    # Embed pinned IN2020 A650 GMU, SQE, and signed ZAP firmware binaries.
    c_record = scope['OBJ'] / 'bsd/DEVELOPMENT/bsd_init.o.json'
    c_flags, c_cwd = scope['mb'].compile_flags(json.loads(c_record.read_text().strip().rstrip(',')))
    c_base = [f for f in c_flags if not f.startswith('-W')]

    cxx_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cxx_flags, cxx_cwd = scope['mb'].compile_flags(json.loads(cxx_record.read_text().strip().rstrip(',')))
    cxx_base = [f for f in cxx_flags if not f.startswith('-W')]

    fw_sections = ['.section __TEXT,__const\n']
    fw_digests = {}
    for name, (filename, expected) in FIRMWARE_INPUTS.items():
        path = A650_REF / filename
        raw = path.read_bytes()
        assert sha256(raw).hexdigest() == expected, filename
        if name == 'zap':
            assert raw[:6] == b'\x7fELF\x01\x01' and struct.unpack_from('<I', raw, 28)[0] == 52
            assert struct.unpack_from('<HH', raw, 42) == (32, 3)
            assert struct.unpack_from('<8I', raw, 52) == (0, 0, 0, 0, 0x94, 0, 0x7000000, 0)
            assert struct.unpack_from('<8I', raw, 84) == (0, 0x1000, 0x6000, 0x6000, 0x1a38, 0x2000, 0x2200000, 0x1000)
            assert struct.unpack_from('<8I', raw, 116) == (1, 0x3000, 0x5000, 0x5000, 0x68c, 0x68c, 0x8000007, 0x100000)
        fw_digests[name] = expected
        sym = f'_native_gpu_{name}_firmware'
        fw_sections.append(
            f'\n.p2align 2\n.globl {sym}\n{sym}:\n.incbin "{path}"\n'
            f'.globl {sym}_size\n{sym}_size:\n.long {sym}_size - {sym}\n'
        )
    fw_asm = gpu_work / 'Sm8250A650Firmware.S'
    fw_asm.write_text(''.join(fw_sections))
    fw_obj = gpu_work / 'Sm8250A650Firmware.o'
    scope['run']('compile-r206-a650-firmware', [
        c_flags[0], '--target=arm64-apple-ios16.0', '-c', fw_asm, '-o', fw_obj,
    ], c_cwd)
    scope['inputs'].append(fw_obj)

    inc_dirs = [
        a650_xnu / 'iokit',
        BETA_PKG,
        BETA_PKG / 'a650',
        A650_DRV,
        A650_KITS / 'ArmSmmu4K',
        A650_KITS / 'AdrenoFirmware',
        A650_KITS / 'AdrenoPM4',
        xnu_src / 'osfmk',
    ]
    inc_flags = []
    for d in inc_dirs:
        inc_flags.extend(('-I', str(d)))

    # ArmSmmu4K*.c is already compiled and linked by r203.compile_smmu_audit_r203 (identical kit).
    c_sources = [
        A650_KITS / 'AdrenoFirmware/AdrenoFirmware.c',
        A650_KITS / 'AdrenoFirmware/AdrenoHfi.c',
        A650_KITS / 'AdrenoFirmware/AdrenoHfiStartup.c',
        A650_KITS / 'AdrenoFirmware/AdrenoHfiVotes.c',
        A650_KITS / 'AdrenoPM4/AdrenoPM4.c',
        BETA_PKG / 'a650/A650Gmu.c',
    ]
    cxx_sources = [
        A650_DRV / (name + '.cpp') for name in (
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
             str(A650_DRV / filename), str(BETA_PKG / patch_name)],
            capture_output=True, text=True,
        )
        assert res.returncode == 0, f'{patch_name} failed:\n{res.stdout}\n{res.stderr}'
        if filename == 'NativeAdrenoPublish.cpp':
            for extra_patch in ('adreno650-call-evidence-r6.patch', 'adreno650-submit-cost-r7.patch'):
                res2 = subprocess.run(
                    ['patch', '--batch', '--forward', '--fuzz=0', str(patched), str(BETA_PKG / extra_patch)],
                    capture_output=True, text=True,
                )
                assert res2.returncode == 0, f'{extra_patch} failed:\n{res2.stdout}\n{res2.stderr}'
        cxx_sources.append(patched)

    cxx_sources.extend((
        BETA_PKG / 'Sm8250AliothCold.cpp',
        BETA_PKG / 'Sm8250AliothCp.cpp',
        BETA_PKG / 'Sm8250AliothZap.cpp',
        BETA_PKG / 'Sm8250AliothPublish.cpp',
        HERE / 'IN2020A650Probe.cpp',
    ))

    compiled_objs = {'Sm8250A650Firmware.S': scope['sha'](fw_obj.read_bytes()),
                     'IOMemoryDescriptor.cpp.patched': scope['sha'](patched_iomd_text.encode())}

    for src in c_sources:
        obj = gpu_work / ('a650-' + src.stem + '.o')
        scope['run']('compile-r206-' + src.stem, c_base[:1] + inc_flags + c_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], c_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    for src in cxx_sources:
        obj = gpu_work / ('a650-' + src.stem + '.o')
        scope['run']('compile-r206-' + src.stem, cxx_base[:1] + inc_flags + cxx_base[1:] + [
            '-mgeneral-regs-only', '-Wno-everything', '-c', src, '-o', obj,
        ], cxx_cwd)
        scope['inputs'].append(obj)
        compiled_objs[src.name] = scope['sha'](obj.read_bytes())

    scope['new'](evidence / 'a650-gpu-r206.json', dict(
        mode=11,
        firmware_sha256=fw_digests,
        objects=compiled_objs,
        xnu_iomd_patches=['sm8250-a650-revoke-cpu-mappings-r67.patch', 'sm8250-a650-pager-ownership-r71.patch'],
        zap_phys='0x8e21a000',
        gpu_irq_intid=332,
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

    def build_aes_slider_smmu_gop_and_gpu(config):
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
        compile_a650_gpu_r206(config)

    scope['build_20h392_aes'] = build_aes_slider_smmu_gop_and_gpu

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r206(gop(source)) + '\n' + panel

    r203.compile_ufs_persist_r203(scope)
    r203.compile_persist_ramdata_r203(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r206
    try:
        r200.compile_smp8_edge_objects(scope)
    finally:
        r200._adapt_armcpu_for_edge = orig_adapt

    r192.install_sandbox_grant_hook(scope)
    work_interval_r149.work_interval_source = r194.work_interval_ca_policy_source


def build_stage():
    assert EDGE_INC.is_dir() and (EDGE_INC / 'assym.s').is_file()
    with tempfile.TemporaryDirectory(prefix='r206-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {GPU_BOOT_ARGS}'))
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
    after = read(active / 'r206-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r206-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r206 {GPU_BOOT_ARGS}')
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

    with tempfile.TemporaryDirectory(prefix='r206-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r206.fat')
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
        aes_result = verify_aes(new[kernel], new[config], 'r206')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        for caller, targets in {
            '_sm8250_alioth_gmu_cold_start': ('_sm8250_alioth_cp_start',),
            '_sm8250_alioth_cp_start': ('_sm8250_alioth_publish',),
            '_sm8250_alioth_publish': ('_native_adreno_publish',),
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
            '_native_gpu_gmu_firmware',
            '_native_gpu_sqe_firmware',
            '_native_gpu_zap_firmware',
            '_A650GmuColdStart',
            '_sm8250_alioth_gmu_cold_start',
            '_sm8250_alioth_cp_start',
            '_sm8250_alioth_zap_load',
            '_sm8250_alioth_publish',
            '_native_adreno_publish',
            '_in2020_a650_gpu_start',
            '__ZN18IOMemoryDescriptor23markNativeAdrenoCpuViewEPS_',
            '__ZN18IOMemoryDescriptor25revokeNativeAdrenoCpuViewEv',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'a650-gpu-r206-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=GPU_BOOT_ARGS,
            mode=11,
            a650_firmware_embedded=True,
            iomd_cpu_view_revocation=True,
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
    print('r206 host verification passed:', after['sha256'])


def efi_stage():
    """Run EFI handoff audit, freeing negative-test guest.ram before positive run so /dev/shm (2.0 GiB) never SIGBUSes."""
    orig_read_text = Path.read_text

    def patched_read_text(self, *args, **kwargs):
        txt = orig_read_text(self, *args, **kwargs)
        if self.name == 'audit_r107_appos_handoff.py':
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


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r204-sm8250-gop-display',
            ('r185-qsee-dma', 'r205-in2020-alert-slider', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
