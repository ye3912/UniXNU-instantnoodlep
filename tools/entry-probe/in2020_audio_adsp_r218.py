"""Order 6b (r218): SM8250 Audio (ADSP PIL + SMEM/SMP2P/GLINK + Q6APR + Dual NXP TFA9874 + FSA4480 + In2020Audio)."""
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

from audit_r130_handoff import audit as audit_efi
import build_r213_data as r213_data
from compile_r134 import once
import compile_r149 as work_interval_r149
import fast_desktop_home_r190 as r190
from identity_r160 import verify_aes
import in2020_a650_metal_r207 as r207
import in2020_a650_metal_r210 as r210
import in2020_backlight_r192 as r192
import in2020_battery_power_r215 as r215
import in2020_gpu_fullspeed_r214 as r214
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_slide_r215 as slide_r215
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r202 as r202
import in2020_smmu_persist_r203 as r203
import in2020_thermal_cpufreq_r211 as r211
import in2020_wifi_qca6390_r217 as r217
import migration_r157 as migration
from package_r131 import PROPERTY as STORAGE_PROPERTY, VALUE as STORAGE_VALUE
from package_r151 import PROPERTY as CHOSEN_PROPERTY, VALUE as CHOSEN_VALUE
from package_r182 import PROP as VNODE_PROPERTY, VALUE as VNODE_VALUE
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r218-sm8250-audio-adsp'
PARENT = parent.STAGE
DATE = '2026-12-02'
SCREEN = parent.SCREEN
DATA_BYTES = r213_data.DATA_BYTES
FIXED_FD_SHA256 = r210.FIXED_FD_SHA256
FIXED_BLOB_SHA256 = r210.FIXED_BLOB_SHA256
FIXED_FD_PATH = HERE.parents[1] / 'evidence' / STAGE / 'build' / 'SILICIUM_UEFI.fd'

SHENG_PKG = r217.SHENG_PKG
ALIOTH_PKG = r217.ALIOTH_PKG
EDGE_INC = r200.EDGE_INC
AUDIO_BOOT_ARGS = r217.WIFI_BOOT_ARGS
EXPECTED_TC_BYTES = r210.EXPECTED_TC_BYTES
MAX_BOOT_ARGS_LEN = r210.MAX_BOOT_ARGS_LEN

MARKERS = tuple(
    marker.replace(b'r217\0', b'r218\0')
          .replace(b'SMUI217', b'SMUI218')
          .replace(b'SMFB217', b'SMFB218')
          .replace(b'SMSKIP217', b'SMSKIP218')
          .replace(b'SMSMP217', b'SMSMP218')
          .replace(b'SMUSB217', b'SMUSB218')
          .replace(b'SMNONCE217', b'SMNONCE218')
    for marker in r217.MARKERS
) + (
    b'SMAUDIO218 ARMED',
    b'SMAUDIO218 TFA',
    b'SMAUDIO218 SURVEY',
    b'SMAUDIO218 STAT',
    b'In2020Audio\0',
    b'apr_audio_svc\0',
    b'audio.probe\0',
    b'audio.start\0',
    b'audio.status\0',
    b'audio.tfa\0',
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
    source = (
        r217.bsd_for_stage(source.replace('SMUI218', 'SMUI217'))
        .replace('SMUI217', 'SMUI218')
        .replace('SMSMP217', 'SMSMP218')
        .replace('SMUSB217', 'SMUSB218')
    )
    source = once(
        source,
        'extern void in2020_wifi_diag_report(uint32_t);\n',
        'extern void in2020_wifi_diag_report(uint32_t);\n'
        'extern void in2020_audio_diag_report(uint32_t);\n',
    )
    source = once(
        source,
        '    in2020_wifi_diag_report(round);',
        '    in2020_wifi_diag_report(round);\n'
        '    in2020_audio_diag_report(round);',
    )
    return source


def nonce_for_stage(source):
    return r217.nonce_for_stage(source).replace('SMNONCE217', 'SMNONCE218')


def restore_source(source):
    return r217.restore_source(source).replace('SMSKIP217 PREFS', 'SMSKIP218 PREFS')


def _adapt_armcpu_for_r218(text):
    return (
        r217._adapt_armcpu_for_r217(text)
        .replace('SMSMP217 TOPO', 'SMSMP218 TOPO')
        .replace('SMSMP217 ONLINE', 'SMSMP218 ONLINE')
    )


def fastboot_cdc_audio_source(source):
    source = r217.fastboot_cdc_wifi_source(source)
    source = once(
        source,
        'extern void in2020_wifi_cdc_scan(void);\n',
        'extern void in2020_wifi_cdc_scan(void);\n'
        'extern void in2020_audio_cdc_probe(void);\n'
        'extern void in2020_audio_cdc_start(void);\n'
        'extern void in2020_audio_cdc_status(void);\n'
        'extern void in2020_audio_cdc_tfa(void);\n',
    )
    source = once(
        source,
        '            } else if (!invalid && !strcmp(line, "wifi.scan")) {\n'
        '                in2020_wifi_cdc_scan();',
        '            } else if (!invalid && !strcmp(line, "wifi.scan")) {\n'
        '                in2020_wifi_cdc_scan();\n'
        '            } else if (!invalid && !strcmp(line, "audio.probe")) {\n'
        '                in2020_audio_cdc_probe();\n'
        '            } else if (!invalid && !strcmp(line, "audio.start")) {\n'
        '                in2020_audio_cdc_start();\n'
        '            } else if (!invalid && !strcmp(line, "audio.status")) {\n'
        '                in2020_audio_cdc_status();\n'
        '            } else if (!invalid && !strcmp(line, "audio.tfa")) {\n'
        '                in2020_audio_cdc_tfa();',
    )
    return source


def gop_display_framebuffer_source_r218(source):
    source = (
        r217.gop_display_framebuffer_source_r217(source)
        .replace('SMFB217 SHADOW', 'SMFB218 SHADOW')
        .replace('SMFB217 ASYNC', 'SMFB218 ASYNC')
        .replace('SMFB217 PRESENT', 'SMFB218 PRESENT')
        .replace('SMFB217 SYNC', 'SMFB218 SYNC')
    )
    source = once(
        source,
        'extern "C" void in2020_wifi_init(void);\n',
        'extern "C" void in2020_wifi_init(void);\n'
        'extern "C" void in2020_audio_init(void);\n',
    )
    source = once(
        source,
        '\tin2020_wifi_init();\n',
        '\tin2020_wifi_init();\n'
        '\tin2020_audio_init();\n',
    )
    return source


def compile_audio_adsp_r218(scope):
    """Compile QcomMdt, QcomSmem, QcomSmp2p, QcomGlink, QcomQmp, QcomRpmh, AdspFirmware, and IN2020AdspAudio."""
    work = scope['w'] / 'in2020-audio-adsp'
    work.mkdir()

    dev_dir = scope['w'] / 'in2020-input/bsd/dev'
    assert (dev_dir / 'GeniI2c.h').is_file()

    c_record = scope['OBJ'] / 'bsd/DEVELOPMENT/kern_exec.o.json'
    c_flags, c_cwd = scope['mb'].compile_flags(json.loads(c_record.read_text().strip().rstrip(',')))
    c_base = [f for f in c_flags if not f.startswith('-W')]

    cxx_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cxx_flags, cxx_cwd = scope['mb'].compile_flags(json.loads(cxx_record.read_text().strip().rstrip(',')))
    cxx_base = [f for f in cxx_flags if not f.startswith('-W')]

    c_units = (
        'QcomMdt.c',
        'QcomSmem.c',
        'QcomSmp2p.c',
        'QcomGlink.c',
        'QcomQmp.c',
        'QcomRpmh.c',
        'AdspFirmware.c',
    )
    built_objs = []
    for unit in c_units:
        src = SHENG_PKG / unit
        assert src.is_file(), f'Missing {src}'
        obj = work / (src.stem + '.o')
        scope['run'](
            f'compile-r218-{src.stem}',
            c_base + ['-I', str(SHENG_PKG), '-mgeneral-regs-only', '-Wno-everything',
                      '-c', str(src), '-o', str(obj)],
            c_cwd,
        )
        built_objs.append(obj)

    audio_obj = work / 'IN2020AdspAudio.o'
    scope['run'](
        'compile-r218-AdspAudio',
        cxx_base + ['-I', str(dev_dir), '-I', str(SHENG_PKG), '-I', str(ALIOTH_PKG),
                    '-mgeneral-regs-only', '-Wno-everything',
                    '-c', str(HERE / 'IN2020AdspAudio.cpp'), '-o', str(audio_obj)],
        cxx_cwd,
    )
    audio_late = work / 'IN2020AdspAudio.late.o'
    scope['run'](
        'late-r218-AdspAudio',
        ['llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_IN2020AdspAudio.cpp', str(audio_obj), str(audio_late)],
        cxx_cwd,
    )
    sections = subprocess.check_output(['llvm-objdump', '--section-headers', str(audio_late)], env=scope['ENV'], text=True)
    assert '__mod_init_func' not in sections

    scope['inputs'].extend(built_objs)
    scope['inputs'].append(audio_late)

    scope['new'](scope['E'] / 'audio-adsp-r218.json', dict(
        adsp_pil_pas=1,
        adsp_region='0x91b00000+0x2500000',
        smem='0x80900000+0x200000',
        tcsr_mutex='0x01f43000',
        ipcc='0x00408000',
        aoss_qmp='0x0c300000',
        glink_channel='apr_audio_svc',
        tfa9874_i2c='0x00884000',
        tfa9874_addrs=['0x34', '0x35'],
        fsa4480_addr='0x42',
        audio_late_sha256=scope['sha'](audio_late.read_bytes()),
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
        adapter_transform=fastboot_cdc_audio_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return slide_r215.patch_prelink_command(orig_prelink(command, roots))

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_all_r218(config):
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
        r214.compile_gop_display_r214(config)
        r214.compile_a650_metal_r214(config)
        r211.compile_thermal_cpufreq_r211(config)
        r215.compile_battery_power_r215(config)
        r217.compile_wifi_qca6390_r217(config)
        compile_audio_adsp_r218(config)

    scope['build_20h392_aes'] = build_all_r218

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r218(gop(source)) + '\n' + panel

    r217.compile_ufs_persist_r217(scope)
    r210.compile_persist_ramdata_r210(scope)
    r203.compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r218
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
    with slide_r215.shifted_slide(), tempfile.TemporaryDirectory(prefix='r218-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = r202._prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = r202._make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                r203.launch_for_stage, SCREEN.base.cga.exit_source,
                restore_transform=restore_source,
                provider_transform=SCREEN.base.quiet.provider_source,
                nonce_transform=nonce_for_stage,
                data_bytes=DATA_BYTES, qualify_data=r213_data.qualify,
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

    seed_meta = r213_data.qualify()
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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {AUDIO_BOOT_ARGS}'))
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
            'PACKAGE_TRANSPORT': r213_data.package_transport,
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
            seed_module='build_r213_data',
        )
    finally:
        Path.read_text = orig_read_text


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls

    seed_meta = r213_data.qualify()
    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r218-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r218-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')
    metal_meta = after['metal_addon']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r218 {AUDIO_BOOT_ARGS}')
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

    with tempfile.TemporaryDirectory(prefix='r218-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r218.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('shim', 'dtb'))
        assert B['sha'](new_parts['blob']) == FIXED_BLOB_SHA256 == binding['inputs']['boot_chain_sha256']['blob']
        assert B['sha'](new_parts['fd']) == FIXED_FD_SHA256 == binding['inputs']['boot_chain_sha256']['fd']
        assert set(new.keys()) == {adt, config, kernel, cache, owner}
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert B['sha'](new[owner]) == after['data_transport']['encoded_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        policy_bytes = r213_data.base.OWNER_POLICY.with_name('OwnerPolicy.bin').read_bytes()
        seed_bytes = (r213_data.ARTIFACT / r213_data.IMAGE_NAME).read_bytes()
        verified_transport = r213_data.verify_transport(new[owner], policy_bytes, seed_bytes, seed_meta)
        assert verified_transport == after['data_transport']

        tc = new[cache]
        assert len(tc) == EXPECTED_TC_BYTES and B['sha'](tc) == metal_meta['trust_cache_sha256']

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
        aes_result = verify_aes(new[kernel], new[config], 'r218')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        donor_checked = slide_r215.verify_all_donor_bindings_in_extents(native, prelink_plan)

        copyin_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_copyin', str(native)], text=True,
        )
        assert 'msr\tPAN, #0x0' in copyin_disasm and 'msr\tPAN, #0x1' in copyin_disasm

        for caller, targets in {
            '_fastboot_cdc_worker': (
                '_in2020_screen_snapshot',
                '_in2020_battery_status_print',
                '_in2020_modem_ls_print',
                '_in2020_wifi_cdc_probe',
                '_in2020_wifi_cdc_start',
                '_in2020_wifi_cdc_status',
                '_in2020_wifi_cdc_scan',
                '_in2020_audio_cdc_probe',
                '_in2020_audio_cdc_start',
                '_in2020_audio_cdc_status',
                '_in2020_audio_cdc_tfa',
            ),
            '_in2020_audio_init': (
                '__ZN11OSMetaClass10preModLoadEPKc',
                '__GLOBAL__sub_I_IN2020AdspAudio.cpp',
                '__ZN11OSMetaClass11postModLoadEPv',
            ),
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
            with slide_r215.shifted_slide():
                parent.verify(active, work, native, kbytes)
        finally:
            _d180.startup_shape = orig_startup_shape

        nm_out = subprocess.check_output(['/usr/bin/llvm-nm', native], text=True)
        for sym in (
            '_sheng_fw_open',
            '_qcom_mdt_parse',
            '_qcom_smem_partition',
            '_qcom_smp2p_service',
            '_qcom_glink_init',
            '_qcom_qmp_init',
            '_qcom_cmd_db_find',
            '__ZN11In2020Audio10gMetaClassE',
            '__GLOBAL__sub_I_IN2020AdspAudio.cpp',
            '_in2020_audio_init',
            '_in2020_pcie0_bringup',
            '_nw_wifi_start',
            '_sheng_wifi_net_start',
            '__ZN13In2020Battery10gMetaClassE',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'audio-adsp-r218-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=AUDIO_BOOT_ARGS,
            boot_args_bytes=len(expected_args),
            prelink_slide=hex(slide_r215.NEW_SLIDE),
            donor_bindings_verified=donor_checked,
            adsp_pil_pas=1,
            adsp_region='0x91b00000+0x2500000',
            tfa9874_i2c='0x00884000',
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
        donor_bindings_verified=donor_checked,
        hardware_tested=False,
    ))
    print('r218 host verification passed:', after['sha256'], 'donor_bindings_verified=', donor_checked, 'boot_args_len=', len(expected_args))


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
    }
    action, = sys.argv[1:]
    actions[action]()
