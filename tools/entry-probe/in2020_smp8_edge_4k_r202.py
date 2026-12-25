"""Order 1a (Platform CPU & AMP Clusters): Native-4K 8-core SM8250 (4E A55 + 4P A77) + XNU Edge AMP + master_cpu USB CDC worker + native ARM PAN."""
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from build_r183_data import DATA_BYTES, qualify
from compile_r134 import once
import compile_r149 as work_interval_r149
import fast_desktop_home_r190 as r190
import fast_desktop_r189 as r189
from finalize_r152 import finalize
from identity_r160 import verify_aes
import in2020_backlight_r192 as r192
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r201 as r201
import migration_r157 as migration
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r202-sm8250-smp8-edge-4k'
PARENT = parent.STAGE
DATE = '2026-11-30'
SCREEN = parent.SCREEN
DATA = parent.data

EDGE_CACHE = r200.EDGE_CACHE
EDGE_INC = r200.EDGE_INC
EDGE_OBJ = r200.EDGE_OBJ

SMP8_BOOT_ARGS = r200.SMP8_BOOT_ARGS
INPUT_BOOT_ARGS = r200.INPUT_BOOT_ARGS

MARKERS = tuple(
    marker.replace(b'r201\0', b'r202\0')
          .replace(b'SMUI201', b'SMUI202')
          .replace(b'SMFB201', b'SMFB202')
          .replace(b'SMSKIP201', b'SMSKIP202')
          .replace(b'SMSMP201', b'SMSMP202')
          .replace(b'SMUSB201', b'SMUSB202')
          .replace(b'SMNONCE201', b'SMNONCE202')
    for marker in r201.MARKERS
)


def restore_source(source):
    return r189.restore_source(source).replace('SMSKIP189 PREFS', 'SMSKIP202 PREFS')


def bsd_for_stage(source):
    return (
        r201.bsd_for_stage(source.replace('SMUI202', 'SMUI201'))
        .replace('SMUI201', 'SMUI202')
        .replace('SMSMP201', 'SMSMP202')
        .replace('SMUSB201', 'SMUSB202')
    )


def nonce_for_stage(source):
    return r201.nonce_for_stage(source).replace('SMNONCE201', 'SMNONCE202')


def input_framebuffer_source(source):
    return (r193.input_framebuffer_source(source)
            .replace('SMFB193 SHADOW', 'SMFB202 SHADOW')
            .replace('SMFB193 PRESENT', 'SMFB202 PRESENT'))


_ORIG_ADAPT_ARMCPU = r200._adapt_armcpu_for_edge


def _adapt_armcpu_for_r202(text):
    return r201._adapt_armcpu_for_r201(text).replace('SMSMP201 TOPO', 'SMSMP202 TOPO')


def _prepare_merged_edge_pan_inc(inc_dir):
    """Build merged overlay include tree combining EDGE_INC (__ARM_AMP__, MAX_CPUS=8, 24-page bootstrap) + r123 native ARM PAN."""
    if inc_dir.exists():
        shutil.rmtree(inc_dir)
    shutil.copytree(EDGE_INC, inc_dir)
    bcm_path = inc_dir / 'pexpert/arm64/BCM2837.h'
    bcm_text = bcm_path.read_text()
    assert '#define __ARM_AMP__' in bcm_text
    if '__ARM_PAN_AVAILABLE__' not in bcm_text:
        bcm_text = once(
            bcm_text,
            '#define __ARM_AMP__               1\n',
            '#define __ARM_AMP__               1\n\n'
            '/* Explicit native ARMv8.1+ bring-up; the original A53 target has no PAN. */\n'
            '#if defined(XNU_NATIVE_PAN) && XNU_NATIVE_PAN\n'
            '#define __ARM_PAN_AVAILABLE__     1\n'
            '#endif\n',
        )
        bcm_path.write_text(bcm_text)
    return inc_dir


def _make_wrapped_subprocess_run(merged_inc):
    def inject(args):
        if not args:
            return args
        prog = str(args[0])
        if 'clang' not in Path(prog).name:
            return args
        str_args = [str(a) for a in args]
        if '-c' not in str_args and '-S' not in str_args:
            return args
        if str(merged_inc) in str_args:
            return args
        insert_at = None
        for idx, tok in enumerate(str_args):
            if tok == '-I' or tok.startswith('-I'):
                insert_at = idx
                break
        if insert_at is None:
            return args
        return list(args[:insert_at]) + ['-I', str(merged_inc)] + list(args[insert_at:])

    def wrapped(args, *pargs, **kwargs):
        if isinstance(args, (list, tuple)):
            args = inject(args)
        return r200._ORIG_SUBPROCESS_RUN(args, *pargs, **kwargs)

    return wrapped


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
        adapter_transform=r194.smp_fastboot_cdc_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return orig_prelink(command, roots)

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_with_keys(config):
        prev_build(config)
        r194.compile_input_stack_r194(config)

    scope['build_20h392_aes'] = build_with_keys

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: input_framebuffer_source(gop(source)) + '\n' + panel
    r189.compile_ufs_fast(scope)
    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r202
    try:
        r200.compile_smp8_edge_objects(scope)
    finally:
        r200._adapt_armcpu_for_edge = orig_adapt
    r192.install_sandbox_grant_hook(scope)
    work_interval_r149.work_interval_source = r194.work_interval_ca_policy_source


def build_stage():
    assert EDGE_INC.is_dir() and (EDGE_INC / 'assym.s').is_file()
    with tempfile.TemporaryDirectory(prefix='r202-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = _prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = _make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                SCREEN.parent.launch_source, SCREEN.base.cga.exit_source,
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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {INPUT_BOOT_ARGS}'))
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
    after = read(active / 'r202-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r202-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r202 {INPUT_BOOT_ARGS}')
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

    with tempfile.TemporaryDirectory(prefix='r202-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r202.fat')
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
        aes_result = verify_aes(new[kernel], new[config], 'r202')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        cs_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=common_start', str(native)],
            text=True,
        )
        assert 'add\tx0, x25, #0x1, lsl #12' in cs_disasm
        assert '#0x4, lsl #12' not in cs_disasm
        assert 'mov\tx0, #0x4000' not in cs_disasm and 'mov\tw1, #0xf0' not in cs_disasm

        avm_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_arm_vm_init', str(native)],
            text=True,
        )
        assert 'mov\tx9, #0x100000001' in avm_disasm and 'eor\tx9, x9, #0x380000000' in avm_disasm
        assert '#0x180000000' not in avm_disasm

        rv_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_reset_vector', str(native)],
            text=True,
        )
        assert 'and\tx0, x15, #0xffff' in rv_disasm
        assert 'and\tx0, x15, #0xff\n' not in rv_disasm

        # HARD ASSERTION: Native ARM PAN MUST be active in _copyin (never shadowed by EDGE_INC!)
        copyin_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_copyin', str(native)],
            text=True,
        )
        assert 'msr\tPAN, #0x0' in copyin_disasm and 'msr\tPAN, #0x1' in copyin_disasm, \
            f'_copyin missing native ARM PAN toggle!\n{copyin_disasm}'

        for caller, targets in {
            '_in2020_usb_start_log_worker': ('_kernel_thread_start',),
            '_in2020_usb_log_worker': ('_cpu_to_processor', '_thread_bind', '_thread_block', '_qcom_usb_debug_poll'),
            '_in2020_nonce_restore': ('_cpu_to_processor', '_thread_bind', '_thread_block', '_in2020_nonce_restore_on_master'),
            '_fastboot_cdc_worker': ('_cpu_to_processor', '_thread_bind', '_thread_block', '_kebab_reboot_fastboot'),
            '_sm8250_touch_probe_start': ('_kernel_thread_start',),
            '_sm8250_keys_start': ('_kernel_thread_start',),
            '__ZN6ArmCpu15finishSecondaryEv': ('_ml_processor_register',),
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
            '_sched_edge_dispatch',
            '_sched_edge_thread_preferred_cluster',
            '_ml_cpu_init_completed',
            '_armcpu_edge_init_done',
            '_in2020_usb_log_worker',
            '_in2020_usb_start_log_worker',
            '_in2020_nonce_restore',
            '_native_hid_buttons_allocate',
            '_sm8250_touch_hid_start',
            '_sm8250_keys_start',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'smp8-edge-4k-r202-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=INPUT_BOOT_ARGS,
            page_size=4096,
            bootstrap_table_pages=24,
            bootstrap_table_limit_gib=10,
            max_cpus=8,
            max_cpu_clusters=2,
            arm_amp=True,
            config_sched_edge=True,
            native_arm_pan_in_copyin=True,
            usb_log_worker_bound_master_cpu=True,
            nonce_restore_bound_master_cpu=True,
            watchdog_intact=True,
            migration_retained=True,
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
    print('r202 host verification passed:', after['sha256'])


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': partial(DATA.efi, STAGE),
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r201-sm8250-smp8-edge-4k',
            ('r185-qsee-dma', 'r197-in2020-power-fix', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
