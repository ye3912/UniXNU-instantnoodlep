"""Order 1 (Platform/CPU): Enable SM8250 4-core SMP (cpu0/1 A55 + cpu4/7 A77 Big/Prime) on IN2020 iOS 16.7.16."""
import copy
import difflib
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

from build_r183_data import DATA_BYTES, qualify
from compile_r134 import once
import fast_desktop_home_r190 as r190
import fast_desktop_r189 as r189
from finalize_r152 import finalize
from identity_r160 import verify_aes
import migration_r157 as migration
from package_r146 import CODEC_SHA, REFERENCE
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r191-sm8250-smp4'
PARENT = parent.STAGE
DATE = '2026-11-29'
SCREEN = parent.SCREEN
DATA = parent.data

NEW_ARMCPU_SOURCE = Path('/home/ye3912/unixnu-work/UniXNU/drivers/ArmCpu/ArmCpu.cpp')
SMP_BOOT_ARGS = 'cpumask=0x93 sheng-smp=1 armcpu-redist-ipi=1 armcpu-self-ipi=1'

MARKERS = tuple(
    marker.replace(b'r185\0', b'r191\0')
          .replace(b'SMUI185', b'SMUI191')
          .replace(b'SMUI191 NEXT delay=90', b'SMUI191 NEXT delay=60')
    for marker in parent.MARKERS
) + (
    b'SMFB191 SHADOW',
    b'SMFB191 PRESENT',
    b'SMSKIP191 PREFS',
    b'SMSMP191 STATE',
    b'armcpu-redist-ipi\0',
    b'containermanagerd\0',
    b'runningboardd\0',
)


def restore_source(source):
    return r190.restore_source(source).replace('SMSKIP190 PREFS', 'SMSKIP191 PREFS')


def fast_framebuffer_source(source):
    return (r190.fast_framebuffer_source(source)
            .replace('SMFB190 SHADOW', 'SMFB191 SHADOW')
            .replace('SMFB190 PRESENT', 'SMFB191 PRESENT'))


def bsd_for_stage(source):
    source = r190.bsd_for_stage(source.replace('SMUI191', 'SMUI190')).replace('SMUI190', 'SMUI191')
    anchor = '    printf("SMUI191 SAMPLE_BEGIN round=%u boot_ms=%llu\\n", round, in2020_observer_boot_ms());'
    smp_report = '''    {
        extern volatile uint32_t armcpu_smp_requested, armcpu_smp_running;
        extern volatile uint32_t armcpu_smp_step[8], armcpu_smp_seen_mpidr[8], armcpu_smp_fail[8];
        extern volatile int32_t armcpu_smp_psci_rc[8];
        extern volatile uint32_t armcpu_core_timer[8], armcpu_core_sgi[8];
        printf("SMSMP191 STATE round=%u req=%u run=%u step=%u,%u,%u,%u mpidr=%x,%x,%x,%x psci=%d,%d,%d,%d fail=%u,%u,%u,%u timer=%u,%u,%u,%u sgi=%u,%u,%u,%u\\n",
            round, armcpu_smp_requested, armcpu_smp_running,
            armcpu_smp_step[0], armcpu_smp_step[1], armcpu_smp_step[2], armcpu_smp_step[3],
            armcpu_smp_seen_mpidr[0], armcpu_smp_seen_mpidr[1], armcpu_smp_seen_mpidr[2], armcpu_smp_seen_mpidr[3],
            armcpu_smp_psci_rc[0], armcpu_smp_psci_rc[1], armcpu_smp_psci_rc[2], armcpu_smp_psci_rc[3],
            armcpu_smp_fail[0], armcpu_smp_fail[1], armcpu_smp_fail[2], armcpu_smp_fail[3],
            armcpu_core_timer[0], armcpu_core_timer[1], armcpu_core_timer[2], armcpu_core_timer[3],
            armcpu_core_sgi[0], armcpu_core_sgi[1], armcpu_core_sgi[2], armcpu_core_sgi[3]);
    }'''
    return once(source, anchor, anchor + '\n' + smp_report)


def compile_smp_objects(scope):
    work, evidence, src, obj = scope['w'], scope['E'], scope['source'], scope['OBJ']
    smp_dir = work / 'smp-r191'
    smp_dir.mkdir()

    # 1. Recompile osfmk/arm64/start.s with Aff1:Aff0 reset lookup mask (#0xFFFF) for IN2020 SM8250.
    start_orig = obj / 'osfmk/DEVELOPMENT/start.o'
    start_rec_path = obj / 'osfmk/DEVELOPMENT/start.o.json'
    assert start_orig in scope['inputs'] and start_rec_path.is_file()
    start_src_path = src / 'osfmk/arm64/start.s'
    start_before = start_src_path.read_text()
    start_after = once(
        start_before,
        '\tand\t\tx0, x15, #0xFF\t\t\t\t\t\t// CPU number is in MPIDR Affinity Level 0',
        '\t// IN2020 SM8250: MPIDR Aff1 encodes core index (0x000..0x700); Aff0 alone aliases all cores to CPU0.\n'
        '\tand\t\tx0, x15, #0xFFFF',
    )
    start_local = smp_dir / 'start.s'
    start_local.write_text(start_after)
    start_rec = json.loads(start_rec_path.read_text().strip().rstrip(','))
    start_args = list(start_rec['arguments'])
    assert start_args[2] == str(start_src_path) and start_args[3] == '-o'
    start_out = smp_dir / 'start.o'
    start_cmd = start_args[:2] + [str(start_local), '-o', str(start_out)] + start_args[5:] + [
        '-iquote', str(start_src_path.parent),
    ]
    scope['run']('compile-r191-start', start_cmd, Path(start_rec['directory']))
    scope['compiled'][start_orig] = start_out

    # 2. Recompile osfmk/arm64/machine_routines.c so MAX_CPU_CLUSTERS==1 stays single-cluster
    #    even when cpumask=0x93 selects both E-cluster (cpu0/1) and P-cluster (cpu4/7) cores.
    mr_orig = obj / 'osfmk/DEVELOPMENT/machine_routines.o'
    mr_rec_path = obj / 'osfmk/DEVELOPMENT/machine_routines.o.json'
    assert mr_orig in scope['inputs'] and mr_rec_path.is_file()
    mr_src_path = src / 'osfmk/arm64/machine_routines.c'
    mr_before = mr_src_path.read_text()
    mr_after = once(
        mr_before,
        '#if HAS_CLUSTER\n'
        '\t\tuint32_t phys_cluster_id = MPIDR_CLUSTER_ID(cpu->phys_id);\n'
        '#else\n'
        '\t\tuint32_t phys_cluster_id = (cpu->cluster_type == CLUSTER_TYPE_P);\n'
        '#endif',
        '#if HAS_CLUSTER\n'
        '\t\tuint32_t phys_cluster_id = MPIDR_CLUSTER_ID(cpu->phys_id);\n'
        '#elif MAX_CPU_CLUSTERS > 1\n'
        '\t\tuint32_t phys_cluster_id = (cpu->cluster_type == CLUSTER_TYPE_P);\n'
        '#else\n'
        '\t\tuint32_t phys_cluster_id = 0;\n'
        '#endif',
    )
    mr_after = once(
        mr_after,
        '#if defined(KEBAB)\n'
        '\t\t/* Aff1 encodes the core on SM7150, not an Apple cluster ID. */\n'
        '\t\tcpu->die_cluster_id = (int)ml_readprop(child, "die-cluster-id", 0);\n'
        '\t\tcpu->cluster_core_id = (int)ml_readprop(child, "cluster-core-id", cpu->phys_id >> 8);\n'
        '#else\n'
        '\t\tcpu->die_cluster_id = (int)ml_readprop(child, "die-cluster-id", MPIDR_CLUSTER_ID(cpu->phys_id));\n'
        '\t\tcpu->cluster_core_id = (int)ml_readprop(child, "cluster-core-id", MPIDR_CPU_ID(cpu->phys_id));\n'
        '#endif',
        '\t\t/* IN2020 SM8250: Aff1 encodes the core index (0x000..0x700), not an Apple cluster ID. */\n'
        '\t\tcpu->die_cluster_id = (int)ml_readprop(child, "die-cluster-id", 0);\n'
        '\t\tcpu->cluster_core_id = (int)ml_readprop(child, "cluster-core-id", cpu->phys_id >> 8);',
    )
    mr_local = smp_dir / 'machine_routines.c'
    mr_local.write_text(mr_after)
    mr_rec = json.loads(mr_rec_path.read_text().strip().rstrip(','))
    mr_flags, mr_cwd = scope['mb'].compile_flags(mr_rec)
    mr_out = smp_dir / 'machine_routines.o'
    scope['run']('compile-r191-machine-routines',
                 mr_flags + ['-iquote', str(mr_src_path.parent), '-c', mr_local, '-o', mr_out], mr_cwd)
    scope['compiled'][mr_orig] = mr_out

    # 3. Compile upstream ArmCpu.cpp (with armcpu-redist-ipi=1 GICR_ISPENDR0 support) using the exact
    #    tree/build/armcpu/compile-command.json flags, verifying control reproducibility first.
    tree = scope['B']['TREE']
    armcpu_build = tree / 'build/armcpu'
    armcpu_rec = json.loads((armcpu_build / 'compile-command.json').read_bytes())
    old_armcpu_src = tree / 'drivers/ArmCpu/ArmCpu.cpp'
    old_armcpu_obj = armcpu_build / 'ArmCpu.o'
    armcpu_archive = armcpu_build / 'libArmCpu.a'
    assert armcpu_rec[2] == str(old_armcpu_src) and armcpu_rec[3:5] == ['-o', str(old_armcpu_obj)]
    armcpu_cwd = obj / 'iokit/DEVELOPMENT'

    ctrl_armcpu = smp_dir / 'ArmCpu-control.o'
    scope['run']('compile-r191-armcpu-control',
                 armcpu_rec[:4] + [str(ctrl_armcpu)] + armcpu_rec[5:], armcpu_cwd)
    assert ctrl_armcpu.read_bytes() == old_armcpu_obj.read_bytes(), 'Original ArmCpu build is not reproducible'

    new_armcpu_src = smp_dir / 'ArmCpu.cpp'
    new_armcpu_text = NEW_ARMCPU_SOURCE.read_text()
    assert 'armcpu-redist-ipi' in new_armcpu_text and 'redistIpiSend' in new_armcpu_text
    new_armcpu_src.write_text(new_armcpu_text)
    new_armcpu_obj = smp_dir / 'ArmCpu.o'
    scope['run']('compile-r191-armcpu',
                 armcpu_rec[:2] + [str(new_armcpu_src), '-o', str(new_armcpu_obj)] + armcpu_rec[5:], armcpu_cwd)

    old_pmgr_link = scope['PMGR_LINK']

    def link_with_smp_armcpu(s, baseline_link, filelist, output):
        cmd = old_pmgr_link(s, baseline_link, filelist, output)
        arg = '-Wl,-force_load,' + str(armcpu_archive)
        assert cmd.count(arg) == 1, f'Expected {arg} once in link command'
        cmd[cmd.index(arg)] = str(new_armcpu_obj)
        return cmd

    scope['PMGR_LINK'] = link_with_smp_armcpu

    patch_text = ''.join(difflib.unified_diff(
        start_before.splitlines(True), start_after.splitlines(True),
        'a/osfmk/arm64/start.s', 'b/osfmk/arm64/start.s',
    )) + ''.join(difflib.unified_diff(
        mr_before.splitlines(True), mr_after.splitlines(True),
        'a/osfmk/arm64/machine_routines.c', 'b/osfmk/arm64/machine_routines.c',
    )) + ''.join(difflib.unified_diff(
        old_armcpu_src.read_text().splitlines(True), new_armcpu_text.splitlines(True),
        'a/drivers/ArmCpu/ArmCpu.cpp', 'b/drivers/ArmCpu/ArmCpu.cpp',
    ))
    (evidence / 'sm8250-smp4.patch').write_text(patch_text)
    scope['new'](evidence / 'sm8250-smp4.json', dict(
        start_old_sha256=scope['sha'](start_orig.read_bytes()),
        start_new_sha256=scope['sha'](start_out.read_bytes()),
        machine_routines_old_sha256=scope['sha'](mr_orig.read_bytes()),
        machine_routines_new_sha256=scope['sha'](mr_out.read_bytes()),
        armcpu_old_source_sha256=scope['sha'](old_armcpu_src.read_bytes()),
        armcpu_new_source_sha256=scope['sha'](new_armcpu_src.read_bytes()),
        armcpu_old_obj_sha256=scope['sha'](old_armcpu_obj.read_bytes()),
        armcpu_new_obj_sha256=scope['sha'](new_armcpu_obj.read_bytes()),
        armcpu_control_identical=True,
        smp_boot_args=SMP_BOOT_ARGS,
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
        adapter_transform=SCREEN.cdc_source,
    )
    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: fast_framebuffer_source(gop(source)) + '\n' + panel
    r189.compile_ufs_fast(scope)
    compile_smp_objects(scope)


def package_stage():
    from package_r127 import once as p_once
    from package_r132 import read_plan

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
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {SMP_BOOT_ARGS}'))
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
    exec(compile(recipe, str(path), 'exec'), {
        '__file__': __file__, '__name__': '__main__',
        'ADDITIONAL': SCREEN.fairplay.EXECUTABLES,
        'TREE_TRANSFORM': r190.chosen_adt,
        'READ_PLAN': read_plan,
    })


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls
    from package_r151 import PROPERTY as CHOSEN_PROP, VALUE as CHOSEN_VAL

    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r191-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r191-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r191 {SMP_BOOT_ARGS}')
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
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

    with tempfile.TemporaryDirectory(prefix='r191-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r191.fat')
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
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r191')

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        # Verify _reset_vector in native uses Aff1:Aff0 mask (#0xffff), NOT #0xff!
        rv_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_reset_vector', str(native)],
            text=True,
        )
        assert 'and\tx0, x15, #0xffff' in rv_disasm, rv_disasm
        assert 'and\tx0, x15, #0xff\n' not in rv_disasm, rv_disasm

        for caller, targets in {
            '_in2020_cga_opmode': ('_sysctl_handle_int', '_in2020_cga_event'),
            '_sysctl_cga_parameters': ('_in2020_cga_event', '_in2020_original_parameters'),
            '_proc_prepareexit': ('_in2020_cga_event', '_in2020_configd_exit'),
            '_mach_msg_trap_send': ('_in2020_watchdog_wire', '_ipc_kmsg_send', '_in2020_configd_watchdog_sample'),
            '_in2020_watchdog_wire': ('_proc_selfname', '_ikm_udata'),
            '_in2020_configd_watchdog_sample': ('_thread_call_enter1',),
            '_in2020_configd_watchdog_report': ('_proc_find', '_proc_rele', '_in2020_launchservices_task_report'),
            '_in2020_restore_data': ('_in2020_write_skip_prefs',),
            '_in2020_write_skip_prefs': ('_vn_rdwr', '_vnode_setattr', '_VFS_SYNC'),
            '__ZN9AppleCLCD5startEP9IOService': ('__ZN24IOBufferMemoryDescriptor17inTaskWithOptionsEP4taskjmm',),
        }.items():
            sites = V['branch_sites'](native, caller, include_tail=True)
            for target in targets:
                assert sites.get(target), (caller, target, sorted(sites))
                assert all(BASE['at'](kbytes, a, 4) == BASE['at'](raw_native, a, 4) for a in sites[target])

        parent.verify(active, work, native, kbytes)

        nm_out = subprocess.check_output(['/usr/bin/llvm-nm', native], text=True)
        assert '__ZN12SmUfsProbe599Transport6submitI11Probe59PortEENS_6ResultERT_NS_7CommandEjPKhb' in nm_out
        assert '_armcpu_core_timer' in nm_out and '_armcpu_core_sgi' in nm_out

        P['write_json'](active / 'smp-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            smp_boot_args=SMP_BOOT_ARGS,
            reset_vector_aff1_mask_0xffff=True,
            armcpu_redist_ipi_present=True,
            active_physical_cpus=['cpu0 (0x000 A55)', 'cpu1 (0x100 A55)', 'cpu4 (0x400 A77)', 'cpu7 (0x700 A77 Prime)'],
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
    print('r191 host verification passed:', after['sha256'])


if __name__ == '__main__':
    actions = {
        'build': partial(
            SCREEN.base.build_restore, STAGE, partial(configure, stage=STAGE),
            SCREEN.parent.launch_source, SCREEN.base.cga.exit_source,
            restore_transform=restore_source,
            provider_transform=SCREEN.base.quiet.provider_source,
            nonce_transform=parent.qsee_source,
            data_bytes=DATA_BYTES, qualify_data=qualify,
        ),
        'package': package_stage,
        'efi': partial(DATA.efi, STAGE),
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r189-fast-desktop',
            ('r185-qsee-dma', 'r190-fast-desktop-home', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
