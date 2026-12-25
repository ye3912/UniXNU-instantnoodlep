"""Order 1a (Platform CPU & AMP Clusters): Native-4K 8-core SM8250 (4E A55 + 4P A77) + XNU Edge AMP + 24-page BOOTSTRAP_TABLE_SIZE fix."""
import difflib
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
import fast_desktop_r189 as r189
import fast_desktop_home_r190 as r190
from finalize_r152 import finalize
from identity_r160 import verify_aes
import in2020_backlight_r192 as r192
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_power_fix_r197 as r197
import migration_r157 as migration
import qsee_dma_r185 as parent
import sm8250_smp_r191 as r191


HERE = Path(__file__).resolve().parent
STAGE = 'r200-sm8250-smp8-edge-4k'
PARENT = parent.STAGE
DATE = '2026-11-30'
SCREEN = parent.SCREEN
DATA = parent.data

EDGE_CACHE = Path('/home/ye3912/.cache/xnu-r200-smp8-edge-4k')
EDGE_INC = EDGE_CACHE / 'inc'
EDGE_OBJ = EDGE_CACHE / 'obj'

SMP8_BOOT_ARGS = 'cpumask=0xff sheng-smp=1 armcpu-redist-ipi=1 armcpu-self-ipi=1'
INPUT_BOOT_ARGS = SMP8_BOOT_ARGS + ' sm8250-touch-probe=4 sheng-touch-hid=1 sheng-buttons=1'

MARKERS = tuple(
    marker.replace(b'r197\0', b'r200\0')
          .replace(b'SMUI197', b'SMUI200')
          .replace(b'SMFB197', b'SMFB200')
          .replace(b'SMSKIP197', b'SMSKIP200')
          .replace(b'SMSMP197', b'SMSMP200')
    for marker in r197.MARKERS
) + (
    b'SMSMP200 TOPO',
    b'ARMCPU-AMP edge init completed',
)


def restore_source(source):
    return r189.restore_source(source).replace('SMSKIP189 PREFS', 'SMSKIP200 PREFS')


def bsd_for_stage(source):
    source = r190.bsd_for_stage(source.replace('SMUI200', 'SMUI190')).replace('SMUI190', 'SMUI200')
    anchor = '    printf("SMUI200 SAMPLE_BEGIN round=%u boot_ms=%llu\\n", round, in2020_observer_boot_ms());'
    smp8_report = '''    {
        extern void armcpu_print_topo(unsigned int round);
        extern volatile uint32_t armcpu_smp_requested, armcpu_smp_running;
        extern volatile uint32_t armcpu_smp_step[8], armcpu_smp_seen_mpidr[8], armcpu_smp_fail[8];
        extern volatile int32_t armcpu_smp_psci_rc[8];
        extern volatile uint32_t armcpu_core_timer[8], armcpu_core_sgi[8];
        armcpu_print_topo(round);
        printf("SMSMP200 STATE round=%u req=%u run=%u step=%u,%u,%u,%u,%u,%u,%u,%u mpidr=%x,%x,%x,%x,%x,%x,%x,%x psci=%d,%d,%d,%d,%d,%d,%d,%d fail=%u,%u,%u,%u,%u,%u,%u,%u timer=%u,%u,%u,%u,%u,%u,%u,%u sgi=%u,%u,%u,%u,%u,%u,%u,%u\\n",
            round, armcpu_smp_requested, armcpu_smp_running,
            armcpu_smp_step[0], armcpu_smp_step[1], armcpu_smp_step[2], armcpu_smp_step[3],
            armcpu_smp_step[4], armcpu_smp_step[5], armcpu_smp_step[6], armcpu_smp_step[7],
            armcpu_smp_seen_mpidr[0], armcpu_smp_seen_mpidr[1], armcpu_smp_seen_mpidr[2], armcpu_smp_seen_mpidr[3],
            armcpu_smp_seen_mpidr[4], armcpu_smp_seen_mpidr[5], armcpu_smp_seen_mpidr[6], armcpu_smp_seen_mpidr[7],
            armcpu_smp_psci_rc[0], armcpu_smp_psci_rc[1], armcpu_smp_psci_rc[2], armcpu_smp_psci_rc[3],
            armcpu_smp_psci_rc[4], armcpu_smp_psci_rc[5], armcpu_smp_psci_rc[6], armcpu_smp_psci_rc[7],
            armcpu_smp_fail[0], armcpu_smp_fail[1], armcpu_smp_fail[2], armcpu_smp_fail[3],
            armcpu_smp_fail[4], armcpu_smp_fail[5], armcpu_smp_fail[6], armcpu_smp_fail[7],
            armcpu_core_timer[0], armcpu_core_timer[1], armcpu_core_timer[2], armcpu_core_timer[3],
            armcpu_core_timer[4], armcpu_core_timer[5], armcpu_core_timer[6], armcpu_core_timer[7],
            armcpu_core_sgi[0], armcpu_core_sgi[1], armcpu_core_sgi[2], armcpu_core_sgi[3],
            armcpu_core_sgi[4], armcpu_core_sgi[5], armcpu_core_sgi[6], armcpu_core_sgi[7]);
    }'''
    return once(source, anchor, anchor + '\n' + smp8_report)


def input_framebuffer_source(source):
    return (r193.input_framebuffer_source(source)
            .replace('SMFB193 SHADOW', 'SMFB200 SHADOW')
            .replace('SMFB193 PRESENT', 'SMFB200 PRESENT'))


def _inject_edge_inc_in_cmd(args):
    """Prepend -I <EDGE_INC> before the first -I in any clang compile invocation."""
    if not args:
        return args
    prog = str(args[0])
    if 'clang' not in Path(prog).name:
        return args
    str_args = [str(a) for a in args]
    if '-c' not in str_args and '-S' not in str_args:
        return args
    if str(EDGE_INC) in str_args:
        return args
    insert_at = None
    for idx, tok in enumerate(str_args):
        if tok == '-I' or tok.startswith('-I'):
            insert_at = idx
            break
    if insert_at is None:
        return args
    return list(args[:insert_at]) + ['-I', str(EDGE_INC)] + list(args[insert_at:])


_ORIG_SUBPROCESS_RUN = subprocess.run


def _wrapped_subprocess_run(args, *pargs, **kwargs):
    if isinstance(args, (list, tuple)):
        args = _inject_edge_inc_in_cmd(args)
    return _ORIG_SUBPROCESS_RUN(args, *pargs, **kwargs)


def _adapt_armcpu_for_edge(text):
    """Call ml_cpu_init_completed() once every selected CPU has registered with ml_processor_register()."""
    text = once(
        text,
        'volatile uint32_t armcpu_smp_requested = 0, armcpu_smp_running = 0, armcpu_smp_conduit = 0;',
        'volatile uint32_t armcpu_smp_requested = 0, armcpu_smp_running = 0, armcpu_smp_conduit = 0;\n'
        'volatile uint32_t armcpu_edge_init_done = 0;',
    )
    text = once(
        text,
        'static volatile uint32_t gBootRegistered = 0;',
        'static volatile uint32_t gBootRegistered = 0;\n'
        'static uint32_t gRegisteredCpus;\n'
        'static uint32_t gEdgeInitCompleted;\n\n'
        'extern "C" void\n'
        'armcpu_print_topo (unsigned int round)\n'
        '{\n'
        '  const ml_topology_info_t *topo = ml_get_topology_info ();\n'
        '  IOLog ("SMSMP200 TOPO round=%u cpus=%u clusters=%u edge_init=%u c0_type=%d c0_n=%u c0_mask=%llx c1_type=%d c1_n=%u c1_mask=%llx\\n",\n'
        '         round,\n'
        '         topo ? topo->num_cpus : 0U,\n'
        '         topo ? topo->num_clusters : 0U,\n'
        '         __atomic_load_n (&armcpu_edge_init_done, __ATOMIC_ACQUIRE),\n'
        '         (topo && topo->num_clusters > 0) ? static_cast<int> (topo->clusters[0].cluster_type) : -1,\n'
        '         (topo && topo->num_clusters > 0) ? topo->clusters[0].num_cpus : 0U,\n'
        '         (topo && topo->num_clusters > 0) ? static_cast<unsigned long long> (topo->clusters[0].cpu_mask) : 0ULL,\n'
        '         (topo && topo->num_clusters > 1) ? static_cast<int> (topo->clusters[1].cluster_type) : -1,\n'
        '         (topo && topo->num_clusters > 1) ? topo->clusters[1].num_cpus : 0U,\n'
        '         (topo && topo->num_clusters > 1) ? static_cast<unsigned long long> (topo->clusters[1].cpu_mask) : 0ULL);\n'
        '}\n\n'
        'static void\n'
        'armcpu_note_registered_cpu (void)\n'
        '{\n'
        '  const ml_topology_info_t *topo = ml_get_topology_info ();\n'
        '  const uint32_t count = __atomic_add_fetch (&gRegisteredCpus, 1U, __ATOMIC_ACQ_REL);\n'
        '  if (topo != nullptr && count >= topo->num_cpus &&\n'
        '      __atomic_exchange_n (&gEdgeInitCompleted, 1U, __ATOMIC_ACQ_REL) == 0U) {\n'
        '    ml_cpu_init_completed ();\n'
        '    __atomic_store_n (&armcpu_edge_init_done, 1U, __ATOMIC_RELEASE);\n'
        '    IOLog ("ARMCPU-AMP edge init completed cpus=%u clusters=%u\\n",\n'
        '           topo->num_cpus, topo->num_clusters);\n'
        '  }\n'
        '}',
    )
    text = once(
        text,
        '  setCPUNumber (info.log_id);\n  armcpu_registered = 1;',
        '  setCPUNumber (info.log_id);\n  armcpu_registered = 1;\n  armcpu_note_registered_cpu ();',
    )
    text = once(
        text,
        '  setCPUNumber (info.log_id);\n  armcpu_smp_step[logicalId] = 2;',
        '  setCPUNumber (info.log_id);\n  armcpu_note_registered_cpu ();\n  armcpu_smp_step[logicalId] = 2;',
    )
    return text


def compile_smp8_edge_objects(scope):
    manifest_path = EDGE_CACHE / 'manifest.json'
    assert manifest_path.is_file(), f'Missing cached 4K r200 8-core AMP Edge objects in {EDGE_CACHE}'
    manifest = json.loads(manifest_path.read_text())
    assert manifest['tree'] == str(scope['B']['TREE'])
    assert manifest['page_size'] == 4096 and manifest['bootstrap_table_pages'] == 24

    work, evidence, src, obj, root = scope['w'], scope['E'], scope['source'], scope['OBJ'], scope['R']
    edge_dir = work / 'smp8-edge-4k-r200'
    edge_dir.mkdir()

    # 1. Recompile pe_init.c (r65 9010 patch) with EDGE_INC
    pe_root = edge_dir / 'pe-init-src'
    pe_rel = 'pexpert/arm/pe_init.c'
    pe_local = pe_root / pe_rel
    pe_local.parent.mkdir(parents=True)
    pe_local.write_bytes((src / pe_rel).read_bytes())
    pe_patch = root / 'evidence/r65-dt-panic-source/9010-ios16-dt-panic-region.patch'
    scope['run']('apply-r200-9010', ['git', 'apply', pe_patch], pe_root)
    pe_rec = json.loads((obj / 'pexpert/DEVELOPMENT/pe_init.o.json').read_text().strip().rstrip(','))
    pe_flags, pe_cwd = scope['mb'].compile_flags(pe_rec)
    pe_out = edge_dir / 'pe_init.o'
    scope['run']('compile-r200-pe-init', pe_flags + [
        '-DIN2020_BOARD=1', '-DXNU_DT_PANIC_REGION=1',
        '-iquote', str((src / pe_rel).parent), '-c', pe_local, '-o', pe_out,
    ], pe_cwd)
    scope['compiled'][obj / 'pexpert/DEVELOPMENT/pe_init.o'] = pe_out

    # 2. Recompile vm_kern.c (r88 9011 patch) with EDGE_INC
    vm_root = edge_dir / 'vm-kern-src'
    vm_rel = 'osfmk/vm/vm_kern.c'
    vm_local = vm_root / vm_rel
    vm_local.parent.mkdir(parents=True)
    vm_local.write_bytes((src / vm_rel).read_bytes())
    vm_patch = root / 'evidence/r88-iokit-kmem-rng/9011-ios16-in2020-kmem-rng.patch'
    scope['run']('apply-r200-9011', ['git', 'apply', vm_patch], vm_root)
    vm_rec = json.loads((obj / 'osfmk/DEVELOPMENT/vm_kern.o.json').read_text().strip().rstrip(','))
    vm_flags, vm_cwd = scope['mb'].compile_flags(vm_rec)
    vm_out = edge_dir / 'vm_kern.o'
    scope['run']('compile-r200-vm-kern', vm_flags + [
        '-DIN2020_BOARD=1',
        '-iquote', str((src / vm_rel).parent), '-c', vm_local, '-o', vm_out,
    ], vm_cwd)
    scope['compiled'][obj / 'osfmk/DEVELOPMENT/vm_kern.o'] = vm_out

    # 3. Compile upstream ArmCpu.cpp + ml_cpu_init_completed() trigger for Edge AMP matrix init
    tree = scope['B']['TREE']
    armcpu_build = tree / 'build/armcpu'
    armcpu_rec = json.loads((armcpu_build / 'compile-command.json').read_bytes())
    armcpu_archive = armcpu_build / 'libArmCpu.a'
    armcpu_cwd = obj / 'iokit/DEVELOPMENT'
    orig_armcpu_text = r191.NEW_ARMCPU_SOURCE.read_text()
    new_armcpu_text = _adapt_armcpu_for_edge(orig_armcpu_text)
    new_armcpu_src = edge_dir / 'ArmCpu.cpp'
    new_armcpu_src.write_text(new_armcpu_text)
    new_armcpu_obj = edge_dir / 'ArmCpu.o'
    scope['run']('compile-r200-armcpu',
                 armcpu_rec[:2] + [str(new_armcpu_src), '-o', str(new_armcpu_obj)] + armcpu_rec[5:], armcpu_cwd)

    # 4. At link time, substitute every unmodified baseline OBJ/... path with cached 4K r200 object
    old_pmgr_link = scope['PMGR_LINK']

    def link_with_smp8_edge(s, baseline_link, filelist, output):
        fl_path = Path(filelist)
        lines = [Path(l.strip()) for l in fl_path.read_text().splitlines() if l.strip()]
        substituted = []
        cached_count = 0
        for p in lines:
            assert 'r65-compile-' not in str(p) and 'r88-rng-' not in str(p), f'Stale r65/r88 object: {p}'
            try:
                rel = p.relative_to(obj)
            except ValueError:
                substituted.append(p)
                continue
            cached = EDGE_OBJ / rel
            assert cached.is_file(), f'Missing cached 4K r200 object: {cached}'
            substituted.append(cached)
            cached_count += 1
        assert all(not str(p).startswith(str(obj)) for p in substituted), 'Stale 4-core object remained!'
        assert cached_count > 950, f'Unexpected cached_count={cached_count}'
        fl_path.write_text(''.join(str(p) + '\n' for p in substituted))
        cmd = old_pmgr_link(s, baseline_link, filelist, output)
        arg = '-Wl,-force_load,' + str(armcpu_archive)
        assert cmd.count(arg) == 1, f'Expected {arg} once in link command'
        cmd[cmd.index(arg)] = str(new_armcpu_obj)
        return cmd

    scope['PMGR_LINK'] = link_with_smp8_edge

    armcpu_diff = ''.join(difflib.unified_diff(
        orig_armcpu_text.splitlines(True), new_armcpu_text.splitlines(True),
        'a/drivers/ArmCpu/ArmCpu.cpp', 'b/drivers/ArmCpu/ArmCpu.cpp',
    ))
    (evidence / 'sm8250-smp8-edge-4k-r200.patch').write_text((EDGE_CACHE / 'smp8-edge-4k-r200.patch').read_text() + armcpu_diff)
    scope['new'](evidence / 'sm8250-smp8-edge-4k-r200.json', dict(
        edge_cache_manifest=manifest,
        pe_init_obj_sha256=scope['sha'](pe_out.read_bytes()),
        vm_kern_obj_sha256=scope['sha'](vm_out.read_bytes()),
        armcpu_obj_sha256=scope['sha'](new_armcpu_obj.read_bytes()),
        smp_boot_args=SMP8_BOOT_ARGS,
        page_size=4096,
        bootstrap_table_pages=24,
        max_cpus=8,
        max_cpu_clusters=2,
        arm_amp=True,
        config_sched_edge=True,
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
    compile_smp8_edge_objects(scope)
    r192.install_sandbox_grant_hook(scope)
    work_interval_r149.work_interval_source = r194.work_interval_ca_policy_source


def build_stage():
    assert EDGE_INC.is_dir() and (EDGE_INC / 'assym.s').is_file()
    subprocess.run = _wrapped_subprocess_run
    try:
        SCREEN.base.build_restore(
            STAGE, partial(configure, stage=STAGE),
            SCREEN.parent.launch_source, SCREEN.base.cga.exit_source,
            restore_transform=restore_source,
            provider_transform=SCREEN.base.quiet.provider_source,
            nonce_transform=parent.qsee_source,
            data_bytes=DATA_BYTES, qualify_data=qualify,
        )
    finally:
        subprocess.run = _ORIG_SUBPROCESS_RUN


def _find_common_start_sctlr_msr(data, symbols, segments):
    import struct
    base, = symbols['common_start']
    offset, = [fileoff + base - va for _, va, _, fileoff, size, *_ in segments(data)
               if va <= base and base + 0x180 <= va + size]
    matches = []
    for delta in range(0, 0x180, 4):
        word, = struct.unpack_from('<I', data, offset + delta)
        if word == 0xd5181000:  # msr SCTLR_EL1, x0
            matches.append(base + delta)
    assert len(matches) == 1, f'Expected 1 msr SCTLR_EL1, x0 in common_start, got {[hex(x) for x in matches]}'
    return matches[0]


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
                old_msr = _find_common_start_sctlr_msr(natives[0], maps[0], segments)
                new_msr = _find_common_start_sctlr_msr(natives[1], maps[1], segments)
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
    after = read(active / 'r200-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r200-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r200 {INPUT_BOOT_ARGS}')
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

    with tempfile.TemporaryDirectory(prefix='r200-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r200.fat')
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
        aes_result = verify_aes(new[kernel], new[config], 'r200')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        # Strict native-4K + 24-page BOOTSTRAP_TABLE_SIZE verification!
        cs_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=common_start', str(native)],
            text=True,
        )
        assert 'add\tx0, x25, #0x1, lsl #12' in cs_disasm, f'common_start TTBR1 offset != 0x1000!\n{cs_disasm}'
        assert '#0x4, lsl #12' not in cs_disasm, f'common_start has 16K TTBR1 offset!\n{cs_disasm}'
        assert 'mov\tx0, #0x4000' not in cs_disasm and 'mov\tw1, #0xf0' not in cs_disasm, f'common_start has RPi 0x40000040 write!\n{cs_disasm}'

        avm_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_arm_vm_init', str(native)],
            text=True,
        )
        assert 'mov\tx9, #0x100000001' in avm_disasm and 'eor\tx9, x9, #0x380000000' in avm_disasm, \
            '_arm_vm_init missing 24-page (10 GiB = 0x280000001) BOOTSTRAP_TABLE_SIZE limit!'
        assert '#0x180000000' not in avm_disasm, '_arm_vm_init still has 16-page (6 GiB) BOOTSTRAP_TABLE_SIZE limit!'

        rv_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_reset_vector', str(native)],
            text=True,
        )
        assert 'and\tx0, x15, #0xffff' in rv_disasm, rv_disasm
        assert 'and\tx0, x15, #0xff\n' not in rv_disasm, rv_disasm

        for caller, targets in {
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
            '_native_hid_buttons_allocate',
            '_sm8250_touch_hid_start',
            '_sm8250_keys_start',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'smp8-edge-4k-r200-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=INPUT_BOOT_ARGS,
            page_size=4096,
            bootstrap_table_pages=24,
            bootstrap_table_limit_gib=10,
            common_start_ttbr1_0x1000=True,
            common_start_no_bcm2837_40000040=True,
            max_cpus=8,
            max_cpu_clusters=2,
            arm_amp=True,
            config_sched_edge=True,
            edge_dispatch_present=True,
            ml_cpu_init_completed_wired=True,
            reset_vector_aff1_mask_0xffff=True,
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
    print('r200 host verification passed:', after['sha256'])


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': partial(DATA.efi, STAGE),
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r199-sm8250-smp8-edge-4k',
            ('r185-qsee-dma', 'r197-in2020-power-fix', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
