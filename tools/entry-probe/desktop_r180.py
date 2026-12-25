"""Repair observed volatile installer metadata and sample original shell readiness."""
from collections import Counter
from functools import partial
from hashlib import sha256
import re
import sys

from compile_r134 import once
from installer_library_r164 import gf_function, ram_repair
import migration_r157 as migration
import fastboot_lazy_r179 as parent


STAGE = 'r180-install-shell'
base = parent.parent
reboot = parent.previous
fairplay = parent.fairplay
MARKERS = tuple(marker.replace(b'r179\0', b'r180\0').replace(b'SMUI179', b'SMUI180')
                for marker in parent.MARKERS) + (
    b'SMINSTALL180 CHILD', b'KEBAB SHELL: original20H392', b'SMUI180 NEXT delay=90',
)


def child_repair():
    source = ram_repair(gf_function())
    source = once(source, 'kdi_installer_library_prepare(', 'kdi_installcoordination_prepare(')
    source = once(source, 'systemgroup.com.apple.installcoordinationd/Library";',
                  'systemgroup.com.apple.installcoordinationd/Library/InstallCoordination";')
    source = source.replace('SMINSTALL164 LIBRARY', 'SMINSTALL180 CHILD')
    source = once(source, ''' bool legacy=!error&&a.va_uid==(uid_t)-2&&a.va_gid==(gid_t)-2&&
     (a.va_mode&07777)==0&&a.va_flags==0&&a.va_dataprotect_class==0;''',
                  ''' bool legacy=!error&&a.va_uid==501&&a.va_gid==(gid_t)-2&&
     (a.va_mode&07777)==0751&&a.va_flags==0&&a.va_dataprotect_class==4;''')
    return once(source, '''  VATTR_SET(&desired,va_uid,501);VATTR_SET(&desired,va_gid,501);
  VATTR_SET(&desired,va_mode,0751);VATTR_SET(&desired,va_dataprotect_class,4);''',
                '  VATTR_SET(&desired,va_gid,501);')


def launch_source(source):
    source = reboot.launch_source(source)
    anchor = 'static int __attribute__((noinline))\nin2020_installer_library_after_restore('
    source = once(source, anchor, child_repair() + '\n' + anchor)
    anchor = '    if (!error) error = kdi_installer_library_prepare(data);'
    source = once(source, anchor, anchor + '\n    if (!error) error = kdi_installcoordination_prepare(data);')
    return once(source, '__atomic_exchange_n(&in2020_installer_late_armed, false, __ATOMIC_ACQ_REL)',
                '__atomic_load_n(&in2020_installer_late_armed, __ATOMIC_ACQUIRE)')


def bsd_source(source):
    source = base.bsd_source(source)
    anchor = 'static void __attribute__((noinline))\nin2020_migration_core_report('
    source = once(source, anchor, 'extern void kebab_shell_ack_task_report(task_t);\n\n' + anchor)
    source = once(source, '    if (round == 2) {', '    if (round <= 2) {')
    anchor = '        {"MobileGestaltHelper", "MG-HELPER", 501},'
    source = once(source, anchor, anchor + '''
        {"SpringBoard", "UI-SB", 501},
        {"com.apple.datamigrator", "MIG", -1},
        {"com.apple.migrationpluginwrapper", "MIG-W", -1},
        {"backboardd", "BBOARD", -1},''')
    anchor = '            in2020_launchservices_task_report(snapshot.task, label);'
    source = once(source, anchor, '''            if (!strcmp(label, "UI-SB")) {
                static const uint8_t springboard_uuid[] = {
                    0xe1,0xa4,0xfe,0x7d,0x29,0xff,0x32,0x69,0xb3,0xab,0x50,0xae,0xd4,0x0c,0x44,0x95,
                };
                _Static_assert(sizeof(springboard_uuid) == sizeof(snapshot.uuid), "SpringBoard UUID length");
                if (!memcmp(snapshot.uuid, springboard_uuid, sizeof(springboard_uuid))) {
                    kebab_shell_ack_task_report(snapshot.task);
                } else {
                    printf("SMUI180 SHELL_REFUSED uuid=1\\n");
                }
            }
''' + anchor)
    anchor = '        printf("SMUI180 NEXT delay=45\\n");\n    }'
    source = once(source, anchor, anchor + ''' else if (round == 2 && !panic_active()) {
        uint64_t next;
        clock_interval_to_deadline(90, NSEC_PER_SEC, &next);
        thread_call_enter_delayed(migration_callout, next);
        printf("SMUI180 NEXT delay=90\\n");
    }''')
    return source


def shell_source(original):
    source = migration.mach_source(original)
    source = source[source.index('struct kebab_shell_ack_state'):]
    source = once(source, 'kebab_shell_ack_snapshot(vm_map_t map, struct kebab_shell_ack_state *out)',
                  'kebab_shell_ack_snapshot(vm_map_t map, uint32_t slide, struct kebab_shell_ack_state *out)')
    for address, count in {'0x180000058ULL': 1, '0x1800e8940ULL': 1, '0x1dd5f3668ULL': 2,
                           '0x1dd5f2c50ULL': 1, '0x1dcffec08ULL': 1, '0x1e1d7f910ULL': 1}.items():
        assert source.count(address) == count, address
        source = source.replace(address, address + ' + slide')
    source = once(source, '    task_lock(task);', '''    uint32_t slide;
    task_lock(task);
    slide = task->task_shared_region_slide;''')
    source = once(source, 'map == VM_MAP_NULL ? 9 : kebab_shell_ack_snapshot(map, &state);',
                  'map == VM_MAP_NULL || slide == UINT32_MAX || (slide & 4095) ? 9 :\n'
                  '        kebab_shell_ack_snapshot(map, slide, &state);')
    return source


def configure(scope, *, stage=STAGE, adapter_transform=None):
    original = (scope['source'] / migration.MACH).read_bytes()
    assert sha256(original).hexdigest() == migration.REFERENCE[migration.MACH]
    shell = shell_source(original.decode())
    def bsd_for_stage(source):
        return bsd_source(source.replace('SMUI' + stage[1:4], 'SMUI180')).replace('SMUI180', 'SMUI' + stage[1:4])

    reboot.configure(scope, stage=stage, defer_locks=True, bsd_transform=bsd_for_stage,
                     mach_transform=lambda source: source + '\n' + shell, adapter_transform=adapter_transform)


def startup_shape(path):
    shape = Counter()
    for (phase, rank, call, arg), count in parent.startup_records(path).items():
        if call == '___zone_site_register' and arg is not None:
            arg = re.sub(r'^(_in2020_restore_data\.site)\.\d+$', r'\1', arg)
        shape[phase, rank, call, arg] += count
    return shape


def verify(active, work, native, kernel):
    from verify_r133 import V, P, read

    reboot.verify(active, work, native, kernel, late_calls=2)
    for caller, targets in {
        '_in2020_installer_library_after_restore': ('_kdi_installer_library_prepare', '_kdi_installcoordination_prepare'),
        '_kdi_installcoordination_prepare': ('_vnode_getattr', '_vnode_setattr', '_VFS_SYNC'),
        '_in2020_migration_sample': ('_kebab_shell_ack_task_report', '_thread_call_enter_delayed'),
    }.items():
        assert set(targets) <= V['branch_sites'](native, caller, include_tail=True).keys(), caller
    baseline = work / 'r179-desktop-startup'
    V['native_file'](read(active.parent / parent.STAGE / 'r179-delivery.json'), baseline)
    assert startup_shape(native) == startup_shape(baseline)
    P['write_json'](active / 'install-shell.json', dict(kernel_sha256=sha256(kernel).hexdigest(),
        installer_child_gid=501, read_only_original_shell_snapshot=True, samples=3,
        runtime_qualified=False))


if __name__ == '__main__':
    from finalize_r152 import finalize

    steps = dict(
        build=partial(base.build_restore, STAGE, configure, launch_source, base.cga.exit_source,
                      restore_transform=base.repair.restore_source, provider_transform=base.quiet.provider_source),
        package=partial(base.build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS, __file__,
                        additional_executables=fairplay.EXECUTABLES, expected_executables=17,
                        output_date=fairplay.DATE),
        efi=partial(fairplay.parent.migration.efi, STAGE),
        verify=partial(base.watchdog.verify, stage=STAGE, parent_stage=parent.STAGE, markers=MARKERS,
                       additional_verify=verify),
        finish=partial(finalize, STAGE, base.STAGE, (reboot.STAGE, parent.STAGE, STAGE),
                       output_date=fairplay.DATE),
    )
    step, = sys.argv[1:]
    steps[step]()
