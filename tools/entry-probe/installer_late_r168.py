"""Run the pinned GF installer Library repair after original services start."""
from functools import partial
from hashlib import sha256
import sys

from compile_r134 import once
import cga_copyinstr_r167 as parent
import cga_progress_r166 as cga
import installer_library_r164 as installer
import migration_r157 as migration
from nonce_r155 import build as build_restore
from package_r132 import package as build_image

STAGE = 'r168-installer-after-init'
DATE = parent.DATE
MARKERS = tuple(marker.replace(b'SMUI167', b'SMUI168').replace(b'r167\0', b'r168\0')
                for marker in parent.MARKERS) + (b'SMINSTALL168 LATE',)


def restore_source(source):
    # Keep the PID 1 restriction on the restore entry. Reuse its volume
    # predicates independently when the kernel's first-frame callout runs.
    old = 'in2020_restore_identity(proc_t p, mount_t data, dev_t selected)\n{\n'
    source = once(source, 'static int\n' + old + '    if (!p || proc_getpid(p) != 1 || !data || koos_identity() ||',
                  'static int __attribute__((noinline))\n'
                  'in2020_restore_volume_identity(mount_t data, dev_t selected)\n{\n'
                  '    if (!data || koos_identity() ||')
    restore = 'static int\nin2020_restore_data('
    return once(source, restore, 'static int\n' + old + '''
    if (!p || proc_getpid(p) != 1) return EAUTH;
    return in2020_restore_volume_identity(data, selected);
}

''' + restore)


def launch_source(source):
    source = installer.launch_source(source)
    repair = 'static int __attribute__((noinline))\nin2020_installer_library_after_restore(proc_t p)'
    source = once(source, repair, 'static bool in2020_installer_late_armed;\n\n' + repair)
    old = '''    error = vnode_isdir(root) ? in2020_restore_identity(p, data, mounted) : EAUTH;
    if (!error) error = kdi_installer_library_prepare(data);'''
    source = once(source, old, '''    error = EAUTH;
    if (vnode_isdir(root)) {
        if (p) error = in2020_restore_identity(p, data, mounted);
        else error = in2020_restore_volume_identity(data, mounted);
    }
    if (!error) error = kdi_installer_library_prepare(data);''')
    launch = 'static void __attribute__((noreturn))\nin2020_launch_after_restore('
    source = once(source, launch, '''void in2020_installer_library_after_services(void);
void __attribute__((noinline))
in2020_installer_library_after_services(void)
{
    if (!__atomic_exchange_n(&in2020_installer_late_armed, false, __ATOMIC_ACQ_REL)) return;
    const int error = in2020_installer_library_after_restore(PROC_NULL);
    printf("SMINSTALL168 LATE errno=%d ram_data_only=1\\n", error);
}

''' + launch)
    gate = '    if (installer_status) in2020_first_exec_stop(installer_status);'
    return once(source, gate, gate + '''
    __atomic_store_n(&in2020_installer_late_armed, true, __ATOMIC_RELEASE);''')


def bsd_observer(source, *, stage=STAGE):
    anchor = f'    printf("SMUI{stage.split("-", 1)[0][1:]} SAMPLE_BEGIN\\n");'
    return once(source, anchor, anchor + '''
    extern void in2020_installer_library_after_services(void);
    in2020_installer_library_after_services();''')


def configure(scope):
    scope['postprocess_migration_bsd'] = bsd_observer
    cga.configure(scope, stage=STAGE, vfs_transform=parent.vfs_source)
    report = installer.fixture_controls()
    scope['new'](scope['E'] / 'installer-library-controls.json', report)


def verify():
    from verify_r133 import BASE, V, P, read

    def verify_late(active, work, native, kernel):
        n = native.read_bytes()
        for caller, targets in {
            '_in2020_migration_sample': ('_in2020_installer_library_after_services', '_proc_iterate'),
            '_in2020_installer_library_after_services': ('_in2020_installer_library_after_restore',),
            '_in2020_installer_library_after_restore': ('_in2020_restore_volume_identity',
                                                         '_kdi_installer_library_prepare'),
            '_in2020_restore_volume_identity': ('_in2020_ramdata_factory_identity',
                                                  '_kebab_volume_class_available'),
            '_kdi_installer_library_prepare': ('_vnode_setattr', '_vnode_getattr', '_VFS_SYNC'),
        }.items():
            sites = V['branch_sites'](native, caller)
            for target in targets:
                assert sites.get(target), (caller, target, sites)
                assert all(BASE['at'](kernel, a, 4) == BASE['at'](n, a, 4) for a in sites[target])
            if caller != '_kdi_installer_library_prepare':
                assert [sites[target][0] for target in targets] == sorted(sites[target][0] for target in targets)
            else:
                assert sites['_vnode_setattr'][0] < sites['_vnode_getattr'][-1] < sites['_VFS_SYNC'][0]
        control = read(active / 'build/installer-library-controls.json')
        assert control['model_cases'] == 27 and control['wrong_owner_gate_rejected']
        P['write_json'](active / 'installer-late-callsite.json', dict(
            image_kernel_sha256=sha256(kernel).hexdigest(), before_process_sampling=True,
            exact_gf_metadata_gate_proven_by_fixture=True, vfs_sync_after_readback=True))

    cga.verify(stage=STAGE, parent=parent.STAGE, markers=MARKERS, additional_verify=verify_late)


def finish():
    from finalize_r152 import finalize
    finalize(STAGE, cga.previous.STAGE, (cga.STAGE, parent.STAGE, STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=partial(build_restore, STAGE, configure, launch_source, cga.exit_source,
                               restore_transform=restore_source),
                 package=partial(build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS,
                                 __file__, expected_executables=17, output_date=DATE),
                 efi=partial(migration.efi, STAGE), verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
