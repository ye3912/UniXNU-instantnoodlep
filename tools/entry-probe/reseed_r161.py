"""Observe the LaunchServices reseed dependencies on the original services."""
from functools import partial
from hashlib import sha256
import sys

from compile_r134 import once
from identity_r160 import STAGE as PARENT, verify_aes
import launchservices_r158 as observer
import migration_r157 as migration
from nonce_r155 import build as build_restore, build_aes
from package_r132 import package as build_image

STAGE = 'r161-reseed-dependencies'
DATE = '2026-11-24'
IPC = 'osfmk/kern/kebab_mach_wait_ipc_impl.h'
IPC_SHA256 = '7e2a6760423f95c0189bad276f8d37e932f16a4f9330a98f04245cf166788952'
MARKERS = (
    b'SMGOP156 FIRST_FULL_FRAME', b'SMNONCE155 ACTIVE', b'IN2020 AES build-tag=r161\0',
    b'SMUI161 SAMPLE_END', b'MG-HELPER', b'LSD-MOBILE', b'INSTALLCOORD',
    b'IPC-OWNER:', b'KEBAB MIG-DIR:',
)


def bsd_source(source, original):
    source = observer.bsd_source(source)
    source = once(source, '{"lsd", "LSD-ROOT", 0},', '{"MobileGestaltHelper", "MG-HELPER", 501},')
    source = once(source, '{"installd", "INSTALLD", -1},',
                  '{"installd", "INSTALLD", -1},\n        {"installcoordinationd", "INSTALLCOORD", 501},')
    directories = migration.between(original, 'static void\nkebab_installer_directories_report',
                                   '\nvoid\nkebab_migrator_report(void)')
    anchor = '        "/private/var/containers",'
    directories = once(directories, anchor, '''        "/private/var/installd",
        "/private/var/mobile/Library/MobileInstallation",
        "/private/var/mobile/Library/Caches",
''' + anchor)
    source = once(source, 'static thread_call_t migration_callout;', directories +
                  '\nstatic thread_call_t migration_callout;')
    source = once(source, '    kebab_migration_status_report();',
                  '    kebab_installer_directories_report();\n    kebab_migration_status_report();')
    return source.replace('SMUI158', 'SMUI161')


def mach_source(source, original, ipc):
    source = observer.mach_source(source)
    original_struct = migration.between(original, 'struct kebab_saved_user_site {',
                                         '#include "kebab_mach_wait_ipc_impl.h"')
    source = once(source, 'struct kebab_saved_user_site { uint64_t pc,lr,fp; };\n',
                  original_struct + '\n' + ipc + '\n')
    source = once(source, '#include <IOKit/IOLib.h>\n',
                  '#include <ipc/ipc_space.h>\n#include <ipc/ipc_port.h>\n'
                  '#include <mach/message.h>\n#include <IOKit/IOLib.h>\n')
    registers = migration.between(original, '    site->trap=', '    return true;')
    source = once(source, '    site->fp = get_saved_state_fp(&saved);\n',
                  '    site->fp = get_saved_state_fp(&saved);\n' + registers)
    anchor = '\tvm_map_t map = user_sites ? get_task_map_reference(task) : VM_MAP_NULL;\n'
    source = once(source, anchor, anchor + '''    const bool inspect_reply = user_sites &&
        (!strcmp(label, "LSD-MOBILE") || !strcmp(label, "MG-HELPER"));
    ipc_space_t space = inspect_reply ? task->itk_space : IS_NULL;
    if (space != IS_NULL) is_reference(space);
''')
    wait = '            kebab_user_wait_report(map,label,tid,&site,user_frame_cap);\n'
    source = once(source, wait, wait + '            kebab_mach_wait_report(space,label,tid,&site);\n')
    anchor = '\tif (map != VM_MAP_NULL) vm_map_deallocate(map);'
    return once(source, anchor, '\tif (space != IS_NULL) is_release(space);\n' + anchor).replace(
        'SMUI158', 'SMUI161')


def configure(scope, *, stage=STAGE, bsd_delta=None, mach_delta=None,
              delay=observer.DELAY_SECONDS):
    root = scope['source']
    raw = (root / IPC).read_bytes()
    assert sha256(raw).hexdigest() == IPC_SHA256
    ipc = once(raw.decode(), ' const char *role=send?"send":(sync?"sync":"none");',
               ' if(!sync&&!(send&&(value.options&MACH64_RCV_MSG)))return;\n'
               ' const char *role=send?"send":(sync?"sync":"none");')
    def bsd_transform(source):
        result = bsd_source(source, (root / migration.BSD).read_text())
        return bsd_delta(result) if bsd_delta else result

    def mach_transform(source):
        result = mach_source(source, (root / migration.MACH).read_text(), ipc)
        return mach_delta(result) if mach_delta else result

    migration.configure(scope, bsd_transform=bsd_transform, mach_transform=mach_transform,
                        stage=stage, delays=(delay,))
    scope['build_20h392_aes'] = partial(build_aes, revision=stage.split('-', 1)[0], bound_tag=True)


def build():
    build_restore(STAGE, configure, migration.launch_source)


def package():
    build_image(STAGE, PARENT, PARENT, MARKERS, __file__, expected_executables=17, output_date=DATE)


def verify():
    from verify_r152 import verify as verify_image

    verify_image(STAGE, PARENT, markers=MARKERS, verify_aes_binding=verify_aes)


def finish():
    from finalize_r152 import finalize

    finalize(STAGE, 'r158-launchservices-waits', ('r159-phone-identity', PARENT, STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=build, package=package, efi=partial(migration.efi, STAGE),
                 verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
