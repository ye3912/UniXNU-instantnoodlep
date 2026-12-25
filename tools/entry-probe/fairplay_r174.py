"""Use GF's fixed 20H392 profile to emit the original FairPlay closure."""
from functools import partial
from hashlib import sha256
from pathlib import Path
import sys

from configd_sched_r172 import build_restore, build_image, cga, copyinstr, mach_observer, quiet, repair, watchdog
from configd_sched_r172 import STAGE as R172
import migration_priority_r173 as parent


STAGE = 'r174-fairplay'
DATE = '2026-11-26'
GF_SCRIPTS = Path(__file__).resolve().parents[3] / 'desktop-r39/reference/gf/scripts'
PRELINK_TOOLS = GF_SCRIPTS / 'p1-run/prelink-fix'
PROFILE = GF_SCRIPTS / 'data/fairplay-relocation-profile-20H392.json'
PROFILE_SHA256 = '58fed01919b3f46ecd3a3c03532b5001f5d41bcdd972b378f2d87ac03aea03ba'
TOOL_HASHES = {
    'emit_prelink.py': '5ca65366ec122a0631dbe9e0eeb09d10cf6503e6c03ca23746260b071eea7f94',
    'native_prelink.py': 'c5338ab6082af6ef05a50e0778aeee31686d25065b93486420f0c5f1df96c6df',
    'prelink_profile.py': '7072a23df624d70b880b803b5619034d52c6f4c6aa43f402b55ccba2f998815a',
}
EXECUTABLES = {
    'com.apple.IOTextEncryptionFamily': 'f657c105eddd72a6f08f7a69947ff580a148e3082e8be01a26f353f62eefb232',
    'com.apple.driver.FairPlayIOKit': '7010b13cf6963e8200c8bdd88ef8310cdfe05957326e9f21842d5f7a549b0b8f',
}
MARKERS = tuple(marker.replace(b'SMUI173', b'SMUI174').replace(b'r173\0', b'r174\0')
                for marker in parent.MARKERS)


def prelink_command(command, roots):
    for name, digest in TOOL_HASHES.items():
        assert sha256((PRELINK_TOOLS / name).read_bytes()).hexdigest() == digest, name
    assert sha256(PROFILE.read_bytes()).hexdigest() == PROFILE_SHA256
    roots.extend(EXECUTABLES)
    return [command[0], PRELINK_TOOLS / 'emit_prelink.py', *command[2:], '--relocation-profile', PROFILE]


def configure(scope, *, stage=STAGE, bsd_transform=None, mach_transform=None, net_transform=cga.net_source,
              ipc_transform=watchdog.ipc_source):
    def bsd_observer(source):
        result = parent.bsd_observer(source, stage=stage)
        return bsd_transform(result) if bsd_transform is not None else result

    scope['postprocess_migration_bsd'] = bsd_observer
    scope['postprocess_migration_mach'] = (mach_observer if mach_transform is None else
                                          lambda source: mach_transform(mach_observer(source)))
    scope['postprocess_dynamic_store_ipc'] = ipc_transform
    cga.configure(scope, stage=stage, vfs_transform=copyinstr.vfs_source, net_transform=net_transform)
    scope['prelink_command_transform'] = prelink_command


def verify_fairplay(active, work, native, kernel, *, late_calls=1):
    from verify_r133 import BASE, P
    from verify_r152 import read

    plan = read(active / 'build/prelink.json')
    profile = plan['relocation_profile']
    assert profile['symbol_relative_sites'] == 34 and profile['preserved_post_transfer_words'] == 120
    assert profile['no_executable_bytes_may_change'] and not profile['runtime_qualified']
    for module, digest in EXECUTABLES.items():
        assert plan['original_executable_sha256'][module] == digest
        extent, = [row for row in plan['extents'] if row['module'] == module and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](kernel, extent['va'], extent['size'])).hexdigest() == digest

    callsites = parent.verify_order(native, kernel, late_calls=late_calls)
    P['write_json'](active / 'fairplay-readback.json', dict(
        kernel_sha256=sha256(kernel).hexdigest(), executable_sha256=EXECUTABLES,
        gf_tools_sha256=TOOL_HASHES, relocation_profile_file_sha256=PROFILE_SHA256,
        relocation_sites=profile['symbol_relative_sites'], preserved_words=profile['preserved_post_transfer_words'],
        migration_callsites=callsites, runtime_qualified=False,
    ))


if __name__ == '__main__':
    from finalize_r152 import finalize

    steps = dict(
        build=partial(build_restore, STAGE, configure, repair.launch_source, cga.exit_source,
                      restore_transform=repair.restore_source, provider_transform=quiet.provider_source),
        package=partial(build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS, __file__,
                        additional_executables=EXECUTABLES, expected_executables=17, output_date=DATE),
        efi=partial(parent.migration.efi, STAGE),
        verify=partial(watchdog.verify, stage=STAGE, parent_stage=parent.STAGE, markers=MARKERS,
                       additional_verify=verify_fairplay),
        finish=partial(finalize, STAGE, quiet.STAGE, (R172, parent.STAGE, STAGE),
                       output_date=DATE),
    )
    step, = sys.argv[1:]
    steps[step]()
