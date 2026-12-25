"""Build and verify the extended nonce receiver window."""
from functools import partial
import sys

STAGE = 'r153-nonce-wait'
PARENT = 'r152-nonce-init'
ARM_TIMEOUT_MS = 600_000


def launch(source, revision='r153'):
    from compile_r152 import maintenance_launch, once

    previous = maintenance_launch(source)
    previous = once(previous, 'PE_parse_boot_argn("build-tag", tag, sizeof(tag)) || strcmp(tag, "r152")',
                    f'PE_parse_boot_arg_str("build-tag", tag, sizeof(tag)) || strcmp(tag, "{revision}")')
    return once(previous, '''        in2020_first_exec_stop(EPERM);
    }
    extern int in2020_nonce_initialize(void);''', '''        printf("SMNONCE152 STOP stage=build_tag\\n");
        in2020_first_exec_stop(EPERM);
    }
    printf("SMNONCE152 ENTRY\\n");
    extern int in2020_nonce_initialize(void);''')


def build():
    from compile_r152 import (MEDIA, build_restore, compile_initializer, exit_with_observer,
                              finish_stage, integrate_exec, live_provider, overlay_source)
    from verify_r143 import XNU

    overlay = overlay_source((XNU.parents[1] / MEDIA).read_text())
    build_restore(STAGE, lambda source: finish_stage(source, launch), live_provider,
                  partial(compile_initializer, arm_timeout_ms=ARM_TIMEOUT_MS),
                  exit_with_observer, lambda source: integrate_exec(source, overlay))


def package():
    from package_r132 import package as build_image

    build_image(STAGE, PARENT, PARENT, (b'SMNONCE152 ENTRY', b'SMNONCE152 WAIT'),
                __file__, expected_executables=17, output_date='2026-11-22')


def efi():
    from audit_r130_handoff import audit
    from package_r131 import PROPERTY as DEFAULT_PROPERTY, VALUE as DEFAULT_VALUE
    from package_r151 import PROPERTY, VALUE

    audit(STAGE, (DEFAULT_PROPERTY, DEFAULT_VALUE.hex()), (PROPERTY, VALUE))


def verify():
    from verify_r152 import E, read, verify as verify_image

    new = read(E.parent / STAGE / 'build/nonce-init-source.json')
    old = read(E.parent / PARENT / 'build/nonce-init-source.json')
    assert new['arm_timeout_ms'] == ARM_TIMEOUT_MS
    assert all(new[key] == old[key] for key in (
        'gf_sha256', 'vendor_patchlevel', 'cdc_compiled_sources', 'buffer_bytes',
        'record_bytes', 'record_requires_verified_restore_and_bridge_delete',
        'ufs_writes', 'ios_launch_allowed', 'terminal_ack_requires_host_save'))
    verify_image(STAGE, PARENT)


def finish():
    from finalize_r152 import finalize

    finalize(STAGE, 'r150-sandbox-container', ('r151-display-scale', PARENT, STAGE))


if __name__ == '__main__':
    steps = dict(build=build, package=package, efi=efi, verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
