"""Sample the Dynamic Store RPC and the installer chain after the first frame."""
from functools import partial
import sys

from compile_r134 import once
from identity_r160 import verify_aes
import migration_r157 as migration
from nonce_r155 import build as build_restore
from package_r132 import package as build_image
import reseed_r161 as reseed


STAGE = 'r162-configd-checkin'
PARENT = reseed.STAGE
DATE = '2026-11-24'
DELAY_SECONDS = 2
MARKERS = (
    b'SMGOP156 FIRST_FULL_FRAME', b'SMNONCE155 ACTIVE', b'IN2020 AES build-tag=r162\0',
    b'SMUI162 SCHEDULE', b'SMUI162 SAMPLE_BEGIN', b'SMUI162 SAMPLE_END',
    b'CONFIGD', b'LSD-MOBILE', b'MG-HELPER', b'INSTALLD', b'INSTALLCOORD',
    b'IPC-OWNER:', b'KEBAB MIG-DIR:',
)


def bsd_delta(source):
    target = '        {"lsd", "LSD-MOBILE", 501},'
    source = once(source, target, '        {"configd", "CONFIGD", 0},\n' + target)
    delay = f'clock_interval_to_deadline({reseed.observer.DELAY_SECONDS},'
    source = once(source, delay, f'clock_interval_to_deadline({DELAY_SECONDS},')
    return once(source, '    thread_call_enter_delayed(callout, deadline);', f'''    const bool already_pending = thread_call_enter_delayed(callout, deadline);
    printf("SMUI162 SCHEDULE delay={DELAY_SECONDS} already_pending=%u\\n", already_pending);
'''.rstrip()).replace('SMUI161', 'SMUI162')


def mach_delta(source):
    return once(source, '(!strcmp(label, "LSD-MOBILE") || !strcmp(label, "MG-HELPER"));',
                '(!strcmp(label, "CONFIGD") || !strcmp(label, "LSD-MOBILE") ||\n'
                '         !strcmp(label, "MG-HELPER"));').replace('SMUI161', 'SMUI162')


def build():
    configure = partial(reseed.configure, stage=STAGE, bsd_delta=bsd_delta,
                        mach_delta=mach_delta, delay=DELAY_SECONDS)
    build_restore(STAGE, configure, migration.launch_source)


def package():
    build_image(STAGE, PARENT, PARENT, MARKERS, __file__, expected_executables=17, output_date=DATE)


def verify():
    from verify_r152 import E, read, verify as verify_image

    receipt = read(E.parent / STAGE / 'build/migration-observer.json')
    assert receipt['gf_reference'] == migration.REFERENCE
    assert receipt['first_full_frame_required'] and not receipt['raw_preference_bytes_emitted']
    assert receipt['callout_delay_seconds'] == [DELAY_SECONDS]
    verify_image(STAGE, PARENT, markers=MARKERS, verify_aes_binding=verify_aes)


def finish():
    from finalize_r152 import finalize

    finalize(STAGE, 'r159-phone-identity', ('r160-phone-identity-aes', PARENT, STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=build, package=package, efi=partial(migration.efi, STAGE),
                 verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
