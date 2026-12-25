"""Rebuild the iPhone identity image with a matching NativeAES build tag."""
from functools import partial
import re
import sys

from identity_r159 import MARKERS, PARENT, phone_adt, verify as verify_identity
import launchservices_r158 as observer
import migration_r157 as migration
from nonce_r155 import build as build_restore, build_aes
from package_r132 import package as build_image

STAGE = 'r160-phone-identity-aes'
REVISION = 'r160'
DATE = '2026-11-23'


def configure(scope):
    migration.configure(scope, bsd_transform=observer.bsd_source, mach_transform=observer.mach_source,
                        stage=STAGE, delays=(observer.DELAY_SECONDS,))
    scope['build_20h392_aes'] = partial(build_aes, revision=REVISION, bound_tag=True)


def build():
    build_restore(STAGE, configure, migration.launch_source)


def package():
    build_image(STAGE, PARENT, PARENT, MARKERS + (b'IN2020 AES build-tag=r160\0',),
                __file__, expected_executables=17, tree_transform=phone_adt, output_date=DATE)


def assert_tag(kernel, config, revision):
    compiled = re.findall(rb'IN2020 AES build-tag=(r[0-9]+)\x00', kernel)
    args = re.findall(rb'\bbuild-tag=(r[0-9]+)\b', config)
    expected = revision.encode()
    if compiled != [expected] or args != [expected]:
        raise ValueError(f'NativeAES build tag mismatches the payload: {compiled!r}, {args!r}')


def verify_aes(kernel, config, revision):
    stale = config.replace(b'build-tag=' + revision.encode(), b'build-tag=r159')
    try:
        assert_tag(kernel, stale, revision)
    except ValueError:
        pass
    else:
        raise AssertionError('AES/payload tag mismatch passed verification')
    assert_tag(kernel, config, revision)
    return dict(compiled_tag=revision, delivered_tag=revision, mismatched_r159_rejected=True)


def finish():
    from finalize_r152 import finalize

    finalize(STAGE, 'r157-migration-observer', (PARENT, 'r159-phone-identity', STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=build, package=package, efi=partial(migration.efi, STAGE),
                 verify=partial(verify_identity, STAGE, __file__, verify_aes), finish=finish)
    step, = sys.argv[1:]
    steps[step]()
