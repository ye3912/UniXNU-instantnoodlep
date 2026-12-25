"""Provide XNU's required copyinstr length output in the CGA path observer."""
from functools import partial
from hashlib import sha256
import struct
import sys

from compile_r134 import once
import cga_progress_r166 as parent
import configd_flight_r165 as flight
import installer_library_r164 as installer
import migration_r157 as migration
from nonce_r155 import build as build_restore
from package_r132 import package as build_image

STAGE = 'r167-cga-copyinstr'
DATE = '2026-11-25'
MARKERS = tuple(marker.replace(b'SMUI166', b'SMUI167').replace(b'r166\0', b'r167\0')
                for marker in parent.MARKERS)


def vfs_source(source):
    return once(parent.vfs_source(source),
                '    if (copyinstr(path, buf, sizeof(buf), NULL)) return;',
                '    size_t copied;\n    if (copyinstr(path, buf, sizeof(buf), &copied)) return;')


def verify_callsite(active, work, native, packaged):
    from verify_r133 import BASE, V, P, read

    def call_window(native_file, kernel):
        [address] = V['branch_sites'](native_file, '_in2020_cga_open')['_copyinstr']
        instructions = BASE['at'](kernel, address - 16, 20)
        assert instructions == BASE['at'](native_file.read_bytes(), address - 16, 20)
        return address, struct.unpack('<5I', instructions)

    def argument_word(words):
        # The pinned compiler sets all four arguments in this window.
        [word] = [word for word in words[:-1] if word & 0x1f == 3]
        return word

    def passes(word):
        # ADD X3, SP, #offset, including its MOV alias.
        return word & 0xffc003ff == 0x910003e3

    previous = read(active.parent / parent.STAGE / 'r166-delivery.json')
    old_native = work / 'r166-native'
    V['native_file'](previous, old_native)
    old_kernel = BASE['image_files'](previous, work, 'r166.fat')[1][P['KERNEL']]
    old_address, old_words = call_window(old_native, old_kernel)
    old_argument = argument_word(old_words)
    assert old_argument == 0xd2800003 and not passes(old_argument)
    address, words = call_window(native, packaged)
    argument = argument_word(words)
    assert passes(argument), [hex(word) for word in words]
    P['write_json'](active / 'copyinstr-callsite.json', {
        'r166_call_va': hex(old_address), 'r166_null_output_rejected': True,
        'r167_call_va': hex(address), 'r167_argument_word': hex(argument),
        'r167_kernel_sha256': sha256(packaged).hexdigest(),
    })


def verify():
    parent.verify(stage=STAGE, parent=parent.STAGE, markers=MARKERS,
                  additional_verify=verify_callsite)


def finish():
    from finalize_r152 import finalize
    finalize(STAGE, installer.STAGE, (flight.STAGE, parent.STAGE, STAGE), output_date=DATE)


if __name__ == '__main__':
    configure = partial(parent.configure, stage=STAGE, vfs_transform=vfs_source)
    steps = dict(build=partial(build_restore, STAGE, configure, installer.launch_source, parent.exit_source),
                 package=partial(build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS,
                                 __file__, expected_executables=17, output_date=DATE),
                 efi=partial(migration.efi, STAGE), verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
