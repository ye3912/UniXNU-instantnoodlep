"""Keep the native IOKit destructor contract used by the original closure."""
from functools import partial
from hashlib import sha256
from pathlib import Path
import struct
import sys

from compile_r119 import compile_replacement
from compile_r134 import once
import fairplay_r174 as fairplay


STAGE = 'r175-fairplay-abi'
DONOR = Path('/home/ye3912/unixnu-out-ios16/ipsw/20H392/kernelcache.decompressed')
DONOR_SHA = '2ec297bac95bcba01046fd0148e97e7e5885c05a6c18827f39f534ba375c1221'
TOMBSTONE_SHA = '44b1a5b526f6636f1bd3fefe02e1cfcf690bcb266ef2c5b20632d00d872019ff'
CLASSES = (('IORegistryEntry', 40, 76), ('IOService', 136, 169), ('IOUserClient', 216, 187))
MARKERS = tuple(marker.replace(b'SMUI174', b'SMUI175').replace(b'r174\0', b'r175\0')
                for marker in fairplay.MARKERS)


def configure(scope, *, stage=STAGE, **observers):
    fairplay.configure(scope, stage=stage, **observers)
    relative = 'libkern/c++/OSMetaClass.cpp'
    original = (scope['source'] / relative).read_text()
    code = once(original, '''\tvoid ** thisVTable;

\tthisVTable = (void **) this;
\t*thisVTable = (void *) -1UL;''', '''\t// Preserve the destructor tombstone even when dead-store elimination follows object lifetime.
\tvoid *volatile *thisVTable = (void *volatile *)this;
\t*thisVTable = (void *) -1UL;''')
    source = scope['w'] / 'OSMetaClass.cpp'
    source.write_text(code)
    report = compile_replacement(scope, relative, source, [], stage.split('-', 1)[0] + '-osmetaclass',
                                 record_suffix='.cpo.json')
    scope['new'](scope['E'] / 'fairplay-tombstone-source.json', report)


def branch_target(pc, instruction):
    displacement = instruction & 0x03ffffff
    if displacement & 0x02000000:
        displacement -= 0x04000000
    return pc + 4 * displacement


def check_base_abi(original, native, packaged=None):
    sys.path.insert(0, str(fairplay.PRELINK_TOOLS))
    from native_prelink import backed_offset, exports, macho
    from verify_r133 import BASE

    def context(data):
        image = macho(data)
        symbols = exports(data, image)
        by_name = {name: address for address, names in symbols.items() for name in names}

        def read(address, size):
            offset = backed_offset(image['segments'], address, size, len(data))
            value = data[offset:offset + size]
            if data is native and packaged is not None:
                assert BASE['at'](packaged, address, size) == value, hex(address)
            return value

        return symbols, by_name, read

    def table(current, name, class_size, slots):
        symbols, names, read = current
        mangled = f'{len(name)}{name}'
        address = names[f'__ZN{mangled}9MetaClassC1Ev']
        size, call = struct.unpack('<II', read(address + 24, 8))
        assert size & 0xffe0001f == 0x52800003 and (size >> 5) & 0xffff == class_size, name
        assert call >> 26 == 0b100101
        assert '__ZN11OSMetaClassC2EPKcPKS_j' in symbols[branch_target(address + 28, call)]
        vtable = names[f'__ZTV{mangled}']
        entries = struct.unpack(f'<{slots + 2}Q', read(vtable, (slots + 2) * 8))
        assert entries[:2] == (0, 0), name
        return entries[2:]

    expected, actual = context(original), context(native)
    old_symbols, _, old_read = expected
    new_symbols, _, new_read = actual
    rows = []
    for name, class_size, slots in CLASSES:
        old = table(expected, name, class_size, slots)
        new = table(actual, name, class_size, slots)
        for slot, (previous, current) in enumerate(zip(old[1:], new[1:], strict=True), 1):
            if previous or current:
                match = set(old_symbols.get(previous, ())) & set(new_symbols.get(current, ()))
                assert match, (name, slot)
        expected_tombstone = old_read(old[0], 12)
        assert sha256(expected_tombstone).hexdigest() == TOMBSTONE_SHA
        current = new[0]
        hops = []
        for _ in range(5):
            opcode, = struct.unpack('<I', new_read(current, 4))
            if opcode >> 26 != 0b000101:
                break
            current = branch_target(current, opcode)
            assert any(symbol.endswith('D2Ev') for symbol in new_symbols[current])
            hops.append(hex(current))
        assert new_read(current, 12) == expected_tombstone, (name, 'destructor tombstone mismatch')
        rows.append(dict(classname=name, object_bytes=class_size, slots=slots,
                         null_slots=old.count(0), native_tombstone_tail_targets=hops))
    return rows


def verify(active, work, native, packaged, *, late_calls=1):
    from verify_r133 import P, V
    from verify_r152 import E, read

    fairplay.verify_fairplay(active, work, native, packaged, late_calls=late_calls)
    donor = DONOR.read_bytes()
    assert sha256(donor).hexdigest() == DONOR_SHA
    previous = work / 'r174-native'
    V['native_file'](read(E.parent / fairplay.STAGE / 'r174-delivery.json'), previous)
    try:
        check_base_abi(donor, previous.read_bytes())
    except AssertionError as error:
        assert error.args == (('IORegistryEntry', 'destructor tombstone mismatch'),), error
    else:
        raise AssertionError('Prior native kernel unexpectedly passes the destructor check')
    native_bytes = native.read_bytes()
    rows = check_base_abi(donor, native_bytes, packaged)
    P['write_json'](active / 'fairplay-base-abi.json', dict(
        donor_sha256=DONOR_SHA, native_sha256=sha256(native_bytes).hexdigest(),
        packaged_kernel_sha256=sha256(packaged).hexdigest(), classes=rows,
        destructor_tombstone_sha256=TOMBSTONE_SHA, r174_negative_control_rejected=True,
        complete_driver_abi_qualified=False,
    ))


if __name__ == '__main__':
    from configd_sched_r172 import build_restore, build_image, cga, quiet, repair, watchdog
    from finalize_r152 import finalize

    parent = fairplay.parent
    steps = dict(
        build=partial(build_restore, STAGE, configure, repair.launch_source, cga.exit_source,
                      restore_transform=repair.restore_source, provider_transform=quiet.provider_source),
        package=partial(build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS, __file__,
                        additional_executables=fairplay.EXECUTABLES, expected_executables=17,
                        output_date=fairplay.DATE),
        efi=partial(parent.migration.efi, STAGE),
        verify=partial(watchdog.verify, stage=STAGE, parent_stage=parent.STAGE, markers=MARKERS,
                       additional_verify=verify),
        finish=partial(finalize, STAGE, fairplay.STAGE, (fairplay.R172, parent.STAGE, STAGE),
                       output_date=fairplay.DATE),
    )
    step, = sys.argv[1:]
    steps[step]()
