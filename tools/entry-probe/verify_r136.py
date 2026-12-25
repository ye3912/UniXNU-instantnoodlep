"""Verify the shipped watchdog ABI and launch order against the 20H392 donor."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from compile_r136 import ORIGINAL_BINDINGS, SLIDE, WATCHDOG
from package_r136 import WATCHDOG_SHA
from verify_r133 import B, BASE, P, ROOT, V, read, verify_template

E = ROOT / 'evidence/r136-watchdog'
PREVIOUS = ROOT / 'evidence/r135-launch-stdio'
DONOR = Path('/home/ye3912/unixnu-out-ios16/ipsw/20H392/kernelcache.decompressed')
GF_TOOLS = ROOT.parent / 'desktop-r39/reference/gf/scripts/p1-run/prelink-fix'
DONOR_SHA = '2ec297bac95bcba01046fd0148e97e7e5885c05a6c18827f39f534ba375c1221'
OWN_SLOTS = {0, 1, 7, 14, 84, 86, 87, 140, 168, 169, 170}
PRIVATE_LAYOUT_SITES = (
    0xfffffff006bd5108, 0xfffffff006bd50c8, 0xfffffff006bd51fc,
    0xfffffff006bd5504, 0xfffffff006bd5518, 0xfffffff006bd54c0,
    0xfffffff006bd5dfc, 0xfffffff006bd5e00, 0xfffffff006bd5e18,
    0xfffffff006bd5ec4, 0xfffffff006bd5f50,
)


def native_symbols(path):
    rows = subprocess.check_output(['llvm-nm', '-n', path], text=True, env=B['ENV'])
    result = {}
    for row in rows.splitlines():
        fields = row.split()
        if len(fields) == 3 and fields[1].upper() != 'U':
            result[fields[2]] = int(fields[0], 16)
    return result


def watchdog_abi(path, raw, kernel, bindings):
    sys.path.insert(0, str(GF_TOOLS))
    from native_prelink import backed_offset, exports, macho

    donor = DONOR.read_bytes()
    assert B['sha'](donor) == DONOR_SHA
    metadata = macho(donor)
    names_by_address = exports(donor, metadata)
    symbols = native_symbols(path)

    def donor_bytes(address, size):
        offset = backed_offset(metadata['segments'], address, size, len(donor))
        return donor[offset:offset + size]

    for name, bound in bindings.items():
        assert bound == ORIGINAL_BINDINGS[name] + SLIDE == symbols[name], name
        assert BASE['at'](kernel, bound, 4)
    for address in PRIVATE_LAYOUT_SITES:
        assert donor_bytes(address, 4) == BASE['at'](kernel, address + SLIDE, 4), hex(address)

    donor_table = ORIGINAL_BINDINGS['__ZTV10IOWatchdog'] + 16
    native_table = symbols['__ZTV21SmUfsPlatformWatchdog'] + 16
    original = struct.unpack('<172Q', donor_bytes(donor_table, 172 * 8))
    shipped_table = BASE['at'](kernel, native_table, 171 * 8)
    assert shipped_table == BASE['at'](raw, native_table, len(shipped_table))
    slots = struct.unpack('<171Q', shipped_table)
    assert original[171] == 0
    for index in (168, 169, 170):
        assert '___cxa_pure_virtual' in names_by_address[original[index]]
    own_targets = {va for name, va in symbols.items() if '21SmUfsPlatformWatchdog' in name}
    executable = [item for item in B['segments'](raw) if item[0].rstrip(b'\0') == b'__TEXT_EXEC']
    assert executable
    for index, target in enumerate(slots):
        assert any(base <= target < base + length for _, base, _, _, length, *_ in executable), (
            index, hex(target))
        if index in OWN_SLOTS:
            assert target in own_targets, index
        else:
            names = names_by_address[original[index]]
            assert any(symbols.get(name) == target for name in names), (index, names)
    return len(slots)


def main():
    assert verify_template(E) == verify_template(PREVIOUS)
    final = read(E / 'r136-delivery.json')
    parent = read(PREVIOUS / 'r135-delivery.json')
    handoff = read(E / 'efi-handoff.json')
    sources = read(E / 'build/watchdog-source.json')
    binding = read(E / 'r136-software-binding.json')
    assert final['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert final['sha256'] == handoff['source_image_sha256'] == binding['final_image_sha256']
    assert final['adt_defaults'] == parent['adt_defaults'] == handoff['adt_defaults']
    assert final['data_transport'] == parent['data_transport']
    assert handoff['ramdisk_data_sha256'] == parent['data_transport']['data_sha256']
    assert handoff['trust_cache_sha256'] == parent['static_trust_cache_sha256']
    assert final['fat_readback_verified'] and final['apple_executables_unchanged'] == 14
    assert final['additional_apple_executables'] == {WATCHDOG: WATCHDOG_SHA}
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    plan = read(E / 'build/prelink.json')
    old_plan = read(PREVIOUS / 'build/prelink.json')
    assert set(plan['components']) - set(old_plan['components']) == {WATCHDOG}
    assert set(old_plan['components']) <= set(plan['components'])
    assert plan['slide'] == sources['slide'] == SLIDE
    assert plan['original_sha256'] == DONOR_SHA
    assert plan['candidate_sha256'] == final['source_prelink_archive']['sha256']
    ext, = (item for item in plan['extents']
            if item['module'] == WATCHDOG and item['segment'] == '__TEXT_EXEC')

    endpoints = ('_native_smufs_boot_status_prepare', '_native_smufs_watchdog_prepare',
                 '_load_init_program_at_path')
    with tempfile.TemporaryDirectory(prefix='r136-host-') as directory:
        work = Path(directory)
        old, new = work / 'r135-native', work / 'r136-native'
        V['native_file'](parent, old)
        V['native_file'](final, new)
        _, files = BASE['image_files'](final, work, 'r136.fat')
        kernel = files[P['KERNEL']]
        raw = new.read_bytes()
        assert B['sha'](kernel) == final['kernel_sha256']
        assert B['sha'](BASE['at'](kernel, ext['va'], ext['size'])) == WATCHDOG_SHA
        old_calls = V['branch_sites'](old, '_in2020_launch_after_restore')
        assert all(endpoint not in old_calls for endpoint in endpoints[:2])
        calls = V['branch_sites'](new, '_in2020_launch_after_restore')
        sites = [site for endpoint in endpoints for site in calls[endpoint]]
        assert len(sites) == len(endpoints) and sites == sorted(sites)
        assert all(BASE['at'](kernel, site, 4) == BASE['at'](raw, site, 4) for site in sites)
        assert b'RAM_WATCHDOG software deadline expired:' in kernel
        assert b'RAM_WATCHDOG registered matched started:' in kernel
        assert b'SMUFS boot-status matched IOPMUPrimary=1 software RAM only' in kernel
        checked = watchdog_abi(new, raw, kernel, sources['bindings'])

    P['write_json'](E / 'host-result.json', dict(
        passed=True, image_sha256=final['sha256'], kernel_sha256=final['kernel_sha256'],
        watchdog_text_sha256=WATCHDOG_SHA, donor_sha256=DONOR_SHA,
        linked_bindings=sources['bindings'], private_layout_sites_checked=len(PRIVATE_LAYOUT_SITES),
        virtual_slots_checked=checked, watchdog_absent_from_r135_call_chain=True,
        launch_sites=dict(zip(endpoints, map(hex, sites))),
        efi_handoff_verified=True, hardware_tested=False))
    print(f'r136 host verification passed: {checked} watchdog virtual slots; {final["sha256"]}')


if __name__ == '__main__':
    main()
