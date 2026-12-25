"""Bind the r124 failure, carrier guard tests and r125 boot image."""
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
OLD_VERIFIER = runpy.run_path(str(HERE / 'verify_r124.py'))
C = runpy.run_path(str(HERE / 'compile_r125.py'))
P, B, BASE, ROOT, V, read = (OLD_VERIFIER[key] for key in ('P', 'B', 'BASE', 'ROOT', 'V', 'read'))
E = ROOT / 'evidence/r125-cache-carrier'
OLD = ROOT / 'evidence/r124-dyld-path'


def hardware(members):
    path = OLD / 'device/unixnu-serial-20261120-140016-133460.log'
    data = path.read_bytes()
    digest = B['sha'](data)
    assert digest == '3e9e793acdf283eb5256ad0fd953e6b3a5d1a43edf3165009b36fecdddd956ff'
    log = data.decode()
    signs = [tuple(map(int, match)) for match in re.findall(
        r'^SMEL0120 CACHE_SIG fd=(\d+) errno=(\d+) full16k=(\d+) ready=(\d+)', log, re.M)]
    opened = re.findall(r'^SMEL0120 OPEN code=463 errno=0 fd=(\d+) dirfd=0 path=(\S+)', log, re.M)
    assert opened == [(str(i), row['name']) for i, row in enumerate(members, 1)]
    total = 0
    assert len(signs) == len(members) == 43
    for i, (row, signed) in enumerate(zip(members, signs), 1):
        total += row['signed_bytes'] // 16384
        assert signed == (i, 0, total, i)
    assert total == 166777
    assert 'not on process\' root volume nor preboot volume' in log
    assert 'SMEL0120 MAP syscall=536 errno=1 full16k=166777 ready=43' in log
    assert 'initproc failed to start -- exit reason namespace 6 subcode 0x1 description: Library not loaded: /usr/lib/libSystem.B.dylib' in log
    return dict(source=str(path.relative_to(ROOT)), sha256=digest, bytes=len(data), signed_files=len(signs),
                blocks_16k=total, map_syscall=536, map_errno=1, stage='native volume-origin check')


def guard_test(members, work):
    (work / 'IN2020CacheCarrierMembers.h').write_text(C['generated_members'](members))
    binary = work / 'test-r125'
    subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I', work,
                    HERE / 'test_r125_carrier.c', '-o', binary], check=True)
    result = subprocess.check_output([binary], text=True).strip()
    assert result == '43 donor members accepted; 22 rejected cases and vnode reference balance passed'
    return result


def verify_pins(native, kernel, members):
    nm = subprocess.check_output(['llvm-nm', '--defined-only', '--format=posix', native], text=True)
    address, = [int(row.split()[2], 16) for row in nm.splitlines() if row.startswith('_in2020_carrier_members ')]
    native = native.read_bytes()
    for i, expected in enumerate(members):
        entry = address + i * 48
        raw = BASE['at'](kernel, entry, 48)
        assert raw == BASE['at'](native, entry, 48)
        name_ptr, size, signed, cdhash = struct.unpack('<QqQ20s4x', raw)
        name = expected['name'].encode() + b'\0'
        assert BASE['at'](kernel, name_ptr, len(name)) == name
        assert (size, signed, cdhash.hex()) == (expected['bytes'], expected['signed_bytes'], expected['cdhash'])
    return hex(address)


def main():
    binding = read(E / 'build/carrier-source.json')
    members = C['pinned_members']()
    assert binding['members'] == members
    assert binding['pins_sha256'] == B['sha'](C['generated_members'](members).encode())
    assert binding['header_sha256'] == B['sha']((HERE / 'IN2020CacheCarrier.h').read_bytes())
    assert binding['systemos_manifest_sha256'] == B['sha'](C['SYSTEMOS'].read_bytes())
    assert binding['cache_signature_manifest_sha256'] == B['sha'](C['SIGNATURES'].read_bytes())
    assert binding['ubc_header_sha256'] == read(E / 'build/dyld-cache-source.json')['overlay_header_sha256']
    old_source = read(OLD / 'build/dyld-cache-source.json')
    new_source = read(E / 'build/dyld-cache-source.json')
    for component in ('ubc', 'trust', 'syscalls'):
        for field in ('original_sha256', 'compiled_sha256', 'compile_record_sha256'):
            assert old_source[component][field] == new_source[component][field]
    old = read(OLD / 'r124-delivery.json')
    receipt = read(E / 'r125-delivery.json')
    software = read(E / 'r125-software-binding.json')
    assert receipt['software_binding_sha256'] == B['sha'](P['P96']['canonical'](software))
    assert receipt['boot_args'] == old['boot_args'].replace('build-tag=r124', 'build-tag=r125')
    assert receipt['source_sha256'] == B['sha']((HERE / 'package_r125.py').read_bytes())
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    observed = hardware(members)
    with tempfile.TemporaryDirectory(prefix='r125-verify-') as tmp:
        work = Path(tmp)
        guard = guard_test(members, work)
        parts, files = BASE['image_files'](receipt, work, 'r125.fat')
        old_parts, old_files = BASE['image_files'](old, work, 'r124.fat')
        assert all(parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert set(files) == set(old_files)
        assert all(files[P[key]] == old_files[P[key]] for key in ('CACHE', 'OWNER'))
        kernel, old_kernel = files[P['KERNEL']], old_files[P['KERNEL']]
        assert B['sha'](kernel) == receipt['kernel_sha256'] and receipt['apple_executables_unchanged'] == 14
        for marker in (b'SMCARRIER125 BIND', b'SMCARRIER125 FILE'):
            assert marker in kernel and marker not in old_kernel
        for marker in (b'SMEL0120 CACHE_SIG', b'SMEL0120 MAP', b'not on process\' root volume nor preboot volume'):
            assert marker in kernel and marker in old_kernel
        native, prior = work / 'native', work / 'prior'
        V['native_file'](receipt, native)
        V['native_file'](old, prior)
        native_data = native.read_bytes()
        entry = '_shared_region_map_and_slide_setup'
        calls = V['branch_sites'](native, entry)
        previous = V['branch_sites'](prior, entry)
        new_checks = ('_smufs_owner_root_accept', '_csvnode_get_blob')
        stock_checks = ('_mac_file_check_mmap', '_vnode_getattr', '_ubc_cs_is_range_codesigned')
        assert all(target not in previous for target in new_checks)
        assert all(target in previous for target in stock_checks)
        sites = {}
        for name in new_checks + stock_checks:
            site, = calls[name]
            assert BASE['at'](kernel, site, 4) == BASE['at'](native_data, site, 4)
            sites[name] = hex(site)
        table = verify_pins(native, kernel, members)
    result = dict(passed=True, image_sha256=receipt['sha256'], kernel_sha256=receipt['kernel_sha256'],
                  r124_device=observed, host_guard=guard, linked_calls=sites,
                  pin_table=table, pinned_files=len(members), original_signatures_retained=True,
                  hardware_tested=False)
    P['P']['write_json'](E / 'host-result.json', result)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
