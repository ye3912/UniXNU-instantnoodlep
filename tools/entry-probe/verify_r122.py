"""Verify the Mach allocation phase probes and their r121 device evidence."""
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
V121 = runpy.run_path(str(HERE / 'verify_r121.py'))
P, B, BASE, ROOT, V, read = (V121[name] for name in ('P', 'B', 'BASE', 'ROOT', 'V', 'read'))
E = ROOT / 'evidence/r122-mach-allocate'
OLD = ROOT / 'evidence/r121-dyld-el0'


def device_evidence():
    file = OLD / 'device/unixnu-serial-20261120-111712-133460.log'
    raw = file.read_bytes()
    digest = B['sha'](raw)
    assert digest == 'efaf775644022c8ccd6732a97b30d1dfc536670625453a36d9b922ec4e75cca0'
    log = raw.decode()
    events = re.findall(r'SMEL0121 (\w+) seq=(\d+) esr=(0x[0-9a-f]+) result=(-?\d+) pc=(0x[0-9a-f]+)'
                        r' lr=(0x[0-9a-f]+) sp=(0x[0-9a-f]+) far=(0x[0-9a-f]+) tsd=(0x[0-9a-f]+) x0=(0x[0-9a-f]+)', log)
    assert [row[0] for row in events] == ['TSD', 'TRAP', 'EXCEPTION', 'VM', 'EXCEPTION', 'VM', 'TRAP']
    assert [int(row[1]) for row in events] == list(range(1, 8))
    assert (int(events[0][-1], 16) == int(events[1][-2], 16) != 0)
    assert [int(events[i][3]) for i in (1, 3, 5, 6)] == [294, 0, 0, -10]
    for i in (2, 4):
        assert events[i][2:5] == ('0x82000007', '0', events[i][7])
    anchor = int(events[1][4], 16) - 0x655f8
    offsets = [int(row[4], 16) - anchor for row in events]
    assert offsets == [0x65d64, 0x655f8, 0x339c4, 0x339c4, 0x35c8c, 0x35c8c, 0x11990]
    assert int(events[-1][5], 16) - anchor == 0x7f2c
    assert 'SMEL0120 CDC polls=4001 entered=3 last_enter=294 returned=3 last_return=294' in log
    assert 'SMEL0120 CACHE_SIG_BEGIN' not in log and 'SMEL0120 MAP' not in log
    donor = runpy.run_path(str(HERE / 'audit_r115_files.py'))
    dyld = dict(donor['read_executables']())['/usr/lib/dyld']
    dyld_sha = read(OLD / 'host-result.json')['donor']['sha256']
    assert B['sha'](dyld) == dyld_sha
    words = {0x11988: 0x92800130, 0x1198c: 0xd4001001, 0x11990: 0xd65f03c0, 0x7f28: 0x94002698}
    assert all(struct.unpack_from('<I', dyld, address)[0] == word for address, word in words.items())
    return dict(source=str(file.relative_to(ROOT)), sha256=digest, bytes=len(raw),
                dyld_sha256=dyld_sha, dyld_base=hex(anchor), dyld_pc_offsets=list(map(hex, offsets)),
                allocation_trap=-10, allocation_return_seen=False)


def reference_parity():
    path = Path('/home/ye3912')
    paths = [path / 'unixnu-out-ios16/gf-kebab-20H392-reference',
             path / 'unixnu-out-beta/instantnoodlep/ipados-17.7.11-21H461/instantnoodlep/tree/.cache/xnu-work']
    bindings = read(E / 'build/mach-allocate-source.json')
    names = ['osfmk/ipc/mach_kernelrpc.c', 'osfmk/arm64/bsd_arm64.c']
    hashes = {name: bindings[name]['original_sha256'] for name in names}
    assert all(B['sha']((tree / name).read_bytes()) == hashes[name] for tree in paths for name in names)
    return hashes


def main():
    previous = read(OLD / 'r121-delivery.json')
    receipt = read(E / 'r122-delivery.json')
    binding = read(E / 'r122-software-binding.json')
    assert receipt['software_binding_sha256'] == B['sha'](P['P96']['canonical'](binding))
    assert receipt['source_sha256'] == B['sha']((HERE / 'package_r122.py').read_bytes())
    assert receipt['boot_args'] == previous['boot_args'].replace('build-tag=r121', 'build-tag=r122')
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    log = device_evidence()
    references = reference_parity()
    marker = b'SMALLOC122 %s seq='
    links = {}
    with tempfile.TemporaryDirectory(prefix='r122-verify-') as temp:
        work = Path(temp)
        parts, files = BASE['image_files'](receipt, work, 'r122.fat')
        old_parts, old_files = BASE['image_files'](previous, work, 'r121.fat')
        assert all(parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert set(files) == set(old_files)
        assert all(files[P[key]] == old_files[P[key]] for key in ('CACHE', 'OWNER'))
        kernel, old_kernel = files[P['KERNEL']], old_files[P['KERNEL']]
        assert marker in kernel and marker not in old_kernel
        assert b'SMEL0121 %s seq=' in kernel and b'SMEL0120 MAP' in kernel
        assert B['sha'](kernel) == receipt['kernel_sha256'] and receipt['apple_executables_unchanged'] == 14
        native = work / 'native'
        V['native_file'](receipt, native)
        native_data = native.read_bytes()
        for caller, targets in {
            '_mach_syscall': ('_in2020_alloc_begin', '_in2020_alloc_note', '_in2020_alloc_resume'),
            '_vm_map_enter': ('_in2020_alloc_note',),
            '_in2020_dyld_cdc_worker': ('_in2020_el0_report', '_in2020_alloc_report'),
        }.items():
            calls = V['branch_sites'](native, caller)
            for target in targets:
                sites = calls[target]
                assert all(BASE['at'](kernel, site, 4) == BASE['at'](native_data, site, 4) for site in sites)
                links[f'{caller}:{target}'] = list(map(hex, sites))
        rpc = V['branch_sites'](native, '__kernelrpc_mach_vm_allocate_trap')
        for logical_name in ('_port_name_to_current_task_noref', '_mach_vm_allocate_external'):
            target, = [name for name in rpc if name.split('$')[0] == logical_name]
            site, = rpc[target]
            assert BASE['at'](kernel, site, 4) == BASE['at'](native_data, site, 4)
            links[f'allocation_rpc:{target}'] = [hex(site)]
    result = dict(passed=True, image_sha256=receipt['sha256'], kernel_sha256=receipt['kernel_sha256'],
                  reference_dispatch_and_rpc_match=references, r121_device=log, linked_sites=links,
                  r121_negative_control=True, original_boot_and_policy_assets_match=True, hardware_tested=False)
    P['P']['write_json'](E / 'host-result.json', result)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
