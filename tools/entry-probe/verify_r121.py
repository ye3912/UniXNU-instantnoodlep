"""Bind the r120 hardware observation, donor dyld and r121 delivery."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE / 'package_r118.py'))
B, BASE, ROOT = P['B'], P['BASE'], P['ROOT']
V = runpy.run_path(str(HERE / 'verify_r116.py'))
read = BASE['read_json']
E = ROOT / 'evidence/r121-dyld-el0'
OLD = ROOT / 'evidence/r120-dyld-discovery'


def previous_device():
    path = OLD / 'device/unixnu-serial-20261120-101623-133460.log'
    data = path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    assert sha == '7a1fbe5475d2053c3b9b9553d07269eb9d0eb6ec91fdce14047e20d1b80e49b2'
    log = data.decode()
    calls = [(int(seq), int(code), int(error)) for seq, code, error in
             re.findall(r'SMEL0120 RETURN seq=(\d+) call=(\d+) errno=(\d+)', log)]
    assert calls == [(1, 74, 0), (2, 372, 0), (3, 294, 12)]
    heartbeats = re.findall(r'SMEL0120 CDC polls=(\d+) entered=(\d+) last_enter=(\d+) returned=(\d+) last_return=(\d+)', log)
    assert len(heartbeats) == 44 and heartbeats[0] == ('1', '0', '0', '0', '0')
    assert all([int(x) for x in row] == [i * 500 + 1, 3, 294, 3, 294]
               for i, row in enumerate(heartbeats[1:], start=1))
    assert 'SMSYS118 CACHE headers=43 required=43 errno=0' in log
    assert 'SMEXEC116 RESULT errno=0 syscall_errno=0 signature_checked=1 exec_done=1' in log
    assert 'SMEL0120 CACHE_SIG_BEGIN' not in log and 'SMEL0120 MAP' not in log
    return dict(source=str(path.relative_to(ROOT)), sha256=sha, bytes=len(data),
                calls=calls, final_heartbeat_polls=int(heartbeats[-1][0]))


def donor_sites():
    donor = runpy.run_path(str(HERE / 'audit_r115_files.py'))
    data = dict(donor['read_executables']())['/usr/lib/dyld']
    sha = hashlib.sha256(data).hexdigest()
    assert sha == read(OLD / 'donor-dyld-ignition.json')['executable_sha256']
    assert data[40:56].rstrip(b'\0') == b'__TEXT' and struct.unpack_from('<Q8xQ', data, 56) == (0, 0)
    sites = {
        'thread_selfid_to_tsd': (0x6481c, 0x1400054f),
        'set_tsd_svc': (0x65d60, 0xd4001001),
        'region_check_svc': (0x655f4, 0xd4001001),
        'region_check_success_branch': (0x655f8, 0x540000e3),
        'call_cerror_nocancel': (0x65604, 0x97fe8a27),
        'read_tpidrro': (0x7ea8, 0xd53bd068),
        'load_errno_slot': (0x7eac, 0xf9400508),
        'tail_call_system_cache_map': (0x113c0, 0x1400a22f),
        'cache_map_stack_probe': (0x39ca8, 0xd63f0200),
    }
    assert all(struct.unpack_from('<I', data, offset)[0] == word for offset, word in sites.values())
    return dict(sha256=sha, return_pc_offset='0x655f8',
                instructions={key: [hex(offset), hex(word)] for key, (offset, word) in sites.items()})


def main():
    previous = read(OLD / 'r120-delivery.json')
    receipt = read(E / 'r121-delivery.json')
    binding = read(E / 'r121-software-binding.json')
    assert receipt['software_binding_sha256'] == B['sha'](P['P96']['canonical'](binding))
    assert receipt['boot_args'] == previous['boot_args'].replace('build-tag=r120', 'build-tag=r121')
    assert receipt['source_sha256'] == B['sha']((HERE / 'package_r121.py').read_bytes())
    actual_source = read(E / 'build/dyld-exception-source.json')
    assert actual_source['header_sha256'] == B['sha']((HERE / 'IN2020DyldExceptions.h').read_bytes())
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    parent_device = previous_device()
    donor = donor_sites()
    marker = b'SMEL0121 %s seq='
    with tempfile.TemporaryDirectory(prefix='r121-verify-') as temp:
        work = Path(temp)
        parts, files = BASE['image_files'](receipt, work, 'r121.fat')
        old_parts, old_files = BASE['image_files'](previous, work, 'r120.fat')
        assert all(parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert set(files) == set(old_files)
        assert all(files[P[key]] == old_files[P[key]] for key in ('CACHE', 'OWNER'))
        final, old = files[P['KERNEL']], old_files[P['KERNEL']]
        assert marker not in old and marker in final
        assert all(mark in final for mark in (b'SMEL0120 CACHE_SIG_BEGIN', b'SMEL0120 MAP', b'SMEL0121 EVENTS'))
        assert B['sha'](final) == receipt['kernel_sha256']
        native = work / 'native'
        V['native_file'](receipt, native)
        native_data = native.read_bytes()
        symbols = {}
        hooks = {'_in2020_dyld_cdc_worker': '_in2020_el0_report',
                 '_sleh_synchronous': '_pid_from_task', '_handle_user_abort': '_pid_from_task',
                 '_sleh_irq': '_in2020_el0_irq', '_sleh_fiq': '_in2020_el0_irq',
                 '_in2020_el0_irq': '_pid_from_task'}
        for name, target in hooks.items():
            sites = V['branch_sites'](native, name)[target]
            assert all(BASE['at'](final, address, 4) == BASE['at'](native_data, address, 4) for address in sites)
            symbols[name] = [hex(address) for address in sites]
    result = dict(passed=True, image_sha256=receipt['sha256'], kernel_sha256=receipt['kernel_sha256'],
                  donor=donor, r120_device=parent_device, linked_hook_sites=symbols,
                  r120_negative_control=True, inherited_assets_match=True, hardware_tested=False)
    P['P']['write_json'](E / 'host-result.json', result)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
