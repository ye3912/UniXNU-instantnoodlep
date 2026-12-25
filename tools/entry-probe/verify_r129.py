"""Qualify the reachable protected Data provisioning path in the packaged image."""
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
R128 = runpy.run_path(str(HERE / 'verify_r128.py'))
P, B, BASE, ROOT, V, read = (R128[key] for key in ('P', 'B', 'BASE', 'ROOT', 'V', 'read'))
E = ROOT / 'evidence/r129-protected-data'


def main():
    earlier = read(ROOT / 'evidence/r128-keystore-state/r128-delivery.json')
    final = read(E / 'r129-delivery.json')
    binding = read(E / 'r129-software-binding.json')
    source = read(E / 'build/protected-data-source.json')
    assert not source['persistent'] and source['seed_signed_owner_preserved']
    assert final['software_binding_sha256'] == B['sha'](P['P96']['canonical'](binding))
    assert final['data_transport'] == earlier['data_transport']
    assert final['boot_args'] == earlier['boot_args'].replace('build-tag=r128', 'build-tag=r129').replace(
        'offline-key-events=1', 'in2020-protected-data=1')
    assert 'data-persist' not in final['boot_args']
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    host = read(ROOT / 'evidence/r129-systembag-host/host-result.json')
    assert all(row['in_r128_trust_cache'] for row in host['donor'])
    with tempfile.TemporaryDirectory(prefix='r129-readback-') as tmp:
        work = Path(tmp)
        parent_parts, parent = BASE['image_files'](earlier, work, 'r128.fat')
        parts, image = BASE['image_files'](final, work, 'r129.fat')
        for key in ('blob', 'shim', 'fd', 'dtb'):
            assert parts[key] == parent_parts[key]
        assert final['apple_executables_unchanged'] == 14
        for key in (P['OWNER'], P['CACHE']):
            assert image[key] == parent[key]
        kernel = image[P['KERNEL']]
        assert b'SMKEY128 PUBLISHED' not in kernel
        for marker in (
            b'SMPROT129 BACKEND', b'SMPROT129 FORMAT_TARGET', b'SMPROT129 FORMAT_EXIT',
            b'SMPROT129 BIND', b'SMPROT129 CLASS_D', b'SMPROT129 RESULT',
        ):
            assert marker in kernel and marker not in parent[P['KERNEL']]
        native = work / 'native'
        V['native_file'](final, native)
        raw = native.read_bytes()
        symbols = subprocess.check_output(['llvm-nm', '-Uj', native], env=B['ENV'], text=True)
        cpx_entry, = [name for name in symbols.splitlines()
                      if name.startswith('__ZN18IN2020DataRamBlock16doAsyncReadWriteE')]
        transfer, = [name for name in symbols.splitlines() if name.startswith('__ZL27in2020_ramdata_cpx_transfer')]
        required = {
            '_load_init_program': ('_in2020_ramdata_format_target', '_in2020_protected_data_start', '_execve'),
            '_in2020_protected_data_start': ('_read_random', '_kebab_device_classbag_create',
                                            '_kebab_device_classbag_open', '_kebab_aks_services_start'),
            '_exit': ('_in2020_formatter_exit',),
            '_in2020_formatter_exit': ('_in2020_format_mount_result',),
            '_in2020_format_mount_result': ('_in2020_ramdata_new_volume', '_mount', '_in2020_format_test_file'),
            cpx_entry: ('_kebab_vek_cpx_handle_open', transfer),
        }
        sites = {}
        for caller, callees in required.items():
            calls = V['branch_sites'](native, caller)
            for callee in callees:
                site, = calls[callee]
                assert BASE['at'](kernel, site, 4) == BASE['at'](raw, site, 4)
                sites[callee] = hex(site)
        for caller, callee in ((transfer, '_kebab_xts128_crypt'), ('_in2020_format_test_file', '_vn_rdwr')):
            read_and_write = V['branch_sites'](native, caller)[callee]
            assert len(read_and_write) == 2
            assert all(BASE['at'](kernel, site, 4) == BASE['at'](raw, site, 4) for site in read_and_write)
            sites[callee] = [hex(site) for site in read_and_write]
    receipt = dict(passed=True, image_sha256=final['sha256'], kernel_sha256=final['kernel_sha256'],
                   data_sha256=final['data_transport']['data_sha256'], native_call_sites=sites,
                   hardware_tested=False)
    P['P']['write_json'](E / 'host-result.json', receipt)
    print(json.dumps(receipt))


if __name__ == '__main__':
    main()
