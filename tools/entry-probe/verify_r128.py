"""Verify the reachable state service and the unchanged r127 storage inputs."""
from pathlib import Path
import json
import runpy
import tempfile

HERE = Path(__file__).resolve().parent
R126 = runpy.run_path(str(HERE / 'verify_r126.py'))
P, B, BASE, ROOT, V, read = (R126[key] for key in ('P', 'B', 'BASE', 'ROOT', 'V', 'read'))
E = ROOT / 'evidence/r128-keystore-state'


def main():
    previous = read(ROOT / 'evidence/r127-native-data/r127-delivery.json')
    delivered = read(E / 'r128-delivery.json')
    binding = read(E / 'r128-software-binding.json')
    source = read(E / 'build/keystore-source.json')
    assert delivered['software_binding_sha256'] == B['sha'](P['P96']['canonical'](binding))
    assert source['host_boundary_passed'] and source['state_selectors'] == [0, 7, 14, 17, 35]
    assert not source['mutating_selectors_supported']
    assert (E / 'build/keystore-closed-boundary.txt').read_text().rstrip().endswith('rc=0')
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    assert delivered['boot_args'] == previous['boot_args'].replace('build-tag=r127', 'build-tag=r128') + ' offline-key-events=1'
    assert delivered['data_transport'] == previous['data_transport']
    with tempfile.TemporaryDirectory(prefix='r128-readback-') as tmp:
        work = Path(tmp)
        parts, files = BASE['image_files'](delivered, work, 'r128.fat')
        before, original = BASE['image_files'](previous, work, 'r127.fat')
        assert all(parts[k] == before[k] for k in ('blob', 'shim', 'fd', 'dtb'))
        assert files[P['OWNER']] == original[P['OWNER']] and files[P['CACHE']] == original[P['CACHE']]
        kernel = files[P['KERNEL']]
        assert delivered['apple_executables_unchanged'] == 14
        for marker in (b'SMKEY128 PRE_EXEC', b'SMKEY128 PUBLISHED', b'SMKEY128 CALL'):
            assert marker in kernel and marker not in original[P['KERNEL']]
        for marker in (b'SMDATA127 RESULT', b'SMBOOT126 CACHE_EXEC'):
            assert marker in kernel and marker in original[P['KERNEL']]
        native = work / 'native'
        V['native_file'](delivered, native)
        init = V['branch_sites'](native, '_load_init_program')
        select, = init['_in2020_ramdata_select']
        publish, = init['_in2020_keystore_start']
        assert select < publish
        assert all(BASE['at'](native.read_bytes(), call, 4) == BASE['at'](kernel, call, 4)
                   for call in (select, publish))
    result = dict(passed=True, image_sha256=delivered['sha256'], kernel_sha256=delivered['kernel_sha256'],
                  data_sha256=delivered['data_transport']['data_sha256'],
                  data_select_site=hex(select), keystore_publish_site=hex(publish),
                  host_closed_boundary=True, hardware_tested=False)
    P['P']['write_json'](E / 'host-result.json', result)
    print(json.dumps(result))


if __name__ == '__main__':
    main()
