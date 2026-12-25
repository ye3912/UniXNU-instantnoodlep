"""Read back final r112 identities, unchanged Apple code and new symbols."""
from pathlib import Path
import gzip
import json
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE / 'build_r37.py'))
PORT = runpy.run_path(str(HERE / 'package_r96.py'))
READ_IMAGE = runpy.run_path(str(HERE / 'package_r94.py'))['read_image']
R = B['ROOT']
E = R / 'evidence/r112-userdata-mount'


def read_json(path):
    return json.loads(path.read_bytes() if path.exists() else
                      gzip.decompress(path.with_suffix(path.suffix + '.gz').read_bytes()))


def image_files(receipt, work, filename):
    raw = READ_IMAGE(Path(receipt['image']))
    assert B['sha'](raw) == receipt['sha256'] and len(raw) == receipt['bytes'] == 93888512
    parts = B['split'](raw)
    path = work / filename
    path.write_bytes(parts['fat'])
    return parts, B['fat_files'](path)


def at(data, va, size):
    for _, base, _, offset, length, *_ in B['segments'](data):
        if base <= va and va - base + size <= length:
            return data[offset + va - base:offset + va - base + size]
    raise ValueError('Unmapped executable extent')


def root_identity(nodes):
    match = bytes.fromhex(nodes['/chosen']['root-matching']['hex'])
    assert match.count(b'DADD93F8-DBBF-4B17-A1DF-0F11E64172F7') == 1
    assert b'04769D26-2CA0-4825-B443-E2E5F88300F2' not in match


def main():
    receipt = json.loads((E / 'r112-delivery.json').read_bytes())
    previous = json.loads((R / 'evidence/r111-appos-mount/r111-delivery.json').read_bytes())
    binding = json.loads((E / 'r112-software-binding.json').read_bytes())
    plan = read_json(E / 'build/prelink.json')
    base = json.loads((E / 'build/delivery.json').read_bytes())
    source = json.loads((E / 'build/ufs-source.json').read_bytes())
    oldplan = json.loads(gzip.decompress((R / 'evidence/r111-appos-mount/build/prelink.json.gz').read_bytes()))
    with tempfile.TemporaryDirectory(prefix='r112-readback-') as temp:
        work = Path(temp)
        parts, files = image_files(receipt, work, 'final.fat')
        oldparts, oldfiles = image_files(previous, work, 'old.fat')
        assert all(parts[key] == oldparts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        PORT['validate_binding'](binding, files, parts, receipt['boot_args'])
        assert receipt['software_binding_sha256'] == B['sha'](PORT['canonical'](binding))
        nodes = PORT['READ_NODES'](files[PORT['ADT']])
        bad = json.loads(json.dumps(nodes))
        item = bad['/chosen']['root-matching']
        item['hex'] = bytes.fromhex(item['hex']).replace(b'DADD93F8-DBBF-4B17-A1DF-0F11E64172F7',
                                                       b'04769D26-2CA0-4825-B443-E2E5F88300F2').hex()
        try:
            root_identity(bad)
        except AssertionError:
            pass
        else:
            raise AssertionError('Old root UUID was accepted')
        root_identity(nodes)
        kernel = files[PORT['KERNEL']]
        assert B['sha'](kernel) == receipt['kernel_sha256'] == base['kernel_sha256']
        assert B['sha'](files[PORT['ADT']]) == receipt['adt_sha256'] == binding['final_adt_sha256']
        assert receipt['sha256'] == binding['final_image_sha256']
        assert plan['candidate_sha256'] == receipt['source_prelink_archive']['sha256']
        assert plan['native_sha256'] == receipt['native_sha256']
        assert plan['original_sha256'] == '2ec297bac95bcba01046fd0148e97e7e5885c05a6c18827f39f534ba375c1221'
        assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
        assert 'in2020-userdata-probe=1' in receipt['boot_args'] and 'in2020-appos-probe=0' in receipt['boot_args']
        assert 'armcpu-skip-gic' not in receipt['boot_args']
        unchanged = []
        for extent in plan['extents']:
            if extent['segment'] != '__TEXT_EXEC': continue
            old = next(row for row in oldplan['extents']
                       if row['module'] == extent['module'] and row['segment'] == extent['segment'])
            current = at(kernel, extent['va'], extent['size'])
            reference = at(oldfiles[PORT['KERNEL']], old['va'], old['size'])
            assert current == reference, extent['module']
            unchanged.append(dict(module=extent['module'], bytes=len(current), sha256=B['sha'](current)))
        assert len(unchanged) >= 10
        native_record = receipt['native_archive']
        native = subprocess.check_output(['git', '--git-dir=' + native_record['git_dir'],
                                          'cat-file', 'blob', native_record['blob']])
        assert B['sha'](native) == native_record['sha256']
        path = work / 'native'
        path.write_bytes(native)
        output = subprocess.check_output(['llvm-nm', '-n', str(path)], env=B['ENV'], text=True)
        symbols = {v[2]: int(v[0], 16) for line in output.splitlines() if len(v := line.split()) == 3}
        names = ['_in2020_userdata_select', '_in2020_userdata_mount_stage',
                 '_in2020_userdata_mount_errno', '_in2020_userdata_files_verified', '_in2020_userdata_publish_stage']
        assert all(name in symbols for name in names)
        assert all(symbols[name] == address for name, address in source['bindings'].items())
    result = dict(passed=True, image_sha256=receipt['sha256'], kernel_sha256=receipt['kernel_sha256'],
                  adt_sha256=receipt['adt_sha256'], root_uuid='DADD93F8-DBBF-4B17-A1DF-0F11E64172F7',
                  old_root_negative_rejected=True, unchanged_boot_chain=True, unchanged_apple_executables=unchanged,
                  storage_bindings=len(source['bindings']), symbols={name: hex(symbols[name]) for name in names},
                  source_sha256={name: B['sha']((HERE / name).read_bytes()) for name in
                      ['compile_r112.py', 'package_r112.py', 'IN2020UserdataMount.h', 'IN2020UserdataWindows.h', 'verify_r112.py']},
                  host_window_tests=json.loads((E / 'host-window-result.json').read_bytes()),
                  parsekernel_reused_for_identical_final_kernel=True, hardware_tested=False,
                  verified_root_policy_linked=False, root_execution_enabled=False)
    with (E / 'host-result.json').open('x') as file:
        json.dump(result, file, indent=2); file.write('\n')
    print(json.dumps({key: value for key, value in result.items() if key not in ('source_sha256', 'unchanged_apple_executables')}, indent=2))


if __name__ == '__main__':
    main()
