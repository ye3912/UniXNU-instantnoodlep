"""Declare EffaceableStorage absent on the volatile IN2020 provisioning image."""
import copy
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE / 'package_r117.py'))
B, BASE, PORT, READ = (P[key] for key in ('B', 'BASE', 'PORT', 'READ'))
KERNEL, ADT, CONFIG, CACHE, OWNER = (P[key] for key in ('KERNEL', 'ADT', 'CONFIG', 'CACHE', 'OWNER'))
ADD_PROPERTY = runpy.run_path(str(HERE / 'package_r94.py'))['add_property']
PREVIOUS = P['ROOT'] / 'evidence/r130-data-slots'
EVIDENCE = PREVIOUS.parent / 'r131-apfs-defaults'
OUT = Path('/mnt/d/ChatGPT/ios-builds/2026-11-21/r131-apfs-defaults')
PROPERTY = 'no-effaceable-storage'
VALUE = bytes.fromhex('01000000')
read = BASE['read_json']


def validate_tree(before, after, manifest):
    old, new = READ(before), READ(after)
    BASE['root_identity'](new)
    values = lambda nodes: {path: {key: prop['hex'] for key, prop in props.items()}
                            for path, props in nodes.items()}
    expected = values(old)
    assert set(expected['/defaults']) == {'name'}
    expected['/defaults'][PROPERTY] = VALUE.hex()
    expected['/chosen']['boot-manifest-hash'] = manifest.hex()
    assert values(new) == expected


def main():
    assert not OUT.exists() and not EVIDENCE.exists()
    parent = read(PREVIOUS / 'r130-delivery.json')
    parent_host = read(PREVIOUS / 'host-result.json')
    parent_binding = read(PREVIOUS / 'r130-software-binding.json')
    canonical = PORT['canonical']
    assert parent_host['passed'] and parent_host['image_sha256'] == parent['sha256']
    assert B['sha'](canonical(parent_binding)) == parent['software_binding_sha256']
    args = parent['boot_args']
    assert args.count('build-tag=r130') == 1 and 'in2020-protected-data=1' in args.split()
    assert not any('persist=' in arg for arg in args.split())
    next_args = args.replace('build-tag=r130', 'build-tag=r131')
    binding = copy.deepcopy(parent_binding)
    binding['inputs'].update(boot_args=next_args, adt_defaults={PROPERTY: VALUE.hex()})
    from_manifest = hashlib.sha384(canonical(parent_binding['inputs'])).digest()
    to_manifest = hashlib.sha384(canonical(binding['inputs'])).digest()
    with tempfile.TemporaryDirectory(prefix='r131-pack-', dir='/dev/shm') as directory:
        work = Path(directory)
        parts, before = BASE['image_files'](parent, work, 'payload.fat')
        assert set(before) == {KERNEL, ADT, CONFIG, CACHE, OWNER}
        assert B['sha'](before[KERNEL]) == parent['kernel_sha256']
        assert B['sha'](before[OWNER]) == parent['data_transport']['encoded_sha256']
        assert B['sha'](before[CACHE]) == parent['static_trust_cache_sha256']
        original_tree = before[ADT]
        tree = ADD_PROPERTY(original_tree, VALUE, READ, PROPERTY, '/defaults')
        digest_offset = READ(tree)['/chosen']['boot-manifest-hash']['value_offset']
        assert tree[digest_offset:digest_offset + len(from_manifest)] == from_manifest
        tree = tree[:digest_offset] + to_manifest + tree[digest_offset + len(from_manifest):]
        # A repack that only changes the manifest and omits the property must fail.
        offset = READ(original_tree)['/chosen']['boot-manifest-hash']['value_offset']
        missing = original_tree[:offset] + to_manifest + original_tree[offset + len(from_manifest):]
        try:
            validate_tree(original_tree, missing, to_manifest)
        except AssertionError:
            pass
        else:
            raise ValueError('The host check accepted an ADT without the new platform default')
        validate_tree(original_tree, tree, to_manifest)
        assert before[CONFIG].count(args.encode()) == 1
        changed = {ADT: tree, CONFIG: before[CONFIG].replace(args.encode(), next_args.encode())}
        fat = work / 'payload.fat'
        for key, data in changed.items():
            member = work / 'member'
            member.write_bytes(data)
            subprocess.run(['mcopy', '-o', '-i', fat, member, key], check=True, env=B['ENV'])
        fd, dtb = work / 'uefi.fd', work / 'boot.dtb'
        fd.write_bytes(parts['fd'])
        dtb.write_bytes(parts['dtb'])
        image = OUT / f'boot-instantnoodlep-ios16-p2-{OUT.name}.img'
        candidate = work / image.name
        pack = subprocess.run(
            [B['CORE'] / 'unixnu', 'bootimg', '-D', B['DEVICE'], '--uefi', B['UEFI'],
             '--out', work / 'driver-out', '--fd', fd, '--dtb', dtb, '--ramdisk', fat,
             '--unique-chip-id', '0000000000000001', '-o', candidate],
            cwd=B['CORE'], env=B['ENV'], capture_output=True, text=True, check=True)
        data = candidate.read_bytes()
        packed = B['split'](data)
        assert len(data) == parent['bytes']
        assert all(packed[key] == parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        fat.write_bytes(packed['fat'])
        members = B['fat_files'](fat)
        assert members == {**before, **changed}
        validate_tree(original_tree, members[ADT], to_manifest)
    binding.update(final_image_sha256=B['sha'](data), final_adt_sha256=B['sha'](tree))
    receipt = copy.deepcopy(parent)
    receipt.pop('template_image_sha256', None)
    receipt.update(image=str(image), sha256=B['sha'](data), adt_sha256=B['sha'](tree),
                   boot_args=next_args, parent_image_sha256=parent['sha256'],
                   parent_kernel_sha256=parent['kernel_sha256'], changed_fat_files=list(changed),
                   unchanged_fat_hashes={key: B['sha'](before[key]) for key in (KERNEL, CACHE, OWNER)},
                   adt_defaults={PROPERTY: VALUE.hex()}, adt_missing_control_rejected=True,
                   software_binding_sha256=B['sha'](canonical(binding)),
                   source_sha256=B['sha'](Path(__file__).read_bytes()))
    OUT.mkdir(parents=True)
    EVIDENCE.mkdir()
    with image.open('xb') as output:
        output.write(data)
    assert image.read_bytes() == data
    write = P['write_json']
    write(EVIDENCE / 'r131-delivery.json', receipt)
    write(EVIDENCE / 'r131-software-binding.json', binding)
    write(OUT / 'diagnostic-manifest.json', receipt)
    (EVIDENCE / 'bootimg.txt').write_text(pack.stdout + pack.stderr + '\nrc=0\n')
    print(receipt['sha256'], image)


if __name__ == '__main__':
    main()
