"""Use the new native kernel with the r117 trust cache, root policy and boot chain."""
import copy
import hashlib
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE / 'package_r117.py'))
B, BASE, P96, READ = (P[key] for key in ('B', 'BASE', 'PORT', 'READ'))
ROOT = P['ROOT']
E = ROOT / 'evidence/r118-systemos'
PARENT = ROOT / 'evidence/r117-static-trust-cache'
OUT = Path('/mnt/d/ChatGPT/ios-builds/2026-11-19/r118-systemos')
KERNEL, ADT, CONFIG, CACHE, OWNER = (P[key] for key in ('KERNEL', 'ADT', 'CONFIG', 'CACHE', 'OWNER'))
read = BASE['read_json']


def build_template():
    path = HERE / 'package_r93.py'
    recipe = path.read_text()
    recipe = recipe.replace('evidence/r111-appos-mount/build', 'evidence/r118-systemos/build')
    recipe = recipe.replace('r111-appos-template', 'r118-systemos-template').replace('r111base', 'r118base')
    sys.argv.append('--appos-mount-probe')
    exec(compile(recipe, str(path), 'exec'), {'__file__': str(path)})


def main():
    assert not OUT.exists() and not (E / 'r118-delivery.json').exists()
    if not (E / 'build/delivery.json').exists():
        build_template()
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    parent = read(PARENT / 'r117-delivery.json')
    parent_binding = read(PARENT / 'r117-software-binding.json')
    template = read(E / 'build/delivery.json')
    assert parent['software_binding_sha256'] == B['sha'](P96['canonical'](parent_binding))
    binding = copy.deepcopy(parent_binding)
    old_args = parent['boot_args']
    assert old_args.count('build-tag=r117') == 1
    args = old_args.replace('build-tag=r117', 'build-tag=r118')
    binding['inputs'].update(kernel_sha256=template['kernel_sha256'], boot_args=args)
    with tempfile.TemporaryDirectory(prefix='r118-pack-', dir='/dev/shm') as directory:
        work = Path(directory)
        parts, files = BASE['image_files'](parent, work, 'payload.fat')
        new_parts, new_files = BASE['image_files'](template, work, 'template.fat')
        assert all(parts[key] == new_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert set(files) == {KERNEL, ADT, CONFIG, CACHE, OWNER}
        assert B['sha'](files[CACHE]) == binding['inputs']['static_trust_cache_sha256'] == P['TRUST_SHA256']
        assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']
        assert B['sha'](new_files[KERNEL]) == template['kernel_sha256']
        assert all(x in new_files[KERNEL] for x in (b'SMSYS118 BIND', b'SMSYS118 CACHE', b'SMEXEC116 RESULT'))
        old_plan = read(ROOT / 'evidence/r116-trust-cache/build/prelink.json')
        plan = read(E / 'build/prelink.json')
        count = 0
        for entry in plan['extents']:
            if entry['segment'] != '__TEXT_EXEC':
                continue
            old_entry, = [row for row in old_plan['extents'] if row['module'] == entry['module'] and row['segment'] == '__TEXT_EXEC']
            assert BASE['at'](new_files[KERNEL], entry['va'], entry['size']) == BASE['at'](files[KERNEL], old_entry['va'], old_entry['size'])
            count += 1
        assert count == 14
        old_hash = hashlib.sha384(P96['canonical'](parent_binding['inputs'])).digest()
        new_hash = hashlib.sha384(P96['canonical'](binding['inputs'])).digest()
        tree = files[ADT]
        pos = READ(tree)['/chosen']['boot-manifest-hash']['value_offset']
        assert tree[pos:pos + len(old_hash)] == old_hash
        tree = tree[:pos] + new_hash + tree[pos + len(new_hash):]
        assert files[CONFIG].count(old_args.encode()) == 1
        updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode())}
        fat = work / 'payload.fat'
        for key, data in updated.items():
            member = work / 'member'
            member.write_bytes(data)
            subprocess.run(['mcopy', '-o', '-i', fat, member, key], env=B['ENV'], check=True)
        fd, dtb = work / 'uefi.fd', work / 'boot.dtb'
        fd.write_bytes(parts['fd'])
        dtb.write_bytes(parts['dtb'])
        image = OUT / ('boot-instantnoodlep-ios16-p2-' + OUT.name + '.img')
        candidate = work / image.name
        command = [B['CORE'] / 'unixnu', 'bootimg', '-D', B['DEVICE'], '--uefi', B['UEFI'],
                   '--out', work / 'driver-out', '--fd', fd, '--dtb', dtb, '--ramdisk', fat,
                   '--unique-chip-id', '0000000000000001', '-o', candidate]
        run = subprocess.run(command, cwd=B['CORE'], env=B['ENV'], capture_output=True, text=True)
        assert run.returncode == 0, run.stderr
        data = candidate.read_bytes()
        packed = B['split'](data)
        assert len(data) == parent['bytes'] and all(packed[key] == parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        fat.write_bytes(packed['fat'])
        actual = B['fat_files'](fat)
        assert actual == {**files, **updated}
        nodes = READ(actual[ADT])
        BASE['root_identity'](nodes)
        assert all(nodes['/chosen/memory-map'][name]['hex'] == '00' * 16 for name in ('RAMDisk', 'TrustCache'))
        binding.update(final_image_sha256=B['sha'](data), final_adt_sha256=B['sha'](tree))
        receipt = copy.deepcopy(template)
        receipt.update(image=str(image), bytes=len(data), sha256=B['sha'](data), adt_sha256=B['sha'](tree),
                       boot_args=args, parent_image_sha256=parent['sha256'], parent_kernel_sha256=parent['kernel_sha256'],
                       template_image_sha256=template['sha256'], changed_fat_files=list(updated),
                       unchanged_fat_hashes={key: B['sha'](files[key]) for key in (CACHE, OWNER)},
                       static_trust_cache_sha256=P['TRUST_SHA256'], fat_readback_verified=True,
                       software_binding_sha256=B['sha'](P96['canonical'](binding)), apple_executables_unchanged=count,
                       source_sha256=B['sha'](Path(__file__).read_bytes()))
        OUT.mkdir()
        with image.open('xb') as file:
            file.write(data)
        assert image.read_bytes() == data
        write = P['write_json']
        write(E / 'r118-delivery.json', receipt)
        write(E / 'r118-software-binding.json', binding)
        write(OUT / 'diagnostic-manifest.json', receipt)
        (E / 'bootimg.txt').write_text(run.stdout + run.stderr + '\nrc=0\n')
        print(receipt['sha256'], image)


if __name__ == '__main__':
    main()
