"""Add the pinned Apple 20H392 static trust cache to the r116 boot image."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
BASE = runpy.run_path(str(HERE / 'verify_r112.py'))
B, ROOT, PORT, READ = BASE['B'], BASE['R'], BASE['PORT'], BASE['PORT']['READ_NODES']
E = ROOT / 'evidence/r117-static-trust-cache'
PREVIOUS = ROOT / 'evidence/r116-trust-cache'
OUT = Path('/mnt/d/ChatGPT/ios-builds/2026-11-19/r117-static-trust-cache')
KERNEL = PORT['KERNEL']
ADT, CONFIG, CACHE = KERNEL + '.adt', PORT['CONFIG'], KERNEL + '.trustcache'
OWNER = '::/EFI/UniXNU/Payloads/OwnerRoot.bin'
MAP = '/chosen/memory-map'
TRUST_SHA256 = '367e051548f9f0407fa9fe9d40007fa4e7c5ff27c45f5a7a30cedf344e24d98e'


def write_json(path, data):
    with path.open('x') as out:
        json.dump(data, out, indent=2)
        out.write('\n')


def main():
    assert not OUT.exists() and not E.exists()
    donor, trust = runpy.run_path(str(HERE / 'trust_r117.py'))['donor_bundle']()
    assert B['sha'](donor) == trust['bundle_sha256'] == TRUST_SHA256
    parent = BASE['read_json'](PREVIOUS / 'r116-delivery.json')
    old_binding = BASE['read_json'](PREVIOUS / 'r116-software-binding.json')
    binding = copy.deepcopy(old_binding)
    old_args = parent['boot_args']
    assert old_args.count('build-tag=r116') == 1
    boot_args = old_args.replace('build-tag=r116', 'build-tag=r117')
    fields = binding['inputs']
    fields.update(boot_args=boot_args, static_trust_cache_sha256=TRUST_SHA256)
    with tempfile.TemporaryDirectory(prefix='r117-package-', dir='/dev/shm') as tmp:
        work = Path(tmp)
        parts, files = BASE['image_files'](parent, work, 'payload.fat')
        assert set(files) == {KERNEL, ADT, CONFIG, OWNER}
        assert parent['kernel_sha256'] == B['sha'](files[KERNEL])
        assert parent['software_binding_sha256'] == B['sha'](PORT['canonical'](old_binding))
        add = runpy.run_path(str(HERE / 'package_r94.py'))['add_property']
        tree = add(files[ADT], bytes(16), READ, 'TrustCache', MAP)
        manifest = READ(tree)['/chosen']['boot-manifest-hash']
        original = hashlib.sha384(PORT['canonical'](old_binding['inputs'])).digest()
        replacement = hashlib.sha384(PORT['canonical'](fields)).digest()
        pos = manifest['value_offset']
        assert tree[pos:pos + len(original)] == original
        tree = tree[:pos] + replacement + tree[pos + len(replacement):]
        assert files[CONFIG].count(old_args.encode()) == 1
        changed = {ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), boot_args.encode()), CACHE: donor}
        fat = work / 'payload.fat'
        for key, payload in changed.items():
            member = work / 'member'
            member.write_bytes(payload)
            subprocess.run(['mcopy', '-o', '-i', fat, member, key], env=B['ENV'], check=True)
        fd, dtb = work / 'uefi.fd', work / 'boot.dtb'
        fd.write_bytes(parts['fd'])
        dtb.write_bytes(parts['dtb'])
        image = OUT / ('boot-instantnoodlep-ios16-p2-' + OUT.name + '.img')
        candidate = work / image.name
        command = [B['CORE'] / 'unixnu', 'bootimg', '-D', B['DEVICE'], '--uefi', B['UEFI'],
                   '--out', work / 'driver-out', '--fd', fd, '--dtb', dtb, '--ramdisk', fat,
                   '--unique-chip-id', '0000000000000001', '-o', candidate]
        result = subprocess.run(command, cwd=B['CORE'], env=B['ENV'], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        data = candidate.read_bytes()
        packed = B['split'](data)
        assert len(data) == parent['bytes'] and all(packed[key] == parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        fat.write_bytes(packed['fat'])
        actual = B['fat_files'](fat)
        assert actual == {**files, **changed}
        assert actual[CACHE][8:] == donor[8:]
        nodes = READ(actual[ADT])
        BASE['root_identity'](nodes)
        assert nodes[MAP]['RAMDisk']['hex'] == nodes[MAP]['TrustCache']['hex'] == '00' * 16
        assert nodes['/chosen']['boot-manifest-hash']['hex'] == replacement.hex()
        normalize = lambda node: {path: {name: prop['hex'] for name, prop in props.items()} for path, props in node.items()}
        revised = normalize(nodes)
        old_tree = normalize(READ(files[ADT]))
        revised[MAP].pop('TrustCache')
        revised['/chosen']['boot-manifest-hash'] = original.hex()
        assert revised == old_tree
        binding.update(final_image_sha256=B['sha'](data), final_adt_sha256=B['sha'](tree))
        receipt = copy.deepcopy(parent)
        receipt.update(image=str(image), sha256=B['sha'](data), adt_sha256=B['sha'](tree), boot_args=boot_args,
                       parent_image_sha256=parent['sha256'], parent_kernel_sha256=parent['kernel_sha256'],
                       changed_fat_files=[ADT, CONFIG], added_fat_files=[CACHE],
                       unchanged_fat_hashes={key: B['sha'](files[key]) for key in (KERNEL, OWNER)},
                       source_recompiled_this_round=False, static_trust_cache_sha256=TRUST_SHA256,
                       source_sha256=B['sha'](Path(__file__).read_bytes()), fat_readback_verified=True,
                       software_binding_sha256=B['sha'](PORT['canonical'](binding)))
        OUT.mkdir()
        with image.open('xb') as target:
            target.write(data)
        assert image.read_bytes() == data
        E.mkdir()
        write_json(E / 'r117-delivery.json', receipt)
        write_json(E / 'r117-software-binding.json', binding)
        write_json(E / 'donor-static-cache.json', trust)
        write_json(OUT / 'diagnostic-manifest.json', receipt)
        (E / 'bootimg.txt').write_text(result.stdout + result.stderr + '\nrc=0\n')
        print(json.dumps({key: receipt[key] for key in ('image', 'sha256', 'kernel_sha256', 'adt_sha256')}))


if __name__ == '__main__':
    main()
