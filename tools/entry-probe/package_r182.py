"""Restore the IN2020 vnode budget through the original XNU ADT consumer."""
from copy import deepcopy
from hashlib import sha256, sha384
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

from package_r118 import ADT, B, BASE, KERNEL, P, P96, READ, ROOT, read
from package_r146 import CODEC_SHA, REFERENCE


STAGE = 'r182-vnode-budget'
PARENT = ROOT / 'evidence/r181-desktop-screen'
EVIDENCE = ROOT / 'evidence' / STAGE
OUT = Path('/mnt/d/ChatGPT/ios-builds/2026-11-26') / STAGE
IMAGE = OUT / f'boot-instantnoodlep-ios16-p2-{STAGE}.img'
PROP = 'kern.maxvnodes'
LIMIT = 66560
VALUE = struct.pack('<I', LIMIT)


def add_vnode_default(adt):
    codec = REFERENCE / 'adt-codec.py'
    assert sha256(codec.read_bytes()).hexdigest() == CODEC_SHA
    api = runpy.run_path(str(codec))
    tree, end = api['parse'](adt)
    assert end == len(adt) and api['encode'](tree) == adt
    defaults, = [node for node in tree[1] if dict(node[0]).get('name') == b'defaults\0']
    assert PROP not in dict(defaults[0]), 'An existing vnode default needs review'
    defaults[0].append((PROP, VALUE))
    result = api['encode'](tree)
    defaults[0].pop()
    assert api['encode'](tree) == adt
    return result


def package():
    parent = read(PARENT / 'r181-delivery.json')
    binding = read(PARENT / 'r181-software-binding.json')
    assert read(PARENT / 'host-result.json')['passed']
    assert sha256(P96['canonical'](binding)).hexdigest() == parent['software_binding_sha256']
    old_hash = sha384(P96['canonical'](binding['inputs'])).digest()
    defaults = {**parent['adt_defaults'], PROP: VALUE.hex()}
    binding['inputs']['adt_defaults'] = defaults
    manifest_hash = sha384(P96['canonical'](binding['inputs'])).digest()

    with tempfile.TemporaryDirectory(prefix='r182-pack-', dir='/dev/shm') as temp:
        work = Path(temp)
        parts, files = BASE['image_files'](parent, work, 'payload.fat')
        tree = add_vnode_default(files[ADT])
        offset = READ(tree)['/chosen']['boot-manifest-hash']['value_offset']
        assert tree[offset:offset + len(old_hash)] == old_hash
        tree = tree[:offset] + manifest_hash + tree[offset + len(old_hash):]
        restored = tree[:offset] + old_hash + tree[offset + len(old_hash):]
        try:
            add_vnode_default(restored)
        except AssertionError as error:
            assert str(error) == 'An existing vnode default needs review'
        else:
            raise AssertionError('Duplicate property was accepted')

        fat, member = work / 'payload.fat', work / 'kernel.adt'
        member.write_bytes(tree)
        subprocess.run(['mcopy', '-o', '-i', fat, member, ADT], env=B['ENV'], check=True)
        fd, dtb, built = work / 'uefi.fd', work / 'boot.dtb', work / IMAGE.name
        fd.write_bytes(parts['fd'])
        dtb.write_bytes(parts['dtb'])
        command = [B['CORE'] / 'unixnu', 'bootimg', '-D', B['DEVICE'], '--uefi', B['UEFI'],
                   '--out', work / 'driver-out', '--fd', fd, '--dtb', dtb, '--ramdisk', fat,
                   '--unique-chip-id', '0000000000000001', '-o', built]
        boot = subprocess.run(command, cwd=B['CORE'], env=B['ENV'], capture_output=True, text=True, check=True)
        candidate = built.read_bytes()
        packed = B['split'](candidate)
        assert len(candidate) == parent['bytes']
        assert all(parts[name] == packed[name] for name in ('blob', 'shim', 'fd', 'dtb'))
        fat.write_bytes(packed['fat'])
        actual = B['fat_files'](fat)
        assert actual == {**files, ADT: tree}
        assert sha256(actual[KERNEL]).hexdigest() == parent['kernel_sha256']
        nodes = READ(actual[ADT])
        BASE['root_identity'](nodes)
        assert all(nodes['/defaults'][name]['hex'] == value for name, value in defaults.items())

        digest = sha256(candidate).hexdigest()
        binding.update(final_image_sha256=digest, final_adt_sha256=sha256(tree).hexdigest())
        receipt = deepcopy(parent)
        receipt.update(image=str(IMAGE), sha256=digest, parent_image_sha256=parent['sha256'],
                       adt_sha256=binding['final_adt_sha256'], adt_defaults=defaults,
                       changed_fat_files=[ADT], software_binding_sha256=sha256(P96['canonical'](binding)).hexdigest(),
                       source_sha256=sha256(Path(__file__).read_bytes()).hexdigest())
        OUT.mkdir()
        EVIDENCE.mkdir(exist_ok=True)
        with IMAGE.open('xb') as out:
            out.write(candidate)
        assert IMAGE.read_bytes() == candidate
        write = P['write_json']
        write(EVIDENCE / 'r182-delivery.json', receipt)
        write(EVIDENCE / 'r182-software-binding.json', binding)
        write(OUT / 'diagnostic-manifest.json', receipt)
        (EVIDENCE / 'bootimg.txt').write_text(boot.stdout + boot.stderr + '\nrc=0\n')
        print(digest, IMAGE)


def efi():
    from audit_r130_handoff import audit

    audit(STAGE, (PROP, VALUE.hex()), ('display-scale', '03000000'))
    image = read(EVIDENCE / 'r182-delivery.json')
    handoff = read(EVIDENCE / 'efi-handoff.json')
    assert handoff['source_image_sha256'] == image['sha256']
    assert handoff['adt_defaults'] == {PROP: VALUE.hex()}
    P['write_json'](EVIDENCE / 'host-result.json', dict(
        passed=True, image_sha256=image['sha256'], kernel_sha256=image['kernel_sha256'],
        vnode_target=LIMIT, expected_vnode_ceiling=LIMIT * 2, efi_handoff_verified=True,
        inherited_build_tag='r181', hardware_tested=False))


if __name__ == '__main__':
    step, = sys.argv[1:]
    {'package': package, 'efi': efi}[step]()
