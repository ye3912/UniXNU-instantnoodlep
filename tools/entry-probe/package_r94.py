"""Carry the reference Image4 hash method into the iOS 16 payload ADT."""
from pathlib import Path
import hashlib
import json
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EVIDENCE = ROOT / 'evidence/r93-prelink'
CORE = Path('/home/ye3912/unixnu-work/UniXNU-ios16')
ADT_KEY = '::/EFI/UniXNU/Payloads/kernel.macho.adt'
CONFIG_KEY = '::/EFI/UniXNU/unixnu.toml'
PROPERTY = 'crypto-hash-method'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_image(path):
    if path.is_file():
        return path.read_bytes()
    receipts = json.loads((EVIDENCE / 'rejected-images.json').read_bytes())
    for relative in ('r95-armdt/retired-images.json', 'r100-root-discovery/retired-images.json',
                     'r101-ufs-partitions/retired-images.json', 'r102-pmgr/retired-images.json',
                     'r106-apfs-registration/rejected-images.json',
                     'r106-apfs-registration/retired-images.json',
                     'r111-appos-mount/retired-images.json',
                     'r112-userdata-mount/retired-images.json',
                     'r113-native-root-stage/retired-images.json',
                     'r114-owner-root/rejected-images.json',
                     'r114-owner-root/retired-images.json',
                     'r115-first-exec/retired-images.json',
                     'r116-trust-cache/retired-images.json',
                     'r117-static-trust-cache/retired-images.json',
                     'r118-systemos/retired-images.json',
                     'r119-dyld-start/retired-images.json',
                     'r120-dyld-discovery/retired-images.json',
                     'r121-dyld-el0/retired-images.json',
                     'r122-mach-allocate/retired-images.json',
                     'r123-native-pan/retired-images.json',
                     'r124-dyld-path/retired-images.json',
                     'r125-cache-carrier/retired-images.json',
                     'r126-launchd/retired-images.json', 'r127-native-data/retired-images.json',
                     'r128-keystore-state/retired-images.json', 'r129-protected-data/retired-images.json',
                     'r130-data-slots/retired-images.json', 'r131-apfs-defaults/retired-images.json',
                     'r132-class-d/retired-images.json', 'r133-data-restore/retired-images.json',
                     'r134-keybagd/retired-images.json', 'r135-launch-stdio/retired-images.json',
                     'r136-watchdog/retired-images.json', 'r137-defaults-lifecycle/retired-images.json',
                     'r138-software-aes/retired-images.json', 'r139-aes-static-upl/retired-images.json',
                     'r140-scm-capabilities/retired-images.json', 'r142-qsee-lookup/retired-images.json',
                     'r143-image4-metadata/retired-images.json',
                     'r144-native-nvram/retired-images.json',
                     'r145-nvram-platform/retired-images.json',
                     'r146-gop-enumeration/retired-images.json',
                     'r147-display-client/retired-images.json',
                     'r148-systemos-libraries/retired-images.json',
                     'r149-window-server/retired-images.json',
                     'r150-sandbox-container/retired-images.json',
                       'r151-display-scale/retired-images.json',
                       'r152-nonce-init/retired-images.json',
                       'r153-nonce-wait/retired-images.json',
                       'r154-nonce-time/retired-images.json',
                       'r155-image4-nonce/retired-images.json',
                       'r156-gop-console-handoff/retired-images.json'):
        later = EVIDENCE.parent / relative
        if later.is_file():
            receipts.extend(json.loads(later.read_bytes()))
    receipt, = [item for item in receipts if item['source'] == str(path)]
    data = subprocess.check_output(
        ['git', '--git-dir=' + receipt['git_dir'], 'cat-file', 'blob', receipt['ref']],
    )
    assert len(data) == receipt['bytes'] and sha(data) == receipt['sha256']
    return data


def add_property(adt, value, read_nodes, name=PROPERTY, path='/chosen'):
    before = read_nodes(adt)
    node = before[path]
    assert name not in node and 0 < len(name.encode('ascii')) <= 31
    header = node['name']['name_offset'] - 8
    count = struct.unpack_from('<I', adt, header)[0]
    assert count == len(node)
    last = max(node.values(), key=lambda prop: prop['value_offset'])
    end = last['value_offset'] + ((last['bytes'] + 3) & ~3)
    entry = struct.pack('<32sI', name.encode('ascii'), len(value)) + value + bytes(-len(value) % 4)
    revised = adt[:header] + struct.pack('<I', count + 1) + adt[header+4:end] + entry + adt[end:]
    after = read_nodes(revised)
    assert after[path].pop(name)['hex'] == value.hex()
    summarize = lambda tree: {path: {name: prop['hex'] for name, prop in props.items()} for path, props in tree.items()}
    assert summarize(before) == summarize(after)
    return revised


def main():
    sys.path.insert(0, str(CORE / 'scripts'))
    from unixnu.ipsw import im4p_payload

    tools = runpy.run_path(str(HERE / 'prepare_r29.py'))
    build = runpy.run_path(str(HERE / 'build_r37.py'))
    parent = json.loads((EVIDENCE / 'build/delivery.json').read_bytes())
    facts = json.loads((EVIDENCE / 'reference-audit.json').read_bytes())['adt']
    out = Path('/mnt/d/ChatGPT/ios-builds/2026-11-18/r94-image4-bsd-hold')
    assert not out.exists()
    parent_data = read_image(Path(parent['image']))
    assert sha(parent_data) == parent['sha256']
    donor = facts['donor_20H392']
    donor_bytes = Path(donor['path']).read_bytes()
    assert sha(donor_bytes) == '480e8b0888949b4128b7aa2cd254497581c69e1bafa596a760b2fa955a8a6368'
    adt = subprocess.check_output(['/opt/unixnu-linux/bin/lzfse', '-decode'], input=im4p_payload(donor_bytes))
    assert sha(adt) == donor['adt_sha256']
    value = bytes.fromhex(tools['adt_nodes'](adt)['/chosen'][PROPERTY]['hex'])
    assert value == bytes.fromhex(facts['ipados_gpu_cost_r7']['crypto_hash_method']['hex'])
    assert value == b'sha2-384\0'
    parts = tools['split'](parent_data)
    with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='r94-pack-') as temp:
        work = Path(temp)
        fat = work / 'payload.fat'
        fat.write_bytes(parts['fat'])
        before = tools['fat_files'](fat)
        adt = add_property(before[ADT_KEY], value, tools['adt_nodes'])
        previous_args = parent['boot_args']
        assert previous_args.endswith(' build-tag=r93') and before[CONFIG_KEY].count(previous_args.encode()) == 1
        boot_args = previous_args.removesuffix('r93') + 'r94'
        for target, data in [(ADT_KEY, adt), (CONFIG_KEY, before[CONFIG_KEY].replace(previous_args.encode(), boot_args.encode()))]:
            payload = work / 'member'
            payload.write_bytes(data)
            subprocess.run(['mcopy', '-o', '-i', fat, payload, target], check=True, env=build['ENV'])
        fd, dtb = work / 'uefi.fd', work / 'boot.dtb'
        fd.write_bytes(parts['fd'])
        dtb.write_bytes(parts['dtb'])
        out.mkdir()
        image = out / 'boot-instantnoodlep-ios16-p2-r94-image4-bsd-hold.img'
        subprocess.run(
            [CORE / 'unixnu', 'bootimg', '-D', build['DEVICE'], '--uefi', build['UEFI'], '--out', work / 'driver-out',
             '--fd', fd, '--dtb', dtb, '--ramdisk', fat, '--unique-chip-id', '0000000000000001', '-o', image],
            check=True, env=build['ENV'], cwd=CORE,
        )
        final = image.read_bytes()
        packed = tools['split'](final)
        assert len(final) == len(parent_data) and all(packed[key] == parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        fat.write_bytes(packed['fat'])
        after = tools['fat_files'](fat)
        assert before.keys() == after.keys()
        assert {key for key in before if before[key] != after[key]} == {ADT_KEY, CONFIG_KEY}
        assert after[ADT_KEY] == adt and boot_args.encode() in after[CONFIG_KEY]
        manifest = dict(parent)
        manifest.update(
            image=str(image), bytes=len(final), sha256=sha(final), boot_args=boot_args,
            parent_image_sha256=parent['sha256'], parent_kernel_sha256=parent['kernel_sha256'],
            source_sha256=sha(Path(__file__).read_bytes()), source_recompiled_this_round=False,
            changed_fat_files=[ADT_KEY, CONFIG_KEY],
            unchanged_fat_hashes={key: sha(data) for key, data in after.items() if key not in {ADT_KEY, CONFIG_KEY}},
            adt_sha256=sha(adt), adt_change={'path': '/chosen', 'property': PROPERTY, 'hex': value.hex()},
            donor_adt_sha256=donor['adt_sha256'], hardware_tested=False,
        )
        for path in (out / 'diagnostic-manifest.json', EVIDENCE / 'r94-delivery.json'):
            with path.open('x') as file:
                json.dump(manifest, file, indent=2)
                file.write('\n')
        print(json.dumps({key: manifest[key] for key in ('image', 'sha256', 'kernel_sha256', 'adt_sha256')}))


if __name__ == '__main__':
    main()
