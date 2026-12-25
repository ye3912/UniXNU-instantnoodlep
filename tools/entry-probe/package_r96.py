"""Bind experimental Image4 software inputs to the r95 BSD kernel and boot chain."""
from pathlib import Path
import copy
import hashlib
import json
import os
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE / 'build_r37.py'))
PORT = runpy.run_path(str(HERE / 'package_r94.py'))
READ_NODES = runpy.run_path(str(HERE / 'prepare_r29.py'))['adt_nodes']
ROOT = B['ROOT']
APPOS_PROBE = '--appos-mount-probe' in sys.argv
if APPOS_PROBE:
    sys.argv.remove('--appos-mount-probe')
APFS_PROBE = APPOS_PROBE or '--apfs-probe' in sys.argv
if '--apfs-probe' in sys.argv:
    sys.argv.remove('--apfs-probe')
PMGR_PROBE = APFS_PROBE or '--pmgr-probe' in sys.argv
if '--pmgr-probe' in sys.argv:
    sys.argv.remove('--pmgr-probe')
PARTITIONS = PMGR_PROBE or '--ufs-partitions' in sys.argv
if '--ufs-partitions' in sys.argv:
    sys.argv.remove('--ufs-partitions')
UFS_GIC = PARTITIONS or '--ufs-gic' in sys.argv
if '--ufs-gic' in sys.argv:
    sys.argv.remove('--ufs-gic')
INVENTORY = UFS_GIC or '--ufs-inventory' in sys.argv
if '--ufs-inventory' in sys.argv:
    sys.argv.remove('--ufs-inventory')
E = ROOT / ('evidence/r101-ufs-partitions' if PARTITIONS else 'evidence/r100-root-discovery' if UFS_GIC else 'evidence/r99-root-discovery' if INVENTORY else 'evidence/r95-armdt')
TAG = 'r101' if PARTITIONS else 'r100' if UFS_GIC else 'r99' if INVENTORY else 'r96'
if PMGR_PROBE:
    E, TAG = ROOT / 'evidence/r102-pmgr', 'r102'
if APFS_PROBE:
    E, TAG = ROOT / 'evidence/r106-apfs-registration', 'r106'
if APPOS_PROBE:
    E, TAG = ROOT / 'evidence/r111-appos-mount', 'r111'
ADT = '::/EFI/UniXNU/Payloads/kernel.macho.adt'
CONFIG = '::/EFI/UniXNU/unixnu.toml'
KERNEL = '::/EFI/UniXNU/Payloads/kernel.macho'
APPOS = '::/EFI/UniXNU/Payloads/AppOS.apfs'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def validate_binding(binding, files, parts, boot_args):
    fields = binding['inputs']
    assert fields['kernel_sha256'] == B['sha'](files[KERNEL])
    assert fields['boot_args'] == boot_args and boot_args.encode() in files[CONFIG]
    for key, value in fields['boot_chain_sha256'].items():
        assert value == B['sha'](parts[key]), key
    nodes = READ_NODES(files[ADT])
    if 'appos_sha256' in fields:
        assert B['sha'](files[APPOS]) == fields['appos_sha256']
        assert nodes['/chosen/memory-map']['RAMDisk']['hex'] == bytes(16).hex()
        assert b'initrd = "Payloads/AppOS.apfs"' in files[CONFIG]
    assert nodes['/chosen/manifest-properties']['BNCH']['hex'] == fields['software_nonce_sha384']
    assert nodes['/chosen']['boot-manifest-hash']['hex'] == hashlib.sha384(canonical(fields)).hexdigest()
    for key, expected in binding['chosen'].items():
        assert nodes['/chosen'][key]['hex'] == expected, key


def main():
    build = ROOT / 'evidence/r99-root-discovery/build' if UFS_GIC and not PARTITIONS else E / 'build'
    parent = json.loads((build / 'delivery.json').read_bytes())
    image_dir = 'r101-ufs-partitions' if PARTITIONS else TAG + '-ufs-inventory' if INVENTORY else 'r96-bsd-pre-root'
    if PMGR_PROBE:
        image_dir = 'r102-pmgr'
    if APFS_PROBE:
        image_dir = 'r106-apfs-registration'
    if APPOS_PROBE:
        image_dir = 'r111-appos-mount'
    day = '2026-11-19' if APFS_PROBE else '2026-11-18'
    destination = Path('/mnt/d/ChatGPT/ios-builds') / day / image_dir
    assert not destination.exists() and not (E / (TAG + '-delivery.json')).exists()
    raw = PORT['read_image'](Path(parent['image']))
    assert B['sha'](raw) == parent['sha256']
    parts = B['split'](raw)
    donor = json.loads((ROOT / 'evidence/r93-prelink/r94-reference-audit.json').read_bytes())
    ipados = json.loads((ROOT / 'evidence/r93-prelink/r94-test-manifest-reference.json').read_bytes())
    chosen = {
        'crypto-hash-method': donor['adt']['donor_20H392']['image4_configuration']['crypto-hash-method']['hex'],
        'mix-n-match-prevention-status': donor['adt']['donor_20H392']['image4_configuration']['mix-n-match-prevention-status']['hex'],
        'amfi-only-platform-code': ipados['adt']['ipados_gpu_cost_r7']['image4_configuration']['amfi-only-platform-code']['hex'],
    }
    prior_tag = 'r101base' if PARTITIONS else 'r99base' if INVENTORY else 'r95'
    if PMGR_PROBE:
        prior_tag = 'r102base'
    if APFS_PROBE:
        prior_tag = 'r106base'
    if APPOS_PROBE:
        prior_tag = 'r111base'
    boot_args = parent['boot_args'].removesuffix(prior_tag) + TAG
    assert parent['boot_args'].endswith(' build-tag=' + prior_tag)
    if INVENTORY:
        mode = 67 if PARTITIONS else 64
        boot_args += f' native-ufs-probe={mode} native-ufs-probe-delay=10000'
        if not UFS_GIC:
            boot_args += ' armcpu-skip-gic=1'
    if PMGR_PROBE:
        boot_args += ' in2020-pmgr-probe=1'
    if APFS_PROBE:
        boot_args += ' in2020-apfs-probe=1'
    if APPOS_PROBE:
        boot_args += ' in2020-appos-probe=1'
    with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='r96-pack-') as temporary:
        work = Path(temporary)
        fat = work / 'payload.fat'
        fat.write_bytes(parts['fat'])
        before = B['fat_files'](fat)
        assert B['sha'](before[KERNEL]) == parent['kernel_sha256']
        binding = {
            'inputs': {
                'schema': 1, 'purpose': 'experimental IN2020 software-domain BSD bring-up',
                'kernel_sha256': B['sha'](before[KERNEL]), 'base_adt_sha256': B['sha'](before[ADT]),
                'boot_chain_sha256': {key: B['sha'](parts[key]) for key in ('blob', 'shim', 'fd', 'dtb')},
                'boot_args': boot_args, 'software_nonce_sha384': hashlib.sha384(os.urandom(32)).hexdigest(),
                'chosen': chosen,
            },
            'chosen': chosen, 'hardware_nonce': False, 'authentication_qualified': False,
        }
        data = before[ADT]
        extra = {}
        if APPOS_PROBE:
            source = ROOT / 'evidence/r106-apfs-registration/next-appos-fixture.json'
            expected = json.loads(source.read_bytes())['input']
            appos = (Path('/home/ye3912/unixnu-out-ios16/ipsw/20H392') / expected['member']).read_bytes()
            assert len(appos) == expected['member_bytes'] and B['sha'](appos) == expected['member_sha256']
            data = PORT['add_property'](data, bytes(16), READ_NODES, 'RAMDisk', '/chosen/memory-map')
            binding['inputs']['appos_sha256'] = expected['member_sha256']
            extra[APPOS] = appos
        for key, value in chosen.items():
            data = PORT['add_property'](data, bytes.fromhex(value), READ_NODES, key)
        data = PORT['add_property'](data, bytes.fromhex(binding['inputs']['software_nonce_sha384']), READ_NODES,
                                    'BNCH', '/chosen/manifest-properties')
        data = PORT['add_property'](data, hashlib.sha384(canonical(binding['inputs'])).digest(), READ_NODES,
                                    'boot-manifest-hash')
        original_config = before[CONFIG]
        assert original_config.count(parent['boot_args'].encode()) == 1
        new_config = original_config.replace(parent['boot_args'].encode(), boot_args.encode())
        if APPOS_PROBE:
            assert new_config.count(b'args = "') == 1
            new_config = new_config.replace(b'args = "', b'initrd = "Payloads/AppOS.apfs"\nargs = "')
        changed = {ADT: data, CONFIG: new_config, **extra}
        files = {**before, **changed}
        validate_binding(binding, files, parts, boot_args)
        altered = copy.deepcopy(binding)
        altered['inputs']['kernel_sha256'] = '0' * 64
        try:
            validate_binding(altered, files, parts, boot_args)
        except AssertionError:
            pass
        else:
            raise AssertionError('Mismatched kernel was accepted')
        for key, payload in changed.items():
            member = work / 'member'
            member.write_bytes(payload)
            subprocess.run(['mcopy', '-o', '-i', fat, member, key], check=True, env=B['ENV'])
        fd, dtb = work / 'uefi.fd', work / 'boot.dtb'
        fd.write_bytes(parts['fd'])
        dtb.write_bytes(parts['dtb'])
        destination.mkdir()
        image = destination / ('boot-instantnoodlep-ios16-p2-' + destination.name + '.img')
        command = [B['CORE'] / 'unixnu', 'bootimg', '-D', B['DEVICE'], '--uefi', B['UEFI'],
                   '--out', work / 'driver-out', '--fd', fd, '--dtb', dtb, '--ramdisk', fat,
                   '--unique-chip-id', '0000000000000001', '-o', image]
        completed = subprocess.run(command, env=B['ENV'], cwd=B['CORE'], capture_output=True, text=True)
        (E / (TAG + '-bootimg.txt')).write_text(completed.stdout + completed.stderr + '\nrc=' + str(completed.returncode))
        assert completed.returncode == 0, completed.stderr
        final = image.read_bytes()
        packed = B['split'](final)
        assert len(final) == len(raw) and all(packed[key] == parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        fat.write_bytes(packed['fat'])
        actual = B['fat_files'](fat)
        assert actual == files
        validate_binding(binding, actual, packed, boot_args)
        binding.update(final_adt_sha256=B['sha'](data), final_image_sha256=B['sha'](final),
                       changed_kernel_negative_rejected=True)
        receipt = dict(parent)
        receipt.update(image=str(image), bytes=len(final), sha256=B['sha'](final), boot_args=boot_args,
                       adt_sha256=B['sha'](data), parent_image_sha256=parent['sha256'],
                       parent_kernel_sha256=parent['kernel_sha256'], changed_fat_files=[ADT, CONFIG],
                       unchanged_fat_hashes={key: B['sha'](value) for key, value in actual.items() if key not in (ADT, CONFIG)},
                       source_sha256=B['sha'](Path(__file__).read_bytes()), source_recompiled_this_round=False,
                       software_image4_inputs=True, hardware_nonce=False, authentication_qualified=False,
                       software_binding_sha256=B['sha'](canonical(binding)))
        for path, value in ((E / (TAG + '-software-binding.json'), binding), (E / (TAG + '-delivery.json'), receipt),
                            (destination / 'diagnostic-manifest.json', receipt)):
            with path.open('x') as stream:
                json.dump(value, stream, indent=2)
                stream.write('\n')
        print(json.dumps({key: receipt[key] for key in ('image', 'sha256', 'kernel_sha256', 'adt_sha256')}))


if __name__ == '__main__':
    main()
