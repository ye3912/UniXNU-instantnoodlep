"""Bind the r133 template and systembag call paths to the shipped kernel."""
from pathlib import Path
import plistlib
import re
import runpy
import tempfile

from compile_r133 import INPUTS, XNU, compose_restore, inspect_contract, sha

HERE = Path(__file__).resolve().parent
R129 = runpy.run_path(str(HERE / 'verify_r129.py'))
B, BASE, ROOT, V, read = (R129[key] for key in ('B', 'BASE', 'ROOT', 'V', 'read'))
P = runpy.run_path(str(HERE / 'package_r117.py'))
E = ROOT / 'evidence/r133-data-restore'
PREVIOUS = ROOT / 'evidence/r132-class-d'


def verify_template(stage=E):
    report = read(stage / 'build/restore-contract.json')
    inputs = {}
    for name, expected in INPUTS.items():
        raw = (XNU / name).read_bytes()
        assert sha(raw) == expected == report['gf_sources'][name]
        inputs[name] = raw.decode()
    facts = inspect_contract(inputs['kebab_data_template_contract.h'])
    assert all(report[key] == value for key, value in facts.items())
    assert report['restore_overlay_sha256'] == sha(compose_restore(inputs, facts).encode())
    assert report['out_of_volume_negative_rejected'] and not report['persistent']

    envelope = inputs['kebab_systembag_plist_contract.h']
    components = []
    for part in ('prefix', 'suffix'):
        body = re.search(r'ksi_' + part + r'\[\]=\{([0-9,]+)\}', envelope)[1]
        components.append(bytes(map(int, body.split(','))))
    # Use a test payload to exercise the format. No runtime bag is available on the host.
    payload = bytes(range(256)) * 16
    serialized = components[0] + payload + components[1]
    assert len(serialized) == 4182
    assert plistlib.loads(serialized) == {'KeyBagKeys': payload, 'KeyBagVersion': '1'}
    try:
        plistlib.loads(serialized[:-1])
    except plistlib.InvalidFileException:
        pass
    else:
        raise AssertionError('The plist negative control unexpectedly parsed')
    return facts


def main():
    facts = verify_template()
    final = read(E / 'r133-delivery.json')
    parent = read(PREVIOUS / 'r132-delivery.json')
    handoff = read(E / 'efi-handoff.json')
    binding = read(E / 'r133-software-binding.json')
    assert final['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert handoff['source_image_sha256'] == final['sha256'] == binding['final_image_sha256']
    assert final['adt_defaults'] == parent['adt_defaults'] == handoff['adt_defaults']
    assert final['data_transport'] == parent['data_transport']
    assert handoff['ramdisk_data_sha256'] == parent['data_transport']['data_sha256']
    assert handoff['trust_cache_sha256'] == parent['static_trust_cache_sha256']
    assert final['fat_readback_verified'] and final['apple_executables_unchanged'] == 14
    assert (E / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    sites = {}
    with tempfile.TemporaryDirectory(prefix='r133-host-') as directory:
        work = Path(directory)
        new, old = work / 'r133-native', work / 'r132-native'
        V['native_file'](final, new)
        V['native_file'](parent, old)
        _, files = BASE['image_files'](final, work, 'r133.fat')
        kernel = files[P['KERNEL']]
        raw = new.read_bytes()
        assert '_in2020_restore_data' not in V['branch_sites'](old, '_in2020_format_mount_result')
        expected = {
            '_in2020_format_mount_result': ('_mount', '_in2020_factory_classes', '_in2020_restore_data'),
            '_in2020_restore_identity': ('_koos_identity', '_in2020_ramdata_factory_identity', '_kebab_volume_class_available'),
            '_in2020_restore_data': ('_in2020_restore_identity', '_vfs_getattr', '_kdi_new', '_vn_rdwr',
                                     '_kdi_check', '_VFS_SYNC', '_in2020_make_systembag'),
            '_in2020_make_systembag': ('_kebab_device_classbag_export', '_vn_open_auth', '_vn_rdwr',
                                       '_VNOP_FSYNC', '_rename', '_VFS_SYNC', '_ksi_read'),
            '_ksi_read': ('_ksi_metadata', '_vn_rdwr', '_memcmp'),
        }
        for caller, targets in expected.items():
            calls = V['branch_sites'](new, caller)
            assert '_kebab_ufs_sync' not in calls
            sites[caller] = {}
            for target in targets:
                addresses = calls[target]
                assert addresses and all(BASE['at'](kernel, address, 4) == BASE['at'](raw, address, 4)
                                         for address in addresses)
                sites[caller][target] = [hex(address) for address in addresses]
    receipt = dict(passed=True, image_sha256=final['sha256'], kernel_sha256=final['kernel_sha256'],
                   template=facts, plist_bytes=4182, plist_negative_rejected=True,
                   native_call_sites=sites, efi_handoff_verified=True, hardware_tested=False)
    P['write_json'](E / 'host-result.json', receipt)
    print(f"r133 host verification passed for {final['sha256']}")


if __name__ == '__main__':
    main()
