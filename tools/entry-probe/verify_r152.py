"""Verify the r152 boot image delta and exercise private USB teardown."""
from hashlib import sha384
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

from audit_r130_handoff import audit
from compile_r152 import HERE, STAGE, dwc3_source
from package_r131 import PROPERTY as DEFAULT_PROPERTY, VALUE as DEFAULT_VALUE
from package_r151 import PROPERTY, STAGE as PARENT, VALUE
from verify_r144 import BASE, B, E, P, read

ADAPTER_TEST = r'''
    const uint32_t private_generation = dwc3_rx_generation(dev);
    uint8_t record[4168];
    memset(record, 0x5A, sizeof(record));
    assert(dwc3_queue_private(dev, record, sizeof(record)) == sizeof(record));
    assert(dwc3_queue(dev, "must wait", 9) == 0);
    assert(dwc3_poll(dev, 32) == 0 && eptrb(5)->size == 4096);
    complete(5, 0);
    assert(eptrb(5)->size == 72);
    complete(5, 0);
    assert(!dwc3_queued(dev));
    for (unsigned j = 0; j < 4096; ++j) assert(dma[8192 + 5 * 4096 + j] == 0);
    assert(dwc3_queue_private(dev, record, sizeof(record)) == sizeof(record));
    assert(dwc3_poll(dev, 32) == 0 && eptrb(5)->size == 4096);
    setup(0x21, 0x22, 0, 0, 0); status_in(DWC3_TRBCTL_CONTROL_STATUS2);
    assert(!dwc3_queued(dev) && "private data retained after DTR close");
    assert(dwc3_rx_generation(dev) != private_generation);
    for (unsigned j = 0; j < 4096; ++j) assert(dma[8192 + 5 * 4096 + j] == 0);
    setup(0x21, 0x22, 1, 0, 0); status_in(DWC3_TRBCTL_CONTROL_STATUS2);
    assert(dwc3_ready(dev));
    assert(dwc3_queue_private(dev, record, sizeof(record)) == sizeof(record));
    assert(dwc3_poll(dev, 32) == 0 && eptrb(5)->size == 4096);
    event(1u | (DWC3_DEVT_DISCONN << 8));
    event(1u | (DWC3_DEVT_CONNECTDONE << 8));
    assert(dwc3_poll(dev, 32) == 2 && !dwc3_ready(dev));
    assert(!dwc3_queued(dev) && "private data retained after USB disconnect");
    for (unsigned j = 0; j < 4096; ++j) assert(dma[8192 + 5 * 4096 + j] == 0);
    setup(0, 9, 1, 0, 0); status_in(DWC3_TRBCTL_CONTROL_STATUS2);
    setup(0x21, 0x22, 1, 0, 0); status_in(DWC3_TRBCTL_CONTROL_STATUS2);
    assert(dwc3_ready(dev) && dwc3_queue(dev, "new", 3) == 3);
    assert(dwc3_poll(dev, 32) == 0 && eptrb(5)->size == 3);
    complete(5, 0);
'''


def usb_controls(work):
    binding = read(E.parent / 'r90-cdc/reuse-bindings.json')
    module = Path(binding['module'])
    controller = (module / 'usb/Dwc3.c').read_bytes()
    upstream_test = (module / 'tests/test_dwc3.c').read_bytes()
    for relative, raw in (('usb/Dwc3.c', controller), ('tests/test_dwc3.c', upstream_test)):
        assert B['sha'](raw) == binding['module_hashes'][relative]
    driver = dwc3_source(controller.decode())
    test = work / 'test_dwc3.c'
    fixture = upstream_test.decode()
    function = 'int main(void)'
    assert fixture.count(function) == 1
    fixture = fixture.replace(function, 'size_t dwc3_queue_private(struct dwc3 *, const void *, size_t);\n' + function)
    marker = '    setup(0x21, 0x20, 0, 99, 7);'
    assert fixture.count(marker) == 1
    test.write_text(fixture.replace(marker, ADAPTER_TEST + marker))

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    cases = {
        'dtr_negative': ('            if (private_tx_reset(d)) return -4;\n            rx_reset(d);',
                         '            rx_reset(d);', b'private data retained after DTR close'),
        'disconnect_negative': ('if (end_noncontrol(d) || private_tx_reset(d)) return -4;\n        /* EP0',
                                'if (end_noncontrol(d)) return -4;\n        /* EP0',
                                b'private data retained after USB disconnect'),
        'private_usb': None,
    }
    results = {}
    for name, mutation in cases.items():
        current = driver
        if mutation:
            old, new, reason = mutation
            assert current.count(old) == 1
            current = current.replace(old, new)
        source, executable = work / 'Dwc3.c', work / name
        source.write_text(current)
        subprocess.run(['/usr/bin/clang', '-std=c11', '-Wall', '-Werror', '-I', module, '-I', module / 'usb',
                        source, test, '-o', executable], env=B['ENV'], check=True)
        run = subprocess.run([executable], env=B['ENV'], capture_output=True)
        if mutation:
            assert run.returncode != 0 and reason in run.stderr, run.stderr
        else:
            assert run.returncode == 0, run.stderr
        results[name] = run.returncode
    return results


def verify(stage=STAGE, parent_stage=PARENT,
           markers=(b'SMNONCE152 WAIT', b'SMNONCE152 COMPLETE host_ack=1'),
           verify_aes_binding=None, *, parent_build_tag=None, expected_data=None):
    current, parent = E.parent / stage, E.parent / parent_stage
    revision, prior = stage.split('-', 1)[0], parent_stage.split('-', 1)[0]
    after = read(current / f'{revision}-delivery.json')
    before = read(parent / f'{prior}-delivery.json')
    binding = read(current / f'{revision}-software-binding.json')
    efi = read(current / 'efi-handoff.json')
    initializer = read(current / 'build/nonce-init-source.json')
    native = read(current / 'build/native-build.json')['artifacts']
    previous_tag = f'build-tag={parent_build_tag or prior}'
    assert before['boot_args'].count(previous_tag) == 1
    args = before['boot_args'].replace(previous_tag, f'build-tag={revision}')
    assert after['boot_args'] == args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
    transport = after['data_transport']
    if expected_data is None:
        assert transport == before['data_transport']
    else:
        assert transport == binding['inputs']['data_seed']
        assert transport['data_bytes'] == expected_data['bytes']
        assert transport['data_sha256'] == expected_data['sha256']
        assert transport['volume_uuid'] == expected_data['volume_uuid']
        assert transport['owner_sha256'] == before['data_transport']['owner_sha256']
        assert transport['encoded_sha256'] != before['data_transport']['encoded_sha256']
    assert efi['ramdisk_data_sha256'] == transport['data_sha256']
    assert efi['trust_cache_sha256'] == before['static_trust_cache_sha256']
    assert after['adt_defaults'] == efi['adt_defaults'] == before['adt_defaults']
    assert efi['adt_chosen'] == {PROPERTY: VALUE}
    assert initializer['cdc_init_archive_sha256'] == native['module']['sha256']
    assert (current / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')

    adt, config, kernel = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml', P['KERNEL']
    owner = '::/EFI/UniXNU/Payloads/OwnerRoot.bin'
    changed = {adt, config, kernel}
    if expected_data is not None:
        changed.add(owner)
    assert set(after['changed_fat_files']) == changed
    with tempfile.TemporaryDirectory(prefix='r152-verify-') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, f'{prior}.fat')
        new_parts, new = BASE['image_files'](after, work, f'{revision}.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert new.keys() == old.keys()
        assert all(new[key] == old[key] for key in old.keys() - changed)
        if expected_data is not None:
            assert B['sha'](new[owner]) == transport['encoded_sha256']
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), args.encode())
        chosen = BASE['PORT']['READ_NODES'](new[adt])['/chosen']
        offset = chosen['boot-manifest-hash']['value_offset']
        manifest = sha384(P['PORT']['canonical'](binding['inputs'])).digest()
        assert new[adt] == old[adt][:offset] + manifest + old[adt][offset + len(manifest):]
        assert chosen[PROPERTY]['hex'] == VALUE
        assert B['sha'](new[adt]) == after['adt_sha256'] == binding['final_adt_sha256']
        assert all(item in new[kernel] for item in markers)
        aes_result = verify_aes_binding(new[kernel], new[config], revision) if verify_aes_binding else {}
    P['write_json'](current / 'host-result.json', dict(
        passed=True, image_sha256=after['sha256'], kernel_sha256=after['kernel_sha256'],
        changed_fat_files=after['changed_fat_files'], private_cdc_controls=controls,
        aes_boot_tag_check=aes_result,
        efi_handoff_verified=True, hardware_tested=False))
    print(f'{revision} host verification passed:', after['sha256'])


if __name__ == '__main__':
    if sys.argv[1:] == ['--efi']:
        audit(STAGE, (DEFAULT_PROPERTY, DEFAULT_VALUE.hex()), (PROPERTY, VALUE))
    elif sys.argv[1:] == ['--usb']:
        with tempfile.TemporaryDirectory(prefix='r152-usb-') as directory:
            print(usb_controls(Path(directory)))
    else:
        assert not sys.argv[1:]
        verify()
