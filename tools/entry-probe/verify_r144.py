"""Verify the delivered r144 delta, including its actual device tree bank."""
from hashlib import sha384
import struct
import subprocess
import tempfile
from pathlib import Path
from zlib import adler32

from compile_r144 import NATIVE, OVERLAY, STAGE, native_source
from verify_r143 import B, BASE, E as PREVIOUS, P, V, XNU, read

E = PREVIOUS.parent / STAGE


def verify_proxy(chosen):
    assert bytes.fromhex(chosen['nvram-bank-count']['hex']) == struct.pack('<I', 1)
    assert bytes.fromhex(chosen['nvram-bank-size']['hex']) == struct.pack('<I', 8192)
    proxy = bytes.fromhex(chosen['nvram-proxy-data']['hex'])
    assert len(proxy) == 8192 and proxy[4:16].rstrip(b'\0') == b'nvram'
    assert adler32(proxy[20:]) == struct.unpack_from('<I', proxy, 16)[0]
    partitions = []
    offset = 0
    while offset < len(proxy):
        header = proxy[offset:offset + 16]
        size = struct.unpack_from('<H', header, 2)[0] * 16
        assert 16 <= size <= len(proxy) - offset
        checksum = header[0] + sum(header[2:])
        while checksum > 255:
            checksum = (checksum & 255) + (checksum >> 8)
        assert checksum == header[1]
        partitions.append(header[4:16].rstrip(b'\0'))
        offset += size
    assert b'common' in partitions
    return proxy


def bank_controls(work):
    overlay = OVERLAY.read_text()
    controller = overlay[overlay.index('class IN2020RamNvram'):overlay.index('OSDefineMetaClassAndStructors')]
    fixture = r'''#include <cassert>
#include <cstdint>
#include <cstring>
#include <limits>
#define OSDeclareDefaultStructors(x)
using UInt8 = uint8_t;
using IOByteCount = size_t;
using IOReturn = int;
enum { kIOReturnSuccess, kIOReturnBadArgument, kIOReturnUnsupported };
class IONVRAMController {
public:
    virtual IOReturn select(uint32_t) = 0;
    virtual IOReturn eraseBank() = 0;
    virtual IOReturn read(IOByteCount, UInt8 *, IOByteCount) = 0;
    virtual IOReturn write(IOByteCount, UInt8 *, IOByteCount) = 0;
};
'''
    tests = r'''
int main() {
    IN2020RamNvram device, afterReboot;
    uint8_t seed[8192] = {}, changed[8192] = {}, readback[8192] = {};
    seed[0] = 0x70;
    changed[8191] = 0x42;
    device.seed(seed);
    afterReboot.seed(seed);
    assert(device.select(0) == kIOReturnSuccess);
    assert(device.select(1) == kIOReturnBadArgument);
    assert(device.read(0, readback, 24) == kIOReturnSuccess && readback[0] == seed[0]);
    assert(device.read(8191, readback, 2) == kIOReturnBadArgument);
    assert(device.read(std::numeric_limits<size_t>::max(), readback, 1) == kIOReturnBadArgument);
    assert(device.read(0, nullptr, 1) == kIOReturnBadArgument);
    assert(device.write(0, changed, 8191) == kIOReturnBadArgument);
    assert(device.write(1, changed, 8192) == kIOReturnBadArgument);
    assert(device.write(0, nullptr, 8192) == kIOReturnBadArgument);
    assert(device.eraseBank() == kIOReturnUnsupported);
    assert(device.read(0, readback, 8192) == kIOReturnSuccess);
    assert(!memcmp(readback, seed, 8192) && device.writeCount() == 0);
    assert(device.write(0, changed, 8192) == kIOReturnSuccess);
    assert(device.read(0, readback, 8192) == kIOReturnSuccess);
    assert(!memcmp(readback, changed, 8192) && device.readCount() == 3 && device.writeCount() == 1);
    assert(afterReboot.read(0, readback, 8192) == kIOReturnSuccess && !memcmp(readback, seed, 8192));
}
'''
    source, binary = work / 'bank.cpp', work / 'bank'
    for name, implementation in (
        ('bad', controller.replace('length != capacity', 'length > capacity', 1)),
        ('good', controller),
    ):
        source.write_text(fixture + implementation + tests)
        subprocess.run(['/usr/bin/clang++', '-std=c++17', '-Werror', source, '-o', binary],
                       check=True, env=B['ENV'])
        result = subprocess.run(['sh', '-c', 'ulimit -c 0; exec "$1"', 'bank-control', binary],
                                capture_output=True, env=B['ENV'])
        if name == 'bad':
            assert result.returncode != 0 and b'8191' in result.stderr
        else:
            assert result.returncode == 0, result.stderr
    return ['bank selection', 'partial reads', 'range and null rejection',
            'partial-write negative control', 'full-bank readback', 'boot-local lifetime']


def verify_delivery(stage, parent_stage, source_inputs, markers, qualify=None, tree_transform=None):
    number, previous_number = stage.split('-')[0], parent_stage.split('-')[0]
    evidence, previous = E.parent / stage, E.parent / parent_stage
    final = read(evidence / f'{number}-delivery.json')
    parent = read(previous / f'{previous_number}-delivery.json')
    handoff = read(evidence / 'efi-handoff.json')
    binding = read(evidence / f'{number}-software-binding.json')
    assert final['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert final['sha256'] == handoff['source_image_sha256'] == binding['final_image_sha256']
    assert final['data_transport'] == parent['data_transport']
    assert final['adt_defaults'] == parent['adt_defaults'] == handoff['adt_defaults']
    assert handoff['ramdisk_data_sha256'] == parent['data_transport']['data_sha256']
    assert handoff['trust_cache_sha256'] == parent['static_trust_cache_sha256']
    assert final['boot_args'] == parent['boot_args'].replace(f'build-tag={previous_number}', f'build-tag={number}')
    assert final['fat_readback_verified'] and final['apple_executables_unchanged'] == 15
    assert (evidence / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')
    qsee = read(evidence / 'build/qsee-source.json')
    previous_qsee = read(previous / 'build/qsee-source.json')
    # Compare source and inputs. Object hashes also cover build-directory debug data.
    assert {k: v for k, v in qsee.items() if k != 'object_sha256'} == {
        k: v for k, v in previous_qsee.items() if k != 'object_sha256'
    }
    for relative, transform, receipt in source_inputs:
        source = read(evidence / 'build' / receipt)
        original = (XNU.parents[1] / relative).read_bytes()
        assert B['sha'](original) == source['original_sha256']
        assert B['sha'](transform(original.decode()).encode()) == source['compiled_sha256']
        assert not source.get('persistent', False)

    with tempfile.TemporaryDirectory(prefix=f'{number}-host-') as directory:
        work = Path(directory)
        controls = bank_controls(work)
        native = work / f'{number}-native'
        V['native_file'](final, native)
        _, files = BASE['image_files'](final, work, 'final.fat')
        _, old = BASE['image_files'](parent, work, 'parent.fat')
        adt = P['PORT']['ADT']
        chosen = BASE['PORT']['READ_NODES'](files[adt])['/chosen']
        manifest = sha384(P['PORT']['canonical'](binding['inputs'])).digest()
        position = chosen['boot-manifest-hash']['value_offset']
        parent_tree = tree_transform(old[adt]) if tree_transform else old[adt]
        assert files[adt] == parent_tree[:position] + manifest + parent_tree[position + len(manifest):]
        assert B['sha'](files[adt]) == final['adt_sha256'] == binding['final_adt_sha256']
        proxy = verify_proxy(chosen)
        corrupted = bytearray(proxy)
        corrupted[-1] ^= 1
        try:
            verify_proxy(dict(chosen, **{'nvram-proxy-data': {'hex': corrupted.hex()}}))
        except AssertionError:
            controls.append('corrupt CHRP checksum rejected')
        else:
            raise AssertionError('Corrupt bank accepted')
        kernel = files[P['KERNEL']]
        assert B['sha'](kernel) == final['kernel_sha256']
        assert all(marker in kernel and marker not in old[P['KERNEL']] for marker in markers)
        calls = V['branch_sites'](native, '_in2020_launch_after_restore')
        targets = ('_in2020_start_ram_nvram', '_in2020_image4_metadata',
                   '_in2020_qsee_lookup', '_load_init_program_at_path')
        sites = [calls[name][0] for name in targets]
        assert sites == sorted(sites)
        native_bytes = native.read_bytes()
        assert all(BASE['at'](native_bytes, site, 4) == BASE['at'](kernel, site, 4) for site in sites)
        extra = qualify(work, native, kernel) if qualify else {}
    P['write_json'](evidence / 'host-result.json', dict(passed=True, image_sha256=final['sha256'],
        kernel_sha256=final['kernel_sha256'], launch_sites=dict(zip(targets, map(hex, sites))),
        proxy_sha256=B['sha'](proxy), bank_controls=controls,
        efi_handoff_verified=True, hardware_tested=False, **extra))
    print(f'{number} host verification passed: {final["sha256"]}')


def main():
    verify_delivery(STAGE, PREVIOUS.name,
                    ((NATIVE, lambda original: native_source(original, OVERLAY.read_text()),
                      'native-nvram-source.json'),),
                    (b'SMNVRAM144 PROXY', b'SMNVRAM144 SYNC', b'SMNVRAM144 DONE'))


if __name__ == '__main__':
    main()
