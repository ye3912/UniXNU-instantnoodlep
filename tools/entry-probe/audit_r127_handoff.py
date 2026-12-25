"""Replay the delivered EFI and verify the complete expanded RAMDisk in guest memory."""
import hashlib
import json
from pathlib import Path
import sys

from build_r127_data import DATA_BYTES, OWNER_POLICY, owner_offset, qualify, verify_transport, ARTIFACT, IMAGE_NAME

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE.parents[1] / 'evidence/r127-native-data'


def check_memory(memory, args, boot_args, address, length, top, nodes):
    import struct

    metadata = qualify()
    size = OWNER_POLICY.with_name('OwnerPolicy.bin').stat().st_size
    expected = OWNER_POLICY.with_name('OwnerPolicy.bin').read_bytes()
    trust_addr, trust_size = struct.unpack('<QQ', bytes.fromhex(nodes['/chosen/memory-map']['TrustCache']['hex']))
    assert address + length == trust_addr and trust_size == 67764 and trust_addr + trust_size <= top
    # QEMU virt DRAM begins at 0x40000000. Cross-check the backing-file offset
    # against the boot arguments already obtained over GDB before reading Data.
    def read(physical, size):
        with memory.open('rb') as stream:
            stream.seek(physical - 0x40000000)
            result = stream.read(size)
        assert len(result) == size
        return result

    assert read(args, len(boot_args)) == boot_args
    start = owner_offset()
    assert read(address, start) == expected + bytes(start - size)
    digest = hashlib.sha256()
    for offset in range(0, DATA_BYTES, 1024**2):
        digest.update(read(address + start + offset, 1024**2))
    assert digest.hexdigest() == metadata['sha256']
    return dict(ramdisk_data_sha256=digest.hexdigest(), trust_cache_sha256=hashlib.sha256(
        read(trust_addr, trust_size)).hexdigest())


def check_file(payload, receipt):
    metadata = qualify()
    policy = OWNER_POLICY.with_name('OwnerPolicy.bin').read_bytes()
    seed = (ARTIFACT / IMAGE_NAME).read_bytes()
    assert verify_transport(payload, policy, seed, metadata) == receipt
    invalid = bytearray(payload)
    invalid[-1] ^= 1
    try:
        verify_transport(invalid, policy, seed, metadata)
    except ValueError as error:
        assert str(error) == 'Data slice does not contain the qualified seed'
    else:
        raise ValueError('The host checker accepted a corrupt Data slice')


def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f'Unexpected handoff harness near {old!r}')
    return source.replace(old, new)


if __name__ == '__main__':
    harness = HERE / 'audit_r107_appos_handoff.py'
    recipe = harness.read_text()
    start = recipe.index('    fixture = json.loads(')
    end = recipe.index('    image = Path(manifest', start)
    recipe = recipe[:start] + recipe[end:]
    recipe = once(recipe, '        files = B["fat_files"](fat)', '''        files = B["fat_files"](fat)
        seed_data = files["::/EFI/UniXNU/Payloads/OwnerRoot.bin"]
        check_file(seed_data, manifest["data_transport"])
        trust = files[KERNEL + ".trustcache"]''')
    recipe = recipe.replace('AppOS.apfs', 'OwnerRoot.bin')
    recipe = once(recipe, '        (payload / "kernel.macho").write_bytes(kernel)',
        '        (payload / "kernel.macho").write_bytes(kernel)\n'
        '        (payload / "kernel.macho.trustcache").write_bytes(trust)')
    recipe = once(recipe, '            assert (pc, x0) == (entry, args), out', r'''            for _ in range(30):
                if (pc, x0) == (entry, args):
                    break
                time.sleep(0.25)
                out = subprocess.check_output(
                    ["gdb-multiarch", "-nx", "-batch", "-ex", f"target remote {gdb}", "-ex",
                     'printf "KENTRY=%lx ARGS=%lx\\n",$pc,$x0'], text=True, stderr=subprocess.STDOUT, timeout=15)
                pc, x0 = (int(item, 16) for item in re.search(r"KENTRY=(\w+) ARGS=(\w+)", out).groups())
            assert (pc, x0) == (entry, args), out''')
    initial = recipe.index('            assert length == 10 * 1024 * 1024')
    end = recipe.index('        finally:', initial)
    recipe = recipe[:initial] + '''            assert length == owner_offset() + DATA_BYTES
            hashes = check_memory(memory, args, data, address, length, top, nodes)
            return dict(entry_pa=hex(entry), args_pa=hex(args), adt_pa=hex(adt_pa),
                        ramdisk_pa=hex(address), ramdisk_bytes=length, top_of_kernel_data=hex(top), **hashes)
''' + recipe[end:]
    recipe = once(recipe, '        assert positive["ramdisk_sha256"] == hashlib.sha256(seed_data).hexdigest()',
                         '        assert positive["trust_cache_sha256"] == hashlib.sha256(trust).hexdigest()')
    recipe = recipe.replace('time.monotonic() + 28', 'time.monotonic() + 45')
    sys.argv = [sys.argv[0], '--delivery', str(EVIDENCE / 'r127-delivery.json'),
                '--output', str(EVIDENCE / 'efi-handoff.json')]
    exec(compile(recipe, str(harness), 'exec'), {**globals(), '__file__': str(harness)})
