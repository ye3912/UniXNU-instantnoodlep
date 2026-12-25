"""Build the AppOS RAM block adapter using the measured iOS storage ABI."""
from pathlib import Path
import json
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
INPUT = ROOT / 'evidence/r106-apfs-registration'


def write_identity(path):
    fixture = json.loads((INPUT / 'next-appos-fixture.json').read_bytes())
    transport = json.loads((INPUT / 'next-appos-efi-handoff.json').read_bytes())
    volume, sample = fixture['input'], fixture['sample']
    assert (volume['member_sha256'], volume['member_bytes']) == (
        transport['ramdisk_sha256'], transport['ramdisk_bytes'])
    assert volume['member_bytes'] % 4096 == 0
    assert 0 < sample['bytes'] < 4096 and sample['path'].startswith('/')
    digest_text = lambda value: ', '.join(f'0x{byte:02x}' for byte in bytes.fromhex(value))
    path.write_text(
        f'#define IN2020_APPOS_SIZE {volume["member_bytes"]}U\n'
        f'#define IN2020_APPOS_UUID {json.dumps(volume["volume_uuid"])}\n'
        f'#define IN2020_APPOS_SAMPLE {json.dumps(sample["path"][1:])}\n'
        f'#define IN2020_APPOS_SAMPLE_SIZE {sample["bytes"]}U\n'
        f'static const uint8_t in2020_expected_appos_sha256[32] = {{{digest_text(volume["member_sha256"])}}};\n'
        f'static const uint8_t in2020_expected_appos_sample_sha256[32] = {{{digest_text(sample["sha256"])}}};\n')


def compile_detached_mount(scope):
    local = scope['w'] / 'vfs_subr.c'
    source = scope['source'] / 'bsd/vfs/vfs_subr.c'
    original = scope['OBJ'] / 'bsd/DEVELOPMENT/vfs_subr.o'
    record = original.with_suffix('.o.json')
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    code = source.read_text()
    anchor = '\n#define DBG_MOUNTROOT (FSDBG_CODE(DBG_MOUNT, 0))'
    assert code.count(anchor) == 1
    (local.parent / 'IN2020AppOSDetachedVfs.h').write_bytes((HERE / 'IN2020AppOSDetachedVfs.h').read_bytes())
    local.write_text(code.replace(anchor, '\n#include "IN2020AppOSDetachedVfs.h"\n' + anchor))
    output = scope['w'] / 'AppOSVfs.o'
    scope['run']('compile-appos-detached-vfs', flags + ['-iquote', str(source.parent), '-c', local, '-o', output], cwd)
    return original, output


def compile_appos(scope):
    evidence, work = scope['E'], scope['w']
    original = HERE / 'IN2020AppOSRamBlock.cpp'
    header = work / 'IN2020AppOSIdentity.h'
    write_identity(header)
    record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    driver = work / 'IN2020AppOSRamBlock.o'
    command = [flag for flag in flags if not flag.startswith('-W')] + [
        '-I', str(work), '-I', str(scope['B']['TREE'] / 'build/storage-abi/include'),
        '-mgeneral-regs-only', '-Wno-everything', '-c', original, '-o', driver,
    ]
    scope['run']('compile-appos-ram-block', command, cwd)
    imports = subprocess.check_output(['llvm-nm', '-uj', driver], env=scope['ENV'], text=True).splitlines()
    audit = json.loads((ROOT / 'evidence/r97-root-discovery/ram-analysis/storage-full-audit.json').read_bytes())
    storage = json.loads((evidence / 'ufs-source.json').read_bytes())
    assert audit['static_checks_passed']
    bindings = {name: int(audit['import_records'][name]['target'], 16) for name in imports
                if 'IOBlockStorageDevice' in name or 'IOMedia' in name}
    assert bindings and all(
        any(row['va'] <= address < row['va'] + row['size'] for row in storage['storage_extents'])
        for address in bindings.values())
    added = {symbol: address for symbol, address in bindings.items() if symbol not in storage['bindings']}
    assert all(storage['bindings'].get(symbol, address) == address for symbol, address in bindings.items())
    objects = [driver]
    if added:
        source = work / 'appos-storage-bindings.S'
        source.write_text(''.join(f'.globl {name}\n.set {name}, {address:#x}\n' for name, address in added.items()))
        aliases = work / 'appos-storage-bindings.o'
        scope['run']('compile-appos-storage-bindings', [flags[0], '-target', 'arm64-apple-ios16.0',
                     '-c', source, '-o', aliases], cwd)
        objects.append(aliases)
    scope['new'](evidence / 'appos-driver.json', {
        'source_sha256': scope['sha'](original.read_bytes()), 'identity_sha256': scope['sha'](header.read_bytes()),
        'object_sha256': scope['sha'](driver.read_bytes()), 'storage_bindings': bindings,
        'using_native_ram_block_dense_read_semantics': True,
    })
    return objects
