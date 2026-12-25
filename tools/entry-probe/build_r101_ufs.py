"""Compile the reused private, read-only IOMedia and GPT qualification path."""
from pathlib import Path
import difflib
import gzip
import json
import subprocess

SOURCE = Path('/home/ye3912/unixnu-work/UniXNU-instantnoodlep-beta/drivers/Sm8250Ufs')
FAMILY = 'com.apple.iokit.IOStorageFamily'


def replace_once(source, old, new):
    assert source.count(old) == 1, old
    return source.replace(old, new)


def remove_between(source, first, after):
    start = source.index(first)
    stop = source.index(after, start)
    return source[:start] + source[stop:]


def native_source(source):
    source = remove_between(source, '\tuint32_t rootMode = 0;', '\tgSmUfs.level = level;')
    source = source.replace('\tgSmUfs.level = level;', '\tif (level != 67) return false;\n\tgSmUfs.level = level;', 1)
    source = replace_once(source, '#include "Probe70Root.h"\n', '')
    source = replace_once(source, '\tvoid productionReport(void);\n', '')
    source = replace_once(source, '\tif (gSmUfs.level == 70) probe70Capture(0);\n', '')
    source = remove_between(source, '\tif (gSmUfs.level == 71) {', '\tgSmUfs.progressDone = 1;')
    source = remove_between(source, '// H1: the service stays registered', 'void NativeUfs::stop(')
    source = replace_once(source, '\t\tif (gSmUfs.level == 71) (void)SmUfsRootProduction::stop();\n', '')
    source = replace_once(source, '\t\tfor (unsigned retry = 0; retry < 4; retry++) {\n',
                          '\t\tfor (unsigned retry = 0; retry < 4; retry++) {\n'
                          '\t\t\tif (readReg(s, 0x800 + 4 * retry) & 0x80000000U) continue;\n')
    return 'extern "C" void smcdc91_draw(unsigned int, const char *);\n' + source


def runner_source(source):
    source = remove_between(source, '#include "Probe68Native.h"', '// Keep the 4-KiB range inventory')
    source = remove_between(source, '\tconst bool productionMode', '\tconst bool mediaMode')
    source = source.replace('\tconst bool mediaMode', '\tconst bool partitionMode = gSmUfs.level == 67;\n\tconst bool mediaMode', 1)
    for old, new in [(' || productionMode', ''), (' && !productionMode', ''),
                     ('productionMode ? 10000000 : 1500000', '1500000')]:
        source = source.replace(old, new)
    source = remove_between(source, '\t\t\t// H1 production gate', '\t\t\tif (inventoryMode')
    source = remove_between(source, '\t\t\t\tif (bsdMode) {', '\t\t\t\tstage = 64;')
    source = remove_between(source, '\tif (rootTraceMode) probe70Capture', '\tif (partitionMode) {\n\t\tconst bool finalized')
    anchor = '\trun();\n'
    source = replace_once(source, anchor, anchor + '\tif (startupLocked) IOLockUnlock(blockStartupGate);\n')
    start = source.index('\tif (partitionMode) {\n\t\tconst bool finalized')
    end = source.index('\tif (mediaMode) {\n\t\tconst bool finalized', start)
    stop = source[start:end]
    stop = replace_once(stop, '\t\tpanic("%s", text.bytes);',
        '\t\tkprintf("SMUFS101 partition proof complete\\n%s\\n", text.bytes);\n'
        '\t\tsmcdc91_draw(0, success ? "R101 UFS PARTITIONS PASS" : "R101 UFS PARTITIONS STOP");\n'
        '\t\tfor (;;) IOSleep(1000);')
    return source[:start] + stop + source[end:]


def storage_extents(report):
    return [row for row in report['extents'] if row['module'] == FAMILY]


def compile_partitions(scope):
    work, evidence = scope['w'], scope['E']
    local = work / 'ufs-partitions'
    local.mkdir()
    hashes, changes = {}, []
    transforms = {'NativeUfs.cpp': native_source, 'Probe59Runner.h': runner_source,
                  'Probe59Transport.h': lambda source: replace_once(
                      source, '\t\tif (poisoned) return r;',
                      '\t\tif (command == Command::WriteStore || command == Command::SyncStore) {\n'
                      '\t\t\tr.status = Status::Guard;\n\t\t\treturn r;\n\t\t}\n'
                      '\t\tif (poisoned) return r;')}
    for name, transform in transforms.items():
        original = (SOURCE / name).read_bytes()
        hashes[name] = scope['sha'](original)
        updated = transform(original.decode())
        (local / name).write_text(updated)
        changes.extend(difflib.unified_diff(original.decode().splitlines(True), updated.splitlines(True),
                                            'a/' + name, 'b/' + name))
    (evidence / 'ufs-partitions.patch').write_text(''.join(changes))
    record_path = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record_path.read_text().strip().rstrip(',')))
    output = work / 'UfsPartitions.o'
    command = [flag for flag in flags if not flag.startswith('-W')] + [
        '-I', str(local), '-I', str(SOURCE), '-I', str(SOURCE.parents[1] / 'package'),
        '-I', str(scope['B']['TREE'] / 'build/storage-abi/include'),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', local / 'NativeUfs.cpp', '-o', output,
    ]
    scope['run']('compile-ufs-partitions', command, cwd)
    hashes.update({p.name: scope['sha'](p.read_bytes()) for p in SOURCE.glob('*.h') if p.name not in hashes})
    dependencies = subprocess.check_output(['llvm-nm', '-uj', output], env=scope['ENV'], text=True).splitlines()
    root = scope['R'] / 'evidence'
    audit_path = root / 'r97-root-discovery/ram-analysis/storage-full-audit.json'
    audit = json.loads(audit_path.read_bytes())
    original = json.loads(gzip.decompress((root / 'r95-armdt/build/prelink.json.gz').read_bytes()))
    assert audit['static_checks_passed'] and audit['kernel_sha256'] == original['candidate_sha256']
    names = ('IOBlockStorageDevice', 'IOBlockStorageDriver', 'IOMedia', 'IOStorage',
             'IOPartitionScheme', 'IOGUIDPartitionScheme')
    imports = sorted(name for name in dependencies if any(cls in name for cls in names))
    assert imports and not any(n.endswith(('IOBlockStorageDeviceD0Ev', 'IOBlockStorageDeviceD1Ev')) for n in imports)
    bindings = {name: int(audit['import_records'][name]['target'], 16) for name in imports}
    extents = storage_extents(original)
    assert all(any(row['va'] <= address < row['va'] + row['size'] for row in extents) for address in bindings.values())
    assembly = work / 'ufs-storage-bindings.S'
    assembly.write_text(''.join(f'.globl {name}\n.set {name}, {address:#x}\n' for name, address in bindings.items()))
    aliases = work / 'ufs-storage-bindings.o'
    scope['run']('compile-ufs-storage-bindings', [flags[0], '-target', 'arm64-apple-ios16.0',
                 '-c', assembly, '-o', aliases], cwd)
    trace_source = SOURCE.parents[1] / 'package/SmGateTrace.c'
    trace = work / 'ufs-gate-trace.o'
    scope['run']('compile-ufs-gate-trace', [flags[0], '-target', 'arm64-apple-ios16.0',
                 '-ffreestanding', '-mkernel', '-mgeneral-regs-only', '-O2', '-c', trace_source, '-o', trace], cwd)
    for path in (trace_source, trace_source.with_suffix('.h')):
        hashes[path.name] = scope['sha'](path.read_bytes())
    scope['new'](evidence / 'ufs-source.json', dict(
        inputs=hashes, record_sha256=scope['sha'](record_path.read_bytes()),
        object_sha256=scope['sha'](output.read_bytes()), binding_object_sha256=scope['sha'](aliases.read_bytes()),
        audit_sha256=scope['sha'](audit_path.read_bytes()), storage_extents=extents,
        bindings=bindings, mode=67, root_policy_linked=False,
        private_media=True, write_and_sync_rejected_at_transport=True,
    ))
    return [output, aliases, trace]
