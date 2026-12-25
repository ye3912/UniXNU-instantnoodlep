"""Build the verified volatile Data provider into the r126 native startup path."""
import json
from pathlib import Path
import runpy
import subprocess

from build_r127_data import DATA_BYTES, owner_offset, qualify

HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / 'compile_r126.py'))
once = PREVIOUS['once']


def exec_source(original):
    source = PREVIOUS['exec_source'](original)
    marker = '\nvoid\nload_init_program(proc_t p)'
    stage = (HERE / 'IN2020DataStage.h').read_text()
    source = once(source, marker, '\n' + stage + marker)
    marker = '        in2020_dyld_start_cdc();\n'
    return once(source, marker, marker + '''        const int data_error = in2020_data_prepare(p, scratch_addr, map_page_size);
        printf("SMDATA127 RESULT errno=%d\\n", data_error);
        if (data_error) {
            in2020_first_exec_stop(data_error);
        }
''')


def compile_data(scope):
    PREVIOUS['compile_dyld'](scope)
    work = scope['w'] / 'data-ram'
    work.mkdir()
    identity = work / 'IN2020DataIdentity.h'
    digest = ', '.join(f'{x:#04x}' for x in bytes.fromhex(METADATA['sha256']))
    identity.write_text(
        f'#define IN2020_DATA_SIZE {DATA_BYTES}U\n'
        f'#define IN2020_DATA_OFFSET {owner_offset()}ULL\n'
        f'#define IN2020_DATA_UUID {json.dumps(METADATA["volume_uuid"])}\n'
        f'static const uint8_t in2020_data_expected_sha256[32] = {{{digest}}};\n')

    # Reuse the r126 C++ compile record and its already linked storage ABI.
    source = HERE / 'IN2020DataRamBlock.cpp'
    record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    obj = work / 'IN2020DataRamBlock.o'
    scope['run']('compile-volatile-data-block', [flag for flag in flags if not flag.startswith('-W')] + [
        '-I', str(work), '-I', str(scope['B']['TREE'] / 'build/storage-abi/include'),
        '-mgeneral-regs-only', '-Wno-everything', '-c', source, '-o', obj,
    ], cwd)
    imports = subprocess.check_output(['llvm-nm', '-uj', obj], env=scope['ENV'], text=True).splitlines()
    baseline = HERE.parents[1] / 'evidence/r126-launchd/build/appos-driver.json'
    pinned = json.loads(baseline.read_bytes())['storage_bindings']
    bindings = {name: pinned[name] for name in imports if 'IOBlockStorageDevice' in name or 'IOMedia' in name}
    assert bindings
    scope['inputs'].append(obj)
    scope['new'](scope['E'] / 'data-driver.json', dict(
        source_sha256=scope['sha'](source.read_bytes()), identity_sha256=scope['sha'](identity.read_bytes()),
        object_sha256=scope['sha'](obj.read_bytes()), storage_bindings=bindings,
        data_offset=owner_offset(), data_bytes=DATA_BYTES, data_sha256=METADATA['sha256'],
        data_uuid=METADATA['volume_uuid'], read_write=True, persistent=False))


if __name__ == '__main__':
    METADATA = qualify()
    # The original owner policy reads and authenticates only the immutable prefix.
    # Recognize the two-slice transport without changing the signed policy itself.
    owner_script = HERE / 'build_r114_owner.py'
    owner_recipe = owner_script.read_text()
    owner_recipe = once(owner_recipe, 'range[1]!=transportBytes||',
                        f'range[1]!=transportBytes+{DATA_BYTES}ULL||')
    owner = {'__file__': str(owner_script)}
    exec(compile(owner_recipe, str(owner_script), 'exec'), owner)

    path = HERE / 'compile_r116.py'
    recipe = path.read_text().replace('r116-trust-cache', 'r127-native-data')
    recipe = once(recipe, "['instrument_exec'] = instrument_exec", "['instrument_exec'] = DATA_EXEC")
    recipe = once(recipe, '        compile_startup(scope)\n', '        compile_startup(scope)\n        COMPILE_DATA(scope)\n')
    marker = "    PREVIOUS['compile_windows'].__globals__['instrument_exec'] = DATA_EXEC"
    recipe = once(recipe, marker, marker + "\n    PREVIOUS['compile_windows'].__globals__['OWNER'] = DATA_OWNER")
    exec(compile(recipe, str(path), 'exec'), {'__file__': str(path), '__name__': '__main__',
         'DATA_EXEC': exec_source, 'COMPILE_DATA': compile_data, 'DATA_OWNER': owner})
