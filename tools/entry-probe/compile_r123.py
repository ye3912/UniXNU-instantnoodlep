"""Apply UniXNU's native ARM PAN board declaration to the r122 build."""
import json
from pathlib import Path
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / 'compile_r122.py'))
once = PREVIOUS['once']
BOARD = 'pexpert/pexpert/arm64/BCM2837.h'
PAN_UNITS = (
    'osfmk/arm/arm_init.c',
    'osfmk/arm/pmap/pmap.c',
    'osfmk/arm64/copyio.c',
    'osfmk/arm64/pcb.c',
    'osfmk/arm64/platform_tests.c',
    'osfmk/kdp/ml/arm/kdp_vm.c',
    'osfmk/tests/kernel_tests.c',
    'bsd/tests/bsd_tests.c',
)


def exec_source(source):
    source = PREVIOUS['exec_source'](source)
    return once(source, '        in2020_dyld_start_cdc();', '''        const uint64_t mmfr1 = __builtin_arm_rsr64("ID_AA64MMFR1_EL1");
        const uint64_t sctlr = __builtin_arm_rsr64("SCTLR_EL1");
        printf("SMPAN123 PRE_EXEC feature=%u span=%u\\n",
            (unsigned int)((mmfr1 >> 20) & 0xf), (unsigned int)((sctlr >> 23) & 1));
        in2020_dyld_start_cdc();''')


def compile_pan(scope):
    root = scope['source']
    fixture = scope['w'] / 'native-pan'
    board = fixture / BOARD
    board.parent.mkdir(parents=True)
    old = (root / BOARD).read_bytes()
    assert b'__ARM_PAN_AVAILABLE__' not in old
    board.write_bytes(old)
    patch = scope['H']['CORE'] / 'patches/xnu/native-arm-pan.patch'
    scope['run']('apply-native-arm-pan', ['git', 'apply', '--check', patch], fixture)
    scope['run']('apply-native-arm-pan-checked', ['git', 'apply', patch], fixture)
    patched = board.read_bytes()
    assert b'#if defined(XNU_NATIVE_PAN) && XNU_NATIVE_PAN\n#define __ARM_PAN_AVAILABLE__' in patched
    scan = subprocess.check_output([
        'git', '-C', root, 'grep', '-l', '-E',
        '__ARM_PAN_AVAILABLE__|PSR64_KERNEL_DEFAULT', '--', 'bsd', 'osfmk',
    ], text=True, env=scope['ENV']).splitlines()
    consumers = sorted(path for path in scan if Path(path).suffix in ('.c', '.cpp', '.s'))
    assert consumers == sorted(PAN_UNITS), consumers
    compiler = PREVIOUS['PREVIOUS']['PREVIOUS']['PREVIOUS']['compile_replacement']
    results = {}
    for path in sorted(PAN_UNITS):
        original = root / path
        candidate = fixture / original.name
        candidate.write_bytes(original.read_bytes())
        record, = scope['OBJ'].rglob(original.stem + '.o.json')
        spec = json.loads(record.read_text().strip().rstrip(','))
        args, cwd = scope['mb'].compile_flags(spec)
        assert 'XNU_NATIVE_PAN=1' in ' '.join(args)
        # Check both the original macro state and the exact include path used by the repair.
        anchor = ['-E', '-dM', original]
        before = scope['run']('pan-before-' + original.stem, args + anchor, cwd).stdout
        after = scope['run']('pan-after-' + original.stem, args[:1] + ['-I' + str(fixture / 'pexpert')] + args[1:] + anchor, cwd).stdout
        assert '#define __ARM_PAN_AVAILABLE__' not in before
        assert '#define __ARM_PAN_AVAILABLE__ 1\n' in after
        result = compiler(scope, path, candidate, [], 'pan-' + original.stem, (fixture / 'pexpert',))
        assert result['compiled_sha256'] == result['original_sha256']
        results[path] = result
    scope['new'](scope['E'] / 'native-pan-source.json', dict(
        patch_sha256=scope['sha'](patch.read_bytes()),
        original_header_sha256=scope['sha'](old),
        patched_header_sha256=scope['sha'](patched),
        consumers=results,
        parent_macro_undefined=True,
    ))
    (scope['E'] / 'native-arm-pan.patch').write_bytes(patch.read_bytes())


def compile_dyld(scope):
    PREVIOUS['compile_dyld'](scope)
    compile_pan(scope)


if __name__ == '__main__':
    path = HERE / 'compile_r116.py'
    recipe = path.read_text().replace('r116-trust-cache', 'r123-native-pan')
    recipe = once(recipe, "['instrument_exec'] = instrument_exec", "['instrument_exec'] = DYLD_EXEC")
    recipe = once(recipe, '        compile_startup(scope)\n', '        compile_startup(scope)\n        COMPILE_DYLD(scope)\n')
    exec(compile(recipe, str(path), 'exec'), {'__file__': str(path), '__name__': '__main__',
         'DYLD_EXEC': exec_source, 'COMPILE_DYLD': compile_dyld})
