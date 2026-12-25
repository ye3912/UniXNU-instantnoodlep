"""Build the protected APFS provisioning stage above signed 20H392 startup."""
import json
from pathlib import Path
import runpy
from build_r127_data import DATA_BYTES, qualify

HERE = Path(__file__).resolve().parent
R127 = runpy.run_path(str(HERE / 'compile_r127.py'))
R119 = runpy.run_path(str(HERE / 'compile_r119.py'))
once = R127['once']


def extend_exec(source, stage_transform=None):
    stage = (HERE / 'IN2020DataStage.h').read_text()
    active = (HERE / 'IN2020FormatStage.h').read_text()
    if stage_transform is not None:
        active = stage_transform(active)
    source = once(source, stage, active)
    previous = '''        const int data_error = in2020_data_prepare(p, scratch_addr, map_page_size);
        printf("SMDATA127 RESULT errno=%d\\n", data_error);
        if (data_error) {
            in2020_first_exec_stop(data_error);
        }
'''
    return once(source, previous, '''        int format_error = in2020_format_prepare(p, scratch_addr);
        printf("SMPROT129 PREPARE errno=%d\\n", format_error);
        if (!format_error) {
            format_error = in2020_formatter_exec(p, scratch_addr);
        }
        if (format_error) {
            printf("SMPROT129 EXEC errno=%d\\n", format_error);
            in2020_first_exec_stop(format_error);
        }
        return;
''')


def compile_protected_data(scope, provider_transform=None, exit_transform=None):
    work = scope['w'] / 'protected-data'
    work.mkdir()
    tree = scope['source']
    units = [
        ('bank', tree / 'bsd/kern/kebab_file_keys.c', 'bsd/DEVELOPMENT/kern_exec.o.json'),
        ('provider', tree / 'iokit/Kernel/arm/KebabKeyStore.cpp', 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'),
        ('board', HERE / 'IN2020ProtectedData.c', 'bsd/DEVELOPMENT/kern_exec.o.json'),
    ]
    results = {}
    for name, source, spec in units:
        record = scope['OBJ'] / spec
        flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
        if name in ('bank', 'provider'):
            code = once(source.read_text(), '#if defined(KEBAB)', '#if defined(IN2020_BOARD)')
            if name == 'provider':
                if provider_transform is None:
                    # The original FS/FV resources are the formatter consumers.
                    code = once(code, '#include "kebab_aks_userclient_impl.h"', '')
                else:
                    code = provider_transform(code, source.parent)
                code = once(code, 'hardware Root +persistent bank retained; no test volume registration',
                             'volatile IN2020 root and bank; no persistent storage')
        else:
            code = source.read_text()
        overlay = work / source.name
        overlay.write_text(code)
        obj = overlay.with_suffix('.o')
        scope['run']('compile-protected-' + name, flags + ['-iquote', str(source.parent),
            '-I', str(tree / 'bsd/kern'), '-Wno-everything', '-c', overlay, '-o', obj], cwd)
        scope['inputs'].append(obj)
        results[name] = dict(input_sha256=scope['sha'](source.read_bytes()),
                             overlay_sha256=scope['sha'](overlay.read_bytes()),
                             object_sha256=scope['sha'](obj.read_bytes()))
    curve = scope['OBJ'] / 'libkern/DEVELOPMENT/kebab_x25519.o'
    assert scope['inputs'].count(curve) == 1
    results['curve'] = dict(reused=True, object_sha256=scope['sha'](curve.read_bytes()))
    relative = 'bsd/kern/kern_exit.c'
    source = tree / relative
    code = source.read_text()
    anchor = 'void\nexit(proc_t p, struct exit_args *uap, int *retval)\n{\n'
    code = once(code, anchor, anchor + '    extern void in2020_formatter_exit(proc_t, int);\n'
               '    in2020_formatter_exit(p, uap->rval);\n')
    if exit_transform is not None:
        code = exit_transform(code)
    output = work / source.name
    output.write_text(code)
    results['exit'] = R119['compile_replacement'](scope, relative, output, [], 'protected-formatter-exit')
    scope['new'](scope['E'] / 'protected-data-source.json', dict(
        units=results, cpx_header_sha256=scope['sha'](
            (tree / 'iokit/Kernel/arm/kebab_block_crypto_impl.h').read_bytes()),
        board_cpx_sha256=scope['sha']((HERE / 'IN2020RamDataProtection.h').read_bytes()),
        stage_sha256=scope['sha']((HERE / 'IN2020FormatStage.h').read_bytes()),
        seed_signed_owner_preserved=True, persistent=False, hardware_tested=False))


def build(stage='r129-protected-data', data_bytes=DATA_BYTES, qualify_data=qualify,
          stage_transform=None, ram_defines=(), provider_transform=None, stage_compile=None,
          exit_transform=None, exec_transform=None):
    path = HERE / 'compile_r127.py'
    recipe = path.read_text()
    recipe = once(recipe, "'r116-trust-cache', 'r127-native-data'", f"'r116-trust-cache', {stage!r}")
    recipe = once(recipe, 'from build_r127_data import DATA_BYTES, owner_offset, qualify',
                  'from build_r127_data import owner_offset\nDATA_BYTES = SEED_BYTES\nqualify = QUALIFY_SEED')
    start = recipe.index('    return once(source, marker, marker + ')
    end = recipe.index('\n\n\ndef compile_data', start)
    recipe = (recipe[:start] + recipe[start:end].replace('    return once(', '    source = once(', 1) +
              '\n    return EXTEND_EXEC(source)' + recipe[end:])
    marker = "'-mgeneral-regs-only', '-Wno-everything', '-c', source, '-o', obj,"
    recipe = once(recipe, marker, """'-mgeneral-regs-only', '-Wno-everything',
        '-DIN2020_PROTECTED_DATA=1', '-I', str(scope['source'] / 'bsd/kern'),
        '-I', str(scope['source'] / 'iokit/Kernel/arm'), *RAM_DEFINES, '-c', source, '-o', obj,""")
    main = '\n\nif __name__ == \'__main__\':'
    recipe = once(recipe, main, '\n    COMPILE_PROTECTED(scope)\n' + main)

    def compile_stage(scope):
        compile_protected_data(scope, provider_transform, exit_transform)
        if stage_compile is not None:
            stage_compile(scope)

    def extend(source):
        source = extend_exec(source, stage_transform)
        return exec_transform(source) if exec_transform is not None else source

    exec(compile(recipe, str(path), 'exec'), dict(__file__=str(path), __name__='__main__',
         SEED_BYTES=data_bytes, QUALIFY_SEED=qualify_data,
         EXTEND_EXEC=extend,
         COMPILE_PROTECTED=compile_stage,
         RAM_DEFINES=ram_defines))


if __name__ == '__main__':
    build()
