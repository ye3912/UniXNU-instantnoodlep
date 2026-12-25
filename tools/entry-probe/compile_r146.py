"""Activate the existing GF GOP and IOSurface implementations on IN2020."""
import json

from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once
from compile_r137 import exec_source, exit_source
from compile_r145 import HERE, compile_nvram, launch_with_platform_nvram

STAGE = 'r146-gop-enumeration'
GEOMETRY = HERE / 'IN2020GopEnumeration.inc'
DISPLAY_INPUTS = {
    'KebabFramebuffer.cpp': '499968a1f9cf914c1e0c7fb92d0d7203210b25f53a2a519e8389b326faa941e6',
    'KebabSurface.cpp': 'a06758d77bee014f3e75358437893f1b31cffff071ce278236a831b1cba62eff',
}
TABLE = 'iokit/KernelConfigTables.cpp'


def framebuffer_source(source):
    # Only the original live display path is used. The GF boot-logo and
    # interactive screenshot hooks depend on other board-specific services.
    first = source.index('        if (fb->fBootLogoRetained && !kebab_keys_boot_logo_idle_allowed())')
    end = source.index('        }\n\t\tif (!fb->fOffApplied)', first) + len('        }\n')
    source = source[:first] + source[end:]
    first = source.index('    bool keep_boot_logo = false;')
    end = source.index('    IOLockLock(fb->fLock);', first)
    source = source[:first] + source[end:]
    first = source.index('        if (keep_boot_logo)')
    end = source.index('        fb->fOffApplied = true;', first)
    source = source[:first] + '        fb->blank();\n' + source[end:]
    first = source.index('/* Read-only diagnostic provider.')
    end = source.index('bool\nIOMobileFramebufferUserClient::initWithTask', first)
    source = source[:first] + source[end:]
    source = once(source, '\tint native = 0;', '\tint native = 1;')
    return source + '\n' + GEOMETRY.read_text()


def match_surface(source):
    first = source.index('    "     \'IOClass\'         = IOCoreSurfaceRoot;"')
    first = source.rindex('    "   {"\n', 0, first)
    last = source.index('    "   },"\n', first) + len('    "   },"\n')
    gf_personality = source[first:last]
    assert "'IOResourceMatch' = IOBSD" in gf_personality
    return once(source, '#if defined(ARM64_BOARD_CONFIG_NEGRONI)',
                '#if defined(IN2020_BOARD) && !defined(KEBAB)\n'
                + gf_personality + '#endif\n#if defined(ARM64_BOARD_CONFIG_NEGRONI)')


def launch(source):
    source = launch_with_platform_nvram(source).replace('SMLAUNCH145', 'SMLAUNCH146')
    anchor = '    in2020_start_ram_nvram();'
    return once(source, anchor, anchor + '''
    extern void in2020_start_gop_enumeration(void);
    in2020_start_gop_enumeration();''')


def compile_display(scope):
    compile_nvram(scope)
    record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    facts = {}
    for unit, sha in DISPLAY_INPUTS.items():
        original = scope['source'] / 'iokit/Kernel/arm' / unit
        raw = original.read_bytes()
        assert scope['sha'](raw) == sha, unit
        source = scope['w'] / unit
        if unit == 'KebabFramebuffer.cpp':
            display = framebuffer_source(raw.decode())
            transform = scope.get('postprocess_gop')
            source.write_text(transform(display) if transform else display)
        else:
            source.write_bytes(raw)
        obj = source.with_suffix('.o')
        scope['run']('compile-r146-' + source.stem,
                     flags + ['-DKEBAB=1', '-iquote', str(original.parent), '-c', source, '-o', obj], cwd)
        scope['inputs'].append(obj)
        facts[unit] = dict(source_sha256=sha, compiled_sha256=scope['sha'](source.read_bytes()),
                           object_sha256=scope['sha'](obj.read_bytes()))
    # Start from the table already composed by the ArmDT and UFS recipe.
    prior = scope['w'] / 'platform-source' / TABLE
    table = scope['w'] / 'KernelConfigTables.cpp'
    table.write_text(match_surface(prior.read_text()))
    record = scope['OBJ'] / 'iokit/DEVELOPMENT/KernelConfigTables.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    original = record.with_suffix('')
    assert scope['compiled'][original] == scope['w'] / 'KernelConfigTables.cpo'
    obj = table.with_name('KernelConfigTables-gop.cpo')
    assert obj != scope['compiled'][original]
    scope['run']('compile-r146-surface-matching',
                 flags + ['-c', table, '-o', obj], cwd)
    scope['compiled'][original] = obj
    facts['matching'] = dict(prior_sha256=scope['sha'](prior.read_bytes()),
                             compiled_sha256=scope['sha'](table.read_bytes()),
                             object_sha256=scope['sha'](obj.read_bytes()))
    scope['new'](scope['E'] / 'gop-source.json', facts)


if __name__ == '__main__':
    build_restore(STAGE, lambda source: finish_stage(source, launch), live_provider,
                  compile_display, exit_source, exec_source)
