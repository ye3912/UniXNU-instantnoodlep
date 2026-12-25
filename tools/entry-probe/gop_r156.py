"""Connect GF's validated full-frame handoff to the IN2020 screen writers."""
import json
from pathlib import Path
import sys

from compile_r134 import once

STAGE = 'r156-gop-console-handoff'
PARENT = 'r155-image4-nonce'
SCREEN_WRITERS = {
    'pexpert/arm/pe_serial.c': (
        'fbcon_init(void)\n{', 'fbcon_transmit_data(uint8_t c)\n{',
    ),
    'osfmk/console/serial_console.c': ('\tcons_ops[idx].putc(c, poll);',),
}


def gop_source(source):
    source = once(source, 'int kebab_console_muted = 1;  /* normal boot logs go to USB; panic still draws */',
                  'int kebab_console_muted;  /* GF first-frame handoff owns normal panel output. */')
    source = once(source, '    int quiet = 0;\n    if (!PE_parse_boot_argn("kebabfb_noconsole", &quiet, sizeof(quiet))) {\n'
                         '        PE_parse_boot_argn("-cf", &quiet, sizeof(quiet));\n    }',
                  '    int quiet = 1;\n    (void)PE_parse_boot_argn("kebabfb_noconsole", &quiet, sizeof(quiet));')
    source = once(source, '    kebab_console_muted = 1;', '    __atomic_store_n(&kebab_console_muted, 1, __ATOMIC_RELEASE);')
    assert source.count('kebab_console_muted = 0;') == 2
    source = source.replace('kebab_console_muted = 0;', '__atomic_store_n(&kebab_console_muted, 0, __ATOMIC_RELEASE);')
    anchor = '        if (valid) {\n            kebab_fb_handoff_console'
    source = once(source, anchor, '        if (valid) {\n            const bool already_paused = fConsolePaused;\n'
                  '            kebab_fb_handoff_console')
    anchor = '''                trace.bytes += (uint64_t)(right - left) * 4;
            }
        } else trace.rejected++;'''
    return once(source, anchor, '''                trace.bytes += (uint64_t)(right - left) * 4;
            }
            if (!already_paused && fConsolePaused) {
                __asm__ volatile("dsb oshst" ::: "memory");
                IOLog("SMGOP156 FIRST_FULL_FRAME swap=%u bytes=%llu width=%u height=%u\\n",
                    swapID, trace.bytes, fWidth, fHeight);
            }
        } else trace.rejected++;''')


def writer_source(relative, source):
    if relative == 'pexpert/arm/pe_serial.c':
        first = SCREEN_WRITERS[relative][0]
        source = once(source, 'static void\n' + first, '''extern int kebab_console_muted;

static inline bool
in2020_fbcon_muted(void)
{
    return __atomic_load_n(&kebab_console_muted, __ATOMIC_ACQUIRE) && !panic_active();
}

static void
''' + first)
        for entry in SCREEN_WRITERS[relative]:
            source = once(source, entry, entry + '''
    if (in2020_fbcon_muted()) {
        return;
    }
'''.rstrip())
        return source
    primary = SCREEN_WRITERS[relative][0]
    # The raw CDC hook runs above this function. The alternate video sink is
    # cut off here without disabling panic output or physical serial devices.
    return once(source, primary, '''#if defined(IN2020_BOARD)
    if (idx == VC_CONS_OPS) {
        extern int kebab_console_muted;
        if (__atomic_load_n(&kebab_console_muted, __ATOMIC_ACQUIRE) && !panic_active()) {
            return;
        }
    }
#endif
''' + primary)


def configure(scope):
    scope['postprocess_gop'] = gop_source
    evidence = {}
    for relative in SCREEN_WRITERS:
        source = scope['fixture'] / relative
        before = source.read_text()
        after = writer_source(relative, before)
        candidate = scope['w'] / ('gop-' + source.name)
        candidate.write_text(after)
        record, = scope['OBJ'].rglob(source.stem + '.o.json')
        spec = json.loads(record.read_text().strip().rstrip(','))
        flags, cwd = scope['mb'].compile_flags(spec)
        output = candidate.with_suffix('.o')
        command = flags + [
            '-UXNU_QCOM_USB_DEBUG', '-DXNU_QCOM_USB_DEBUG=1', '-I' + str(scope['M'] / 'include'),
            '-iquote', str((scope['source'] / relative).parent), '-c', candidate, '-o', output,
        ]
        baseline = (Path(spec['directory']) / spec['output']).resolve() if 'output' in spec else record.with_suffix('')
        previous = scope['compiled'][baseline]
        assert previous.is_file()
        scope['run']('compile-r156-' + source.stem, command, cwd)
        scope['compiled'][baseline] = output
        evidence[relative] = dict(before=scope['sha'](before.encode()), after=scope['sha'](after.encode()))
    scope['new'](scope['E'] / 'screen-writers.json', evidence)


def build():
    from nonce_r155 import build as build_restore

    build_restore(STAGE, configure)


def package():
    from package_r132 import package as build_image

    build_image(STAGE, PARENT, PARENT, (b'SMGOP156 FIRST_FULL_FRAME', b'SMNONCE155 ACTIVE'),
                __file__, expected_executables=17, output_date='2026-11-23')


def efi():
    from audit_r130_handoff import audit
    from package_r131 import PROPERTY as DEFAULT_PROPERTY, VALUE as DEFAULT_VALUE
    from package_r151 import PROPERTY, VALUE

    audit(STAGE, (DEFAULT_PROPERTY, DEFAULT_VALUE.hex()), (PROPERTY, VALUE))


def verify():
    from verify_r152 import E, read, verify as verify_image

    current, before = E.parent / STAGE, E.parent / PARENT
    writers = read(current / 'build/screen-writers.json')
    assert set(writers) == set(SCREEN_WRITERS)
    assert all(row['before'] != row['after'] for row in writers.values())
    display = read(current / 'build/gop-source.json')
    old = read(before / 'build/gop-source.json')
    assert display['KebabFramebuffer.cpp']['compiled_sha256'] != old['KebabFramebuffer.cpp']['compiled_sha256']
    assert display['KebabSurface.cpp']['compiled_sha256'] == old['KebabSurface.cpp']['compiled_sha256']
    key = 'build/nonce-init-source.json'
    candidate, parent = read(current / key), read(before / key)
    for field in ('compiled_source_sha256', 'cdc_compiled_sources', 'restore_only', 'arm_timeout_ms'):
        assert candidate[field] == parent[field]
    verify_image(STAGE, PARENT, markers=(b'SMGOP156 FIRST_FULL_FRAME', b'SMNONCE155 ACTIVE',
                                      b'KEBAB FB CONSOLE: normal-screen=0 usb-tee=1 panic-screen=1'))


def finish():
    from finalize_r152 import finalize

    finalize(STAGE, 'r153-nonce-wait', ('r154-nonce-time', PARENT, STAGE), output_date='2026-11-23')


if __name__ == '__main__':
    steps = dict(build=build, package=package, efi=efi, verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
