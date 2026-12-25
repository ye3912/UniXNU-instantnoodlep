"""Reuse the GF 20H392 UI wait and migration observers with IN2020 CDC."""
import json
from pathlib import Path
import sys

from compile_r134 import once
import gop_r156

HERE = Path(__file__).resolve().parent
STAGE = 'r157-migration-observer'
PARENT = gop_r156.STAGE
BSD = 'bsd/kern/kebab_bootdiag.c'
MACH = 'osfmk/kern/kebab_bootdiag.c'
PREFERENCES = 'bsd/kern/kebab_migration_status_impl.h'
REFERENCE = {
    BSD: 'fd2a43321533c6b1dbca88a6d4b3b166f0318ed0dd54cb996971ca90978a5858',
    MACH: '2059ec36bdb0eb0dde53b558bd58f039be73ea3044f9367acead4de05755760a',
    PREFERENCES: 'f78ae6a0317c5daafddfcc8b0d47d7a2581ce7b7a86758b19b50dccc9351bc88',
}
MARKERS = (b'SMGOP156 FIRST_FULL_FRAME', b'SMNONCE155 ACTIVE',
           b'SMUI157 SAMPLE_BEGIN', b'SMUI157 SAMPLE_END', b'checkin-completed=%u',
           b'com.apple.DataMigration.plist')


def between(source, first, last):
    start = source.index(first)
    return source[start:source.index(last, start + len(first))]


def mach_source(original):
    includes = between(original, '#include <kern/task.h>', '#include <ipc/ipc_space.h>')
    includes += '#include <IOKit/IOLib.h>\n'
    stack = between(original, '/* Caller holds sched_lock', '/* Public64-bit dyld_all_image_infos')
    stack = once(stack, ',trap,options,bits_size,ports,voucher_id,desc_rcv', '')
    stack = once(stack, '#include "kebab_mach_wait_ipc_impl.h"\n', '')
    stack = once(stack, between(stack, '    site->trap=', '    return true;'), '')
    stack = once(stack, between(stack, '    /* The caller\'s task reference', '\ttask_lock(task);'), '')
    stack = once(stack, '            kebab_mach_wait_report(space,label,tid,&site);\n', '')
    stack = once(stack, '\tif (space != IS_NULL) is_release(space);\n', '')

    # GF flushes its private USB worker. IN2020's independent CDC worker drains
    # the ring while the observing thread sleeps outside all locks.
    drain = between(stack, '/* These fixed reports', 'static void\nkebab_task_threads_report')
    stack = once(stack, drain, '''static void
kebab_observer_drain(void)
{
    IOSleep(100);
}

''')
    wrapper = '''void kebab_migration_wrapper_task_report(task_t task);
void kebab_migration_wrapper_task_report(task_t task)
{
    kebab_task_threads_report(task, "MIG-W", true, 16);
}
'''
    copy_user = between(original, 'static bool\nkebab_plugin_user_copy',
                        '/* Fixed original20H392 shell completion')
    shell_type = between(original, 'struct kebab_shell_ack_state', '/* Fixed20H392 WindowServer')
    shell = between(original, 'static int\nkebab_shell_ack_snapshot',
                    'static bool\nkebab_plugin_image_uuid')
    shell = once(shell, '    extern void kebab_usb_log_flush(void);\n', '')
    shell = once(shell, '    kebab_usb_log_flush();', '    kebab_observer_drain();')
    return includes + stack + wrapper + copy_user + shell_type + shell


def prefs_source(original):
    raw = between(original, '    if (!error && bytes) {', '    if (bytes) {bzero')
    source = once(original, raw, '')
    source = once(source, '    extern void kebab_usb_log_flush(void);\n    kebab_usb_log_flush();', '    IOSleep(100);')
    source = once(source, '    printf("KEBAB MGS: observer end;', '''    kebab_mgs_file(4, "/private/var/mobile/Library/Preferences/com.apple.DataMigration.plist", false);
    kebab_mgs_file(5, "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist", false);
    printf("KEBAB MGS: observer end;''')
    return source.replace('private bytes, no writes', 'metadata and read status, no writes')


def bsd_source(original, preferences, glue):
    includes = between(original, '#include <sys/param.h>', 'extern void kebab_pid1_task_report')
    selector = between(original, 'struct kebab_migrator_snapshot', '/* Fixed canonical Data paths')
    selector = once(selector, '    if (snapshot->expected_uuid) proc_getexecutableuuid(process, uuid, sizeof(uuid));',
                    '    proc_getexecutableuuid(process, uuid, sizeof(uuid));')
    selector = once(selector, '            snapshot->pid = proc_pid(process);snapshot->uid = proc_getuid(process);',
                    '            memcpy(snapshot->uuid, uuid, sizeof(uuid));\n'
                    '            snapshot->pid = proc_pid(process);snapshot->uid = proc_getuid(process);')
    selector = once(selector, 'bool found; unsigned uuid_refused;', 'bool found; unsigned uuid_refused; uint8_t uuid[16];')
    return (includes + '#include <IOKit/IOLib.h>\n'
            'extern boolean_t ml_at_interrupt_context(void);\n'
            'extern boolean_t ml_get_interrupts_enabled(void);\n'
            'extern int get_preemption_level(void);\n' + selector + preferences + glue)


def launch_source(source):
    callsite = '    const int nonce_status = in2020_nonce_restore();'
    return once(source, callsite, '''    extern void in2020_migration_arm(void);
    in2020_migration_arm();

''' + callsite)


def gop_source(source):
    source = gop_r156.gop_source(source)
    anchor = 'int kebab_console_muted;  /* GF first-frame handoff owns normal panel output. */'
    source = once(source, anchor, 'extern "C" void in2020_migration_first_frame(void);\n' + anchor)
    anchor = '                    swapID, trace.bytes, fWidth, fHeight);'
    return once(source, anchor, anchor + '\n                in2020_migration_first_frame();')


def configure(scope, *, bsd_transform=None, mach_transform=None,
              stage=STAGE, delays=(20, 120)):
    gop_r156.configure(scope)
    scope['postprocess_gop'] = gop_source
    inputs = {}
    for relative, digest in REFERENCE.items():
        raw = (scope['source'] / relative).read_bytes()
        if scope['sha'](raw) != digest:
            raise ValueError(f'Unexpected GF observer source: {relative}')
        inputs[relative] = raw.decode()
    glue = (HERE / 'IN2020MigrationObserver.inc').read_text()
    prefs = prefs_source(inputs[PREFERENCES])
    bsd = bsd_source(inputs[BSD], prefs, glue)
    mach = mach_source(inputs[MACH])
    units = {BSD: bsd_transform(bsd) if bsd_transform else bsd,
             MACH: mach_transform(mach) if mach_transform else mach}
    for relative, name in ((BSD, 'bsd'), (MACH, 'mach')):
        postprocess = scope.get(f'postprocess_migration_{name}')
        if postprocess is not None:
            units[relative] = postprocess(units[relative])
    revision = stage.split('-', 1)[0]
    receipt = {}
    for relative, source in units.items():
        group = relative.split('/')[0]
        candidate = scope['w'] / (group + '-migration-observer.c')
        candidate.write_text(source)
        record = scope['OBJ'] / group / 'DEVELOPMENT/kebab_bootdiag.o.json'
        spec = json.loads(record.read_text().strip().rstrip(','))
        flags, cwd = scope['mb'].compile_flags(spec)
        output = candidate.with_suffix('.o')
        scope['run'](f'compile-{revision}-{group}', flags + ['-c', candidate, '-o', output], cwd)
        baseline = (Path(spec['directory']) / spec['output']).resolve()
        assert baseline in scope['inputs'] and baseline not in scope['compiled']
        scope['compiled'][baseline] = output
        receipt[relative] = dict(source_sha256=scope['sha'](candidate.read_bytes()),
                                 object_sha256=scope['sha'](output.read_bytes()))
    scope['new'](scope['E'] / 'migration-observer.json', dict(
        gf_reference=REFERENCE, objects=receipt, callout_delay_seconds=list(delays),
        raw_preference_bytes_emitted=False, first_full_frame_required=True))


def build():
    from nonce_r155 import build as build_restore

    build_restore(STAGE, configure, launch_source)


def package():
    from package_r132 import package as build_image

    build_image(STAGE, PARENT, PARENT, MARKERS, __file__,
                expected_executables=17, output_date='2026-11-23')


def efi(stage=STAGE):
    from audit_r130_handoff import audit
    from package_r131 import PROPERTY as DEFAULT_PROPERTY, VALUE as DEFAULT_VALUE
    from package_r151 import PROPERTY, VALUE

    audit(stage, (DEFAULT_PROPERTY, DEFAULT_VALUE.hex()), (PROPERTY, VALUE))


def verify(stage=STAGE, parent_stage=PARENT, markers=MARKERS):
    from verify_r152 import E, read, verify as verify_image

    current, parent = E.parent / stage, E.parent / parent_stage
    observer = read(current / 'build/migration-observer.json')
    assert observer['gf_reference'] == REFERENCE and set(observer['objects']) == {BSD, MACH}
    assert read(current / 'build/screen-writers.json') == read(parent / 'build/screen-writers.json')
    nonce = 'build/nonce-init-source.json'
    assert read(current / nonce)['cdc_compiled_sources'] == read(parent / nonce)['cdc_compiled_sources']
    verify_image(stage, parent_stage, markers=markers)


def finish():
    from finalize_r152 import finalize

    finalize(STAGE, 'r154-nonce-time', ('r155-image4-nonce', PARENT, STAGE), output_date='2026-11-23')


if __name__ == '__main__':
    steps = dict(build=build, package=package, efi=efi, verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
