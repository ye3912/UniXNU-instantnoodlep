"""Build the r114 root path plus diagnostics around the original PID 1 exec."""
from pathlib import Path
import difflib
import hashlib
import json
import runpy

HERE = Path(__file__).resolve().parent
OWNER = runpy.run_path(str(HERE / 'build_r114_owner.py'))
once = OWNER['once']


def root_consumer(code, folder, evidence):
    code = OWNER['root_consumer'](code, folder, evidence)
    header = HERE / 'IN2020FirstExec.h'
    (folder / header.name).write_bytes(header.read_bytes())
    code = once(code, '#include "IN2020NativeRootStage.h"',
                '#include "IN2020NativeRootStage.h"\n#include "IN2020FirstExec.h"')
    original = 'if (in2020_native_root_requested()) in2020_owner_devfs_stop(in2020_devfs_error);'
    code = once(code, original, '''if (in2020_native_root_requested()) {
            if (in2020_devfs_error || !in2020_first_exec_requested())
                in2020_owner_devfs_stop(in2020_devfs_error);
            in2020_native_devfs_error = in2020_devfs_error;
            in2020_native_root_stage = 5;
            printf("SMEXEC115 DEVFS errno=0; continuing to native init\\n");
        }''')
    code = once(code, 'if (in2020_native_root_requested()) in2020_native_root_stop("DEVFS_NOT_CALLED", ENOTSUP);',
                'if (in2020_native_root_requested() && in2020_native_root_stage != 5)\n'
                '        in2020_native_root_stop("DEVFS_NOT_CALLED", ENOTSUP);')
    code = once(code, '\tsiginit(kernproc);', '\tsiginit(kernproc);\n'
                '    if (in2020_first_exec_requested()) in2020_first_exec_preflight();')
    code = once(code, '\tload_init_program(p);', '''    if (in2020_first_exec_requested()) {
        in2020_first_exec_armed = true;
        printf("SMEXEC115 INIT pid=%d\\n", proc_getpid(p));
    }
\tload_init_program(p);''')
    (evidence / 'first-exec-bsd.json').write_text(json.dumps(dict(
        header_sha256=hashlib.sha256(header.read_bytes()).hexdigest(),
        compiled_bsd_sha256=hashlib.sha256(code.encode()).hexdigest()), indent=2) + '\n')
    return code


def instrument_exec(original):
    code = once(original, 'static int exec_activate_image(struct image_params *imgp);', '''extern bool in2020_first_exec_armed;
extern void in2020_first_exec_stop(int error) __attribute__((noreturn));
static int in2020_first_exec_late_error;

static int exec_activate_image(struct image_params *imgp);''')
    line = '\tlret = load_machfile(imgp, mach_header, thread, &map, &load_result);'
    code = once(code, line, line + '''
    if (in2020_first_exec_armed && proc_getpid(p) == 1)
        printf("SMEXEC115 MACH load_return=%d success=%d\\n", lret, lret == LOAD_SUCCESS);''')
    line = 'badtoolate:\n\t/* Don\'t allow child process to execute any instructions */'
    code = once(code, line, '''badtoolate:
    if (in2020_first_exec_armed && proc_getpid(p) == 1) {
        in2020_first_exec_late_error = error ? error : EBADEXEC;
        printf("SMEXEC115 ACTIVATOR late_errno=%d\\n", in2020_first_exec_late_error);
    }
\t/* Don't allow child process to execute any instructions */''')
    start = code.index('\n__mac_execve(proc_t p,')
    end = code.index('\n\treturn error;\n}', start) + len('\n\treturn error;\n}')
    native = code[start:end]
    line = '\tboolean_t exec_done = FALSE;'
    native = once(native, line, line + '''
    const bool in2020_probe = in2020_first_exec_armed && proc_getpid(p) == 1;
    bool in2020_signature_checked = false;
    if (in2020_probe) in2020_first_exec_late_error = 0;''')
    line = '\t\terror = process_signature(p, imgp);'
    native = once(native, line, line + '''
        if (in2020_probe) {
            in2020_signature_checked = true;
            printf("SMEXEC115 SIGNATURE errno=%d\\n", error);
        }''')
    line = '\nexit_with_error:\n'
    native = once(native, line, line + '''    if (in2020_probe) {
        const int result = in2020_first_exec_late_error ? in2020_first_exec_late_error :
            (error ? error : (!in2020_signature_checked ? EBADEXEC : 0));
        printf("SMEXEC115 RESULT errno=%d syscall_errno=%d signature_checked=%d exec_done=%d\\n",
            result, error, in2020_signature_checked, exec_done);
        /* Diagnostic boot: keep the new task behind its original return wait. */
        in2020_first_exec_stop(result);
    }
''')
    return code[:start] + native + code[end:]


def compile_windows(scope):
    objects = OWNER['compile_windows'](scope)
    relative = 'bsd/kern/kern_exec.c'
    original = scope['source'] / relative
    old = original.read_text()
    revised = instrument_exec(old)
    fixture = scope['w'] / 'first-exec-source' / 'kern_exec.c'
    fixture.parent.mkdir()
    fixture.write_text(revised)
    record, = scope['OBJ'].rglob('kern_exec.o.json')
    compiled_input = json.loads(record.read_text().strip().rstrip(','))
    flags, cwd = scope['mb'].compile_flags(compiled_input)
    output = scope['w'] / 'kern_exec.o'
    scope['run']('compile-first-exec', flags + ['-iquote', str(original.parent), '-c', fixture, '-o', output], cwd)
    default = (Path(compiled_input['directory']) / compiled_input['output']).resolve() if 'output' in compiled_input else record.with_suffix('')
    assert default in scope['inputs']
    scope['compiled'][default] = output
    evidence = scope['E']
    (evidence / 'first-exec.patch').write_text(''.join(difflib.unified_diff(
        old.splitlines(True), revised.splitlines(True), 'a/' + relative, 'b/' + relative)))
    scope['new'](evidence / 'first-exec-source.json', dict(
        original_sha256=scope['sha'](original.read_bytes()),
        compiled_sha256=scope['sha'](fixture.read_bytes()),
        compile_record_sha256=scope['sha'](record.read_bytes()),
        object_sha256=scope['sha'](output.read_bytes()), original_signature_checks=True,
        stop_before_final_wait_release=True))
    return objects


if __name__ == '__main__':
    recipe = (HERE / 'compile_r114.py').read_text()
    recipe = recipe.replace('r114-owner-root', 'r115-first-exec')
    recipe = once(recipe, "owner = runpy.run_path(str(HERE / 'build_r114_owner.py'))",
                  "owner = {'compile_windows': FIRST_WINDOWS, 'root_consumer': FIRST_CONSUMER}")
    exec(compile(recipe, str(HERE / 'compile_r114.py'), 'exec'),
         {'__file__': str(HERE / 'compile_r114.py'), '__name__': '__main__',
          'FIRST_WINDOWS': compile_windows, 'FIRST_CONSUMER': root_consumer})
