"""Select the already mounted cache and add bounded PID 1 discovery traces."""
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
E = HERE.parents[1] / 'evidence/r120-dyld-discovery'
PREVIOUS = runpy.run_path(str(HERE / 'compile_r119.py'))
once = PREVIOUS['once']


def exec_source(source):
    source = PREVIOUS['exec_source'](source).replace('SMEL0119', 'SMEL0120')
    helper = (HERE / 'IN2020DyldProgress.h').read_text()
    source = once(source, 'bool in2020_dyld_user_armed;', 'bool in2020_dyld_user_armed;\n' + helper)
    marker = '''        if (systemos_error) {
            in2020_first_exec_stop(systemos_error);
        }
'''
    return once(source, marker, marker + '''        /* 20H392 dyld reads this commpage flag before its _ignite call. */
        extern void commpage_update_dyld_flags(uint64_t);
        dyld_flags |= UINT64_C(8);
        commpage_update_dyld_flags(dyld_flags);
        printf("SMEL0120 DISCOVERY dyld_flags=0x%llx\\n", dyld_flags);
        in2020_dyld_start_cdc();
''')


def compile_dyld(scope):
    recipe = (HERE / 'compile_r119.py').read_text().split("\nif __name__ == '__main__':", 1)[0]
    recipe = once(recipe, "trace = (HERE / 'IN2020DyldTrace.h').read_text()", 'trace = DYLD_TRACE')
    marker = "    copy = tmp / Path(syscalls).name\n"
    recipe = once(recipe, marker, '''    entry = '\\tAUDIT_SYSCALL_ENTER(code, proc, uthread);'
    new = once(new, entry, """    if (pid == 1 && in2020_dyld_user_armed && callp == &sysent[syscode]) {
        in2020_dyld_syscall_entry(syscode, uthread);
    }
""" + entry)
''' + marker)
    trace = (HERE / 'IN2020DyldTrace.h').read_text().replace('SMEL0119', 'SMEL0120')
    trace = once(trace, '    case SYS_openat_nocancel: {', '''    case SYS_open_dprotected_np:
    case SYS_openat_dprotected_np:
    case SYS_open_extended:
    case SYS_openat_nocancel: {''')
    trace = once(trace, 'unsigned index = code == SYS_openat || code == SYS_openat_nocancel;',
                 'unsigned index = code == SYS_openat || code == SYS_openat_nocancel || code == SYS_openat_dprotected_np;')
    trace = once(trace, '    switch (code) {', '''    const unsigned int sequence = os_atomic_inc_orig(&in2020_dyld_returned, relaxed);
    os_atomic_store(&in2020_dyld_return_code, code, relaxed);
    if (sequence < 96) {
        printf("SMEL0120 RETURN seq=%u call=%u errno=%d\\n", sequence + 1, code, error);
    }
    switch (code) {''')
    trace = once(trace, 'static unsigned int in2020_dyld_first_call;', '''extern unsigned int in2020_dyld_entered, in2020_dyld_returned;
extern unsigned int in2020_dyld_enter_code, in2020_dyld_return_code;

static void
in2020_dyld_syscall_entry(unsigned short code, struct uthread *uthread)
{
    const unsigned int sequence = os_atomic_inc_orig(&in2020_dyld_entered, relaxed);
    os_atomic_store(&in2020_dyld_enter_code, code, relaxed);
    if (sequence < 96) {
        printf("SMEL0120 CALL seq=%u call=%u\\n", sequence + 1, code);
    }
    if ((code == SYS_fcntl || code == SYS_fcntl_nocancel) &&
        (int)uthread->uu_arg[1] == F_ADDFILESIGS_RETURN && sequence < 2048) {
        printf("SMEL0120 CACHE_SIG_BEGIN fd=%d\\n", (int)uthread->uu_arg[0]);
    }
}

static unsigned int in2020_dyld_first_call;''')
    namespace = {'__file__': str(HERE / 'compile_r119.py'), 'DYLD_TRACE': trace}
    exec(compile(recipe, namespace['__file__'], 'exec'), namespace)
    namespace['compile_dyld'](scope)


if __name__ == '__main__':
    assert json.loads((E / 'donor-dyld-ignition.json').read_bytes())['skip_ignition_bit'] == 3
    recipe = (HERE / 'compile_r116.py').read_text().replace('r116-trust-cache', 'r120-dyld-discovery')
    recipe = once(recipe, "['instrument_exec'] = instrument_exec", "['instrument_exec'] = DYLD_EXEC")
    recipe = once(recipe, '        compile_startup(scope)\n', '        compile_startup(scope)\n        COMPILE_DYLD(scope)\n')
    exec(compile(recipe, __file__, 'exec'), {'__file__': __file__, '__name__': '__main__',
         'DYLD_EXEC': exec_source, 'COMPILE_DYLD': compile_dyld})
