"""Trace the 20H392 defaults wait and first daemon exits on IN2020."""
import re

from compile_r119 import compile_replacement
from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once
from compile_r136 import compile_services, with_watchdog

STAGE = 'r137-defaults-lifecycle'


def defaults_source(source):
    def select(match):
        block = match[0]
        if 'kebab_defaults_' in block:
            block = once(block, '#if defined(KEBAB)', '#if defined(IN2020_BOARD)')
        return block

    source = re.sub(r'(?ms)^#if defined\(KEBAB\)\n(?:(?!^#(?:else|elif|endif|if)).)*^#endif',
                    select, source)
    source = once(source, 'static bool kebab_defaults_live_output;\n', '')
    source = once(source, ' if(__atomic_load_n(&kebab_defaults_live_output,__ATOMIC_ACQUIRE))printf("KEBAB DEFAULTS LIVE[%u]: %s\\n",slot,kebab_defaults_trace[slot].text);\n', '')
    start = source.index('extern "C" void\nkebab_defaults_report(void)')
    end = source.index('\n#endif', start)
    return source[:start] + r'''extern "C" void in2020_defaults_report(void);
extern "C" void
in2020_defaults_report(void)
{
    const uint32_t total = __atomic_load_n(&kebab_defaults_events, __ATOMIC_ACQUIRE);
    for (uint32_t index = 0; index < total && index < 96; ++index) {
        uint32_t ready = 1;
        if (__atomic_compare_exchange_n(&kebab_defaults_trace[index].ready, &ready,
            2, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            printf("SMDEFAULT137 EVENT[%u] %s\n", index, kebab_defaults_trace[index].text);
        }
    }
}
''' + source[end:].replace('kebab_defaults_report();', 'in2020_defaults_report();', 1)


def exit_source(source):
    start = source.index('/* First real exit per selected daemon')
    end = source.index('\n#endif', start)
    diagnostic = source[start:end]
    diagnostic = diagnostic.replace('kebab_runtime_exit_evidence', 'in2020_runtime_exit_evidence')
    diagnostic = diagnostic.replace('KEBAB RUNTIME ', 'SMEXIT137 ')
    # The reference can emit arbitrary user-controlled crash descriptions.
    diagnostic = once(diagnostic, ' desc=%.192s', '')
    diagnostic = once(diagnostic,
        ',p->p_exit_reason&&exit_reason_get_string_desc(p->p_exit_reason)?exit_reason_get_string_desc(p->p_exit_reason):"none"',
        '')
    diagnostic = once(diagnostic, '"installcoordinat"};', '"installcoordinat","watchdogd"};')
    end = source.index('\nvoid\nproc_prepareexit(', end)
    source = source[:end] + '\n' + diagnostic + '\n' + source[end:]
    arm = '\tif (p->p_crash_behavior != 0 || p == initproc) {'
    start = source.index('proc_prepareexit(proc_t p, int rv, boolean_t perf_notify)')
    return source[:start] + once(source[start:], arm,
        '\tin2020_runtime_exit_evidence(p, rv, ut);\n\n' + arm)


def launch_source(source):
    source = with_watchdog(source).replace('SMLAUNCH136', 'SMLAUNCH137').replace('SMWATCH136', 'SMWATCH137')
    return once(source, '    in2020_dyld_user_armed = true;',
                '    os_atomic_store(&in2020_service_trace_armed, true, release);\n'
                '    in2020_dyld_user_armed = true;')


def exec_source(source):
    anchor = 'extern void in2020_el0_report(void);'
    source = once(source, anchor, anchor + '''
extern void in2020_defaults_report(void);
extern volatile uint64_t native_smufs_watchdog_state[8];
static bool in2020_service_trace_armed;
''')
    return once(source, '        in2020_el0_report();\n', r'''        if (!os_atomic_load(&in2020_service_trace_armed, acquire)) {
            in2020_el0_report();
        } else if (tick % 50 == 0) {
            in2020_defaults_report();
            if (tick % 500 == 0) {
                printf("SMWATCH137 OBSERVE clients=%llu polls=%llu beats=%llu enabled=%llu\n",
                    __atomic_load_n(&native_smufs_watchdog_state[1], __ATOMIC_RELAXED),
                    __atomic_load_n(&native_smufs_watchdog_state[2], __ATOMIC_RELAXED),
                    __atomic_load_n(&native_smufs_watchdog_state[3], __ATOMIC_RELAXED),
                    __atomic_load_n(&native_smufs_watchdog_state[4], __ATOMIC_RELAXED));
            }
        }
''')


def compile_stage(scope):
    compile_services(scope)
    relative = 'iokit/Kernel/IOService.cpp'
    source = scope['source'] / relative
    candidate = scope['w'] / source.name
    revised = defaults_source(source.read_text())
    assert revised.count('in2020_defaults_report();') == 1
    assert revised.count('kebab_defaults_note(') == source.read_text().count('kebab_defaults_note(')
    candidate.write_text(revised)
    result = compile_replacement(scope, relative, candidate, [], 'r137-defaults',
                                 record_suffix='.cpo.json')
    scope['new'](scope['E'] / 'defaults-source.json', result)


if __name__ == '__main__':
    build_restore(STAGE, lambda source: finish_stage(source, launch_source), live_provider,
                  compile_stage, exit_source, exec_source)
