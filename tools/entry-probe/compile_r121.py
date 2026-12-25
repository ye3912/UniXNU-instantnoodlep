"""Trace PID 1 through the native cache discovery error return."""
import difflib
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / 'compile_r120.py'))
once = PREVIOUS['once']


def exec_source(source):
    source = PREVIOUS['exec_source'](source)
    source = once(source, 'static void\nin2020_dyld_cdc_worker(',
                  'extern void in2020_el0_report(void);\n\nstatic void\nin2020_dyld_cdc_worker(')
    return once(source, '        qcom_usb_debug_poll();\n        if (tick % 500 == 0) {',
                '        qcom_usb_debug_poll();\n        in2020_el0_report();\n        if (tick % 500 == 0) {')


def exception_source(source, header):
    source = once(source, '\nvoid\nsleh_synchronous(',
                  '\n#include <kern/task.h>\n#include <sys/syscall.h>\n\n' + header + '\nvoid\nsleh_synchronous(')
    source = once(source, 'bool is_user = PSR64_IS_USER(get_saved_state_cpsr(state));',
                  '''bool is_user = PSR64_IS_USER(get_saved_state_cpsr(state));
    if (is_user) {
        in2020_el0_capture(state, esr, far);
    }''')
    for name in ('sleh_irq', 'sleh_fiq'):
        entry = f'{name}(arm_saved_state_t *state)\n{{\n'
        source = once(source, entry, entry + '    in2020_el0_irq(state);\n')
    marker = '\t\tif (result == KERN_SUCCESS || result == KERN_ABORTED) {\n'
    return once(source, marker, '''        if (os_atomic_load(&in2020_el0_after_check, relaxed) && in2020_el0_pid_one()) {
            in2020_el0_record(IN2020_EL0_VM, state, esr, fault_addr, result);
        }
''' + marker)


def compile_dyld(scope):
    PREVIOUS['compile_dyld'](scope)
    relative = 'osfmk/arm64/sleh.c'
    original = (scope['source'] / relative).read_text()
    header = (HERE / 'IN2020DyldExceptions.h').read_text()
    candidate = scope['w'] / 'sleh.c'
    candidate.write_text(exception_source(original, header))
    compiler = PREVIOUS['PREVIOUS']['compile_replacement']
    binding = compiler(scope, relative, candidate, [], 'r121-sleh')
    binding['header_sha256'] = scope['sha'](header.encode())
    scope['new'](scope['E'] / 'dyld-exception-source.json', binding)
    (scope['E'] / 'dyld-exception-source.patch').write_text(''.join(difflib.unified_diff(
        original.splitlines(True), candidate.read_text().splitlines(True), 'a/' + relative, 'b/' + relative)))


if __name__ == '__main__':
    recipe = (HERE / 'compile_r120.py').read_text().split("\nif __name__ == '__main__':", 1)[1]
    recipe = recipe[recipe.index('    recipe = '):]
    recipe = recipe.replace('r120-dyld-discovery', 'r121-dyld-el0')
    exec(compile('if True:\n' + recipe, __file__, 'exec'),
         {'__file__': __file__, 'HERE': HERE, 'once': once,
          'exec_source': exec_source, 'compile_dyld': compile_dyld})
