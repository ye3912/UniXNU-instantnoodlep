"""Let PID 1 return from successful cache mapping and observe its early startup."""
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / 'compile_r125.py'))
once = PREVIOUS['once']


def exec_source(original):
    revised = PREVIOUS['PREVIOUS']['exec_source'](original)
    revised = once(revised, 'extern void in2020_el0_report(void);',
        'extern void in2020_el0_report(void);\nextern void in2020_boot_cache_report(void);')
    revised = once(revised, '        in2020_el0_report();\n',
        '        in2020_el0_report();\n        in2020_boot_cache_report();\n')
    revised = once(revised, 'tick < 30000;', 'tick < 45000;')
    anchor = '/* Return to both the parent and the child? */\n\tif (imgp != NULL && spawn_no_exec) {'
    return once(revised, anchor, anchor + '''
        extern unsigned int in2020_dyld_mapped;
        static unsigned int in2020_child_events;
        if (proc_getpid(ap) == 1 && os_atomic_load(&in2020_dyld_mapped, acquire) &&
            os_atomic_inc_orig(&in2020_child_events, relaxed) < 32) {
            printf("SMBOOT126 CHILD pid=%d errno=%d name=%s\\n",
                proc_getpid(p), error, p->p_comm);
        }
''')


def vm_source(prior_vm_source, source):
    revised = prior_vm_source(source)
    marker = '\nint\nshared_region_map_and_slide_2_np('
    observer = (HERE / 'IN2020CacheExecution.h').read_text()
    revised = once(revised, marker, '\n' + observer + marker)
    marker = '\tkr = _shared_region_map_and_slide(p, files_count, shared_files, mappings_count, mappings);'
    return once(revised, marker, marker + '''
    if (kr == KERN_SUCCESS && proc_getpid(p) == 1) {
        in2020_boot_cache_ranges(shared_files, files_count, mappings);
    }
''')


def compile_dyld(scope):
    build = PREVIOUS['compile_dyld']
    original = build.__globals__['vm_source']
    build.__globals__['vm_source'] = lambda text: vm_source(original, text)
    try:
        build(scope)
    finally:
        build.__globals__['vm_source'] = original


if __name__ == '__main__':
    path = HERE / 'compile_r116.py'
    recipe = path.read_text().replace('r116-trust-cache', 'r126-launchd')
    recipe = once(recipe, "['instrument_exec'] = instrument_exec", "['instrument_exec'] = DYLD_EXEC")
    recipe = once(recipe, '        compile_startup(scope)\n', '        compile_startup(scope)\n        COMPILE_DYLD(scope)\n')
    exec(compile(recipe, path, 'exec'), {'__file__': str(path), '__name__': '__main__',
         'DYLD_EXEC': exec_source, 'COMPILE_DYLD': compile_dyld})
