"""Follow the first PID 1 Mach allocation through the original kernel path."""
import difflib
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / 'compile_r121.py'))
once = PREVIOUS['once']


def exec_source(source):
    source = PREVIOUS['exec_source'](source)
    source = once(source, 'extern void in2020_el0_report(void);',
                  'extern void in2020_el0_report(void);\nextern void in2020_alloc_report(void);')
    return once(source, '        in2020_el0_report();\n',
                '        in2020_el0_report();\n        in2020_alloc_report();\n')


def dispatch_source(source):
    source = once(source, '\nvoid\nmach_syscall(', '\n#include "IN2020MachAllocate.h"\n\nvoid\nmach_syscall(')
    before, selected = source.split('\nvoid\nmach_syscall(', 1)
    selected = once(selected, '\tcall_number = -call_number;', '''\tcall_number = -call_number;
    if (call_number == 10) {
        in2020_alloc_begin();
    }''')
    selected = once(selected, '\t\tif (retval != KERN_SUCCESS) {\n\t\t\tarm_set_mach_syscall_ret',
        '''        in2020_alloc_note(IN2020_ALLOC_ARGS, retval, args.arg3);
\t\tif (retval != KERN_SUCCESS) {
            in2020_alloc_resume();
\t\t\tarm_set_mach_syscall_ret''')
    selected = once(selected, '\tretval = mach_call(&args);', '''    in2020_alloc_note(IN2020_ALLOC_DISPATCH, (int)args.arg4, args.arg1);
\tretval = mach_call(&args);
    in2020_alloc_note(IN2020_ALLOC_HANDLER_RESULT, retval, 0);''')
    selected = once(selected, '\n\tthrottle_lowpri_io(1);',
                    '\n    in2020_alloc_note(IN2020_ALLOC_RETURN, retval, 0);\n\tthrottle_lowpri_io(1);')
    selected = once(selected, '\tuthread_assert_zero_proc_refcount(ut);',
                    '\tuthread_assert_zero_proc_refcount(ut);\n    in2020_alloc_resume();')
    return before + '\nvoid\nmach_syscall(' + selected


def rpc_source(source):
    source = once(source, 'extern lck_mtx_t g_dyldinfo_mtx;', 'extern lck_mtx_t g_dyldinfo_mtx;\n#include "IN2020MachAllocate.inc"')
    start = source.index('\nint\n_kernelrpc_mach_vm_allocate_trap(')
    end = source.index('\nint\n_kernelrpc_mach_vm_deallocate_trap(', start)
    selected = source[start:end]
    selected = once(selected, '\tmach_vm_offset_t addr;', '''\tmach_vm_offset_t addr;
    in2020_alloc_note(IN2020_ALLOC_PORT, 0, args->target);''')
    selected = once(selected, '\tif (task) {', '''    in2020_alloc_note(IN2020_ALLOC_PORT_RESULT, task != TASK_NULL, 0);
\tif (task) {''')
    selected = once(selected, '\t\tif ((rv = mach_copyin(args->addr, (char *)&addr, sizeof(addr)))) {',
        '''        rv = mach_copyin(args->addr, (char *)&addr, sizeof(addr));
        in2020_alloc_note(IN2020_ALLOC_COPYIN, rv, args->addr);
        if (rv) {''')
    selected = once(selected, '\t\trv = mach_vm_allocate_external(task->map, &addr, args->size, args->flags);',
        '''        in2020_alloc_note(IN2020_ALLOC_VM, args->flags, args->size);
\t\trv = mach_vm_allocate_external(task->map, &addr, args->size, args->flags);
        in2020_alloc_note(IN2020_ALLOC_VM_RESULT, rv, addr);''')
    selected = once(selected, '\t\t\trv = mach_copyout(&addr, args->addr, sizeof(addr));',
        '\t\t\trv = mach_copyout(&addr, args->addr, sizeof(addr));\n            in2020_alloc_note(IN2020_ALLOC_COPYOUT, rv, addr);')
    return source[:start] + selected + source[end:]


def map_source(source):
    marker = '\nkern_return_t\nvm_map_enter('
    source = once(source, marker, '\n#include "IN2020MachAllocate.h"\n' + marker)
    begin = source.index(marker)
    bailout = '\nBailOut:\n\tassert(map_locked == TRUE);'
    end = source.index(bailout, begin) + len(bailout)
    selected = source[begin:end]
    lock = '\t\tvm_map_lock(map);\n\t\tmap_locked = TRUE;'
    assert selected.count(lock) == 2
    selected = selected.replace(lock, '''        in2020_alloc_note(IN2020_ALLOC_MAP_LOCK, anywhere, size);
''' + lock + '''
        in2020_alloc_note(IN2020_ALLOC_MAP_LOCKED, anywhere, size);''')
    selected = once(selected, '\t\t    &start, &entry);\n\t\tif (result != KERN_SUCCESS) {',
        '\t\t    &start, &entry);\n        in2020_alloc_note(IN2020_ALLOC_MAP_SPACE, result, start);\n\t\tif (result != KERN_SUCCESS) {')
    selected = once(selected, '\t\t\tnew_entry = vm_map_entry_insert(map,',
        '            in2020_alloc_note(IN2020_ALLOC_MAP_INSERT, 0, tmp_start);\n\t\t\tnew_entry = vm_map_entry_insert(map,')
    selected = once(selected, '\t\t\t    clear_map_aligned);',
        '\t\t\t    clear_map_aligned);\n            in2020_alloc_note(IN2020_ALLOC_MAP_INSERTED, 0, tmp_end);')
    selected = once(selected, bailout, '\nBailOut:\n    in2020_alloc_note(IN2020_ALLOC_MAP_EXIT, result, 0);\n\tassert(map_locked == TRUE);')
    return source[:begin] + selected + source[end:]


def compile_dyld(scope):
    PREVIOUS['compile_dyld'](scope)
    compiler = PREVIOUS['PREVIOUS']['PREVIOUS']['compile_replacement']
    work = scope['w'] / 'mach-allocate'
    work.mkdir()
    for name in ('IN2020MachAllocate.h', 'IN2020MachAllocate.inc'):
        (work / name).write_bytes((HERE / name).read_bytes())
    patch = []
    bindings = {}
    for path, transform in (('osfmk/arm64/bsd_arm64.c', dispatch_source),
                            ('osfmk/ipc/mach_kernelrpc.c', rpc_source),
                            ('osfmk/vm/vm_map.c', map_source)):
        original = (scope['source'] / path).read_text()
        candidate = work / Path(path).name
        code = transform(original)
        candidate.write_text(code)
        bindings[path] = compiler(scope, path, candidate, [], 'r122-' + candidate.stem)
        patch.extend(difflib.unified_diff(original.splitlines(True), code.splitlines(True), 'a/' + path, 'b/' + path))
    (scope['E'] / 'mach-allocate-source.patch').write_text(''.join(patch))
    scope['new'](scope['E'] / 'mach-allocate-source.json', bindings)


if __name__ == '__main__':
    path = HERE / 'compile_r116.py'
    recipe = path.read_text().replace('r116-trust-cache', 'r122-mach-allocate')
    recipe = once(recipe, "['instrument_exec'] = instrument_exec", "['instrument_exec'] = DYLD_EXEC")
    recipe = once(recipe, '        compile_startup(scope)\n', '        compile_startup(scope)\n        COMPILE_DYLD(scope)\n')
    exec(compile(recipe, str(path), 'exec'), {'__file__': str(path), '__name__': '__main__',
         'DYLD_EXEC': exec_source, 'COMPILE_DYLD': compile_dyld})
