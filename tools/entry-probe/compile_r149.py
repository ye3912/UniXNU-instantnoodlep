"""Bind the existing GF crash and scheduler observers to IN2020."""
from hashlib import sha256

from compile_r119 import compile_replacement
from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once
from compile_r148 import HERE, MEDIA, compile_libraries, integrate_exec, launch, overlay_source
from compile_r137 import exit_source

STAGE = 'r149-window-server'
TASK = 'osfmk/kern/task.c'
WORK_INTERVAL = 'bsd/kern/sys_work_interval.c'


def task_source(original):
    # Same current-task cache snapshot as the iPadOS r22 port.
    return original + '''
int in2020_ui_cache_identity(task_t, unsigned char *, uint32_t *);
int
in2020_ui_cache_identity(task_t task, unsigned char *uuid, uint32_t *slide)
{
    if (task == TASK_NULL || task != current_task()) {
        return 0;
    }
    task_lock(task);
    memcpy(uuid, task->task_shared_region_uuid, 16);
    *slide = task->task_shared_region_slide;
    task_unlock(task);
    return *slide != UINT32_MAX;
}
'''


def exit_observer(original):
    start = original.index('static void\nkebab_springboard_abort_evidence(')
    end = original.index('/* End of bounded original CrashReporter annotation observer. */', start)
    source = original[start:end]
    source = once(source, 'kebab_springboard_abort_evidence', 'in2020_ui_abort_evidence')
    source = once(source, '    static uint32_t reported;', '''    static const unsigned char expected_cache[16] = {
        0x8f,0x97,0x04,0x52,0xc9,0xe3,0x3e,0x88,0xb1,0x14,0xfe,0xb1,0x86,0x4b,0xc9,0xe0
    };
    static uint32_t reported;''')
    source = once(source, '    if (p != current_proc() || strcmp(p->p_comm, "SpringBoard") ||',
                  '''    if (p != current_proc() || (strcmp(p->p_comm, "backboardd") &&
        strcmp(p->p_comm, "SpringBoard")) ||''')
    source = once(source, '        {"libcxxabi",', '''        {"QuartzCore", 0x188284f30ULL, 0x1dcdfb0b8ULL,
         {0x9e,0x40,0xb2,0xeb,0x26,0x0c,0x3a,0xf1,0xae,0x45,0xa1,0xa5,0x51,0xa8,0xc1,0xb9}},
        {"libcxxabi",''')
    anchor = '    for (unsigned i = 0; i < sizeof(images) / sizeof(*images); i++) {'
    source = once(source, anchor, '''    unsigned char cache_uuid[16];
    uint32_t slide;
    if (!in2020_ui_cache_identity(proc_task(p), cache_uuid, &slide) ||
        memcmp(cache_uuid, expected_cache, sizeof(cache_uuid))) {
        printf("SMABORT149 CACHE proc=%s pid=%d match=0\\n", p->p_comm, proc_getpid(p));
        return;
    }
    printf("SMABORT149 CACHE proc=%s pid=%d match=1 slide=0x%x\\n",
        p->p_comm, proc_getpid(p), slide);
''' + anchor)
    source = once(source, 'copyin(images[i].uuid_address, uuid, sizeof(uuid))',
                  'copyin(images[i].uuid_address + slide, uuid, sizeof(uuid))')
    assert source.count('copyin(images[i].annotation_address,') == 2
    source = source.replace('copyin(images[i].annotation_address,', 'copyin(images[i].annotation_address + slide,')
    source = once(source, '        for (unsigned field = 0; field < 2; field++) {',
                  '''        if (!first[1] && !first[4]) {
            printf("SMABORT149 EMPTY pid=%d image=%s\\n", proc_getpid(p), images[i].name);
        }
        for (unsigned field = 0; field < 2; field++) {''')
    return ('extern int in2020_ui_cache_identity(task_t, unsigned char *, uint32_t *);\n'
            + source.replace('KEBAB SB ABORT', 'SMABORT149'))


def exit_with_observer(original):
    source = exit_source(original)
    anchor = '\nvoid\nproc_prepareexit('
    source = once(source, anchor, '\n' + exit_observer(original) + anchor)
    anchor = '\tin2020_runtime_exit_evidence(p, rv, ut);'
    return once(source, anchor, anchor + '\n\tin2020_ui_abort_evidence(p, rv);')


def work_interval_source(original):
    guard = '#if defined(KEBAB)'
    diagnostic_guard = guard + ' || defined(IN2020_BOARD)'
    source = once(original, guard + '\n#include <sys/proc.h>', diagnostic_guard + '\n#include <sys/proc.h>')
    source = once(source, guard + '\n/* Bounded CREATE2', diagnostic_guard + '\n/* Bounded CREATE2')
    source = once(source, '    if ((flags & WORK_INTERVAL_TYPE_MASK) != WORK_INTERVAL_TYPE_CA_CLIENT) return;',
                  '''    char name[32] = {};
    proc_name(proc_pid(p), name, sizeof(name));
    if (strcmp(name, "backboardd") && strcmp(name, "SpringBoard")) return;''')
    source = once(source, '''    char name[32] = {};
    proc_name(proc_pid(p), name, sizeof(name));
    printf("KEBAB WORK INTERVAL:''', '    printf("SMWORK149:')
    for line in ('\t\t\tkebab_work_interval_create_evidence(p, "privilege",',
                 '\t\tkebab_work_interval_create_evidence(p, "create",'):
        source = once(source, guard + '\n' + line, diagnostic_guard + '\n' + line)
    legacy = '\tcase WORK_INTERVAL_OPERATION_CREATE:\n'
    source = once(source, legacy, legacy + diagnostic_guard + '''
        kebab_work_interval_create_evidence(p, "legacy", 0, ENOTSUP);
#endif
''')
    copyout = ('\t\tif ((error = copyout(&create_params, uap->arg, sizeof(create_params)))) {\n'
               '\t\t\tkern_work_interval_destroy(current_thread(), create_args.wica_id);')
    return once(source, copyout, '''        error = copyout(&create_params, uap->arg, sizeof(create_params));
''' + diagnostic_guard + '''
        kebab_work_interval_create_evidence(p, "copyout", create_params.wicp_create_flags, error);
#endif
        if (error) {
            kern_work_interval_destroy(current_thread(), create_args.wica_id);''')


def compile_observers(scope):
    compile_libraries(scope)
    for relative, transform, name in (
        (TASK, task_source, 'task-cache-identity'),
        (WORK_INTERVAL, work_interval_source, 'work-interval-observer'),
    ):
        candidate = scope['w'] / relative.split('/')[-1]
        candidate.write_text(transform((scope['source'] / relative).read_text()))
        receipt = compile_replacement(scope, relative, candidate, [], 'r149-' + name)
        scope['new'](scope['E'] / (name + '.json'), receipt)
    kernel_exit = (scope['source'] / 'bsd/kern/kern_exit.c').read_text()
    scope['new'](scope['E'] / 'abort-observer-source.json',
                 dict(sha256=sha256(exit_observer(kernel_exit).encode()).hexdigest(),
                      image_count=4, max_abort_events=8))


if __name__ == '__main__':
    from verify_r143 import XNU

    media = (XNU.parents[1] / MEDIA).read_text()
    overlay = overlay_source(media)
    build_restore(STAGE,
                  lambda source: finish_stage(source, lambda code: launch(code).replace('SMLAUNCH146', 'SMLAUNCH149')),
                  live_provider, compile_observers, exit_with_observer,
                  lambda source: integrate_exec(source, overlay))
