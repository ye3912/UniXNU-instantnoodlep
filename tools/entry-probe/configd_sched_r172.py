"""Distinguish CPU scheduling latency from configd main-thread work."""
from functools import partial
import sys

from compile_r134 import once
import quiet_boot_r171 as quiet
import configd_watchdog_r170 as watchdog
import installer_late_r168 as repair
import installer_ipc_r169 as ipc
import cga_progress_r166 as cga
import cga_copyinstr_r167 as copyinstr
import migration_r157 as migration
from nonce_r155 import build as build_restore
from package_r132 import package as build_image

STAGE = 'r172-configd-sched'
DATE = quiet.DATE
MARKERS = tuple(m.replace(b'SMUI171', b'SMUI172').replace(b'r171\0', b'r172\0') for m in quiet.MARKERS)
MARKERS += (b'SMSCHED172 QUEUED', b'SMSCHED172 THREAD', b'SMSCHED172 RUN_PC')


def bsd_observer(source, *, stage=STAGE):
    source = watchdog.bsd_observer(source, stage=stage)
    source = once(source, 'static unsigned in2020_configd_last_pid, in2020_configd_samples;',
                  'static uint64_t in2020_configd_epoch;\nstatic unsigned in2020_configd_samples;')
    source = once(source, '    const int pid = (int)(uintptr_t)argument;', '''
    const uint64_t event = (uintptr_t)argument;
    const int pid = (int)(event >> 32);
    const unsigned miss = (uint32_t)event;'''.lstrip('\n'))
    source = once(source, '        printf("SMWD170 SAMPLE pid=%d\\n", pid);',
                  '        printf("SMWD170 SAMPLE pid=%d miss=%u ticks=%llu\\n", pid, miss, mach_absolute_time());')
    start = '    if (__atomic_exchange_n(&in2020_configd_last_pid'
    end = '\n}\n'
    anchor = migration.between(source, start, end)
    return once(source, anchor, r'''    const uint64_t process = (uint64_t)(unsigned)pid << 32;
    uint64_t previous = __atomic_load_n(&in2020_configd_epoch, __ATOMIC_RELAXED);
    uint64_t event;
    do {
        const unsigned count = (previous >> 32) == (process >> 32) ? (uint32_t)previous : 0;
        if (count >= 5) return;
        event = process | (count + 1);
    } while (!__atomic_compare_exchange_n(&in2020_configd_epoch, &previous, event,
        false, __ATOMIC_RELAXED, __ATOMIC_RELAXED));
    const unsigned miss = (uint32_t)event;
    if (!(miss & 1) || __atomic_fetch_add(&in2020_configd_samples, 1, __ATOMIC_RELAXED) >= 9) return;
    const bool already_pending = thread_call_enter1(call, (thread_call_param_t)(uintptr_t)event);
    printf("SMSCHED172 QUEUED pid=%d miss=%u ticks=%llu already_pending=%u\n",
        pid, miss, mach_absolute_time(), already_pending);''')


def mach_observer(source):
    source = watchdog.mach_observer(source)
    source = once(source, '#include <kern/task.h>', '#include <kern/task.h>\n#include <kern/processor.h>')
    source = once(source, 'kebab_waiting_user_site(thread_t thread, struct kebab_saved_user_site *site)',
                  'kebab_waiting_user_site(thread_t thread, struct kebab_saved_user_site *site, bool runnable)')
    source = once(source, '    if ((thread->state & (TH_WAIT | TH_RUN)) != TH_WAIT) return false;',
                  '    if (!runnable && (thread->state & (TH_WAIT | TH_RUN)) != TH_WAIT) return false;')
    source = once(source, 'bool have_site = user_sites && kebab_waiting_user_site(thread, &site);', r'''const bool configd = !strcmp(label, "CONFIGD-WD");
        const unsigned cpus = processor_avail_count;
        const uint64_t ticks = configd ? mach_absolute_time() : 0;
        const int base_pri = thread->base_pri, sched_pri = thread->sched_pri, req_pri = thread->req_base_pri;
        const uint64_t last_run = thread->last_run_time, since = thread->last_made_runnable_time;
        /* On this single-CPU platform the executing callout holds the
         * scheduler lock at splsched. The foreign thread cannot be on core. */
        const bool runnable = configd && cpus == 1 && (state & (TH_RUN | TH_WAIT)) == TH_RUN &&
            thread != current_thread();
        bool have_site = user_sites && kebab_waiting_user_site(thread, &site, runnable);''')
    return once(source, '        if (have_site) {', r'''        if (configd) {
            printf("SMSCHED172 THREAD tid=%llu cpus=%u pri=%d base=%d req=%d runnable=%u ticks=%llu last_run=%llu runnable_since=%llu\n",
                tid, cpus, sched_pri, base_pri, req_pri, !!(state & TH_RUN), ticks, last_run, since);
        }
        if (have_site && runnable) {
            printf("SMSCHED172 RUN_PC tid=%llu pc=0x%llx lr=0x%llx\n", tid, site.pc, site.lr);
        } else if (have_site) {''')


def configure(scope):
    scope['postprocess_migration_bsd'] = bsd_observer
    scope['postprocess_migration_mach'] = mach_observer
    scope['postprocess_dynamic_store_ipc'] = watchdog.ipc_source
    cga.configure(scope, stage=STAGE, vfs_transform=copyinstr.vfs_source)


def verify():
    watchdog.verify(stage=STAGE, parent_stage=quiet.STAGE, markers=MARKERS)


def finish():
    from finalize_r152 import finalize
    finalize(STAGE, ipc.STAGE, (watchdog.STAGE, quiet.STAGE, STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=partial(build_restore, STAGE, configure, repair.launch_source,
                               cga.exit_source, restore_transform=repair.restore_source,
                               provider_transform=quiet.provider_source),
                 package=partial(build_image, STAGE, quiet.STAGE, quiet.STAGE, MARKERS,
                                 __file__, expected_executables=17, output_date=DATE),
                 efi=partial(migration.efi, STAGE), verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
