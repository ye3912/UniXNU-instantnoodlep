"""Carry configd startup QoS through its first healthy check-in."""
from functools import partial
from hashlib import sha256
import sys

from compile_r134 import once
import configd_qos_r176 as parent
from configd_sched_r172 import build_restore, build_image, cga, quiet, repair, watchdog


STAGE = 'r177-configd-checkin'
TIMEOUT = 120
MARKERS = tuple(marker.replace(b'SMUI176', b'SMUI177').replace(b'r176\0', b'r177\0')
                .replace(b'SMQOS176', b'SMQOS177') for marker in parent.MARKERS) + (
    b'SMQOS177 CHECKIN', b'SMRPC177 PENDING', b'server_tid=%llu reply_tid=%llu',
)


def net_source(original):
    source = parent.net_source(original).replace('SMQOS176', 'SMQOS177')
    source = once(source, '#define CGA_STARTUP_SECONDS 45', f'#define CGA_STARTUP_SECONDS {TIMEOUT}')
    source = once(source, '    if (!status && writing) in2020_cga_qos_complete();\n', '')
    source = once(source, '    int pid;\n} in2020_cga_slots',
                  '    int pid;\n    task_t task;\n} in2020_cga_slots')
    source = once(source, '        slot->pid = pid;', '        slot->pid = pid;\n        slot->task = current_task();')
    old = '''static void __attribute__((noinline))
in2020_cga_qos_complete(void)
{
    thread_t thread = current_thread();'''
    source = once(source, old, '''void in2020_configd_qos_checkin(int);
void __attribute__((noinline))
in2020_configd_qos_checkin(int pid)
{''')
    return once(source, '''        if (__atomic_load_n(&slot->owner, __ATOMIC_ACQUIRE) == thread) {
            thread_call_enter(slot->call);''', '''        if (__atomic_load_n(&slot->owner, __ATOMIC_ACQUIRE) &&
            slot->pid == pid && slot->task == current_task()) {
            thread_call_enter(slot->call);
            printf("SMQOS177 CHECKIN pid=%d\\n", pid);''')


PENDING = r'''
void in2020_configd_pending_rpc(int);
void __attribute__((noinline))
in2020_configd_pending_rpc(int pid)
{
    unsigned captured = 0;
    for (unsigned i = 0; i < sizeof(flights) / sizeof(flights[0]); ++i) {
        lck_spin_lock(&flight_lock);
        const struct store_flight row = flights[i];
        lck_spin_unlock(&flight_lock);
        if (row.pid != pid || !(row.flags & STARTED) || (row.flags & RECEIVED) || row.send_kr) continue;
        const uint64_t now = mach_absolute_time();
        printf("SMRPC177 PENDING pid=%d client_tid=%llu id=%d flags=0x%x server_tid=%llu reply_tid=%llu seq=%u age_ticks=%llu\n",
            pid, row.tid, row.id, row.flags, row.server_tid, row.reply_tid, row.starts, now - row.started);
        if (++captured == 8) break;
    }
}
'''


def ipc_source(source):
    source = watchdog.ipc_source(source)
    source = once(source, '    uint64_t tid, started, latest;',
                  '    uint64_t tid, started, latest, server_tid, reply_tid;')
    source = once(source, '        row->flags |= DEQUEUED;',
                  '        row->flags |= DEQUEUED;\n        row->server_tid = tid;')
    source = once(source, '        row->flags |= REPLY_ATTEMPT;',
                  '        row->flags |= REPLY_ATTEMPT;\n        row->reply_tid = tid;')
    source = once(source, 'age_ticks=%llu idle_ticks=%llu\\n",',
                  'age_ticks=%llu idle_ticks=%llu server_tid=%llu reply_tid=%llu\\n",')
    source = once(source, 'now-row.started, now-row.latest);',
                  'now-row.started, now-row.latest, row.server_tid, row.reply_tid);')
    anchor = 'void in2020_configd_watchdog_sample(int);'
    source = once(source, anchor, PENDING + '\nvoid in2020_configd_qos_checkin(int);\n' + anchor)
    source = once(source, '    int *reply_pid)\n{\n    *reply_pid = 0;',
                  '    int *reply_pid, bool *healthy)\n{\n    *reply_pid = 0;\n    *healthy = false;')
    anchor = '    if (strcmp(name, reply ? "configd" : "watchdogd")) return 0;'
    source = once(source, anchor, anchor + '''
    static int watchdog_pid;
    if (!reply) __atomic_store_n(&watchdog_pid, proc_selfpid(), __ATOMIC_RELAXED);''')
    source = once(source, '    if (reply && alive == 0) *reply_pid = pid;', '''    if (reply && alive == 0) *reply_pid = pid;
    if (reply && alive == 1 && peer > 0 && peer == __atomic_load_n(&watchdog_pid, __ATOMIC_RELAXED)) {
        *reply_pid = pid;
        *healthy = true;
    }''')
    source = once(source, '''\tint reply_pid;
\tconst int watchdog_token = in2020_watchdog_wire(kmsg, user_header.msgh_id, msg_send_size, &reply_pid);''',
                  '''\tint reply_pid;
\tbool watchdog_healthy;
\tconst int watchdog_token = in2020_watchdog_wire(kmsg, user_header.msgh_id, msg_send_size,
\t    &reply_pid, &watchdog_healthy);''')
    return once(source, '\tif (reply_pid && mr == MACH_MSG_SUCCESS) in2020_configd_watchdog_sample(reply_pid);',
                '''\tif (reply_pid && mr == MACH_MSG_SUCCESS) {
\t\tif (watchdog_healthy) in2020_configd_qos_checkin(reply_pid);
\t\telse in2020_configd_watchdog_sample(reply_pid);
\t}''')


def bsd_source(source):
    source = parent.bsd_source(source)
    anchor = '        in2020_launchservices_task_report(task, "CONFIGD-WD");'
    return once(source, anchor, '        extern void in2020_configd_pending_rpc(int);\n'
                '        in2020_configd_pending_rpc(pid);\n' + anchor)


def configure(scope):
    parent.parent.configure(scope, stage=STAGE, bsd_transform=bsd_source,
                            net_transform=net_source, ipc_transform=ipc_source)


def verify(active, work, native, kernel, *, late_calls=1):
    from verify_r133 import BASE, P, V

    parent.parent.verify(active, work, native, kernel, late_calls=late_calls)
    data = native.read_bytes()
    ordered = {
        '_in2020_cga_qos_begin': ('_proc_getexecutableuuid', '_proc_thread_qos_add_override',
                                '_thread_reference', '_thread_call_enter_delayed'),
        '_mach_msg_trap_send': ('_in2020_watchdog_wire', '_ipc_kmsg_send', '_in2020_configd_qos_checkin'),
        '_in2020_configd_qos_checkin': ('_thread_call_enter',),
        '_in2020_cga_qos_release': ('_proc_thread_qos_remove_override', '_thread_deallocate'),
        '_in2020_configd_watchdog_report': ('_in2020_configd_pending_rpc', '_in2020_launchservices_task_report'),
    }
    for caller, targets in ordered.items():
        sites = V['branch_sites'](native, caller, include_tail=True)
        addresses = [min(sites[target]) for target in targets]
        assert addresses == sorted(addresses), (caller, sites)
        assert all(BASE['at'](kernel, address, 4) == BASE['at'](data, address, 4) for address in addresses)
    assert '_in2020_configd_qos_checkin' not in V['branch_sites'](native, '_sysctl_cga_parameters', include_tail=True)
    P['write_json'](active / 'configd-checkin.json', dict(
        kernel_sha256=sha256(kernel).hexdigest(), timeout_seconds=TIMEOUT,
        callsites_verified=list(ordered), pending_records_per_sample=8, runtime_qualified=False,
    ))


if __name__ == '__main__':
    from finalize_r152 import finalize

    fairplay = parent.parent.fairplay
    steps = dict(
        build=partial(build_restore, STAGE, configure, repair.launch_source, cga.exit_source,
                      restore_transform=repair.restore_source, provider_transform=quiet.provider_source),
        package=partial(build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS, __file__,
                        additional_executables=fairplay.EXECUTABLES, expected_executables=17,
                        output_date=fairplay.DATE),
        efi=partial(fairplay.parent.migration.efi, STAGE),
        verify=partial(watchdog.verify, stage=STAGE, parent_stage=parent.STAGE, markers=MARKERS,
                       additional_verify=verify),
        finish=partial(finalize, STAGE, fairplay.parent.STAGE, (parent.parent.STAGE, parent.STAGE, STAGE),
                       output_date=fairplay.DATE),
    )
    step, = sys.argv[1:]
    steps[step]()
