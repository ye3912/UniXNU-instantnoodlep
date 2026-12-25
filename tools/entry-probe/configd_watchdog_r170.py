"""Map original 20H392 watchdog pings to configd replies and thread state."""
from functools import partial
from hashlib import sha256
import sys

from compile_r134 import once
import installer_ipc_r169 as parent
import installer_late_r168 as repair
import cga_progress_r166 as cga
import cga_copyinstr_r167 as copyinstr
import migration_r157 as migration
from nonce_r155 import build as build_restore
from package_r132 import package as build_image

STAGE = 'r170-configd-watchdog'
DATE = parent.DATE
MARKERS = tuple(marker.replace(b'SMUI169', b'SMUI170').replace(b'r169\0', b'r170\0')
                for marker in parent.MARKERS) + (b'SMWD170 SEND', b'SMWD170 RESULT', b'SMWD170 SAMPLE')

WATCHDOG_IPC = r'''
/* Original 20H392 watchdogd validates reply 6009000 as simple and at
 * least 0x48 bytes, then passes its uint32 at wire offset 0x30 as is_alive.
 * Only inspect that scalar. Never retain the kmsg or read its context string. */
void in2020_configd_watchdog_sample(int);

static int __attribute__((noinline))
in2020_watchdog_wire(ipc_kmsg_t kmsg, mach_msg_id_t id, mach_msg_size_t wire_size,
    int *reply_pid)
{
    *reply_pid = 0;
    const bool reply = id == 6009000;
    if (!reply && id != 6010000) return 0;
    char name[32] = {};
    proc_selfname(name, sizeof(name));
    if (strcmp(name, reply ? "configd" : "watchdogd")) return 0;

    static unsigned sequence;
    const unsigned n = __atomic_fetch_add(&sequence, 1, __ATOMIC_RELAXED);
    if (n >= 192) return 0;
    const mach_msg_header_t *header = ikm_header(kmsg);
    int peer = -1;
    ipc_port_t port = header->msgh_remote_port;
    if (IP_VALID(port)) {
        ip_mq_lock(port);
        if (ip_active(port)) peer = ipc_port_get_receiver_task_locked(port, NULL);
        ip_mq_unlock(port);
    }

    int alive = -1;
    if (reply && !(header->msgh_bits & MACH_MSGH_BITS_COMPLEX) &&
        wire_size >= 0x48 && wire_size <= 0x4e8) {
        const char *body = ikm_udata(kmsg, 0, false);
        uint32_t status;
        memcpy(&status, body + (0x30 - sizeof(mach_msg_user_header_t)), sizeof(status));
        alive = status != 0;
    }
    const int pid = proc_selfpid();
    if (reply && alive == 0) *reply_pid = pid;
    printf("SMWD170 SEND token=%u pid=%d tid=%llu peer=%d id=%d len=%u alive=%d\n",
        n + 1, pid, thread_tid(current_thread()), peer, id, wire_size, alive);
    return n + 1;
}
'''

WATCHDOG_SAMPLE = r'''
static thread_call_t in2020_configd_watchdog_call;
static unsigned in2020_configd_last_pid, in2020_configd_samples;

static void
in2020_configd_watchdog_report(thread_call_param_t unused, thread_call_param_t argument)
{
    (void)unused;
    const int pid = (int)(uintptr_t)argument;
    proc_t p = proc_find(pid);
    if (!p) return;
    task_t task = TASK_NULL;
    if (!strcmp(p->p_comm, "configd") && proc_getuid(p) == 0 && proc_ppid(p) == 1) {
        task = proc_task(p);
        if (task) task_reference(task);
    }
    proc_rele(p);
    if (task) {
        printf("SMWD170 SAMPLE pid=%d\n", pid);
        in2020_launchservices_task_report(task, "CONFIGD-WD");
        task_deallocate(task);
        printf("SMWD170 SAMPLE_END pid=%d\n", pid);
    }
}

void in2020_configd_watchdog_sample(int);
void __attribute__((noinline))
in2020_configd_watchdog_sample(int pid)
{
    thread_call_t call = __atomic_load_n(&in2020_configd_watchdog_call, __ATOMIC_ACQUIRE);
    if (!call || panic_active() || pid <= 0) return;
    if (__atomic_exchange_n(&in2020_configd_last_pid, (unsigned)pid, __ATOMIC_RELAXED) == (unsigned)pid) return;
    if (__atomic_fetch_add(&in2020_configd_samples, 1, __ATOMIC_RELAXED) >= 4) return;
    thread_call_enter1(call, (thread_call_param_t)(uintptr_t)pid);
}
'''


def ipc_source(source):
    source = parent.ipc_source(source)
    anchor = 'const security_token_t KERNEL_SECURITY_TOKEN'
    source = once(source, anchor, WATCHDOG_IPC + '\n' + anchor)
    call = '\tmr = ipc_kmsg_send(kmsg, option64, msg_timeout);'
    return once(source, call, '''\tint reply_pid;
\tconst int watchdog_token = in2020_watchdog_wire(kmsg, user_header.msgh_id, msg_send_size, &reply_pid);
''' + call + '''
\tif (watchdog_token) printf("SMWD170 RESULT token=%d kr=0x%x\\n", watchdog_token, mr);
\tif (reply_pid && mr == MACH_MSG_SUCCESS) in2020_configd_watchdog_sample(reply_pid);''')


def bsd_observer(source, *, stage=STAGE):
    source = parent.bsd_observer(source, stage=stage)
    init = 'void\nin2020_migration_arm(void)\n{'
    source = once(source, init, WATCHDOG_SAMPLE + '\n' + init + '''
    thread_call_t watchdog = thread_call_allocate_with_options(in2020_configd_watchdog_report,
        NULL, THREAD_CALL_PRIORITY_KERNEL, THREAD_CALL_OPTIONS_ONCE);
    __atomic_store_n(&in2020_configd_watchdog_call, watchdog, __ATOMIC_RELEASE);''')
    return source


def mach_observer(source):
    source = parent.mach_observer(source)
    return once(source, '!strcmp(label, "INSTALLCOORD") || !strcmp(label, "INSTALLD"))',
                '!strcmp(label, "INSTALLCOORD") || !strcmp(label, "INSTALLD") ||\n'
                '         !strcmp(label, "CONFIGD-WD"))')


def configure(scope, *, stage=STAGE):
    scope['postprocess_dynamic_store_ipc'] = ipc_source
    scope['postprocess_migration_bsd'] = partial(bsd_observer, stage=stage)
    scope['postprocess_migration_mach'] = mach_observer
    cga.configure(scope, stage=stage, vfs_transform=copyinstr.vfs_source)


def verify(*, stage=STAGE, parent_stage=parent.STAGE, markers=MARKERS, additional_verify=None, **image_options):
    from verify_r133 import BASE, V, P

    def verify_watchdog(active, work, native, kernel):
        data = native.read_bytes()
        callers = {
            '_mach_msg_trap_send': ('_in2020_watchdog_wire', '_ipc_kmsg_send', '_in2020_configd_watchdog_sample'),
            '_in2020_watchdog_wire': ('_proc_selfname', '_ikm_udata'),
            '_in2020_configd_watchdog_sample': ('_thread_call_enter1',),
            '_in2020_configd_watchdog_report': ('_proc_find', '_proc_rele', '_in2020_launchservices_task_report'),
        }
        for caller, targets in callers.items():
            sites = V['branch_sites'](native, caller, include_tail=True)
            for target in targets:
                assert sites.get(target), (caller, target, sites)
                assert all(BASE['at'](kernel, address, 4) == BASE['at'](data, address, 4)
                           for address in sites[target])
            order = [sites[target][0] for target in targets]
            assert order == sorted(order), (caller, order)
        P['write_json'](active / 'watchdog-callsite.json', dict(
            kernel_sha256=sha256(kernel).hexdigest(), request_id=6010000, reply_id=6009000,
            is_alive_user_offset=0x30, processes=['watchdogd', 'configd'], max_thread_samples=4))
        if additional_verify:
            additional_verify(active, work, native, kernel)

    cga.verify(stage=stage, parent=parent_stage, markers=markers, additional_verify=verify_watchdog,
               **image_options)


def finish():
    from finalize_r152 import finalize
    finalize(STAGE, copyinstr.STAGE, (repair.STAGE, parent.STAGE, STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=partial(build_restore, STAGE, configure, repair.launch_source,
                               cga.exit_source, restore_transform=repair.restore_source),
                 package=partial(build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS,
                                 __file__, expected_executables=17, output_date=DATE),
                 efi=partial(migration.efi, STAGE), verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
