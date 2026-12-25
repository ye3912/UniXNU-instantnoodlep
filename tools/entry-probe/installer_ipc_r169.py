"""Observe the installer services' Mach destinations and subsequent waits."""
from functools import partial
from hashlib import sha256
import sys

from compile_r134 import once
import cga_copyinstr_r167 as copyinstr
import cga_progress_r166 as cga
import installer_late_r168 as parent
import migration_r157 as migration
from nonce_r155 import build as build_restore
from package_r132 import package as build_image

STAGE = 'r169-installer-ipc'
DATE = parent.DATE
DELAY_SECONDS = 20
MARKERS = tuple(marker.replace(b'SMUI168', b'SMUI169').replace(b'r168\0', b'r169\0')
                for marker in parent.MARKERS) + (b'SMIX169 SEND', b'SMIX169 RESULT', b'SMIX169 NEXT')

IPC_DIAGNOSTIC = r'''
static unsigned __attribute__((noinline))
in2020_installer_send(ipc_kmsg_t kmsg, mach_msg_id_t id)
{
    const mach_msg_header_t *header = ikm_header(kmsg);
    if (!IP_VALID(header->msgh_local_port)) return 0;
    char name[32] = {};
    proc_selfname(name, sizeof(name));
    unsigned service;
    if (!strcmp(name, "installcoordinationd") || !strcmp(name, "installcoordinat")) service = 0;
    else if (!strcmp(name, "installd")) service = 1;
    else return 0;

    static unsigned counts[2];
    const unsigned index = __atomic_fetch_add(&counts[service], 1, __ATOMIC_RELAXED);
    if (index >= 24) {
        if (index == 24) printf("SMIX169 LIMIT service=%u\n", service);
        return 0;
    }
    ipc_port_t port = header->msgh_remote_port;
    int peer = -1;
    unsigned queued = 0;
    if (IP_VALID(port)) {
        ip_mq_lock(port);
        if (ip_active(port)) {
            peer = ipc_port_get_receiver_task_locked(port, NULL);
            queued = port->ip_messages.imq_msgcount;
        }
        ip_mq_unlock(port);
    }
    const unsigned token = service * 24 + index + 1;
    printf("SMIX169 SEND token=%u pid=%d tid=%llu id=%d peer=%d queued=%u\n",
        token, proc_selfpid(), thread_tid(current_thread()), id, peer, queued);
    return token;
}
'''


def ipc_source(source):
    anchor = 'const security_token_t KERNEL_SECURITY_TOKEN'
    source = once(source, anchor, IPC_DIAGNOSTIC + '\n' + anchor)
    send = '\tmr = ipc_kmsg_send(kmsg, option64, msg_timeout);'
    return once(source, send, '''\tconst unsigned installer_token = in2020_installer_send(kmsg, user_header.msgh_id);
''' + send + '''
\tif (installer_token) printf("SMIX169 RESULT token=%u kr=0x%x\\n", installer_token, mr);''')


def mach_observer(source):
    labels = '(!strcmp(label, "LSD-MOBILE") || !strcmp(label, "MG-HELPER"));'
    return once(source, labels, '''(!strcmp(label, "LSD-MOBILE") || !strcmp(label, "MG-HELPER") ||
         !strcmp(label, "INSTALLCOORD") || !strcmp(label, "INSTALLD"));''')


def bsd_observer(source, *, stage=STAGE):
    source = parent.bsd_observer(source, stage=stage)
    tag = 'SMUI' + stage.split('-', 1)[0][1:]
    begin = f'    printf("{tag} SAMPLE_BEGIN\\n");'
    source = once(source, begin, f'''    static unsigned samples;
    const unsigned round = ++samples;
    printf("{tag} SAMPLE_BEGIN round=%u\\n", round);''')
    end = f'    printf("{tag} SAMPLE_END\\n");'
    return once(source, end, f'''    printf("{tag} SAMPLE_END round=%u\\n", round);
    if (round == 1 && !panic_active()) {{
        uint64_t next;
        clock_interval_to_deadline({DELAY_SECONDS}, NSEC_PER_SEC, &next);
        thread_call_enter_delayed(migration_callout, next);
        printf("SMIX169 NEXT delay={DELAY_SECONDS}\\n");
    }}''')


def configure(scope):
    scope['postprocess_migration_bsd'] = bsd_observer
    scope['postprocess_migration_mach'] = mach_observer
    scope['postprocess_dynamic_store_ipc'] = ipc_source
    cga.configure(scope, stage=STAGE, vfs_transform=copyinstr.vfs_source)


def verify():
    from verify_r133 import BASE, V, P

    def verify_ipc(active, work, native, kernel):
        data = native.read_bytes()
        callers = {
            '_mach_msg_trap_send': ('_in2020_installer_send', '_ipc_kmsg_send'),
            '_in2020_installer_send': ('_proc_selfname', '_ipc_port_get_receiver_task_locked'),
            '_in2020_migration_sample': ('_in2020_installer_library_after_services', '_thread_call_enter_delayed'),
        }
        for caller, targets in callers.items():
            sites = V['branch_sites'](native, caller)
            for target in targets:
                assert sites.get(target), (caller, target, sites)
                assert all(BASE['at'](kernel, address, 4) == BASE['at'](data, address, 4)
                           for address in sites[target])
            assert sites[targets[0]][0] < sites[targets[1]][0]
        P['write_json'](active / 'installer-ipc-callsite.json', dict(
            kernel_sha256=sha256(kernel).hexdigest(), sites=list(callers),
            tracked_sends_per_service=24, subsequent_sample_delay_seconds=DELAY_SECONDS))

    cga.verify(stage=STAGE, parent=parent.STAGE, markers=MARKERS, additional_verify=verify_ipc)


def finish():
    from finalize_r152 import finalize
    finalize(STAGE, cga.STAGE, (copyinstr.STAGE, parent.STAGE, STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=partial(build_restore, STAGE, configure, parent.launch_source,
                               cga.exit_source, restore_transform=parent.restore_source),
                 package=partial(build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS,
                                 __file__, expected_executables=17, output_date=DATE),
                 efi=partial(migration.efi, STAGE), verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
