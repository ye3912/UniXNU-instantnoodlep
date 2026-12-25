"""Retain Dynamic Store transaction progress until the original configd exits."""
from functools import partial
from pathlib import Path
import subprocess
import sys
import tempfile

from compile_r134 import once
import dynamic_store_r163 as store
from identity_r160 import verify_aes
import installer_library_r164 as parent
import migration_r157 as migration
from nonce_r155 import build as build_restore
from package_r132 import package as build_image

STAGE = 'r165-configd-flight'
DATE = parent.DATE
SOURCE = migration.HERE / 'IN2020ConfigdFlight.inc'
MARKERS = tuple(m.replace(b'SMUI164', b'SMUI165').replace(b'r164\0', b'r165\0')
                for m in parent.MARKERS) + (b'SMRPC165 THREAD', b'SMRPC165 EXIT_END')


def ipc_source(source):
    anchor = 'const security_token_t KERNEL_SECURITY_TOKEN'
    source = once(source, anchor, SOURCE.read_text() + '\n' + anchor)
    send = '\tmr = ipc_kmsg_send(kmsg, option64, msg_timeout);'
    source = once(source, send, '''\tif (user_header.msgh_id >= 20016 && user_header.msgh_id <= 20125) {
        if (user_header.msgh_id < 20100)
            flight_event(CLIENT_SEND, user_header.msgh_id, (uintptr_t)ikm_header(kmsg)->msgh_local_port, 0);
        else
            flight_event(SERVER_REPLY, user_header.msgh_id, (uintptr_t)ikm_header(kmsg)->msgh_remote_port, 0);
    }
''' + send + '\n\tflight_event(CLIENT_RESULT, user_header.msgh_id, 0, mr);')
    capture = '\tconst mach_msg_id_t trace_id = ikm_header(kmsg)->msgh_id;'
    source = once(source, capture, capture + '''
    const uintptr_t destination = (uintptr_t)ikm_header(kmsg)->msgh_remote_port;
    flight_event(SERVER_DEQUEUE, trace_id, (uintptr_t)ikm_header(kmsg)->msgh_local_port, 0);''')
    result = '\tin2020_store_trace(IN2020_STORE_RECEIVE, trace_id, IP_NULL, mr);'
    return once(source, result, '\tflight_event(CLIENT_RECEIVE, trace_id, destination, mr);\n' + result)


def exit_source(source):
    call = '\tin2020_runtime_exit_evidence(p, rv, ut);'
    return once(source, call, '''    extern void in2020_configd_exit(int);
    if (strcmp(p->p_comm, "configd") == 0) in2020_configd_exit(proc_pid(p));
''' + call)


def controls():
    fixture = (migration.HERE / 'configd_flight_r165_test.c').read_text()
    raw = SOURCE.read_text()
    with tempfile.TemporaryDirectory(prefix='r165-flight-') as tmp:
        root = Path(tmp)
        unit = root / 'test.c'
        binary = root / 'test'
        for changed in (True, False):
            source = once(raw, 'row->reply_key != key) return;', 'false) return;') if changed else raw
            unit.write_text(once(fixture, '#include "IN2020ConfigdFlight.inc"', source))
            subprocess.run(['/usr/bin/clang', '-std=c11', '-Werror', unit, '-o', binary], check=True)
            result = subprocess.run([binary], capture_output=True, text=True, cwd=root)
            if changed:
                assert result.returncode and 'flights[0].flags == 15' in result.stderr, result
            else:
                assert result.returncode == 0 and 'rows=1 overflow_total=0' in result.stdout, result


def configure(scope, *, stage=STAGE):
    controls()
    store.configure(scope, stage=stage, ipc_transform=ipc_source)
    scope['new'](scope['E'] / 'flight-controls.json', dict(
        code_sha256=scope['sha'](SOURCE.read_bytes()), wrong_reply_key_rejected=True,
        complete_and_interleaved_calls=True, error_and_saturation=True))


def verify():
    from verify_r152 import E, read, verify as verify_image
    active = E.parent / STAGE
    assert read(active / 'build/flight-controls.json')['wrong_reply_key_rejected']
    verify_image(STAGE, parent.STAGE, markers=MARKERS, verify_aes_binding=verify_aes)


def finish():
    from finalize_r152 import finalize
    finalize(STAGE, 'r162-configd-checkin', (store.STAGE, parent.STAGE, STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=partial(build_restore, STAGE, configure, parent.launch_source, exit_source),
                 package=partial(build_image, STAGE, parent.STAGE, parent.STAGE, MARKERS,
                                 __file__, expected_executables=17, output_date=DATE),
                 efi=partial(migration.efi, STAGE), verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
