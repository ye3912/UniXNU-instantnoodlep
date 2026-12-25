"""Trace four observed Dynamic Store MIG routes alongside the installer observer."""
from functools import partial
from hashlib import sha256
import sys

from compile_r119 import compile_replacement
from compile_r134 import once
import configd_r162 as previous
from identity_r160 import verify_aes
import migration_r157 as migration
from nonce_r155 import build as build_restore
from package_r132 import package as build_image
import reseed_r161 as reseed


STAGE = 'r163-dynamic-store-ipc'
PARENT = previous.STAGE
DATE = previous.DATE
DELAY_SECONDS = previous.DELAY_SECONDS
MACH_MSG = 'osfmk/ipc/mach_msg.c'
MACH_MSG_SHA256 = 'e3f442e76cfa3a7fd9efb5b8c86bc460d11f20ad9ceee5d78d247873eaa4c915'
MARKERS = (
    b'SMGOP156 FIRST_FULL_FRAME', b'SMNONCE155 ACTIVE', b'IN2020 AES build-tag=r163\0',
    b'SMUI163 SCHEDULE', b'SMUI163 SAMPLE_END', b'SMSTORE163 %s', b'SMSTORE163 LIMIT',
    b'SEND_RESULT\0', b'RECEIVE\0', b'LSD-MOBILE', b'MG-HELPER', b'KEBAB MIG-DIR:',
)


def bsd_delta(source):
    source = previous.bsd_delta(source)
    return once(source, '        {"configd", "CONFIGD", 0},\n', '').replace('SMUI162', 'SMUI163')


def mach_delta(source):
    source = once(source, 'kebab_task_threads_report(task, label, true, 16);',
                  'kebab_task_threads_report(task, label, true, 8);')
    return source.replace('SMUI161', 'SMUI163')


def mach_msg_source(source, trace):
    anchor = 'const security_token_t KERNEL_SECURITY_TOKEN'
    source = once(source, anchor, trace + '\n' + anchor)
    anchor = '\tmr = ipc_kmsg_send(kmsg, option64, msg_timeout);'
    source = once(source, anchor, '''\tin2020_store_trace(IN2020_STORE_SEND, user_header.msgh_id,
\t    ikm_header(kmsg)->msgh_remote_port, MACH_MSG_SUCCESS);
''' + anchor + '''
\tin2020_store_trace(IN2020_STORE_SEND_RESULT, user_header.msgh_id, IP_NULL, mr);''')
    receive = '\t/* Save destination port context for the trailer before copyout */'
    source = once(source, receive, '''\tconst mach_msg_id_t trace_id = ikm_header(kmsg)->msgh_id;

''' + receive)
    results = '\tself->ith_msize = msg_size;\n\tself->ith_receiver_name = receiver_name;'
    return once(source, results, results + '''
\tin2020_store_trace(IN2020_STORE_RECEIVE, trace_id, IP_NULL, mr);''')


def configure(scope, *, stage=STAGE, ipc_transform=None):
    revision = stage.split('-', 1)[0]

    def bsd_observer(source):
        return bsd_delta(source).replace('SMUI163', f'SMUI{revision[1:]}')

    def mach_observer(source):
        return mach_delta(source).replace('SMUI163', f'SMUI{revision[1:]}')

    reseed.configure(scope, stage=stage, bsd_delta=bsd_observer, mach_delta=mach_observer,
                     delay=DELAY_SECONDS)
    raw = (scope['source'] / MACH_MSG).read_bytes()
    assert sha256(raw).hexdigest() == MACH_MSG_SHA256
    trace = (migration.HERE / 'IN2020DynamicStoreTrace.inc').read_text()
    candidate = scope['w'] / 'mach_msg.c'
    source = mach_msg_source(raw.decode(), trace)
    if ipc_transform:
        source = ipc_transform(source)
    postprocess = scope.get('postprocess_dynamic_store_ipc')
    candidate.write_text(postprocess(source) if postprocess is not None else source)
    result = compile_replacement(scope, MACH_MSG, candidate, [], revision + '-mach-msg')
    scope['new'](scope['E'] / 'dynamic-store-trace.json', result)


def build():
    build_restore(STAGE, configure, migration.launch_source)


def package():
    build_image(STAGE, PARENT, PARENT, MARKERS, __file__, expected_executables=17, output_date=DATE)


def verify():
    from verify_r152 import E, read, verify as verify_image

    reports = E.parent / STAGE / 'build'
    trace = read(reports / 'dynamic-store-trace.json')
    observer = read(reports / 'migration-observer.json')
    assert trace['original_sha256'] == MACH_MSG_SHA256
    assert trace['compiled_sha256'] != trace['original_sha256']
    assert observer['callout_delay_seconds'] == [DELAY_SECONDS]
    verify_image(STAGE, PARENT, markers=MARKERS, verify_aes_binding=verify_aes)


def finish():
    from finalize_r152 import finalize

    finalize(STAGE, 'r160-phone-identity-aes', (reseed.STAGE, PARENT, STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=build, package=package, efi=partial(migration.efi, STAGE), verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
