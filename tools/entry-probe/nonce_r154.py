"""Reuse GF's QSEE calendar callback for the IN2020 nonce initializer."""
from functools import partial
import sys

STAGE = 'r154-nonce-time'
PARENT = 'r153-nonce-wait'


def with_host_time(code, gf):
    from compile_r133 import slice_text
    from compile_r152 import HERE, once

    resume = slice_text(gf, 'static struct qsee_result\nqsee_time_resume(',
                        '/* Hardware-wrapped storage-key experiment.')
    for prefix, submit in (('qsee_cache(qsee_time_page,false);', 'false'),
                           ('qsee_cache(qsee_time_page,true);', 'true')):
        resume = once(resume, prefix + f'qsee_cache(qsee_time_page+PAGE_SIZE,{submit});',
                      f'in2020_qsee_time_cache(qsee_time_page,{submit});')
    resume = once(resume, 'KEBAB QSEE TIME: served listener=0xb cmd=0x%x host-calibrated UTC',
                  'SMTIME154 CALLBACK cmd=0x%x host_utc=1')
    anchor = 'static bool\nqsee_pending('
    bootstrap = (HERE / 'IN2020QseeTime.inc').read_text()
    code = once(code, anchor, bootstrap + '\n' + resume + anchor)
    code = once(code, '\tif (!qsee_pending(r)) qsee_cache(page,false);',
                '\tr=qsee_time_resume(r);\n\tif (!qsee_pending(r)) qsee_cache(page,false);')
    code = once(code, 'metadata_only=1', 'nonce_with_hlos_time=1')

    generate = '    if (completed) {\n        qsee_nonce_ok = false;\n        qsee_nonce_mode = 1;'
    code = once(code, generate, '''    if (completed) {
        completed = in2020_qsee_time_begin(in2020_host_utc);
    }
''' + generate)
    code = once(code, '    qsee_erase(address);\n    result = qsee_call(0x42000c1d',
                '''    if (qsee_time_ready && !in2020_qsee_time_end()) {
        completed = false;
    }
    qsee_erase(address);
    result = qsee_call(0x42000c1d''')

    decoder = 'static bool\nin2020_nonce_read_token('
    code = once(code, decoder, 'static uint64_t in2020_host_utc;\n\n' + decoder)
    code = once(code, '    size_t cursor = 0;', '''    size_t cursor = 0;
    const size_t token_end = prefix_bytes + NONCE_TOKEN_BYTES;
    uint64_t utc = 0;''')
    code = once(code, r'''            } else if (cursor == prefix_bytes + NONCE_TOKEN_BYTES && byte == '\n' &&
                (!match || !memcmp(token, candidate, sizeof(candidate)))) {
                if (!match) {
                    memcpy(token, candidate, sizeof(candidate));''',
                r'''            } else if (!match && cursor == token_end && byte == ':') {
                ++cursor;
                utc = 0;
            } else if (!match && cursor > token_end && cursor <= token_end + 10 &&
                byte >= '0' && byte <= '9') {
                utc = utc * 10 + (byte - '0');
                ++cursor;
            } else if (byte == '\n' && ((match && cursor == token_end &&
                !memcmp(token, candidate, sizeof(candidate))) || (!match &&
                cursor == token_end + 11 && utc >= 1704067200ULL && utc <= 4102444800ULL))) {
                if (!match) {
                    in2020_host_utc = utc;
                    memcpy(token, candidate, sizeof(candidate));''')
    code = once(code, 'SMNONCE152 WAIT receiver=1', 'SMTIME154 WAIT receiver=1 utc=1')
    return once(code, '"INIT152="', '"INIT154="')


def build():
    from compile_r152 import (MEDIA, build_restore, compile_initializer, exit_with_observer,
                              finish_stage, integrate_exec, live_provider, overlay_source)
    from nonce_r153 import ARM_TIMEOUT_MS, launch
    from verify_r143 import XNU

    overlay = overlay_source((XNU.parents[1] / MEDIA).read_text())
    build_restore(STAGE, lambda source: finish_stage(source, partial(launch, revision='r154')),
                  live_provider, partial(compile_initializer, arm_timeout_ms=ARM_TIMEOUT_MS,
                                         transform=with_host_time),
                  exit_with_observer, lambda source: integrate_exec(source, overlay))


def package():
    from package_r132 import package as build_image

    build_image(STAGE, PARENT, PARENT,
                (b'SMTIME154 WAIT', b'SMTIME154 CALLBACK', b'SMTIME154 RELEASE'),
                __file__, expected_executables=17, output_date='2026-11-22')


def efi():
    from audit_r130_handoff import audit
    from package_r131 import PROPERTY as DEFAULT_PROPERTY, VALUE as DEFAULT_VALUE
    from package_r151 import PROPERTY, VALUE

    audit(STAGE, (DEFAULT_PROPERTY, DEFAULT_VALUE.hex()), (PROPERTY, VALUE))


def verify():
    from verify_r152 import E, read, verify as verify_image

    current = E.parent / STAGE
    new = read(current / 'build/nonce-init-source.json')
    old = read(E.parent / PARENT / 'build/nonce-init-source.json')
    assert new['compiled_source_sha256'] != old['compiled_source_sha256']
    assert all(new[key] == old[key] for key in (
        'gf_sha256', 'vendor_patchlevel', 'cdc_compiled_sources', 'arm_timeout_ms',
        'buffer_bytes', 'record_bytes', 'record_requires_verified_restore_and_bridge_delete',
        'ufs_writes', 'ios_launch_allowed', 'terminal_ack_requires_host_save'))
    verify_image(STAGE, PARENT, markers=(b'SMTIME154 WAIT', b'SMTIME154 CALLBACK',
                                       b'SMTIME154 RELEASE', b'SMNONCE152 COMPLETE host_ack=1'))


def finish():
    from finalize_r152 import finalize

    finalize(STAGE, 'r151-display-scale', ('r152-nonce-init', PARENT, STAGE))


if __name__ == '__main__':
    steps = dict(build=build, package=package, efi=efi, verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
