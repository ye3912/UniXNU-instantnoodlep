"""Build the IN2020-only Keymaster nonce initializer using GF's sealed record."""
from hashlib import sha256
import json
from pathlib import Path

from compile_r133 import build_restore, slice_text
from compile_r134 import finish_stage, live_provider, once
from compile_r142 import RELATIVE, qsee_source
from compile_r143 import date_source
from compile_r149 import HERE, MEDIA, exit_with_observer, integrate_exec, overlay_source
from compile_r150 import compile_sandbox

STAGE = 'r152-nonce-init'
GF_SHA = '155466679465b3f576b370ffd25f600dc70cad14b3da413d56d79c5719f5e8d0'
VENDOR_PATCHLEVEL = 20240805


def storage_source(gf):
    common = slice_text(gf, 'static bool\nqsee_pending(', '/* Fixed 4KiB record:')
    common = once(common, 'i<PAGE_SIZE', 'i<IN2020_QSEE_BYTES')
    common = once(common, '\tr=qsee_time_resume(r);\n', '')

    witness = slice_text(gf, 'static const uint8_t qsee_nonce_magic[16]', '#include "kebab_data_root_policy.h"')
    start = witness.index('\tunsigned hardware=0;')
    end = witness.index('\treturn !difference;', start)
    witness = witness[:start] + witness[end:]

    storage = slice_text(gf, 'static bool\nqsee_storage_probe(', '/* Restore independent existing records')
    start = storage.index('\tint enabled=0;')
    end = storage.index('\tqsee_erase(page);', start)
    storage = storage[:start] + storage[end:]
    start = storage.index('\t/* The board HAL queries date-format support')
    end = storage.index('\tbzero(request,0x1000-0x100);', start)
    storage = storage[:start] + '''\t/* The version/date gates ran on this bridge before generation. */
\tuint32_t vendor_patch = IN2020_VENDOR_PATCHLEVEL;
\tstruct qsee_result r;
''' + storage[end:]
    start = storage.index('\tif (qsee_nonce_mode==2 || qsee_data_mode==2)')
    end = storage.index('\t\tif (qsee_data_mode) printf', start)
    storage = storage[:start] + '''\tif (qsee_nonce_mode==2) {
\t\tblob_size=qsee_nonce_word(qsee_nonce_record,20);
\t\tmemcpy((void *)(page+0x1000),qsee_nonce_record+64,blob_size);
''' + storage[end:]
    start = storage.index('\t\tif (qsee_data_mode) printf')
    end = storage.index('\t} else {', start)
    storage = storage[:start] + storage[end:]
    start = storage.index('\tint aes_only=0;')
    end = storage.index('\trequest[0]=0x2108;', start)
    storage = storage[:start] + '''\tconst uint32_t params[][2]={
\t\t{0x10000002,32}, {0x30000003,256},
\t\t{0x20000001,0}, {0x20000001,1}, {0x700002d2,1},
\t};
\tconst unsigned param_count=sizeof(params)/sizeof(params[0]);
''' + storage[end:]
    start = storage.index('\tif (aes_only==1) {')
    end = storage.index('\t/* Export the same long-term key', start)
    storage = storage[:start] + '\t}\n' + storage[end:]
    storage = once(storage, '\t\tif (!difference && qsee_data_mode) qsee_data_ok=qsee_data_witness(page,blob_size);\n', '')
    storage = once(storage, '\tqsee_log_report();\n', '')
    return (common + witness + storage).replace('20241005', 'IN2020_VENDOR_PATCHLEVEL')


def roundtrip_source():
    code = date_source((HERE / 'IN2020QseeLookup.inc').read_text())
    code = once(code, 'void in2020_qsee_lookup(void);\nvoid\nin2020_qsee_lookup(void)',
                'static bool\nin2020_qsee_nonce_roundtrip(void)')
    start = code.index('static bool\nin2020_qsee_nonce_roundtrip')
    code = code[:start] + code[start:].replace('return;', 'return false;')
    code = once(code, '0x02000c1e, 0x02000c1d,', '0x02000c1e, 0x02000c1d, 0x02001007,')
    code = once(code, '    bzero((void *)address, IN2020_QSEE_BYTES);\n    qsee_cache(address, true);\n    result =',
                r'''    if (completed) {
        const int date = in2020_qsee_date_support(address, pa, version_app);
        if (date == IN2020_QSEE_VERSION_INCOMPLETE) {
            printf("SMNONCE152 STOP stage=date_pending buffer_retained=1\n");
            return false;
        }
        completed = date == IN2020_QSEE_VERSION_VALID &&
            *(uint32_t *)(address + 0x2000) == 0;
    }
    if (completed) {
        qsee_nonce_ok = false;
        qsee_nonce_mode = 1;
        if (!qsee_storage_probe(address, pa, version_app)) {
            printf("SMNONCE152 STOP stage=generate_pending buffer_retained=1\n");
            return false;
        }
        completed = qsee_nonce_ok && qsee_nonce_layout(qsee_nonce_record, 4096);
    }
    if (completed) {
        qsee_nonce_ok = false;
        qsee_nonce_mode = 2;
        if (!qsee_storage_probe(address, pa, version_app)) {
            printf("SMNONCE152 STOP stage=restore_pending buffer_retained=1\n");
            return false;
        }
        completed = qsee_nonce_ok;
    }

    qsee_erase(address);
    result =''')
    duplicate = '''            } else {
                const enum in2020_qsee_version_result date = in2020_qsee_date_support(address, pa, version_app);'''
    start = code.index(duplicate)
    end = code.index('\n            }\n        }\n    }', start)
    code = code[:start] + code[end:]
    return once(code, '        printf("SMQSEE143 DONE\\n");\n    }\n}',
                '        printf("SMQSEE143 DONE\\n");\n    }\n    return completed;\n}')


def nonce_source(gf, arm_timeout_ms=120000):
    assert sha256(gf.encode()).hexdigest() == GF_SHA
    base = qsee_source(gf, '').split('#endif /* IN2020_BOARD */', 1)[0]
    app = (HERE / 'IN2020NonceInit.inc').read_text()
    app = once(app, 'false, 120000)', f'false, {arm_timeout_ms})')
    fields, initializer = app.split('int in2020_nonce_initialize(void);\n', 1)
    return ''.join((base, '''
#include <libkern/crypto/crypto_internal.h>
#include <libkern/crypto/sha2.h>
static void
in2020_nonce_sha256(const uint8_t *data, size_t size, uint8_t *digest)
{
    SHA256_CTX state;
    SHA256_Init(&state);
    SHA256_Update(&state, data, size);
    SHA256_Final(digest, &state);
}
''', f'#define IN2020_VENDOR_PATCHLEVEL {VENDOR_PATCHLEVEL}U\n', fields,
        storage_source(gf), roundtrip_source(), 'int in2020_nonce_initialize(void);\n', initializer,
        '\n#endif /* IN2020_BOARD */\n'))


def dwc3_source(before):
    source = once(before, 'uint8_t zlp_pending, running,', 'uint8_t private_tx, zlp_pending, running,')
    reset = (HERE / 'IN2020NonceDwc3.inc').read_text()
    source = once(source, 'static int set_configuration(', reset + '\nstatic int set_configuration(')
    source = once(source, '    d->configured = (uint8_t)value;',
                  '    if (private_tx_reset(d)) return -4;\n    rx_reset(d);\n'
                  '    d->configured = (uint8_t)value;')
    source = once(source, '        d->dtr = (uint8_t)(value & 1);',
                  '''        if (d->dtr && !(value & 1)) {
            if (private_tx_reset(d)) return -4;
            rx_reset(d);
        }
        d->dtr = (uint8_t)(value & 1);''')
    source = once(source, '        if (end_noncontrol(d)) return -4;\n        /* EP0',
                  '        if (end_noncontrol(d) || private_tx_reset(d)) return -4;\n        /* EP0')
    source = once(source, '                             (d->in_length % d->packet_size) == 0;',
                  '                             (d->in_length % d->packet_size) == 0;\n'
                  '            if (!d->tx_used && private_tx_reset(d)) return -4;')
    source = once(source, '    if (!d || !d->initialized || !bytes) return 0;',
                  '    if (!d || !d->initialized || !bytes || d->private_tx) return 0;')
    source = once(source, 'size_t dwc3_read(', '''size_t dwc3_queue_private(struct dwc3 *, const void *, size_t);
size_t dwc3_queue_private(struct dwc3 *d, const void *bytes, size_t count)
{
    if (!dwc3_ready(d) || d->private_tx || d->active[EP_IN] || d->tx_used ||
        count == 0 || count > TX_BYTES) return 0;
    size_t queued = dwc3_queue(d, bytes, count);
    if (queued) d->private_tx = 1;
    return queued;
}
size_t dwc3_read(''')
    start = source.index('int dwc3_stop(')
    stop = '    wr(d, DWC3_DEVTEN, 0); wr(d, DWC3_DALEPENA, 0);'
    return source[:start] + once(source[start:], stop, '    if (private_tx_reset(d)) return -4;\n' + stop)


def compile_initializer(scope, arm_timeout_ms=120000, transform=None, restore_only=False):
    compile_sandbox(scope)
    work, evidence = scope['w'], scope['E']
    source = work / 'in2020_nonce_init.c'
    reference = (scope['source'] / RELATIVE).read_text()
    code = nonce_source(reference, arm_timeout_ms)
    source.write_text(transform(code, reference) if transform is not None else code)
    record = scope['OBJ'] / 'bsd/DEVELOPMENT/kern_exec.o.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    obj = source.with_suffix('.o')
    scope['run']('compile-r152-nonce', flags + ['-c', source, '-o', obj], cwd)
    scope['inputs'].append(obj)

    module = scope['module']
    original_archive = scope['sha'](module.read_bytes())
    report = json.loads((module.parent / 'build-report.json').read_bytes())
    adapter = (HERE / 'IN2020NonceCdc.inc').read_bytes()
    changed = {}
    objects = []
    for unit, transform in (('kernel/QcomXnuUsbDebug.c', lambda data: data + '\n' + adapter.decode()),
                            ('usb/Dwc3.c', dwc3_source)):
        name = Path(unit).stem
        command, = [row for row in report['commands'] if row[-1].endswith('/' + name + '.o')]
        before = Path(command[-3]).read_bytes()
        assert scope['sha'](before) == report['source_sha256'][unit]
        candidate = work / (name + '.c')
        candidate.write_text(transform(before.decode()))
        module_obj = candidate.with_suffix('.o')
        scope['run']('compile-r152-' + name, command[:-3] + [
            '-iquote', Path(command[-3]).parent, candidate, '-o', module_obj], cwd)
        changed[unit] = scope['sha'](candidate.read_bytes())
        objects.append(module_obj)
    scope['run']('archive-r152-private-cdc', [report['commands'][-1][0], 'rcs', module, *objects], cwd)
    scope['new'](evidence / 'nonce-init-source.json', dict(
        gf_sha256=GF_SHA, vendor_patchlevel=VENDOR_PATCHLEVEL,
        compiled_source_sha256=scope['sha'](source.read_bytes()), object_sha256=scope['sha'](obj.read_bytes()),
        cdc_source_sha256=scope['sha'](adapter), cdc_compiled_sources=changed,
        cdc_original_archive_sha256=original_archive,
        cdc_init_archive_sha256=scope['sha'](module.read_bytes()), buffer_bytes=16384,
        arm_timeout_ms=arm_timeout_ms,
        record_bytes=4096, record_requires_verified_restore_and_bridge_delete=True,
        ufs_writes=False, ios_launch_allowed=restore_only, restore_only=restore_only,
        terminal_ack_requires_host_save=not restore_only))


def maintenance_launch(source):
    anchor = '    int error = kebab_device_keybag_bootstrap();'
    assert source.count(anchor) == 1
    insert = '''    char tag[16] = {};
    if (!PE_parse_boot_argn("build-tag", tag, sizeof(tag)) || strcmp(tag, "r152")) {
        in2020_first_exec_stop(EPERM);
    }
    extern int in2020_nonce_initialize(void);
    in2020_first_exec_stop(in2020_nonce_initialize());
'''
    return source[:source.index(anchor)] + insert + '}\n'


if __name__ == '__main__':
    from verify_r143 import XNU

    overlay = overlay_source((XNU.parents[1] / MEDIA).read_text())
    build_restore(STAGE, lambda source: finish_stage(source, maintenance_launch),
                  live_provider, compile_initializer, exit_with_observer,
                  lambda source: integrate_exec(source, overlay))
