"""Qualify the IN2020 Image4 metadata and the Keymaster date request."""
import json

from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once
from compile_r137 import exec_source, exit_source
from compile_r142 import HERE, compile_lookup, launch_with_lookup

STAGE = 'r143-image4-metadata'

DATE_QUERY = r'''static enum in2020_qsee_version_result
in2020_qsee_date_support(vm_offset_t address, uint64_t pa, uint32_t app)
{
    bzero((void *)address, IN2020_QSEE_BYTES);
    uint32_t *request = (uint32_t *)(address + 0x100);
    request[0] = 0x215; /* KEYMASTER_GET_DATE_SUPPORT, legacy fixed envelope. */
    uint32_t *reply = (uint32_t *)(address + 0x2000);
    memset(reply, 0xa5, 0x1800);
    uint64_t *extended = (uint64_t *)(address + 0x80);
    extended[0] = pa + 0x2000;
    extended[1] = 0x1800;
    qsee_cache(address, true);
    const struct qsee_result response = qsee_call(0x70000001, 0x885, app, pa + 0x100, 12, pa + 0x80);
    printf("SMQSEE143 DATE_SUPPORT transport=%d result=0x%llx attempts=%u\n",
        response.status, response.value, response.attempts);
    if (!in2020_qsee_complete(response)) {
        return IN2020_QSEE_VERSION_INCOMPLETE;
    }
    qsee_cache(address, false);
    if (response.value) {
        return IN2020_QSEE_VERSION_REJECTED;
    }
    const int32_t status = (int32_t)reply[0];
    const unsigned digits = status == 0 ? 8 : status == -40 ? 6 : 0;
    printf("SMQSEE143 DATE_SUPPORT reply=%d vendor_patch_digits=%u\n", status, digits);
    return digits ? IN2020_QSEE_VERSION_VALID : IN2020_QSEE_VERSION_REJECTED;
}

'''


def date_source(source):
    source = source.replace('SMQSEE142', 'SMQSEE143').replace('lookup_and_version_only=1', 'metadata_only=1')
    source = once(
        source,
        '            return IN2020_QSEE_VERSION_VALID;',
        '''            const bool pinned = reply[1] == 4 && reply[2] == 1 && reply[3] == 4 && reply[4] == 558;
            return pinned ? IN2020_QSEE_VERSION_VALID : IN2020_QSEE_VERSION_REJECTED;''',
    )
    source = once(source, 'void in2020_qsee_lookup(void);', DATE_QUERY + 'void in2020_qsee_lookup(void);')
    return once(
        source,
        '                printf("SMQSEE143 STOP stage=version reason=reply_rejected\\n");\n            }',
        r'''                printf("SMQSEE143 STOP stage=version reason=reply_rejected_or_unqualified\n");
            } else {
                const enum in2020_qsee_version_result date = in2020_qsee_date_support(address, pa, version_app);
                if (date == IN2020_QSEE_VERSION_INCOMPLETE) {
                    printf("SMQSEE143 STOP stage=date_support reason=incomplete buffer_retained=1\n");
                    return;
                }
                completed = date == IN2020_QSEE_VERSION_VALID;
                if (!completed) {
                    printf("SMQSEE143 STOP stage=date_support reason=reply_rejected\n");
                }
            }''',
    )


def launch_with_metadata(source):
    source = launch_with_lookup(source).replace('SMLAUNCH142', 'SMLAUNCH143')
    entry = '    extern void in2020_qsee_lookup(void);'
    return once(source, entry, '''    extern void in2020_image4_metadata(void);
    in2020_image4_metadata();

''' + entry)


def compile_metadata(scope):
    compile_lookup(scope, date_source, 'compile-r143-qsee',
                   ('APP_LOOKUP', 'KEYMASTER_GET_VERSION', 'KEYMASTER_GET_DATE_SUPPORT'))
    source = HERE / 'IN2020Image4Metadata.cpp'
    record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    obj = scope['w'] / 'IN2020Image4Metadata.o'
    scope['run']('compile-r143-metadata', flags + ['-mgeneral-regs-only', '-c', source, '-o', obj], cwd)
    scope['inputs'].append(obj)
    scope['new'](scope['E'] / 'image4-metadata-source.json', dict(
        source_sha256=scope['sha'](source.read_bytes()),
        object_sha256=scope['sha'](obj.read_bytes()),
        compile_record_sha256=scope['sha'](record.read_bytes()),
        reads_nvram_metadata_only=True, key_operations=False))


if __name__ == '__main__':
    build_restore(STAGE, lambda source: finish_stage(source, launch_with_metadata), live_provider,
                  compile_metadata, exit_source, exec_source)
