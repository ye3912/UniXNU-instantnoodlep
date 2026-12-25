"""Restore the existing sealed record before the native 20H392 launchd handoff."""
from functools import partial
from hashlib import sha256
import sys

STAGE = 'r155-image4-nonce'
PARENT = 'r154-nonce-time'
GF_AES = '216e5da3468a61760a83cdc3563bb0cb97debe10ba31014d8b173b00f57356dd'


def only_restore(code, gf):
    from compile_r152 import HERE, once
    from nonce_r154 import with_host_time

    code = with_host_time(code, gf)
    first = code.index('static void\nin2020_nonce_sha256(')
    last = code.index('#define IN2020_VENDOR_PATCHLEVEL', first)
    code = code[:first] + code[last:]
    code = once(code, 'extern int in2020_nonce_cdc_send(uint32_t, const uint8_t *, size_t);\n', '')
    first = code.index('static struct {')
    last = code.index('static bool qsee_nonce_ok;', first)
    code = code[:first] + 'static uint8_t qsee_nonce_record[NONCE_RECORD_BYTES];\n' + code[last:]
    code = once(code, 'SMTIME154 WAIT receiver=1 utc=1', 'SMNONCE155 WAIT receiver=1 utc=1')

    first = code.index('\tif (!qsee_nonce_mode) return false;')
    last = code.index('\tuint8_t witness[32];', first)
    code = code[:first] + '''    if (!qsee_nonce_layout(qsee_nonce_record, 4096) ||
        blob_size != qsee_nonce_word(qsee_nonce_record, 20) ||
        !g_crypto_funcs || !g_crypto_funcs->ccsha256_di || !g_crypto_funcs->cchmac_fn) return false;
''' + code[last:]
    code = once(code, '\tif (qsee_nonce_mode==1) memcpy(qsee_nonce_record+4064,witness,32);\n\telse for',
                '\tfor')
    code = once(code, '''\tprintf("KEBAB NONCE ROOT: %s consistency witness %s; no key material logged\\n",
\t    qsee_nonce_mode==1 ? "generated" : "restored",difference ? "FAIL" : "PASS");
\treturn !difference;''',
                '''    printf("SMNONCE155 WITNESS restored=%u\\n", difference == 0);
    return !difference && kebab_aes_nonce_prepare((const unsigned char *)(page + 0x3800), 32);''')
    first = code.index('\tuint32_t blob_size=0;')
    last = code.index('\t/* Export the same long-term key', first)
    code = code[:first] + '''    const uint32_t blob_size = qsee_nonce_word(qsee_nonce_record, 20);
    memcpy((void *)(page + 0x1000), qsee_nonce_record + 64, blob_size);
''' + code[last:]
    code = once(code, 'if (!difference && qsee_nonce_mode)', 'if (!difference)')
    first = code.index('    if (completed) {\n        qsee_nonce_ok = false;\n        qsee_nonce_mode = 1;')
    last = code.index('        if (!qsee_storage_probe(address, pa, version_app)) {\n'
                      '            printf("SMNONCE152 STOP stage=restore_pending', first)
    code = code[:first] + '    if (completed) {\n        qsee_nonce_ok = false;\n' + code[last:]
    first = code.index('int in2020_nonce_initialize(void);')
    return (code[:first] + (HERE / 'IN2020NonceRestore.inc').read_text() +
            '\n#endif /* IN2020_BOARD */\n')


def aes_source(gf, verified_raw_provider, revision='r155', bound_tag=False):
    from compile_r134 import once
    from compile_r139 import aes_source as raw_aes_source

    assert sha256(gf.encode()).hexdigest() == GF_AES
    prepared_raw = raw_aes_source(verified_raw_provider)
    start = 'static bool knownAnswerTest('
    end = 'bool NativeAES::start('
    raw_kat = prepared_raw[prepared_raw.index(start):prepared_raw.index(end)].rstrip()
    gf = gf[:gf.index(start)] + raw_kat + '\n\n' + gf[gf.index('// Target donor KDF:'):]
    gf = once(gf, '#if defined(KEBAB)', '#if defined(IN2020_BOARD)')
    gf = once(gf, '#include "../../../bsd/kern/kebab_data_setup_policy.h"\n', '')
    start = gf.index('  // CBC qualification')
    end = gf.index('  if (!g_crypto_funcs', start)
    tag_check = '''  char tag[16] = {};
  if (!PE_parse_boot_arg_str("build-tag", tag, sizeof(tag)) || strcmp(tag, "r155")) return false;
'''
    if bound_tag:
        # The image verifier reads this exact string from the linked kernel.
        # The comparison consumes its suffix, so the record and gate agree.
        prefix = 'IN2020 AES build-tag='
        record = ('static const char aes_build_tag[] __attribute__((used)) = '
                  f'"{prefix}{revision}";\n\n')
        function = gf.rindex('bool NativeAES::start(', 0, start)
        tag_check = tag_check.replace('"r155"', f'aes_build_tag + {len(prefix)}')
        gf = gf[:function] + record + gf[function:start] + tag_check + gf[end:]
    else:
        gf = gf[:start] + tag_check.replace('"r155"', f'"{revision}"') + gf[end:]
    start = gf.index('  if (hardware==1) {')
    end = gf.index('\n}\n', start)
    gf = gf[:start] + '''  if (native_nonce_provider) return false;
  native_nonce_provider = this;
  retain();
  return true;''' + gf[end:]
    return once(gf, '''  uint32_t negative = 0;
  PE_parse_boot_argn("kebab_aes_negative_kat", &negative, sizeof(negative));
  native_aes_kat_status = knownAnswerTest(this, negative == 1) ? 1 : 2;
  IOLog("KEBAB AES: KAT=%u interface=%u completed=%u unsupported=%u negative=%u\\n",
        native_aes_kat_status, native_aes_interface_status, native_aes_completed,
        native_aes_unsupported_key, negative == 1);''', '''  native_aes_kat_status = knownAnswerTest(this) ? 1 : 2;
  IOLog("SMNONCE155 AES_KAT raw=%u interface=%u\\n",
        native_aes_kat_status, native_aes_interface_status);''')


def build_aes(scope, revision='r155', bound_tag=False):
    from compile_r138 import compile_aes

    gf = (scope['source'] / 'iokit/Kernel/arm/NativeAES.cpp').read_text()
    compile_aes(scope, partial(aes_source, gf, revision=revision, bound_tag=bound_tag),
                key_selectors=(0, 2212, 2201))
    scope['new'](scope['E'] / 'native-nonce-aes.json', dict(
        gf_source_sha256=GF_AES, selectors=[0, 2212, 2201],
        publication_requires_witness_and_bridge_cleanup=True))


def launch(source):
    from compile_r134 import once
    from compile_r149 import launch as normal_launch

    code = normal_launch(source).replace('SMLAUNCH146', 'SMLAUNCH155')
    first = code.index('    extern int in2020_software_aes_prepare(void);')
    last = code.index('    os_atomic_store(&in2020_service_trace_armed, true, release);', first)
    # The initialized native NVRAM and the original metadata probes still precede launchd.
    before = code[first:last]
    nvram = before[before.index('    extern void in2020_start_ram_nvram(void);'):
                   before.index('    extern void in2020_qsee_lookup(void);')]
    insert = '''    extern int in2020_software_aes_prepare(void);
    extern int in2020_nonce_restore(void);
    const int aes_status = in2020_software_aes_prepare();
    printf("SMNONCE155 AES_PREPARE errno=%d\\n", aes_status);
    if (aes_status) in2020_first_exec_stop(aes_status);

    const int nonce_status = in2020_nonce_restore();
    if (nonce_status) in2020_first_exec_stop(nonce_status);

'''
    trace = '    os_atomic_store(&in2020_service_trace_armed, true, release);'
    return once(code, before + trace, trace + '\n' + insert + nvram)


def build(stage=STAGE, configure=None, launch_transform=None, exit_transform=None,
          restore_transform=None, provider_transform=None, *, nonce_transform=None, **data_options):
    from compile_r152 import (MEDIA, build_restore, compile_initializer, exit_with_observer,
                              finish_stage, integrate_exec, live_provider, overlay_source)
    from nonce_r153 import ARM_TIMEOUT_MS
    from verify_r143 import XNU

    def compile_restore(scope):
        scope['build_20h392_aes'] = partial(build_aes, revision=stage.split('-', 1)[0])
        if configure:
            configure(scope)
        def transform(code, gf):
            restored = only_restore(code, gf)
            assert '0x2108' not in restored and 'in2020_nonce_cdc_send(' not in restored
            if nonce_transform is not None:
                restored = nonce_transform(restored)
            return (f'#define IN2020_RESTORE_WAIT_MS {ARM_TIMEOUT_MS}U\n' +
                    'extern _Bool kebab_aes_nonce_prepare(const unsigned char *, unsigned);\n' + restored)
        compile_initializer(scope, arm_timeout_ms=ARM_TIMEOUT_MS, transform=transform,
                            restore_only=True)

    def prepare_launch(source):
        source = launch(source)
        return launch_transform(source) if launch_transform else source

    overlay = overlay_source((XNU.parents[1] / MEDIA).read_text())
    def prepare_exit(source):
        source = exit_with_observer(source)
        return exit_transform(source) if exit_transform else source

    def prepare_restore(source):
        if restore_transform:
            source = restore_transform(source)
        return finish_stage(source, prepare_launch)

    def prepare_provider(source, directory):
        code = live_provider(source, directory)
        return provider_transform(code) if provider_transform else code

    build_restore(stage, prepare_restore, prepare_provider,
                  compile_restore, prepare_exit, lambda source: integrate_exec(source, overlay),
                  **data_options)


def package():
    from package_r132 import package as build_image

    build_image(STAGE, PARENT, PARENT, (b'SMNONCE155 ACTIVE', b'SMLAUNCH155 HANDOFF'),
                __file__, expected_executables=17, output_date='2026-11-22')


def efi():
    from audit_r130_handoff import audit
    from package_r131 import PROPERTY as DEFAULT_PROPERTY, VALUE as DEFAULT_VALUE
    from package_r151 import PROPERTY, VALUE

    audit(STAGE, (DEFAULT_PROPERTY, DEFAULT_VALUE.hex()), (PROPERTY, VALUE))


def verify():
    from verify_r152 import E, read, verify as verify_image

    current = E.parent / STAGE
    nonce = read(current / 'build/nonce-init-source.json')
    aes = read(current / 'build/native-nonce-aes.json')
    parent = read(E.parent / PARENT / 'build/nonce-init-source.json')
    assert nonce['restore_only'] and nonce['ios_launch_allowed']
    assert not nonce['ufs_writes'] and nonce['record_bytes'] == 4096
    assert nonce['cdc_compiled_sources'] == parent['cdc_compiled_sources']
    assert aes['gf_source_sha256'] == GF_AES and aes['selectors'] == [0, 2212, 2201]
    verify_image(STAGE, PARENT, markers=(b'SMNONCE155 WAIT', b'SMNONCE155 WITNESS',
                                       b'SMNONCE155 ACTIVE', b'SMLAUNCH155 HANDOFF'))


def finish():
    from finalize_r152 import finalize

    finalize(STAGE, 'r152-nonce-init', ('r153-nonce-wait', PARENT, STAGE))


if __name__ == '__main__':
    steps = dict(build=build, package=package, efi=efi, verify=verify, finish=finish)
    step, = sys.argv[1:]
    steps[step]()
