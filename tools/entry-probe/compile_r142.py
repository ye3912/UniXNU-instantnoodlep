"""Port GF's fixed QSEE lookup transport to the IN2020 4 KiB runtime."""
import json
from pathlib import Path

from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider, once
from compile_r137 import exec_source, exit_source
from compile_r139 import compile_candidate, launch_source

HERE = Path(__file__).resolve().parent
STAGE = 'r142-qsee-lookup'
RELATIVE = 'bsd/kern/kebab_qsee_probe.c'


def qsee_source(original, implementation):
    finish = original.index('/* Optional fresh secure-world log registration')
    source = original[:finish]
    source = once(source, '#if defined(KEBAB)', '#if defined(IN2020_BOARD)')
    source = once(source, ' * A single permanent wired page is retained until reset, even after errors.',
                  ' * The wired buffer is retained only when firmware ownership is uncertain.')
    source = once(source, '#include "../dev/kebab_dma_limits.h"\n', '')
    source = once(source, '#include <libkern/crypto/crypto_internal.h>\n', '')
    source = once(source, '/* Noncoherent private page; no CPU access between submit and return. */',
                  'enum { IN2020_QSEE_BYTES = 0x4000 };\n\n'
                  '/* Noncoherent private buffer; no CPU access between submit and return. */')
    source = once(source, 'va<page+PAGE_SIZE', 'va<page+IN2020_QSEE_BYTES')
    return source + implementation + '\n#endif /* IN2020_BOARD */\n'


def launch_with_lookup(source):
    source = launch_source(source).replace('SMLAUNCH139', 'SMLAUNCH142')
    anchor = '    os_atomic_store(&in2020_service_trace_armed, true, release);'
    return once(source, anchor, '''    extern void in2020_qsee_lookup(void);
    in2020_qsee_lookup();

''' + anchor)


def compile_lookup(scope, lookup_transform=None, compile_label='compile-r142-qsee',
                   requests=('APP_LOOKUP', 'KEYMASTER_GET_VERSION')):
    compile_candidate(scope)
    reference = (scope['source'] / RELATIVE).read_bytes()
    implementation = (HERE / 'IN2020QseeLookup.inc').read_bytes()
    lookup = implementation.decode()
    if lookup_transform is not None:
        lookup = lookup_transform(lookup)
    code = qsee_source(reference.decode(), lookup)
    candidate = scope['w'] / 'in2020_qsee_lookup.c'
    candidate.write_text(code)
    record = scope['OBJ'] / 'bsd/DEVELOPMENT/kern_exec.o.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    obj = candidate.with_suffix('.o')
    scope['run'](compile_label, flags + ['-c', candidate, '-o', obj], cwd)
    scope['inputs'].append(obj)
    scope['new'](scope['E'] / 'qsee-source.json', dict(
        original_sha256=scope['sha'](reference), implementation_sha256=scope['sha'](implementation),
        compiled_source_sha256=scope['sha'](code.encode()),
        compile_record_sha256=scope['sha'](record.read_bytes()), object_sha256=scope['sha'](obj.read_bytes()),
        shared_buffer_bytes=16384, kernel_page_bytes=4096, requests=list(requests)))


if __name__ == '__main__':
    build_restore(STAGE, lambda source: finish_stage(source, launch_with_lookup), live_provider,
                  compile_lookup, exit_source, exec_source)
