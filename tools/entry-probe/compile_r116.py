"""Rebuild the r115 exec probe with UniXNU's native TrustCache startup gate."""
import difflib
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PREVIOUS = runpy.run_path(str(HERE / 'compile_r115.py'))
once = PREVIOUS['once']


def root_consumer(code, folder, evidence):
    code = PREVIOUS['root_consumer'](code, folder, evidence)
    code = code.replace('SMEXEC115', 'SMEXEC116')
    marker = '\tload_init_program(p);'
    code = once(code, marker, '''    if (in2020_first_exec_requested()) {
        extern unsigned int in2020_trust_cache_bootstrap_done;
        printf("SMEXEC116 TRUST bootstrap=%u\\n", in2020_trust_cache_bootstrap_done);
        if (!in2020_trust_cache_bootstrap_done)
            in2020_native_root_stop("trust-cache-not-initialized", ENOTSUP);
    }
''' + marker)
    header = folder / 'IN2020FirstExec.h'
    header.write_text(header.read_text().replace('SMEXEC115', 'SMEXEC116'))
    record = evidence / 'first-exec-bsd.json'
    previous = record.with_name('first-exec-bsd-r115-base.json')
    record.rename(previous)
    import hashlib
    record.write_text(json.dumps(dict(header_sha256=hashlib.sha256(header.read_bytes()).hexdigest(),
                                      compiled_bsd_sha256=hashlib.sha256(code.encode()).hexdigest()), indent=2) + '\n')
    return code


def instrument_exec(code):
    return PREVIOUS['instrument_exec'](code).replace('SMEXEC115', 'SMEXEC116')


def compile_startup(scope):
    relative = 'osfmk/kern/startup.c'
    original = scope['source'] / relative
    before = original.read_text()
    reference = scope['H']['CORE'] / 'patches/xnu/native-trust-cache-runtime.patch'
    old = '#ifndef BCM2837\n\tkernel_bootstrap_log("trust_cache_init");'
    guard = '#if !defined(BCM2837) || (defined(XNU_NATIVE_TRUST_CACHE) && XNU_NATIVE_TRUST_CACHE)'
    assert '-#ifndef BCM2837\n+' + guard in reference.read_text()
    after = once(before, old, guard + '\n\tkernel_bootstrap_log("trust_cache_init");')
    after = once(after, 'static void\nkernel_bootstrap_thread(void)',
                 'unsigned int in2020_trust_cache_bootstrap_done;\n\nstatic void\nkernel_bootstrap_thread(void)')
    after = once(after, '\tload_static_trust_cache();',
                 '\tload_static_trust_cache();\n\tin2020_trust_cache_bootstrap_done = 1;')
    folder = scope['w'] / 'trust-bootstrap'
    folder.mkdir()
    source = folder / original.name
    source.write_text(after)
    record, = scope['OBJ'].rglob('startup.o.json')
    spec = json.loads(record.read_text().strip().rstrip(','))
    flags, cwd = scope['mb'].compile_flags(spec)
    obj = folder / 'startup.o'
    scope['run']('compile-trust-startup', flags + ['-DXNU_NATIVE_TRUST_CACHE=1',
        '-iquote', str(original.parent), '-c', source, '-o', obj], cwd)
    baseline = (Path(spec['directory']) / spec['output']).resolve() if 'output' in spec else record.with_suffix('')
    assert baseline in scope['inputs'] and baseline not in scope['compiled']
    scope['compiled'][baseline] = obj
    evidence = scope['E']
    (evidence / 'trust-startup.patch').write_text(''.join(difflib.unified_diff(
        before.splitlines(True), after.splitlines(True), 'a/' + relative, 'b/' + relative)))
    scope['new'](evidence / 'trust-startup.json', dict(
        upstream_patch_sha256=scope['sha'](reference.read_bytes()),
        original_sha256=scope['sha'](original.read_bytes()),
        compiled_sha256=scope['sha'](source.read_bytes()),
        compile_record_sha256=scope['sha'](record.read_bytes()),
        object_sha256=scope['sha'](obj.read_bytes()),
        flag='XNU_NATIVE_TRUST_CACHE=1',
        native_calls=['trust_cache_runtime_init', 'load_static_trust_cache']))


if __name__ == '__main__':
    PREVIOUS['compile_windows'].__globals__['instrument_exec'] = instrument_exec

    def compile_windows(scope):
        objects = PREVIOUS['compile_windows'](scope)
        compile_startup(scope)
        return objects

    recipe = (HERE / 'compile_r114.py').read_text().replace('r114-owner-root', 'r116-trust-cache')
    recipe = once(recipe, "owner = runpy.run_path(str(HERE / 'build_r114_owner.py'))",
                  "owner = {'compile_windows': TRUST_WINDOWS, 'root_consumer': TRUST_CONSUMER}")
    exec(compile(recipe, str(HERE / 'compile_r114.py'), 'exec'),
         {'__file__': str(HERE / 'compile_r114.py'), '__name__': '__main__',
          'TRUST_WINDOWS': compile_windows, 'TRUST_CONSUMER': root_consumer})
